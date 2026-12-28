/*
*  Copyright (C) 2020 Ivan Ryabov
*
*  Licensed under the Apache License, Version 2.0 (the "License");
*  you may not use this file except in compliance with the License.
*  You may obtain a copy of the License at
*
*      http://www.apache.org/licenses/LICENSE-2.0
*
*  Unless required by applicable law or agreed to in writing, software
*  distributed under the License is distributed on an "AS IS" BASIS,
*  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*  See the License for the specific language governing permissions and
*  limitations under the License.
*/
/*******************************************************************************
 *	@file		src/listener.cpp
 ******************************************************************************/
#include "listener.hpp"

#if defined(APSIO_WITH_TLS)
#include "gatewaySession.hpp"
#include "tls.hpp"
#include "tlsAcceptance.hpp"
#endif

#include "handOver.hpp"
#include "socketPath.hpp"

#include <asio/ip/tcp.hpp>
#include <asio/local/stream_protocol.hpp>

#include <charconv>
#include <string>

#ifdef _WIN32
#include <windows.h>  // CreateFileA
#else
#include <fcntl.h>
#include <netinet/in.h>  // IPPROTO_TCP
#include <netinet/tcp.h>  // TCP_KEEPIDLE
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>  // sockaddr_un
#include <unistd.h>  // unlink

#include <cerrno>
#endif
#if defined(__APPLE__)
#include <libproc.h>  // proc_pidfdinfo
#endif


using namespace Solace;
using namespace styxe;


namespace /*anonymous*/ {

#ifdef _WIN32

/// Id of the file at a path, or none if there is no file. A socket is not followed: it can not be opened as a file.
Optional<apsio::impl::FileId>
identify(std::string const& path) noexcept {
	auto const file = CreateFileA(path.c_str(), FILE_READ_ATTRIBUTES,
								  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
								  FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
	if (file == INVALID_HANDLE_VALUE) {
		return none;
	}

	BY_HANDLE_FILE_INFORMATION information;
	auto const isKnown = GetFileInformationByHandle(file, &information) != 0;
	CloseHandle(file);
	if (!isKnown) {
		return none;
	}

	return apsio::impl::FileId{information.dwVolumeSerialNumber,
							   (uint64{information.nFileIndexHigh} << 32) | information.nFileIndexLow};
}


void
removeFile(std::string const& path) noexcept {
	DeleteFileA(path.c_str());
}

#else

/// Id of the file at a path, or none if there is no file. Links are not followed.
Optional<apsio::impl::FileId>
identify(std::string const& path) noexcept {
	struct stat status;
	if (lstat(path.c_str(), &status) != 0) {
		return none;
	}

	return apsio::impl::FileId{static_cast<uint64>(status.st_dev), static_cast<uint64>(status.st_ino)};
}


void
removeFile(std::string const& path) noexcept {
	unlink(path.c_str());
}


/// Whether a socket accepts connections. False with errno set if that can not be told.
bool
isListening(int descriptor) noexcept {
	errno = 0;
#if defined(__APPLE__)
	// The kernel does not implement SO_ACCEPTCONN as an option that can be read, but it reports the flag here
	socket_fdinfo information{};
	auto const size = proc_pidfdinfo(getpid(), descriptor, PROC_PIDFDSOCKETINFO, &information, sizeof(information));
	return size == static_cast<int>(sizeof(information)) && (information.psi.soi_options & SO_ACCEPTCONN) != 0;
#else
	int value = 0;
	socklen_t size = sizeof(value);
	return getsockopt(descriptor, SOL_SOCKET, SO_ACCEPTCONN, &value, &size) == 0 && value != 0;
#endif
}

#endif  // _WIN32

}  // anonymous namespace


apsio::impl::SocketFile::SocketFile(std::string path)
	: _path{mv(path)}
{
	auto const maybeId = identify(_path);
	if (!maybeId) {  // Removed already: there is nothing to own
		_path.clear();
		return;
	}

	_id = *maybeId;
}


void
apsio::impl::SocketFile::remove() noexcept {
	if (_path.empty()) {
		return;
	}

	auto const maybeId = identify(_path);
	if (maybeId && *maybeId == _id) {
		removeFile(_path);
	}
	_path.clear();
}


apsio::Result<uint16>
apsio::impl::parsePort(StringView text) noexcept {
	uint16 port = 0;
	auto const end = text.data() + text.size();
	auto const [parsedTo, ec] = std::from_chars(text.data(), end, port, 10);
	if (text.empty() || ec != std::errc{} || parsedTo != end) {
		return makeError(GenericError::INVAL, "port");
	}

	return Ok(port);
}


Solace::Result<apsio::impl::ListeningSocket, asio::error_code>
apsio::impl::listenOnPath(DialString const& ds, int backlog) {
	auto const path = as_string(ds.address);
	if (path.empty() || path.contains('\0')) {
		return asio::error_code{asio::error::invalid_argument};
	}
	if (path.size() > MaxSocketPathLength) {
		return asio::error_code{asio::error::name_too_long};
	}

	// Binding fails if the path exists, whether or not another server still listens there
	asio::error_code ec;
	auto const address = asio::local::stream_protocol::endpoint{path};
	auto socket = bindSocket(*address.data(), address.size(), ec);
	if (ec) {
		return ec;
	}

	auto file = SocketFile{std::string{path}};
	ec = startListening(socket.native(), backlog);
	if (ec) {
		return ec;
	}

	return Ok(ListeningSocket{mv(socket), mv(file)});
}


Solace::Result<apsio::impl::ListeningSocket, asio::error_code>
apsio::impl::listenOnPort(DialString const& ds, int backlog) {
	auto address = as_string(ds.address);
	auto const isBracketed = address.size() > 2 && address.front() == '[' && address.back() == ']';
	if (isBracketed) {
		address = address.substr(1, address.size() - 2);
	}

	asio::error_code ec;
	auto const localAddress = asio::ip::make_address(address, ec);
	if (ec) {
		return ec;
	}
	auto const maybePort = parsePort(ds.service);
	if (!maybePort || (isBracketed && !localAddress.is_v6())) {
		return asio::error_code{asio::error::invalid_argument};
	}

	auto const endpoint = asio::ip::tcp::endpoint{localAddress, *maybePort};
	auto socket = bindSocket(*endpoint.data(), endpoint.size(), ec);
	if (ec) {
		return ec;
	}

	ec = startListening(socket.native(), backlog);
	if (ec) {
		return ec;
	}

	return Ok(ListeningSocket{mv(socket), {}});
}


#ifdef _WIN32

Solace::Result<apsio::impl::ListeningSocket, asio::error_code>
apsio::impl::adoptSocket([[maybe_unused]] int descriptor) noexcept {
	return asio::error_code{asio::error::operation_not_supported};
}

#else

Solace::Result<apsio::impl::ListeningSocket, asio::error_code>
apsio::impl::adoptSocket(int descriptor) noexcept {
	sockaddr_un address{};
	socklen_t addressSize = sizeof(address);
	int type = 0;
	socklen_t typeSize = sizeof(type);
	if (getsockname(descriptor, reinterpret_cast<sockaddr*>(&address), &addressSize) != 0 ||
		getsockopt(descriptor, SOL_SOCKET, SO_TYPE, &type, &typeSize) != 0) {
		return asio::error_code{errno, asio::error::get_system_category()};
	}
	if (address.sun_family != AF_UNIX || type != SOCK_STREAM) {
		return asio::error_code{asio::error::invalid_argument};
	}
	if (!isListening(descriptor)) {
		return (errno != 0)
				? asio::error_code{errno, asio::error::get_system_category()}
				: asio::error_code{asio::error::invalid_argument};
	}

	auto socket = Socket{fcntl(descriptor, F_DUPFD_CLOEXEC, 0)};
	if (!socket.isOpen()) {
		return asio::error_code{errno, asio::error::get_system_category()};
	}
	if (auto ec = setNonBlocking(socket.native())) {  // A peer can be gone by the time that it is accepted
		return ec;
	}

	return Ok(ListeningSocket{mv(socket), {}});
}

#endif  // _WIN32


namespace /*anonymous*/ {

void
setOption(apsio::impl::NativeSocket connection, int level, int option, int value) noexcept {
	::setsockopt(connection, level, option, reinterpret_cast<char const*>(&value), sizeof(value));
}


/**
 * Do not let clients wait for acknowledgements for long. After a pause, one can send about 14 KiB, less than a record of
 * TLS. If more has to follow for the server to have anything to read or answer, it waits for the acknowledgement, which
 * systems delay by 40 ms or more in case there is an answer to send it with.
 */
void
limitAckDelay([[maybe_unused]] apsio::impl::NativeSocket connection) noexcept {
#if defined(__linux__)
	// The least that is possible depends on how often the clock of the kernel ticks. Before Linux 6.15, nothing is
	for (int const microseconds : {2000, 8000, 20000}) {
		if (::setsockopt(connection, IPPROTO_TCP, apsio::impl::AckDelayOption, &microseconds,
						 sizeof(microseconds)) == 0) {
			break;
		}
	}
#endif
}

}  // anonymous namespace


void
apsio::impl::prepareRemoteConnection(NativeSocket connection) noexcept {
	setOption(connection, IPPROTO_TCP, TCP_NODELAY, 1);
	setOption(connection, SOL_SOCKET, SO_KEEPALIVE, 1);
	limitAckDelay(connection);
	// By default, the system waits for two hours. On Windows it still does
#if defined(TCP_KEEPIDLE)
	setOption(connection, IPPROTO_TCP, TCP_KEEPIDLE, KeepAliveIdle);
#elif defined(TCP_KEEPALIVE)
	setOption(connection, IPPROTO_TCP, TCP_KEEPALIVE, KeepAliveIdle);
#endif
#if defined(TCP_KEEPINTVL) && defined(TCP_KEEPCNT)
	setOption(connection, IPPROTO_TCP, TCP_KEEPINTVL, KeepAliveInterval);
	setOption(connection, IPPROTO_TCP, TCP_KEEPCNT, KeepAliveCount);
#endif
}


#if defined(__linux__)
namespace apsio::impl {

/// Unix sockets, where a gateway can hand over connections of clients.
struct GatewayProtocol {
	static constexpr bool IsLocal = true;
	static constexpr bool ShakesHands = false;
};


template <>
struct Transport<GatewayProtocol> {
	using SessionType = ClientSession;
	using ConfigPtr = std::shared_ptr<Server::BaseConfig const>;

	apsio::Result<std::shared_ptr<SessionType>>
	spawn(Socket&& connection, Server& server, std::shared_ptr<Auth::Policy> authPolicy, Observer& observer,
		  ConfigPtr config, std::shared_ptr<void> connectionToken) {
		auto const peer = localPeerOf(connection.native());
		auto const isGateway = peer.user && (*peer.user).uid == *config->gatewayUid;
		Log{server.log()}.info("Local connection from {}", isGateway ? "the gateway" : "a user");
#if defined(APSIO_WITH_TLS)
		auto channel = isGateway ? Connection{mv(connection), workspace} : Connection{mv(connection), false};
#else
		auto channel = Connection{mv(connection), false};
#endif
		return ClientSession::make(mv(channel), peer, server, mv(authPolicy), observer, mv(config), mv(connectionToken));
	}

	template <typename Sessions>
	apsio::Result<void> reload(Shard&, Sessions const&) { return Ok(); }

#if defined(APSIO_WITH_TLS)
	std::shared_ptr<TlsWorkspace>	workspace{};  //!< For connections that are handed over
#endif
};

}  // namespace apsio::impl
#endif  // __linux__


#if defined(APSIO_WITH_TLS)
namespace apsio::impl {

struct TlsProtocol {
	static constexpr bool IsLocal = false;
	static constexpr bool ShakesHands = true;
};


template <>
struct Transport<TlsProtocol> {
	using SessionType = ClientSession;
	using ConfigPtr = std::shared_ptr<Server::BaseConfig const>;

	Transport(TlsConfig&& settings, std::shared_ptr<TlsContext> firstContext, Log const& serverLog,
			  std::shared_ptr<TlsWorkspace> memory) noexcept
		: tls{mv(settings)}
		, context{mv(firstContext)}
		, log{serverLog}
		, workspace{mv(memory)}
	{}

	apsio::Result<std::shared_ptr<SessionType>>
	spawn(Socket&& connection, Server& server, std::shared_ptr<Auth::Policy> authPolicy, Observer& observer,
		  ConfigPtr config, std::shared_ptr<void> connectionToken) {
		prepareRemoteConnection(connection.native());
		logConnection(connection.native());
		auto acceptance = std::make_unique<TlsAcceptance>(context);
		return ClientSession::make(Connection{mv(connection), mv(acceptance), workspace}, {}, server, mv(authPolicy),
								   observer, mv(config), mv(connectionToken));
	}

	void logConnection(NativeSocket socket) const {
		log.info("Remote connection from: '{}'", PeerName{socket}.view());
	}

	template <typename Sessions>
	apsio::Result<void>
	reload(Shard& shard, Sessions const& sessions) {
		auto maybeContext = TlsContext::make(tls, log);
		if (!maybeContext) {
			return maybeContext.moveError();
		}

		context = maybeContext.moveResult();
		for (auto const& session : sessions) {  // One whose client can not be checked has to end
			shard.guarded(*session, [&]() { session->recheckPeer(*context); });
		}

		return Ok();
	}

	TlsConfig						tls{};
	std::shared_ptr<TlsContext>		context{};
	Log								log{};
	std::shared_ptr<TlsWorkspace>	workspace{};
};


/// Stands for TLS connections that are passed to other servers.
struct ForwardedTlsProtocol {
	static constexpr bool IsLocal = false;
	static constexpr bool ShakesHands = true;
};


template <>
struct Transport<ForwardedTlsProtocol> : public Transport<TlsProtocol> {
	using SessionType = GatewaySession;

	Transport(Transport<TlsProtocol>&& base, std::string sockets)
		: Transport<TlsProtocol>{mv(base)}
		, directory{std::make_shared<std::string const>(mv(sockets))}
	{}

	apsio::Result<std::shared_ptr<SessionType>>
	spawn(Socket&& connection, Server& server, std::shared_ptr<Auth::Policy> authPolicy, Observer& observer,
		  ConfigPtr config, std::shared_ptr<void> connectionToken) {
		prepareRemoteConnection(connection.native());
		logConnection(connection.native());
		auto acceptance = std::make_unique<TlsAcceptance>(context);
		return GatewaySession::make(Connection{mv(connection), mv(acceptance), workspace}, directory, server,
									mv(authPolicy), observer, *config, mv(connectionToken));
	}

	std::shared_ptr<std::string const>	directory;  //!< Shared with the sessions
};

}  // namespace apsio::impl
#endif  // APSIO_WITH_TLS


namespace /*anonymous*/ {

template<typename Protocol>
std::shared_ptr<apsio::ListenerBase>
makeListener(apsio::Server& server, std::shared_ptr<apsio::Auth::Policy> authPolicy, apsio::Observer& observer,
			 apsio::Server::BaseConfig config, apsio::impl::Transport<Protocol>&& transport = {}) {
	// TODO(abbyssoul): Should we use memory manager to allocate listener too?
	return std::make_shared<apsio::impl::SocketListener<Protocol>>(server, mv(authPolicy), observer, mv(config),
																   mv(transport));
}


/// Make a listener for TLS connections, if the library was built with support for them.
apsio::Result<std::shared_ptr<apsio::ListenerBase>>
createTlsListener([[maybe_unused]] apsio::Server& server,
				[[maybe_unused]] apsio::Observer& observer,
				[[maybe_unused]] apsio::Server::Config&& config) {
#if defined(APSIO_WITH_TLS)
	if (!config.tls) {
		return makeError(GenericError::INVAL, "listen: tls is not configured");
	}

	auto const log = apsio::impl::Log{server.log()};
	auto tlsConfig = config.tls.move();
	auto maybeContext = apsio::impl::TlsContext::make(tlsConfig, log);
	if (!maybeContext) {
		return maybeContext.moveError();
	}

	auto policy = std::make_shared<apsio::Auth::Policy>(mv(config.authPolicy));
	auto maybeWorkspace = apsio::impl::TlsWorkspace::make(server.buffers());
	if (!maybeWorkspace) {
		return maybeWorkspace.moveError();
	}
	auto transport = apsio::impl::Transport<apsio::impl::TlsProtocol>{mv(tlsConfig), maybeContext.moveResult(), log,
																	  maybeWorkspace.moveResult()};
	if (!config.forwardTo.empty()) {
		auto forwarding = apsio::impl::Transport<apsio::impl::ForwardedTlsProtocol>{mv(transport), mv(config.forwardTo)};
		return makeListener<apsio::impl::ForwardedTlsProtocol>(server, mv(policy), observer, config,
																	  mv(forwarding));
	}

	return makeListener<apsio::impl::TlsProtocol>(server, mv(policy), observer, config, mv(transport));
#else
	return makeError(SystemErrors::OPNOTSUPP, "listen: built without tls");
#endif
}

}  // anonymous namespace


apsio::Result<std::shared_ptr<apsio::ListenerBase>>
apsio::createListener(AtomValue protocol, Server& server, Observer& observer, Server::Config&& config) {
	if (kProtocolTLS == protocol) {
		return createTlsListener(server, observer, mv(config));
	}
	if (config.tls) {  // Someone expects this endpoint to be protected
		return makeError(GenericError::INVAL, "listen: tls is configured for an endpoint without it");
	}
	if (!config.forwardTo.empty()) {  // Only TLS tells who a client is
		return makeError(GenericError::INVAL, "listen: only tls connections can be forwarded");
	}

	if (config.gatewayUid && !(kProtocolUnix == protocol)) {
		return makeError(GenericError::INVAL, "listen: a gateway connects to unix sockets only");
	}

#if defined(__linux__)
	if (config.gatewayUid) {
		auto transport = impl::Transport<impl::GatewayProtocol>{};
#if defined(APSIO_WITH_TLS)
		auto maybeWorkspace = impl::TlsWorkspace::make(server.buffers());
		if (!maybeWorkspace) {
			return maybeWorkspace.moveError();
		}
		transport.workspace = maybeWorkspace.moveResult();
#endif
		return makeListener<impl::GatewayProtocol>(server, std::make_shared<Auth::Policy>(mv(config.authPolicy)), observer,
												   config, mv(transport));
	}
#endif
#ifdef ASIO_HAS_LOCAL_SOCKETS
	if (kProtocolUnix == protocol) {
		return makeListener<impl::LocalProtocol>(server,
														  std::make_shared<Auth::Policy>(mv(config.authPolicy)),
														  observer,
														  config);
	}
#endif
	if (kProtocolTCP == protocol) {
		return makeListener<impl::TcpProtocol>(server,
										   std::make_shared<Auth::Policy>(mv(config.authPolicy)),
										   observer,
										   config);
	}

	return makeError(GenericError::IO, "listen: not supported protocol");
}

