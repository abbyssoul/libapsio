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
#include "asyncConnectionListener.hpp"

#if defined(APSIO_WITH_TLS)
#include "forwardedSession.hpp"
#include "tls.hpp"
#include "tlsSocket.hpp"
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


apsio::Result<void> apsio::AsyncServerBase::terminate() { return Ok(); }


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


namespace /*anonymous*/ {

template <typename Acceptor, typename Endpoint>
asio::error_code
bindAcceptor(Acceptor& acceptor, Endpoint const& endpoint) {
	asio::error_code ec;
	acceptor.open(endpoint.protocol(), ec);
#ifndef _WIN32
	// A server that was stopped can start again at once, while the system still remembers its connections. A port that
	// somebody listens on stays in use. On Windows it would be taken over, and there is no need for this option.
	if (!ec && endpoint.protocol().family() != AF_UNIX) {
		acceptor.set_option(typename Acceptor::reuse_address{true}, ec);
	}
#endif
	if (!ec) {
		acceptor.bind(endpoint, ec);
	}

	return ec;
}

}  // anonymous namespace


Solace::Result<apsio::impl::SocketFile, asio::error_code>
apsio::impl::startAcceptor(asio::local::stream_protocol::acceptor& acceptor, DialString const& ds, int backlog) {
	auto const path = as_string(ds.address);
	if (path.empty() || path.contains('\0')) {
		return asio::error_code{asio::error::invalid_argument};
	}
	if (path.size() > MaxSocketPathLength) {
		return asio::error_code{asio::error::name_too_long};
	}

	// Binding fails if the path exists, whether or not another server still listens there
	auto ec = bindAcceptor(acceptor, asio::local::stream_protocol::endpoint{path});
	if (ec) {
		return ec;
	}

	auto socketFile = SocketFile{std::string{path}};
	acceptor.listen(backlog, ec);
	if (ec) {
		return ec;
	}

	return Ok(mv(socketFile));
}


Solace::Result<apsio::impl::SocketFile, asio::error_code>
apsio::impl::startAcceptor(asio::ip::tcp::acceptor& acceptor, DialString const& ds, int backlog) {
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

	ec = bindAcceptor(acceptor, asio::ip::tcp::endpoint{localAddress, *maybePort});
	if (ec) {
		return ec;
	}

	acceptor.listen(backlog, ec);
	if (ec) {
		return ec;
	}

	return Ok(SocketFile{});
}


#ifdef _WIN32

asio::error_code
apsio::impl::adoptSocket(asio::local::stream_protocol::acceptor&, int) {
	return asio::error_code{asio::error::operation_not_supported};
}

#else

asio::error_code
apsio::impl::adoptSocket(asio::local::stream_protocol::acceptor& acceptor, int descriptor) {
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

	auto const duplicate = fcntl(descriptor, F_DUPFD_CLOEXEC, 0);
	if (duplicate < 0) {
		return asio::error_code{errno, asio::error::get_system_category()};
	}

	asio::error_code ec;
	acceptor.assign(asio::local::stream_protocol{}, duplicate, ec);
	if (ec) {
		::close(duplicate);
	}

	return ec;
}

#endif  // _WIN32


asio::error_code
apsio::impl::adoptSocket(asio::ip::tcp::acceptor&, int) {
	return asio::error_code{asio::error::operation_not_supported};
}


namespace /*anonymous*/ {

void
setTcpOption([[maybe_unused]] asio::ip::tcp::socket& connection, [[maybe_unused]] int option,
			 [[maybe_unused]] int value) noexcept {
#ifndef _WIN32
	::setsockopt(connection.native_handle(), IPPROTO_TCP, option, &value, sizeof(value));
#endif
}


/**
 * Do not let clients wait for acknowledgements for long. After a pause, one can send about 14 KiB, less than a record of
 * TLS. If more has to follow for the server to have anything to read or answer, it waits for the acknowledgement, which
 * systems delay by 40 ms or more in case there is an answer to send it with.
 */
void
limitAckDelay([[maybe_unused]] asio::ip::tcp::socket& connection) noexcept {
#if defined(__linux__)
	// The least that is possible depends on how often the clock of the kernel ticks. Before Linux 6.15, nothing is
	for (int const microseconds : {2000, 8000, 20000}) {
		if (::setsockopt(connection.native_handle(), IPPROTO_TCP, apsio::impl::AckDelayOption, &microseconds,
						 sizeof(microseconds)) == 0) {
			break;
		}
	}
#endif
}

}  // anonymous namespace


void
apsio::impl::prepareConnection(asio::ip::tcp::socket& connection) noexcept {
	asio::error_code ignored;  // The peer may be gone already
	connection.set_option(asio::ip::tcp::no_delay{true}, ignored);
	connection.set_option(asio::socket_base::keep_alive{true}, ignored);
	limitAckDelay(connection);
	// By default, the system waits for two hours. On Windows it still does
#if defined(TCP_KEEPIDLE)
	setTcpOption(connection, TCP_KEEPIDLE, KeepAliveIdle);
#elif defined(TCP_KEEPALIVE)
	setTcpOption(connection, TCP_KEEPALIVE, KeepAliveIdle);
#endif
#if defined(TCP_KEEPINTVL) && defined(TCP_KEEPCNT)
	setTcpOption(connection, TCP_KEEPINTVL, KeepAliveInterval);
	setTcpOption(connection, TCP_KEEPCNT, KeepAliveCount);
#endif
}


#if defined(__linux__)
namespace apsio::impl {

void
logConnection(Log log, GatewaySocket const& channel) {
	log.info("Local connection from {}", channel.isGateway() ? "the gateway" : "a user");
}

Auth::Peer
peerOf(GatewaySocket& channel) noexcept {
	return channel.peer();
}


/// Connections may be replaced by others that the gateway hands over.
template<>
struct Transport<GatewayProtocol> {
	using Accepted = asio::local::stream_protocol::socket;
	using SessionType = AsyncSession<GatewayProtocol>;

	apsio::Result<std::shared_ptr<SessionType>>
	spawn(Accepted&& connection, Server& server, std::shared_ptr<Auth::Policy> authPolicy, Observer& observer,
		  Server::BaseConfig const& config, std::shared_ptr<void> connectionToken) {
		return spawnSession<GatewayProtocol>(GatewaySocket{mv(connection), *config.gatewayUid, workspace, Log{server.log()}},
											 server, mv(authPolicy), observer, config, mv(connectionToken));
	}

	template <typename Sessions>
	apsio::Result<void> reload(Sessions const&) { return Ok(); }

	GatewaySocket::Workspace	workspace{};  //!< For connections that are handed over
};

}  // namespace apsio::impl
#endif  // __linux__


#if defined(APSIO_WITH_TLS)
namespace apsio::impl {

void
logConnection(Log const& log, TlsSocket const& channel) {
	auto const client = PeerName{const_cast<TlsSocket&>(channel).next_layer().native_handle()};
	log.info("Remote connection from: '{}'", client.view());
}

Auth::Peer
peerOf(TlsSocket& channel) noexcept {
	auto const& user = channel.user();  // The channel outlives the view: both are kept by the session

	return {none, StringView{user.data(), static_cast<StringView::size_type>(user.size())}, true};
}


/// Connections are wrapped into TLS, with settings that can be read again.
template<>
struct Transport<TlsProtocol> {
	using Accepted = asio::ip::tcp::socket;
	using SessionType = AsyncSession<TlsProtocol>;

	apsio::Result<std::shared_ptr<SessionType>>
	spawn(Accepted&& connection, Server& server, std::shared_ptr<Auth::Policy> authPolicy, Observer& observer,
		  Server::BaseConfig const& config, std::shared_ptr<void> connectionToken) {
		return spawnSession<TlsProtocol>(TlsSocket{mv(connection), context, workspace}, server, mv(authPolicy),
										 observer, config, mv(connectionToken));
	}

	template <typename Sessions>
	apsio::Result<void>
	reload(Sessions const& sessions) {
		auto maybeContext = TlsContext::make(tls, log);
		if (!maybeContext) {
			return maybeContext.moveError();
		}

		context = maybeContext.moveResult();
		for (auto const& session : sessions) {  // One whose client can not be checked has to end
			guarded(session, [&]() { session->recheckPeer(*context); })();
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
	using acceptor = asio::ip::tcp::acceptor;
};


template<>
struct Transport<ForwardedTlsProtocol> : public Transport<TlsProtocol> {
	using SessionType = ForwardedSession;

	Transport(Transport<TlsProtocol>&& base, std::string sockets)
		: Transport<TlsProtocol>{mv(base)}
		, directory{mv(sockets)}
	{}

	apsio::Result<std::shared_ptr<SessionType>>
	spawn(Accepted&& connection, Server& server, std::shared_ptr<Auth::Policy> authPolicy, Observer& observer,
		  Server::BaseConfig const& config, std::shared_ptr<void> connectionToken) {
		apsio::logConnection(Log{server.log()}, connection);
		return ForwardedSession::make(TlsSocket{mv(connection), context, workspace}, directory, server,
									  mv(authPolicy), observer, config, mv(connectionToken));
	}

	std::string	directory;
};

}  // namespace apsio::impl
#endif  // APSIO_WITH_TLS


namespace /*anonymous*/ {

/// Make a listener for TLS connections, if the library was built with support for them.
apsio::Result<std::shared_ptr<apsio::AsyncServerBase>>
createTlsServer([[maybe_unused]] apsio::Server& server,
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
	auto transport = apsio::impl::Transport<apsio::impl::TlsProtocol>{mv(tlsConfig), maybeContext.moveResult(), log, {}};
	auto maybeWorkspace = apsio::impl::TlsWorkspace::make(server.buffers());
	if (!maybeWorkspace) {
		return maybeWorkspace.moveError();
	}
	transport.workspace = maybeWorkspace.moveResult();
	if (!config.forwardTo.empty()) {
		auto forwarding = apsio::impl::Transport<apsio::impl::ForwardedTlsProtocol>{mv(transport), mv(config.forwardTo)};
		return apsio::makeListener<apsio::impl::ForwardedTlsProtocol>(server, mv(policy), observer, config,
																	  mv(forwarding));
	}

	return apsio::makeListener<apsio::impl::TlsProtocol>(server, mv(policy), observer, config, mv(transport));
#else
	return makeError(SystemErrors::OPNOTSUPP, "listen: built without tls");
#endif
}

}  // anonymous namespace


apsio::Result<std::shared_ptr<apsio::AsyncServerBase>>
apsio::createServer(AtomValue protocol, Server& server, Observer& observer, Server::Config&& config) {
	if (kProtocolTLS == protocol) {
		return createTlsServer(server, observer, mv(config));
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
		return makeListener<asio::local::stream_protocol>(server,
														  std::make_shared<Auth::Policy>(mv(config.authPolicy)),
														  observer,
														  config);
	}
#endif
	if (kProtocolTCP == protocol) {
		return makeListener<asio::ip::tcp>(server,
										   std::make_shared<Auth::Policy>(mv(config.authPolicy)),
										   observer,
										   config);
	}

	return makeError(GenericError::IO, "listen: not supported protocol");
}

