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
#pragma once
#ifndef APSIO_SRC_ASYNCCONNECTIONLISTENER_HPP
#define APSIO_SRC_ASYNCCONNECTIONLISTENER_HPP


#include "asyncServerSession.hpp"
#include "apsio/server.hpp"

#include <asio/steady_timer.hpp>

#include <algorithm>  // std::min, std::remove_if
#include <chrono>
#include <string>
#include <vector>


namespace apsio {


struct AsyncServerBase :
		public Server::ConnectionListener,
		public std::enable_shared_from_this<AsyncServerBase>
{
	AsyncServerBase(Server& server, std::shared_ptr<Auth::Policy> authPolicy, Observer& observer) noexcept
		: Server::ConnectionListener{server, Solace::mv(authPolicy), observer}
	{}

	Result<void> terminate() override;

	virtual Result<void> listen(Solace::DialString ds) = 0;
};


namespace impl {

/// Tells the files of this host apart: two paths with the same id are the same file.
struct FileId {
	Solace::uint64	device{0};
	Solace::uint64	inode{0};
};


/// The file of a Unix socket that a listener has bound: removed with this object, unless another file took its place.
struct SocketFile {
	SocketFile() noexcept = default;

	/// Take ownership of the socket at the given path.
	explicit SocketFile(std::string path);

	~SocketFile() { remove(); }

	SocketFile(SocketFile const&) = delete;
	SocketFile& operator= (SocketFile const&) = delete;

	SocketFile(SocketFile&& rhs) noexcept { swap(rhs); }
	SocketFile& operator= (SocketFile&& rhs) noexcept { return swap(rhs); }

	SocketFile& swap(SocketFile& rhs) noexcept {
		using std::swap;
		swap(_path, rhs._path);
		swap(_id, rhs._id);

		return *this;
	}

	void remove() noexcept;

private:
	std::string	_path;  //!< Empty if there is no file to remove
	FileId		_id;
};


/// Parse a TCP port: a decimal number that fits into 16 bits, and nothing else.
Result<Solace::uint16>
parsePort(Solace::StringView text) noexcept;

/**
 * Listen on a Unix socket. The path must not exist: it may be the socket of another server that is still running.
 * @return The file of the socket, to be removed when the listener closes.
 */
Solace::Result<SocketFile, asio::error_code>
startAcceptor(asio::local::stream_protocol::acceptor& acceptor, Solace::DialString const& endpoint, int backlog);

/// Listen on a TCP port of a numeric IPv4 or IPv6 address. An IPv6 address may be enclosed in brackets.
Solace::Result<SocketFile, asio::error_code>
startAcceptor(asio::ip::tcp::acceptor& acceptor, Solace::DialString const& endpoint, int backlog);

/// Accept connections of a Unix socket that listens already. The descriptor stays the caller's. An error on Windows.
asio::error_code
adoptSocket(asio::local::stream_protocol::acceptor& acceptor, int descriptor);

/// Not supported: an error.
asio::error_code
adoptSocket(asio::ip::tcp::acceptor& acceptor, int descriptor);


/// Send small messages at once instead of waiting for more: a client may wait for them before it sends anything.
void sendWithoutDelay(asio::ip::tcp::socket& connection) noexcept;
inline void sendWithoutDelay(asio::local::stream_protocol::socket&) noexcept {}


/// How a listener makes the connection of a session from one that it accepted. Here they are the same.
template<typename ProtocolType>
struct Transport {
	using Accepted = typename ProtocolType::socket;
	using SessionType = AsyncSession<ProtocolType>;

	Result<std::shared_ptr<SessionType>>
	spawn(Accepted&& connection, Server& server, std::shared_ptr<Auth::Policy> authPolicy, Observer& observer,
		  Server::BaseConfig const& config, std::shared_ptr<void> connectionToken) {
		return spawnSession<ProtocolType>(Solace::mv(connection), server, Solace::mv(authPolicy), observer, config,
										  Solace::mv(connectionToken));
	}

	/// Read the settings again and apply them to sessions.
	template <typename Sessions>
	Result<void> reload(Sessions const&) { return Solace::Ok(); }
};


/**
 * @brief A server that listen on a local socket.
 */
template<typename ProtocolType>
struct AsyncServer final :
		public AsyncServerBase
{
	using Acceptor = typename ProtocolType::acceptor;
	using Accepted = typename Transport<ProtocolType>::Accepted;
	using SessionType = typename Transport<ProtocolType>::SessionType;

	// Non copy-constructable
	AsyncServer(AsyncServer const&) = delete;
	AsyncServer& operator= (AsyncServer const&) = delete;

	AsyncServer(Server& server, std::shared_ptr<Auth::Policy> authPolicy, Observer& observer, Server::BaseConfig config,
				Transport<ProtocolType>&& transport)
		: AsyncServerBase{server, Solace::mv(authPolicy), observer}
		, _config{Solace::mv(config)}
		, _transport{Solace::mv(transport)}
		, _acceptor{_server.iocontext()}
		, _retryTimer{_server.iocontext()}
	{
	}

	Result<void>
	listen(Solace::DialString ds) override {
		if (auto const ec = openAcceptor(ds)) {
			asio::error_code ignored;
			_acceptor.close(ignored);
			return fromAsioError(ec);
		}

		// The text of the endpoint is the caller's: keep a copy for the observer
		_address.assign(ds.address.data(), ds.address.size());
		_service.assign(ds.service.data(), ds.service.size());
		_boundTo = Solace::DialString{ds.protocol, asView(_address), asView(_service)};
		doAccept();

		return Solace::Ok();
	}


	Result<void>
	terminate() override {
		_socketFile.remove();
		_retryTimer.cancel();

		asio::error_code ec;
		_acceptor.close(ec);
		if (ec) {
			return fromAsioError(ec);
		}

		return Solace::Ok();
	}

	Result<void>
	reloadCredentials() override {
		std::vector<std::shared_ptr<SessionType>> sessions;
		for (auto const& weakSession : _sessions) {
			if (auto session = weakSession.lock()) {
				sessions.push_back(Solace::mv(session));
			}
		}

		return _transport.reload(sessions);
	}

protected:

	asio::error_code openAcceptor(Solace::DialString const& ds) {
		if (_config.inheritedSocket) {
			return adoptSocket(_acceptor, *_config.inheritedSocket);
		}

		auto startResult = startAcceptor(_acceptor, ds, _config.backlog);
		if (!startResult) {
			return startResult.getError();
		}

		_socketFile = startResult.moveResult();
		return {};
	}

	void doAccept() {
		_acceptor.async_accept([self = shared_from_this(), this] (asio::error_code const& ec, Accepted&& peer) {
			if (!_acceptor.is_open()) {  // Terminated: the server and the observer may be gone
				return;
			}
			if (ec) {
				observer().onError(_boundTo, fromAsioError(ec));
				retryAccept();
				return;
			}

			_retryDelay = MinRetryDelay;
			startSession(Solace::mv(peer));
			doAccept();
		});
	}

	/// Accept again after a while: an error such as running out of file descriptors passes, but not at once.
	void retryAccept() {
		_retryTimer.expires_after(_retryDelay);
		_retryDelay = std::min(_retryDelay * 2, MaxRetryDelay);
		_retryTimer.async_wait([self = shared_from_this(), this] (asio::error_code const& ec) {
			if (!ec && _acceptor.is_open()) {
				doAccept();
			}
		});
	}

	void startSession(Accepted&& peer) {
		if (connectionCount() >= _config.maxConnections) {  // The peer is dropped: its connection closes
			observer().onError(_boundTo, makeError(Solace::SystemErrors::USERS, "listen: too many connections"));
			return;
		}

		sendWithoutDelay(peer);
		auto session = _transport.spawn(Solace::mv(peer), server(), authPolicy(), observer(), _config, _connectionToken);
		if (!session) {
			observer().onError(_boundTo, session.getError());
			return;
		}

		_sessions.erase(std::remove_if(_sessions.begin(), _sessions.end(), [](auto const& old) { return old.expired(); }),
						_sessions.end());
		_sessions.emplace_back(*session);

		(*session)->start();
		observer().onSessionAccepted(_boundTo, session.moveResult());
	}

	/// Number of sessions that have not ended: each holds a reference to the token, as does this listener.
	size_t connectionCount() const noexcept { return _connectionToken.use_count() - 1; }

	static Solace::StringView
	asView(std::string const& text) noexcept {
		return {text.data(), static_cast<Solace::StringView::size_type>(text.size())};
	}

private:
	using Delay = std::chrono::milliseconds;
	static constexpr Delay MinRetryDelay{10};
	static constexpr Delay MaxRetryDelay{1000};

	/// Network connection acceptor
	Server::BaseConfig			_config;
	Transport<ProtocolType>		_transport;
	Acceptor			        _acceptor;
	SocketFile					_socketFile;

	asio::steady_timer			_retryTimer;
	Delay						_retryDelay{MinRetryDelay};
	std::vector<std::weak_ptr<SessionType>>	_sessions;
	std::shared_ptr<void>		_connectionToken{std::make_shared<char>()};

	std::string					_address;
	std::string					_service;
	Solace::DialString			_boundTo;  //!< Views into the texts above
};


}  // namespace impl



template<typename Protocol>
std::shared_ptr<AsyncServerBase>
makeListener(Server& server, std::shared_ptr<Auth::Policy> authPolicy, Observer& observer, Server::BaseConfig config,
			 impl::Transport<Protocol>&& transport = {}) {
	// TODO(abbyssoul): Should we use memory manager to allocate listener too?
	return std::make_shared<impl::AsyncServer<Protocol>>(server, Solace::mv(authPolicy), observer, config,
														 Solace::mv(transport));
}

/**
 * Create a new instance of a connection listener for a given protocol.
 * @param protocol Protocol to create a listener for.
 * @param server IO object
 * @param observer Session lifecycle observer
 * @param config Listener configuration
 * @return A resulting listener or an error.
 */
Result<std::shared_ptr<AsyncServerBase>>
createServer(Solace::AtomValue protocol,
			 Server& server,
			 Observer& observer,
			 Server::Config&& config);

}  // namespace apsio
#endif  // APSIO_SRC_ASYNCCONNECTIONLISTENER_HPP
