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


#include "asio_utils.hpp"
#include "apsio/server.hpp"
#include "handlerStorage.hpp"
#include "levels.hpp"
#include "session.hpp"
#include "socket.hpp"
#include "socketPeer.hpp"

#include <asio/ip/tcp.hpp>
#include <asio/local/stream_protocol.hpp>
#include <asio/steady_timer.hpp>

#include <algorithm>  // std::min
#include <array>
#include <chrono>
#include <list>
#include <memory>
#include <span>
#include <string>
#include <type_traits>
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

	constexpr bool operator== (FileId const&) const noexcept = default;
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


/// Seconds without traffic until the system asks whether a client is still there, between questions, and their number.
constexpr int KeepAliveIdle = 60;
constexpr int KeepAliveInterval = 10;
constexpr int KeepAliveCount = 6;

/**
 * Send small messages at once instead of waiting for more: a client may wait for them before it sends anything. And
 * notice clients that are gone without a word, such as after a power cut: nothing else would ever end their sessions.
 */
void prepareRemoteConnection(NativeSocket connection) noexcept;


/**
 * Sessions of a listener that have not ended. Each holds an entry, which it drops when it ends: that takes the same time
 * however many there are. Used by the thread of the server only.
 */
template <typename SessionType>
struct SessionList {
	struct Entry {
		/// @throws std::bad_alloc
		explicit Entry(std::shared_ptr<SessionList> list)
			: _list{Solace::mv(list)}
			, _place{_list->_sessions.emplace(_list->_sessions.end())}
		{
			_list->_levels->sessions += 1;
		}

		~Entry() {
			_list->_sessions.erase(_place);
			_list->_levels->sessions -= 1;
		}

		Entry(Entry const&) = delete;
		Entry& operator= (Entry const&) = delete;

		void setSession(std::shared_ptr<SessionType> const& session) noexcept { *_place = session; }

	private:
		std::shared_ptr<SessionList>								_list;  //!< It can outlive the listener
		typename std::list<std::weak_ptr<SessionType>>::iterator	_place;
	};

	/// @param levels Counts the sessions of all listeners of a server.
	explicit SessionList(std::shared_ptr<Levels> levels) noexcept
		: _levels{Solace::mv(levels)}
	{}

	size_t size() const noexcept { return _sessions.size(); }

	/// Keep all sessions alive, so that they can end meanwhile. @throws std::bad_alloc
	std::vector<std::shared_ptr<SessionType>>
	hold() const {
		std::vector<std::shared_ptr<SessionType>> sessions;
		sessions.reserve(_sessions.size());
		for (auto const& weakSession : _sessions) {
			if (auto session = weakSession.lock()) {
				sessions.push_back(Solace::mv(session));
			}
		}

		return sessions;
	}

	/// End up to a number of sessions, the newest first. Each leaves the list when it ends. @return How many ended
	size_t
	endNewest(size_t count) noexcept {
		std::array<std::shared_ptr<SessionType>, 64> newest;
		size_t ended = 0;
		while (ended < count) {
			size_t found = 0;
			auto const wanted = std::min(newest.size(), count - ended);
			for (auto it = _sessions.rbegin(); it != _sessions.rend() && found < wanted; ++it) {
				if (auto session = it->lock()) {
					newest[found++] = Solace::mv(session);
				}
			}
			for (auto& session : std::span{newest}.first(found)) {
				session->shed();
				session.reset();
			}
			ended += found;
			if (found < wanted) {
				break;
			}
		}

		return ended;
	}

private:
	std::list<std::weak_ptr<SessionType>>	_sessions;
	std::shared_ptr<Levels>					_levels;
};


/// How a listener begins the session of a connection that it has accepted. Here a client is served as it is.
template <typename ProtocolType>
struct Transport {
	using SessionType = ClientSession;
	using ConfigPtr = std::shared_ptr<Server::BaseConfig const>;

	Result<std::shared_ptr<SessionType>>
	spawn(Socket&& connection, Server& server, std::shared_ptr<Auth::Policy> authPolicy, Observer& observer,
		  ConfigPtr config, std::shared_ptr<void> connectionToken) {
		constexpr auto IsRemote = std::is_same_v<ProtocolType, asio::ip::tcp>;
		auto peer = Auth::Peer{};
		if constexpr (IsRemote) {
			prepareRemoteConnection(connection.native());
			Log{server.log()}.info("Remote connection from: '{}'", PeerName{connection.native()}.view());
		} else {
			logLocalConnection(Log{server.log()}, connection.native());
			peer = localPeerOf(connection.native());
		}
		return ClientSession::make(Connection{Solace::mv(connection), IsRemote}, peer, server, Solace::mv(authPolicy),
								   observer, Solace::mv(config), Solace::mv(connectionToken));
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
	using SessionType = typename Transport<ProtocolType>::SessionType;

	// Non copy-constructable
	AsyncServer(AsyncServer const&) = delete;
	AsyncServer& operator= (AsyncServer const&) = delete;

	AsyncServer(Server& server, std::shared_ptr<Auth::Policy> authPolicy, Observer& observer, Server::BaseConfig config,
				Transport<ProtocolType>&& transport)
		: AsyncServerBase{server, Solace::mv(authPolicy), observer}
		, _config{std::make_shared<Server::BaseConfig const>(Solace::mv(config))}
		, _transport{Solace::mv(transport)}
		, _acceptor{_server.iocontext()}
		, _retryTimer{_server.iocontext()}
		, _sessions{std::make_shared<SessionList<SessionType>>(_server.levels())}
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
		asio::error_code ec;
		_acceptor.non_blocking(true, ec);  // A peer can be gone by the time that its connection is accepted
		if (ec) {
			return fromAsioError(ec);
		}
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

	size_t
	shedClients(size_t count) noexcept override {
		auto const sessions = _sessions;  // The observer can drop this listener
		return sessions->endNewest(count);
	}

	Result<void>
	reloadCredentials() override {
		auto result = Result<void>{Solace::Ok()};
		auto const isWithoutMemory = runsOutOfMemory([&]() {
			result = _transport.reload(_sessions->hold());
		});

		if (isWithoutMemory) {
			return makeError(Solace::GenericError::NOMEM, "credentials");
		}

		return result;
	}

protected:

	asio::error_code openAcceptor(Solace::DialString const& ds) {
		if (_config->inheritedSocket) {
			return adoptSocket(_acceptor, *_config->inheritedSocket);
		}

		auto startResult = startAcceptor(_acceptor, ds, _config->backlog);
		if (!startResult) {
			return startResult.getError();
		}

		_socketFile = startResult.moveResult();
		return {};
	}

	/**
	 * Wait for a connection. Whatever fails, one of these goes on: doAccept, or retryAccept. Otherwise nobody could
	 * connect any more.
	 */
	void doAccept() {
		// Asio's async_accept registers the connection too. That takes memory for something that nobody uses
		auto const accept = [this]() {
#ifdef _WIN32
			// There, waiting to read is a receive of no bytes, which fails for a socket that listens
			using Peer = typename Acceptor::protocol_type::socket;
			_acceptor.async_accept(within(_acceptStorage, [self = shared_from_this(), this]
														  (asio::error_code ec, Peer accepted) {
				auto peer = Socket{};
				if (!ec) {
					auto const native = accepted.release(ec);
					if (!ec) {
						peer = Socket{native};
						ec = setNonBlocking(native);
					}
				}
				onAccepted(ec, Solace::mv(peer));
			}));
#else
			_acceptor.async_wait(asio::socket_base::wait_read, within(_acceptStorage, [self = shared_from_this(), this]
																	  (asio::error_code ec) {
				auto const isReady = !ec && _acceptor.is_open();
				auto peer = isReady ? acceptConnection(_acceptor.native_handle(), ec) : Socket{};
				onAccepted(ec, Solace::mv(peer));
			}));
#endif
		};
		if (runsOutOfMemory(accept)) {
			retryAccept();
		}
	}

	/// Begin a session, and wait for the next one.
	void onAccepted(asio::error_code ec, Socket peer) {
		if (!_acceptor.is_open()) {  // Terminated: the server and the observer may be gone
			return;
		}

		auto const isWithoutMemory = runsOutOfMemory([&]() {
			if (!ec) {
				_retryDelay = MinRetryDelay;
				startSession(Solace::mv(peer));
			}
		});
		if (isWithoutMemory) {
			ec = asio::error::no_memory;
		}

		// The peer has left already
		auto const isGone = isBusy(ec);
		if (ec && !isGone) {
			count(isWithoutMemory ? ClientEvent::NoMemory : ClientEvent::AcceptFailed);
			report(fromAsioError(ec));
		}
		if (!_acceptor.is_open()) {  // The observer has terminated this
			return;
		}
		if (ec && !isGone) {
			retryAccept();
		} else {
			doAccept();
		}
	}

	/// Accept again after a while: an error such as running out of file descriptors passes, but not at once.
	void retryAccept() {
		auto const isWithoutMemory = runsOutOfMemory([this]() {
			_retryTimer.expires_after(_retryDelay);
			_retryDelay = std::min(_retryDelay * 2, MaxRetryDelay);
			_retryTimer.async_wait(within(_acceptStorage, [self = shared_from_this(), this]
														  (asio::error_code const& ec) {
				if (!ec && _acceptor.is_open()) {
					doAccept();
				}
			}));
		});
		if (isWithoutMemory) {  // Not even for a timer: do not wait
			postWithin(_acceptStorage, _server.iocontext(), [self = shared_from_this(), this]() {
				if (_acceptor.is_open()) {
					doAccept();
				}
			});
		}
	}

	void count(ClientEvent event) noexcept {
		if (auto* const metrics = _server.metrics()) {
			metrics->onClient(event);
		}
	}

	void report(Error const& error) {
		runsOutOfMemory([&]() { observer().onError(_boundTo, error); });
	}

	/// @throws std::bad_alloc if there is no memory for it. Then the peer is dropped.
	void startSession(Socket&& peer) {
		if (_server.refusesClients()) {  // Not logged: there can be very many, and the application knows
			count(ClientEvent::RefusedBusy);
			peer.resetOnClose();
			return;
		}

		if (_sessions->size() >= _config->maxConnections) {  // The peer is dropped: its connection closes
			count(ClientEvent::RefusedFull);
			report(makeError(Solace::SystemErrors::USERS, "listen: too many connections"));
			return;
		}

		auto entry = std::make_shared<typename SessionList<SessionType>::Entry>(_sessions);
		auto session = _transport.spawn(Solace::mv(peer), server(), authPolicy(), observer(), _config, entry);
		if (!session) {
			count(ClientEvent::NoMemory);
			report(session.getError());
			return;
		}

		entry->setSession(*session);
		entry.reset();  // From now on it is the session's
		count(ClientEvent::Connected);

		// The observer comes first: a session can end as soon as it starts
		guarded(*session, [&]() {
			observer().onSessionAccepted(_boundTo, *session);
			(*session)->start();
		})();
	}

	static Solace::StringView
	asView(std::string const& text) noexcept {
		return {text.data(), static_cast<Solace::StringView::size_type>(text.size())};
	}

private:
	using Delay = std::chrono::milliseconds;
	static constexpr Delay MinRetryDelay{10};
	static constexpr Delay MaxRetryDelay{1000};

	/// Network connection acceptor
	std::shared_ptr<Server::BaseConfig const>	_config;  //!< Shared with the sessions
	Transport<ProtocolType>		_transport;
	Acceptor			        _acceptor;
	SocketFile					_socketFile;

	asio::steady_timer			_retryTimer;
	ReservedStorage<1024>		_acceptStorage;  //!< For either: accepting, or waiting for the timer
	Delay						_retryDelay{MinRetryDelay};
	std::shared_ptr<SessionList<SessionType>>	_sessions;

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
