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
 * libapsio: accepts clients, and begins their sessions
 *	@file		src/listener.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_LISTENER_HPP
#define APSIO_SRC_LISTENER_HPP


#include "asio_utils.hpp"
#include "apsio/server.hpp"
#include "handlerStorage.hpp"  // runsOutOfMemory
#include "levels.hpp"
#include "session.hpp"
#include "shard.hpp"
#include "shardMember.hpp"
#include "socket.hpp"
#include "socketPeer.hpp"

#include <algorithm>  // std::min
#include <array>
#include <chrono>
#include <list>
#include <memory>
#include <span>
#include <string>
#include <vector>


namespace apsio {


/// A listener that has not begun to listen.
struct ListenerBase : public Server::ConnectionListener {
	using Server::ConnectionListener::ConnectionListener;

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

/// A socket that listens.
struct ListeningSocket {
	Socket		socket{};
	SocketFile	file{};	 //!< Of a Unix socket, to be removed when the listener closes
};

/// Listen on a Unix socket. The path must not exist: it may be the socket of another server that is still running.
Solace::Result<ListeningSocket, asio::error_code>
listenOnPath(Solace::DialString const& endpoint, int backlog);

/// Listen on a TCP port of a numeric IPv4 or IPv6 address. An IPv6 address may be enclosed in brackets.
Solace::Result<ListeningSocket, asio::error_code>
listenOnPort(Solace::DialString const& endpoint, int backlog);

/// Accept connections of a Unix socket that listens already. The descriptor stays the caller's. An error on Windows.
Solace::Result<ListeningSocket, asio::error_code>
adoptSocket(int descriptor) noexcept;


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


/// Unix sockets.
struct LocalProtocol {
	static constexpr bool IsLocal = true;
	static constexpr bool ShakesHands = false;
};


/// TCP without protection.
struct TcpProtocol {
	static constexpr bool IsLocal = false;
	static constexpr bool ShakesHands = false;
};


/// How a listener begins the session of a connection that it has accepted. Here a client is served as it is.
template <typename ProtocolType>
struct Transport {
	using SessionType = ClientSession;
	using ConfigPtr = std::shared_ptr<Server::BaseConfig const>;

	Result<std::shared_ptr<SessionType>>
	spawn(Socket&& connection, Server& server, std::shared_ptr<Auth::Policy> authPolicy, Observer& observer,
		  ConfigPtr config, std::shared_ptr<void> connectionToken) {
		constexpr auto IsRemote = !ProtocolType::IsLocal;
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
	Result<void> reload(Shard&, Sessions const&) { return Solace::Ok(); }
};


/**
 * Accepts connections in its turns. Whatever fails, it goes on, at once or after a while: otherwise nobody could connect
 * any more.
 */
template<typename ProtocolType>
class SocketListener final
	: public ListenerBase
	, public ShardMember {
public:
	using SessionType = typename Transport<ProtocolType>::SessionType;

	SocketListener(Server& server, std::shared_ptr<Auth::Policy> authPolicy, Observer& observer,
				   Server::BaseConfig config, Transport<ProtocolType>&& transport)
		: ListenerBase{server, Solace::mv(authPolicy), observer}
		, _shard{&server.shard()}
		, _config{std::make_shared<Server::BaseConfig const>(Solace::mv(config))}
		, _transport{Solace::mv(transport)}
		, _sessions{std::make_shared<SessionList<SessionType>>(server.levels())}
	{}

	Result<void>
	listen(Solace::DialString ds) override {
		auto maybeSocket = open(ds);
		if (!maybeSocket) {
			return fromAsioError(maybeSocket.getError());
		}
		_listening = maybeSocket.moveResult();

		// The text of the endpoint is the caller's: keep a copy for the observer
		_address.assign(ds.address.data(), ds.address.size());
		_service.assign(ds.service.data(), ds.service.size());
		_boundTo = Solace::DialString{ds.protocol, asView(_address), asView(_service)};

		_shard->add(shared_from_this());
		_isMember = true;
		if (auto const ec = wait()) {
			terminate();
			return fromAsioError(ec);
		}

		return Solace::Ok();
	}

	Result<void>
	terminate() override {
		auto const keeper = shared_from_this();
		if (_shard && _isMember) {
			stopWaiting();
			_shard->remove(*this);
			_isMember = false;
		}
		_listening.file.remove();
		_listening.socket.close();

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
			result = _transport.reload(server().shard(), _sessions->hold());
		});

		if (isWithoutMemory) {
			return makeError(Solace::GenericError::NOMEM, "credentials");
		}

		return result;
	}

	// For the shard:

	void
	advance(Event const& event) override {
		if (!isListening()) {
			return;
		}

		if constexpr (ProtocolType::ShakesHands) {
			if (_shard->handshakes().isFull()) {	 // Those who are not accepted yet lose no time
				stopWaiting();
				_shard->clock().set(*this, _shard->now() + PauseDelay);
				return;
			}
		}

		// One in each turn. With 16, many more handshakes were begun at once, and OpenSSL needs 70 KiB for each. Most of
		// that is not given back to the system: 4,000 clients took twice as much memory, even when all were idle
		asio::error_code ec;
		auto peer = acceptConnection(_listening.socket.native(), ec);
		if (isBusy(ec)) {  // Somebody has left already
			if (!event.isHungUp) {
				return;
			}
			ec = asio::error::shut_down;  // By another holder of the socket. It would be reported all the time
		}
		if (!ec) {
			_retryDelay = MinRetryDelay;
			if (!runsOutOfMemory([&]() { startSession(Solace::mv(peer)); })) {
				return;
			}
			ec = asio::error::no_memory;
		}

		count(ec == asio::error::no_memory ? ClientEvent::NoMemory : ClientEvent::AcceptFailed);
		report(fromAsioError(ec));
		acceptLater();
	}

	void
	onClock(TimePoint) override {
		if (!isListening()) {
			return;
		}
		if (auto const ec = wait()) {
			report(fromAsioError(ec));
			acceptLater();
		}
	}

	void endWithoutMemory() noexcept override { acceptLater(); }

	void
	abandon() noexcept override {
		Clock::drop(*this);
		_shard = nullptr;
	}

private:
	using Delay = std::chrono::milliseconds;
	static constexpr Delay MinRetryDelay{10};
	static constexpr Delay MaxRetryDelay{1000};
	static constexpr Delay PauseDelay{10};

	/// The observer can terminate this whenever it is called. The server and the observer may be gone after that.
	bool isListening() const noexcept { return _shard && _listening.socket.isOpen(); }

	Solace::Result<ListeningSocket, asio::error_code>
	open(Solace::DialString const& ds) const {
		if constexpr (ProtocolType::IsLocal) {
			return _config->inheritedSocket ? adoptSocket(*_config->inheritedSocket)
											: listenOnPath(ds, _config->backlog);
		} else {
			if (_config->inheritedSocket) {
				return asio::error_code{asio::error::operation_not_supported};
			}
			return listenOnPort(ds, _config->backlog);
		}
	}

	asio::error_code
	wait() noexcept {
		auto const ec = _shard->reactor().add(_listening.socket.native(), handle, {.read = true});
		_isWaiting = !ec;
		return ec;
	}

	void
	stopWaiting() noexcept {
		if (_isWaiting) {
			_shard->reactor().remove(_listening.socket.native());
			_isWaiting = false;
		}
	}

	/// Accept again after a while: an error such as running out of file descriptors passes, but not at once.
	void
	acceptLater() noexcept {
		if (!isListening()) {
			return;
		}

		stopWaiting();
		_shard->clock().set(*this, _shard->now() + _retryDelay);
		_retryDelay = std::min(_retryDelay * 2, MaxRetryDelay);
	}

	void
	count(ClientEvent event) noexcept {
		if (auto* const metrics = _server.metrics()) {
			metrics->onClient(event);
		}
	}

	void
	report(Error const& error) {
		runsOutOfMemory([&]() { observer().onError(_boundTo, error); });
	}

	/// @throws std::bad_alloc if there is no memory for it. Then the peer is dropped.
	void
	startSession(Socket&& peer) {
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
		_server.shard().guarded(**session, [&]() {
			observer().onSessionAccepted(_boundTo, *session);
			(*session)->start();
		});
	}

	static Solace::StringView
	asView(std::string const& text) noexcept {
		return {text.data(), static_cast<Solace::StringView::size_type>(text.size())};
	}

	Shard*										_shard;	 //!< Or nullptr, once the server is gone
	std::shared_ptr<Server::BaseConfig const>	_config;  //!< Shared with the sessions
	Transport<ProtocolType>						_transport;
	ListeningSocket								_listening{};
	bool										_isMember{false};
	bool										_isWaiting{false};  //!< The Reactor knows the socket
	Delay										_retryDelay{MinRetryDelay};
	std::shared_ptr<SessionList<SessionType>>	_sessions;

	std::string									_address{};
	std::string									_service{};
	Solace::DialString							_boundTo{};  //!< Views into the texts above
};


}  // namespace impl


/**
 * Create a new instance of a connection listener for a given protocol.
 * @param protocol Protocol to create a listener for.
 * @param server IO object
 * @param observer Session lifecycle observer
 * @param config Listener configuration
 * @return A resulting listener or an error.
 */
Result<std::shared_ptr<ListenerBase>>
createListener(Solace::AtomValue protocol,
			   Server& server,
			   Observer& observer,
			   Server::Config&& config);

}  // namespace apsio
#endif  // APSIO_SRC_LISTENER_HPP
