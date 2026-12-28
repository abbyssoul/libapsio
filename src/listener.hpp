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


#include "apsio/server.hpp"

#include "asio_utils.hpp"
#include "log.hpp"
#include "outOfMemory.hpp"
#include "session.hpp"
#include "sessionBase.hpp"
#include "shard.hpp"
#include "shardMember.hpp"
#include "socket.hpp"
#include "socketPeer.hpp"

#include <algorithm>  // std::min
#include <chrono>
#include <memory>
#include <string>


namespace apsio::impl {

/// Accepts connections in its turns. The shard owns it.
class ListenerBase : public ShardMember {
public:
	virtual ~ListenerBase() = default;

	virtual Result<void> listen(Solace::DialString endpoint) = 0;

	/// Accept no more connections. This has no turns after that.
	virtual void close() noexcept = 0;

	/// Read the files of a TLS endpoint again, and end sessions whose client is not accepted any more.
	virtual Result<void> reloadCredentials() = 0;
};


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

	Result<std::shared_ptr<SessionType>>
	spawn(Socket&& connection, Shard& shard, std::shared_ptr<Endpoint> endpoint) {
		constexpr auto IsRemote = !ProtocolType::IsLocal;
		auto peer = Auth::Peer{};
		if constexpr (IsRemote) {
			prepareRemoteConnection(connection.native());
			Log{shard.log()}.info("Remote connection from: '{}'", PeerName{connection.native()}.view());
		} else {
			logLocalConnection(Log{shard.log()}, connection.native());
			peer = localPeerOf(connection.native());
		}
		return ClientSession::make(Connection{Solace::mv(connection), IsRemote}, peer, shard, Solace::mv(endpoint));
	}

	/// Read the settings again and apply them to sessions.
	Result<void> reload(Shard&, Endpoint const&) { return Solace::Ok(); }
};


/**
 * Accepts connections in its turns. Whatever fails, it goes on, at once or after a while: otherwise nobody could connect
 * any more.
 */
template<typename ProtocolType>
class SocketListener final : public ListenerBase {
public:
	using SessionType = typename Transport<ProtocolType>::SessionType;

	SocketListener(Shard& shard, std::shared_ptr<Endpoint> endpoint, Transport<ProtocolType>&& transport) noexcept
		: _shard{shard}
		, _endpoint{Solace::mv(endpoint)}
		, _transport{Solace::mv(transport)}
	{}

	Result<void>
	listen(Solace::DialString ds) override {
		auto maybeSocket = open(ds);
		if (!maybeSocket) {
			return fromAsioError(maybeSocket.getError());
		}
		_listening = maybeSocket.moveResult();

		_shard.add(shared_from_this());
		_isMember = true;
		if (auto const ec = wait()) {
			close();
			return fromAsioError(ec);
		}

		return Solace::Ok();
	}

	void
	close() noexcept override {
		if (_isMember) {
			stopWaiting();
			_shard.remove(*this);
			_isMember = false;
		}
		_listening.file.remove();
		_listening.socket.close();
	}

	Result<void> reloadCredentials() override { return _transport.reload(_shard, *_endpoint); }

	// For the shard:

	void
	advance(Event const& event) override {
		if constexpr (ProtocolType::ShakesHands) {
			if (_shard.handshakes().isFull()) {	 // Those who are not accepted yet lose no time
				stopWaiting();
				_shard.clock().set(*this, _shard.now() + PauseDelay);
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
		if (auto const ec = wait()) {
			report(fromAsioError(ec));
			acceptLater();
		}
	}

	void endWithoutMemory() noexcept override { acceptLater(); }

private:
	using Delay = std::chrono::milliseconds;
	static constexpr Delay MinRetryDelay{10};
	static constexpr Delay MaxRetryDelay{1000};
	static constexpr Delay PauseDelay{10};

	Solace::Result<ListeningSocket, asio::error_code>
	open(Solace::DialString const& ds) const {
		if constexpr (ProtocolType::IsLocal) {
			return _endpoint->config.inheritedSocket ? adoptSocket(*_endpoint->config.inheritedSocket)
											: listenOnPath(ds, _endpoint->config.backlog);
		} else {
			if (_endpoint->config.inheritedSocket) {
				return asio::error_code{asio::error::operation_not_supported};
			}
			return listenOnPort(ds, _endpoint->config.backlog);
		}
	}

	asio::error_code
	wait() noexcept {
		auto const ec = _shard.reactor().add(_listening.socket.native(), handle, {.read = true});
		_isWaiting = !ec;
		return ec;
	}

	void
	stopWaiting() noexcept {
		if (_isWaiting) {
			_shard.reactor().remove(_listening.socket.native());
			_isWaiting = false;
		}
	}

	/// Accept again after a while: an error such as running out of file descriptors passes, but not at once.
	void
	acceptLater() noexcept {
		stopWaiting();
		_shard.clock().set(*this, _shard.now() + _retryDelay);
		_retryDelay = std::min(_retryDelay * 2, MaxRetryDelay);
	}

	void
	count(ClientEvent event) noexcept {
		if (auto* const metrics = _shard.metrics()) {
			metrics->onClient(event);
		}
	}

	void
	report(Error const& error) noexcept {
		runsOutOfMemory([&]() {
			Log{_shard.log()}.error("Can not accept connections on '{}': {}", _endpoint->name, error);
		});
	}

	/// @throws std::bad_alloc if there is no memory for it. Then the peer is dropped.
	void
	startSession(Socket&& peer) {
		if (_shard.refusesClients()) {  // Not logged: there can be very many, and the application knows
			count(ClientEvent::RefusedBusy);
			peer.resetOnClose();
			return;
		}

		if (_endpoint->clientCount >= _endpoint->config.maxConnections) {  // The peer is dropped: its connection closes
			count(ClientEvent::RefusedFull);
			report(makeError(Solace::SystemErrors::USERS, "listen: too many connections"));
			return;
		}

		auto maybeSession = _transport.spawn(Solace::mv(peer), _shard, _endpoint);
		if (!maybeSession) {
			count(ClientEvent::NoMemory);
			report(maybeSession.getError());
			return;
		}

		count(ClientEvent::Connected);
		auto const& session = *maybeSession;
		_shard.guarded(*session, [&]() { session->start(); });
	}

	Shard&						_shard;
	std::shared_ptr<Endpoint>	_endpoint;  //!< Shared with the sessions
	Transport<ProtocolType>		_transport;
	ListeningSocket				_listening{};
	bool						_isMember{false};
	bool						_isWaiting{false};  //!< The Reactor knows the socket
	Delay						_retryDelay{MinRetryDelay};
};


/// Make the listener for an endpoint, whose protocol decides what kind it is. It does not listen yet.
Result<std::shared_ptr<ListenerBase>>
createListener(Shard& shard, Solace::DialString endpoint, Server::Config&& config);

}  // namespace apsio::impl
#endif  // APSIO_SRC_LISTENER_HPP
