/*
*  Copyright (C) 2026 Ivan Ryabov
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
 * libapsio: a TLS connection that is passed to another server on this host
 *	@file		src/gatewaySession.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_GATEWAYSESSION_HPP
#define APSIO_SRC_GATEWAYSESSION_HPP

#include "apsio/server.hpp"

#include "buffers.hpp"
#include "connection.hpp"
#include "log.hpp"
#include "shardMember.hpp"
#include "socket.hpp"
#include "socketPeer.hpp"

#include <solace/memoryResource.hpp>

#include <chrono>
#include <memory>
#include <string>


namespace apsio::impl {

class Shard;

/// Whether the name of a user can be that of a socket: a file in a directory, and nothing else.
bool isSocketName(std::string const& user) noexcept;


/**
 * Proves the identity of a client by TLS, and then copies everything between it and the server that listens on the
 * socket named after its user. The messages are not looked at: that is up to the other server. If that one can take the
 * connection over, it gets the keys. Then there is nothing to copy, and this only waits for the end.
 *
 * What is copied goes through memory of the shard. Only what one side does not take at once is kept, and until that is
 * gone, nothing more is received from the other side.
 */
class GatewaySession final
	: public Session
	, public ShardMember
	, public BufferPool::Receiver {
public:
	/// Text that is copied at once, in each direction.
	static constexpr size_t CopySize = Connection::SendSize;

	/**
	 * @param directory Of the sockets of all users.
	 * @param connectionToken Kept until the session ends: it counts it as a connection of its listener.
	 * @return An error if there is no memory for more sessions.
	 */
	[[nodiscard]]
	static Result<std::shared_ptr<GatewaySession>>
	make(Connection&& client, std::shared_ptr<std::string const> directory, Server& server,
		 std::shared_ptr<Auth::Policy> authPolicy, Observer& observer, Server::BaseConfig const& config,
		 std::shared_ptr<void> connectionToken);

	GatewaySession(Connection&& client, std::shared_ptr<std::string const> directory, Server& server,
				   std::shared_ptr<Auth::Policy> authPolicy, Observer& observer, std::chrono::milliseconds timeout,
				   std::shared_ptr<void> connectionToken, ReservedMemory&& ownMemory) noexcept;

	~GatewaySession() override;

	GatewaySession(GatewaySession const&) = delete;
	GatewaySession& operator= (GatewaySession const&) = delete;

	/// Begin with the handshake.
	void start();

	/// End the session. Nothing of it uses the server or the observer after that: they may be gone soon.
	Result<void> terminate() override;

	/// End the session, and have the system free at once what it keeps for the connection.
	void shed() noexcept;

	/// End the session unless its client is accepted with new settings of the listener.
	void recheckPeer(TlsContext& credentials);

	// For the shard:

	/// @param event Of the socket of the client.
	void advance(Event const& event) override;

	/// @param event Of the socket of the other server.
	void onGatewayEvent(Event const& event) override;

	void onClock(TimePoint now) override;
	void endWithoutMemory() noexcept override;
	void abandon() noexcept override;
	bool isInHandshake() const noexcept override { return _state == State::Handshake; }

	// Of what this waits for:

	void onBuffer(Result<LentBuffer>&&) override {}  // It never asks for one
	void onRoom() noexcept override;

private:
	enum class State : Solace::byte {
		Handshake,
		Connecting,	 //!< To the other server
		Offered,	 //!< It was asked to take the connection over
		Copying,
		HandedOver  //!< This only waits for the other server to close its socket
	};

	/// Bytes that one side has sent and the other one did not take yet.
	struct Pending {
		Solace::MemoryResource	memory{};
		size_t					begin{0};

		bool empty() const noexcept { return memory.empty(); }
		Solace::MemoryView view() const noexcept { return memory.view().slice(begin, memory.size()); }
	};

	/// What the Reactor waits for at one of the sockets.
	struct Watch {
		bool		isRegistered{false};
		Interest	interest{};
	};

	std::string pathOfBackend() const { return *_directory + '/' + _connection.user(); }

	void shakeHands();
	void connect();

	/// Let the other server have the connection, if it wants to.
	void offer();
	void onAnswer();

	/// It does not want to, or does not know what that is: connect again, and copy.
	void onRefused();

	void startCopying();
	void copyRequests();
	void takeRequests(Received received, size_t wantedSize);
	void copyResponses();

	/// Send what had to wait. @return False if some of it still has to, or the session has ended
	bool sendToBackend();
	bool sendToClient();

	/// Whether what arrives can be kept. If not, the session waits until it can.
	bool hasRoom() noexcept;

	/// Counted memory with a copy of something. @throws std::bad_alloc
	Solace::MemoryResource keep(Solace::MemoryView data);

	/// The time that a peer has to do something begins now.
	void expectProgress() noexcept;
	void setClock() noexcept;

	/// Tell the Reactor what to wait for next.
	/// @param ofClient,ofBackend The last event. What is not wanted any more is only taken back when it is in the way.
	void updateInterest(Event const& ofClient, Event const& ofBackend);
	asio::error_code watch(Watch& watch, NativeSocket socket, Handle::Kind kind, Interest wanted,
						   Event const& event) noexcept;
	void stopWatching(Watch& watch, NativeSocket socket) noexcept;

	/// End the session, and log why, unless that is usual.
	void end(char const* activity, asio::error_code const& ec);

	Log log() const noexcept { return Log{_server.log()}.of(_peerName.view()); }

	/// Tell the application what happened to the client, if it wants to know.
	void
	count(ClientEvent event) const noexcept {
		if (_metrics) {
			_metrics->onClient(event);
		}
	}

	Shard*								_shard;	 //!< Or nullptr when the session has left it
	MetricsSink*						_metrics;  //!< Or nullptr
	Connection							_connection;  //!< To the client
	Socket								_backend{};
	PeerName							_peerName;
	std::chrono::milliseconds			_timeout;  //!< Zero means no limit
	std::shared_ptr<std::string const>	_directory;
	std::shared_ptr<void>				_connectionToken;
	ReservedMemory						_ownMemory;

	Solace::MemoryResource				_records{};	 //!< What has arrived, and was not decrypted
	Pending								_toBackend{};
	Pending								_toClient{};
	asio::error_code					_clientEnd{};  //!< Why there are no more requests, if so

	TimePoint							_startedAt{};
	TimePoint							_deadline{};  //!< The beginning of time stands for no limit
	TimePoint							_retryAt{};	 //!< When to connect to the other server again
	Watch								_clientWatch{};
	Watch								_backendWatch{};

	State								_state{State::Handshake};
	bool								_handshakeWants{false};	 //!< To write
	bool								_isRefused{false};  //!< The other server did not take the connection
	bool								_isBackendDeaf{false};  //!< It takes no more requests. It can still have answers
	bool								_waitsForRoom{false};
	bool								_isStarted{false};
	bool								_isTerminated{false};
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_GATEWAYSESSION_HPP
