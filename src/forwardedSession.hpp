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
 *	@file		apsio/impl/forwardedSession.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_FORWARDEDSESSION_HPP
#define APSIO_SRC_FORWARDEDSESSION_HPP

#include "buffers.hpp"
#include "handlerStorage.hpp"
#include "socketPeer.hpp"
#include "tls.hpp"

#include <solace/memoryResource.hpp>

#include <asio/local/stream_protocol.hpp>
#include <asio/steady_timer.hpp>

#include <chrono>
#include <memory>
#include <string>


namespace apsio::impl {

/// Whether the name of a user can be that of a socket: a file in a directory, and nothing else.
bool isSocketName(std::string const& user) noexcept;


/**
 * Proves the identity of a client by TLS, and then copies everything between it and the server that listens on the
 * socket named after its user. The messages are not looked at: that is up to the other server. If the kernel has the keys
 * of the connection, that server can take it over. Then there is nothing to copy, and this only waits for the end.
 */
class ForwardedSession final :
		public Session,
		public std::enable_shared_from_this<ForwardedSession>
{
public:
	/// Bytes that are copied at once, in each direction.
	static constexpr Solace::uint32 BufferSize = 64 * 1024;

	static Result<std::shared_ptr<ForwardedSession>>
	make(ForwardedTlsSocket&& client,
		 std::string directory,
		 Server& server,
		 std::shared_ptr<Auth::Policy> authPolicy,
		 Observer& observer,
		 Server::BaseConfig const& config,
		 std::shared_ptr<void> connectionToken);

	ForwardedSession(ForwardedTlsSocket&& client,
					 std::string directory,
					 Server& server,
					 std::shared_ptr<Auth::Policy> authPolicy,
					 Observer& observer,
					 std::chrono::milliseconds timeout,
					 std::shared_ptr<void> connectionToken,
					 Solace::MemoryResource&& requests,
					 Solace::MemoryResource&& responses,
					 ReservedMemory&& ownMemory);

	~ForwardedSession() override;

	ForwardedSession(ForwardedSession const&) = delete;
	ForwardedSession& operator= (ForwardedSession const&) = delete;

	/// Begin with the handshake.
	void start();

	/// End the session: handlers that run later no longer use the server or the observer, which may be gone by then.
	Result<void> terminate() override;

	/// End the session, and have the system free at once what it keeps for the connection.
	void shed() noexcept;

	/// End the session, as there was no memory to go on. @see guarded
	void endWithoutMemory();

	/// End the session unless its client is accepted with new settings of the listener.
	void recheckPeer(TlsContext const& credentials);

private:
	/// A handler for an operation of this session, that uses the given storage. @see guarded, within
	template <typename Handler>
	auto
	completion(OperationStorage& storage, Handler&& handler) noexcept {
		return within(storage, guarded(shared_from_this(), Solace::fwd<Handler>(handler)));
	}

	void connect();

	/// Let the other server have the connection, if it wants to. Otherwise connect to it again, and copy everything.
	void handOver();
	/// End a connection that the other server has, unless it did so already.
	void closeHandedOver() noexcept;

	void copyRequests();
	void copyResponses();

	/// End the session unless this is called again, or cancelled, within the time that a peer has to do something.
	void expectProgress();
	void cancelDeadline();

	/// Log why the session ends, unless that is usual. @return Whether it was logged.
	bool logEnd(char const* activity, asio::error_code const& ec) const;

	void terminate(char const* activity, asio::error_code const& ec);

	Log log() const noexcept { return Log{_server.log()}.of(_peerName.view()); }

	/// Tell the application what happened to the client, if it wants to know.
	void
	count(ClientEvent event) const noexcept {
		if (_metrics) {
			_metrics->onClient(event);
		}
	}

	MetricsSink*							_metrics;  //!< Or nullptr
	ForwardedTlsSocket								_client;
	PeerName								_peerName;
	asio::local::stream_protocol::socket	_backend;
	asio::steady_timer						_deadline;
	Solace::uint64							_deadlineId{0};
	std::chrono::milliseconds				_timeout;  //!< Zero means no limit
	std::string								_directory;
	std::string								_backendPath;  //!< Socket of the other server, once the user is known
	std::shared_ptr<void>					_connectionToken;  //!< Counts the session as a connection of its listener
	Solace::MemoryResource					_requests;
	Solace::MemoryResource					_responses;
	ReservedMemory							_ownMemory;  //!< Of this object and OpenSSL
	OperationStorage						_requestsStorage;  //!< For what copies requests, and all that comes before
	OperationStorage						_responsesStorage;
	bool									_isRefused{false};  //!< Whether the other server did not take the connection
	int										_handedOver{-1};  //!< The connection, once the other server has it too
	bool									_isTerminated{false};
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_FORWARDEDSESSION_HPP
