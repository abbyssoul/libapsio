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
 * libapsio: what sessions have in common, whatever they serve their client with
 *	@file		src/sessionBase.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_SESSIONBASE_HPP
#define APSIO_SRC_SESSIONBASE_HPP

#include "apsio/server.hpp"

#include "buffers.hpp"
#include "connection.hpp"
#include "intrusiveList.hpp"
#include "shardMember.hpp"

#include <memory>
#include <string>


namespace apsio::impl {

class Shard;
struct TlsContext;

/// Tag of the list of all sessions of a server.
struct AllSessions;


/// What the sessions that came through one listener share.
struct Endpoint {
	std::string					name{};  //!< For the log
	Server::BaseConfig			config{};
	Auth::Policy				authPolicy{};
	Solace::uint32				clientCount{0};
};


/**
 * A connection of a client. It belongs to its shard, which ends all sessions before it is gone itself. From the time when
 * it is made until it ends, it is one of the sessions of the shard, and counts as a client of its endpoint.
 */
class SessionBase
	: public ShardMember
	, public ListHook<AllSessions> {
public:
	SessionBase(Shard& shard, std::shared_ptr<Endpoint> endpoint, Connection&& connection,
				ReservedMemory&& ownMemory) noexcept;

	/// Begin to serve the client.
	virtual void start() = 0;

	void onProbeTurn(bool isBeginning) noexcept override;

	/// End the session. Nothing of it uses the VFS after that, but for work that a thread has begun.
	void terminate() noexcept;

	/// End the session, and have the system free at once what it keeps for the connection.
	void shed() noexcept;

#if defined(APSIO_WITH_TLS)
	/// End the session unless its client is accepted with new settings of the listener.
	virtual void recheckPeer(TlsContext& credentials) = 0;
#endif

	bool isTerminated() const noexcept { return _isTerminated; }

	Endpoint& endpoint() const noexcept { return *_endpoint; }

protected:
	~SessionBase();

	/// Have the shard serve this from now on. @throws std::bad_alloc
	void join();

	/// Give everything back that this has, and stop to wait for its sockets. It ends then.
	virtual void release() noexcept = 0;

	/// Close the sockets, as nobody waits for them any more.
	virtual void close() noexcept = 0;

	/// Tell the application what happened to the client, if it wants to know.
	void count(ClientEvent event) const noexcept;

	Shard&						_shard;
	std::shared_ptr<Endpoint>	_endpoint;  //!< It can outlive the listener
	Connection					_connection;  //!< To the client
	ReservedMemory				_ownMemory;
	bool						_isStarted{false};
	bool						_isTerminated{false};

private:
	void leave() noexcept;
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_SESSIONBASE_HPP
