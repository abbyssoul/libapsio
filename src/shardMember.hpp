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
 * libapsio: what the thread of a server works for: clients, connections that are forwarded, and listeners
 *	@file		src/shardMember.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_SHARDMEMBER_HPP
#define APSIO_SRC_SHARDMEMBER_HPP

#include "clock.hpp"
#include "intrusiveList.hpp"
#include "reactor.hpp"

#include <memory>


namespace apsio::impl {

/// Tag of the list of members that have something to do.
struct ReadyMembers;


/**
 * Whatever a shard gives a turn to. A member does nothing on its own: something happens to its socket, its time has come,
 * or it was marked as ready, and then the shard calls it. No call waits.
 *
 * Any call can end the member. The shard keeps it alive until the call returns.
 */
class ShardMember
	: public Clock::Entry
	, public ListHook<ReadyMembers>
	, public std::enable_shared_from_this<ShardMember> {
public:
	using TimePoint = Clock::TimePoint;

	ShardMember() = default;
	ShardMember(ShardMember const&) = delete;
	ShardMember& operator= (ShardMember const&) = delete;

	/**
	 * Go as far as possible, and find out what to wait for next.
	 * @param event What the socket is ready for. More may be possible.
	 */
	virtual void advance(Event const& event) = 0;

	/// Something has happened to the Unix socket between a gateway and the server of a user.
	virtual void onGatewayEvent([[maybe_unused]] Event const& event) {}

	/// The clock has found this.
	virtual void onClock(TimePoint now) = 0;

	/// The turn to find out whether the client is still there begins or ends. @see ProbeSchedule
	virtual void onProbeTurn([[maybe_unused]] bool isBeginning) noexcept {}

	/// There was no memory to go on.
	virtual void endWithoutMemory() noexcept = 0;

	/// Whether to advance it can take as long as a handshake.
	virtual bool isInHandshake() const noexcept { return false; }

	Handle handle{};  //!< Of this member in its shard

protected:
	~ShardMember() = default;
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_SHARDMEMBER_HPP
