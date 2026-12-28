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
 * libapsio: limits how many large responses are on their way to the network.
 *	@file		src/sendGate.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_SENDGATE_HPP
#define APSIO_SRC_SENDGATE_HPP

#include "intrusiveList.hpp"
#include "levels.hpp"
#include "turnHost.hpp"  // Wakeable

#include <solace/types.hpp>


#include <array>
#include <chrono>
#include <optional>


namespace apsio {
namespace impl {

/**
 * Sessions take turns to send large responses over a network. If thousands began at the same moment, their first packets
 * would not fit into the queue of the network card. A connection that loses all of them has nothing on its way that
 * could be acknowledged. Linux tries again a few times, and then drops it without a word to the client, which waits
 * forever. The sockets would also take memory for all of these responses at once.
 *
 * To write a response to a socket does not mean that it was sent, so a turn lasts until the client has received nearly
 * all of it. One that takes long, as its client is slow or gone, does not count any more after a while.
 *
 * To wait takes no memory and can not fail. It is used by the thread of the server only.
 */
struct SendGate {
	using Clock = std::chrono::steady_clock;

	/// A session with a large response. If it ends before it leaves, it has to do that.
	struct Sender : public ListHook<SendGate> {
		/// Begin to send.
		virtual void onSendTurn() noexcept = 0;

		/// Whether the peer has received nearly all that was written. If that is not known, this is true.
		virtual bool hasArrived() noexcept = 0;

	protected:
		~Sender() = default;

	public:
		static constexpr int NoTurn = -1;

		int		turn{NoTurn};  //!< For the gate only
	};

	/// Most turns at a time. The first packets of each, about 10, fit into a queue of 1000: the smallest that is common.
	static constexpr size_t MaxTurns = 64;

	/// A turn that takes longer is over, for the others: else a few slow clients would keep everybody waiting.
	static constexpr std::chrono::milliseconds MaxTurnTime{500};

	/// How often to look for turns that are over while somebody waits.
	static constexpr std::chrono::microseconds PollInterval{1000};

	/// @param owner Woken when a turn has ended while somebody waits: then it has to call deliver.
	explicit SendGate(Wakeable& owner) noexcept
		: _owner{owner}
	{}
	~SendGate() = default;

	SendGate(SendGate const&) = delete;
	SendGate& operator= (SendGate const&) = delete;

	/**
	 * Ask for a turn to send one response.
	 * @param sender It must not wait for a turn already.
	 * @return True if it can send now. Otherwise its onSendTurn is called later on.
	 */
	bool enter(Sender& sender) noexcept;

	bool isWaiting(Sender const& sender) const noexcept { return _waiting.contains(sender); }

	/// The response was written to the socket. Without a turn, this does nothing, as does leave.
	void onWritten(Sender& sender) noexcept;

	/// End the turn of a sender that will not send any more, or does not want to wait.
	void leave(Sender& sender) noexcept;

	/// Give turns to those who wait, as far as there are any.
	void deliver() noexcept;

	/// When to call deliver next even if nothing wakes the owner. Nothing if nobody waits.
	std::optional<Clock::time_point> nextLook() const noexcept;

	size_t turnCount() const noexcept;

	/// Number of sessions that wait for a turn. @see LevelCounter::take
	Level takeWaiting() noexcept { return _waitingCount.take(); }

private:
	struct Turn {
		Sender*				sender{nullptr};
		Clock::time_point	since{};
		bool				isWritten{false};
	};

	void begin(Sender& sender) noexcept;
	void end(Sender& sender) noexcept;

	/// End the turns that are over, unless somebody has looked a moment ago.
	void endFinished() noexcept;

	Wakeable&						_owner;
	std::array<Turn, MaxTurns>		_turns{};
	Solace::uint64					_free{~Solace::uint64{0}};  //!< A bit for each turn
	Clock::time_point				_checkedAt{};
	IntrusiveList<Sender, SendGate>	_waiting{};
	LevelCounter					_waitingCount{};

	static_assert(MaxTurns == 64, "there is a bit for each turn");
};

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_SENDGATE_HPP
