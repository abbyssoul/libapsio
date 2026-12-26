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

#include "handlerStorage.hpp"
#include "waitQueue.hpp"

#include <solace/types.hpp>

#include <asio/io_context.hpp>
#include <asio/steady_timer.hpp>

#include <array>
#include <chrono>
#include <memory>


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
struct SendGate : public std::enable_shared_from_this<SendGate> {
	using Clock = std::chrono::steady_clock;

	/// A session with a large response.
	struct Sender {
		/// Begin to send. The sender can have ended since it asked: then it has to leave.
		virtual void onSendTurn() = 0;

		/// Whether the peer has received nearly all that was written. If that is not known, this is true.
		virtual bool hasArrived() noexcept = 0;

	protected:
		virtual ~Sender() = default;

	private:
		friend struct SendGate;
		friend struct WaitQueue<Sender>;

		static constexpr int NoTurn = -1;

		std::shared_ptr<Sender>	_nextWaiting{};
		int						_turn{NoTurn};
		bool					_isWaiting{false};
	};

	/// Most turns at a time. The first packets of each, about 10, fit into a queue of 1000: the smallest that is common.
	static constexpr size_t MaxTurns = 64;

	/// A turn that takes longer is over, for the others: else a few slow clients would keep everybody waiting.
	static constexpr std::chrono::milliseconds MaxTurnTime{500};

	/// How often to look for turns that are over while somebody waits.
	static constexpr std::chrono::microseconds PollInterval{1000};

	explicit SendGate(asio::io_context& iocontext);
	~SendGate() = default;

	SendGate(SendGate const&) = delete;
	SendGate& operator= (SendGate const&) = delete;

	/**
	 * Ask for a turn to send one response.
	 * @param sender It must not wait for a turn already. This keeps it alive while it waits.
	 * @return True if it can send now. Otherwise its onSendTurn is called later on.
	 */
	bool enter(std::shared_ptr<Sender> sender) noexcept;

	/// The response was written to the socket. Without a turn, this does nothing, as does leave.
	void onWritten(Sender& sender) noexcept;

	/// End the turn of a sender that will not send any more.
	void leave(Sender& sender) noexcept;

	size_t turnCount() const noexcept;

	/// Number of sessions that wait for a turn. @see LevelCounter::take
	Level takeWaiting() noexcept { return _waiting.takeSize(); }

private:
	struct Turn {
		std::weak_ptr<Sender>	sender{};
		Clock::time_point		since{};
		bool					isWritten{false};
	};

	void begin(std::shared_ptr<Sender> const& sender) noexcept;
	void end(Sender& sender) noexcept;

	/// End the turns that are over, unless somebody has looked a moment ago.
	void endFinished() noexcept;

	/// Give turns to those who wait, as far as there are any.
	void deliver();

	/// Deliver, but not at once: whoever ends a turn is in the middle of something.
	void postDelivery() noexcept;

	/// Deliver after a while.
	void deliverLater() noexcept;

	/// Memory for handlers, which can outlive this object.
	struct Storage {
		HandlerStorage		delivery;
		OperationStorage	timer;
	};

	asio::io_context&			_iocontext;
	asio::steady_timer			_timer;
	std::array<Turn, MaxTurns>	_turns{};
	Solace::uint64				_free{~Solace::uint64{0}};  //!< A bit for each turn
	Clock::time_point			_checkedAt{};
	WaitQueue<Sender>			_waiting{};
	std::shared_ptr<Storage>	_storage;
	bool						_isDeliveryPosted{false};
	bool						_isTimerSet{false};

	static_assert(MaxTurns == 64, "there is a bit for each turn");
};

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_SENDGATE_HPP
