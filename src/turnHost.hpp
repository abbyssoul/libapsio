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
 * libapsio: runs the turns of a server within Asio, until it has a loop of its own
 *	@file		src/turnHost.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_TURNHOST_HPP
#define APSIO_SRC_TURNHOST_HPP

#include "handlerStorage.hpp"

#include <asio/io_context.hpp>
#include <asio/steady_timer.hpp>

#include <chrono>
#include <memory>
#include <optional>


namespace apsio::impl {

/// Something that does its work later on, in turns.
struct Wakeable {
	/// There is something to do. This only takes note of it, so it can be called in the middle of anything.
	virtual void wake() noexcept = 0;

protected:
	~Wakeable() = default;
};


/// Has Asio call a runner soon, or at some time. Nothing here can fail for lack of memory. Used by the server's thread.
class TurnHost final : public Wakeable {
public:
	using TimePoint = std::chrono::steady_clock::time_point;

	struct Runner {
		virtual void onTurn() = 0;

	protected:
		~Runner() = default;
	};

	explicit TurnHost(asio::io_context& iocontext);
	~TurnHost();

	TurnHost(TurnHost const&) = delete;
	TurnHost& operator= (TurnHost const&) = delete;

	/// @param runner To be called from now on, or nullptr. It has to say so before it is gone.
	void setRunner(Runner* runner) noexcept { _state->runner = runner; }

	void wake() noexcept override;

	/// Wake no later than at this time.
	void wakeAt(TimePoint time) noexcept;

	/// Forget the time. Otherwise the IO context would not come to an end before it.
	void forgetTime() noexcept;

private:
	/// Can outlive the host, as its handlers do.
	struct State {
		explicit State(asio::io_context& context)
			: iocontext{context}
			, timer{context}
		{}

		void startTimer() noexcept;

		asio::io_context&			iocontext;
		asio::steady_timer			timer;
		std::weak_ptr<State>		self{};
		Runner*						runner{nullptr};
		std::optional<TimePoint>	wantedAt{};
		bool						isPosted{false};
		bool						isTimerSet{false};  //!< Asio has the handler, maybe a cancelled one
		HandlerStorage				postStorage;
		OperationStorage			timerStorage;
	};

	std::shared_ptr<State>	_state;
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_TURNHOST_HPP
