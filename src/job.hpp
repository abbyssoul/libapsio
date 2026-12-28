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
 * libapsio: a request that is not answered at once, and its way to other threads and back
 *	@file		src/job.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_JOB_HPP
#define APSIO_SRC_JOB_HPP

#include "buffers.hpp"
#include "handlerStorage.hpp"
#include "intrusiveList.hpp"
#include "levels.hpp"
#include "pipes.hpp"
#include "protocol.hpp"
#if defined(APSIO_WITH_TLS)
#include "tlsLink.hpp"
#endif

#include <styxe/styxe.hpp>

#include <solace/memoryResource.hpp>
#include <solace/memoryView.hpp>

#include <atomic>
#include <memory>
#include <optional>


namespace apsio::impl {

class ClientSession;


/**
 * A request that takes a while, or its answer if that has to wait. It owns all that another thread uses, so its session
 * can end meanwhile. It belongs to its session, except while a thread has it: then it is found in the Inbox afterwards.
 */
struct Job : public ListHook<ClientSession> {
	enum class State : Solace::byte {
		Working,  //!< On another thread
		Done,	  //!< By that thread. The session has yet to look at it
		Held,	  //!< Work that has to wait for that of earlier requests
		Waiting,  //!< An answer that has to wait for that to another request
		Sending
	};

	/// What another thread does.
	enum class Task : Solace::byte { File, Send };

	bool isPending() const noexcept { return state != State::Sending; }

	bool isOfKind(FileWork::Reply kind) const noexcept { return work && work->reply == kind; }

	/// Whether there is work that is not done, or that the session does not know the result of.
	bool isUnfinished() const noexcept { return state == State::Working || state == State::Held || state == State::Done; }

	ClientSession*					session{nullptr};  //!< Nobody waits for it any more if there is none. Not for threads
	std::shared_ptr<ClientSession>	sender{};  //!< Kept alive while a thread sends, as that uses its connection
	Job*							nextDone{nullptr};  //!< In the Inbox, and then of those that are done
	Job*							nextToSend{nullptr};

	Solace::MemoryResource			request{};  //!< What the work refers to
	Solace::MemoryResource			answer{};
	LentBuffer						largeRequest{};  //!< Instead of the above
	LentBuffer						largeAnswer{};
	Solace::MemoryView				response{};
	size_t							sentSize{0};  //!< Of the response, if the library encrypts
#if defined(APSIO_WITH_TLS)
	std::unique_ptr<TlsSealer>		sealer{};  //!< Lent while a thread encrypts it
#endif
	PipedMessage					message{};  //!< What is left of the response otherwise

	std::optional<FileWork>			work{};
	FileWork::Outcome				outcome{Solace::types::okTag, Solace::uint64{0}};
	std::atomic<bool>				isAbandoned{false};  //!< Nobody waits for the work any more: do not begin it
	asio::error_code				sendError{};

	styxe::Tag						tag{styxe::kNoTag};
	styxe::Tag						waitsFor{styxe::kNoTag};
	State							state{State::Working};
	Task							task{Task::File};
	bool							isBegun{false};  //!< Whether some of the response may have been sent
	RequestTiming					timing{};
	ReservedMemory					ownMemory{};
};


/**
 * Where threads put jobs that are done. That takes no memory and can not fail. It can outlive the server: then the jobs
 * are destroyed on the thread of the IO context all the same, as what they own is not for other threads.
 */
class Inbox : public std::enable_shared_from_this<Inbox> {
public:
	explicit Inbox(asio::io_context& iocontext) noexcept
		: _iocontext{iocontext}
	{}

	~Inbox();

	Inbox(Inbox const&) = delete;
	Inbox& operator= (Inbox const&) = delete;

	/// @param owner Called on the server's thread when there are jobs, or nullptr. It has to say so before it is gone.
	void setOwner(TurnHost::Runner* owner) noexcept { _owner = owner; }

	/// Any thread can do that.
	void push(Job& job) noexcept;

	/// Take the jobs that are done, linked in the order in which they were put here.
	Job* takeAll() noexcept;

private:
	void onPosted();
	void destroyAll() noexcept;

	asio::io_context&	_iocontext;
	TurnHost::Runner*	_owner{nullptr};
	std::atomic<Job*>	_last{nullptr};
	std::atomic<bool>	_isPosted{false};
	HandlerStorage		_storage;  //!< Used while something is posted
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_JOB_HPP
