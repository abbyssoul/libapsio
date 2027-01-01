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

#include "apsio/workers.hpp"

#include "buffers.hpp"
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
#include <list>
#include <memory>
#include <optional>


namespace apsio::impl {

class ClientSession;
class Shard;


/**
 * A request that takes a while, or its answer if that has to wait. It owns all that another thread uses, so its session
 * can end meanwhile. It belongs to its session, except while a thread has it.
 */
struct Job final
	: public Task
	, public ListHook<ClientSession> {
	enum class State : Solace::byte {
		Working,  //!< On another thread
		Done,	  //!< By that thread. The session has yet to look at it
		Held,	  //!< Work that has to wait for that of earlier requests
		Waiting,  //!< An answer that has to wait for that to another request
		Sending
	};

	/// What another thread does.
	enum class Kind : Solace::byte { File, Send };

	/// First that thread does its work, and has the one of the server run this once more. That one then takes it back.
	void run() noexcept override;

	bool isPending() const noexcept { return state != State::Sending; }

	bool isOfKind(FileWork::Reply reply) const noexcept { return work && work->reply == reply; }

	/// Whether there is work that is not done, or that the session does not know the result of.
	bool isUnfinished() const noexcept { return state == State::Working || state == State::Held || state == State::Done; }

	ClientSession*					session{nullptr};  //!< Nobody waits for it any more if there is none. Not for threads
	std::shared_ptr<ClientSession>	sender{};  //!< Kept alive while a thread sends, as that uses its connection
	Shard*							shard{nullptr};  //!< Where a thread returns it
	Job*							nextDone{nullptr};  //!< Of those that the session has yet to look at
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
	/// With one, or null: a sync that waits for its file once earlier writes are done. Not a list itself: on Windows, even
	/// an empty one allocates, and a job can be needed when there is no memory.
	std::unique_ptr<std::list<ParkedRequest>> parked{};
	FileWork::Outcome				outcome{Solace::types::okTag, Solace::uint64{0}};
	std::atomic<bool>				isAbandoned{false};  //!< Nobody waits for the work any more: do not begin it
	asio::error_code				sendError{};

	styxe::Tag						tag{styxe::kNoTag};
	styxe::Tag						waitsFor{styxe::kNoTag};
	State							state{State::Working};
	Kind							kind{Kind::File};
	bool							isReturning{false};  //!< The thread is done with it
	bool							isBegun{false};  //!< Whether some of the response may have been sent
	std::optional<CreationLog::Name> endedFor{};  //!< The connection that has ended while a thread did this
	RequestTiming					timing{};
	ReservedMemory					ownMemory{};
};


}  // namespace apsio::impl
#endif  // APSIO_SRC_JOB_HPP
