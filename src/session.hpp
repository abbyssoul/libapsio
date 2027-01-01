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
 * libapsio: the session of one client: messages out of text, the order of requests, and what it waits for
 *	@file		src/session.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_SESSION_HPP
#define APSIO_SRC_SESSION_HPP

#include "apsio/server.hpp"

#include "buffers.hpp"
#include "changeFeed.hpp"
#include "connection.hpp"
#include "job.hpp"
#include "log.hpp"
#include "protocol.hpp"
#include "sendGate.hpp"
#include "sessionBase.hpp"

#include <styxe/styxe.hpp>

#include <solace/memoryResource.hpp>

#include <chrono>
#include <list>
#include <memory>
#include <optional>


namespace apsio::impl {

/**
 * A client. All that happens to it only takes note of that, and marks it as ready. Then its shard calls advance, which is
 * the only function that handles requests.
 *
 * While nothing happens, it has no buffers: requests are handled where they were decrypted, in memory of the shard. What
 * has to wait is copied: an incomplete message, a request that another thread works on, and answers that the socket does
 * not take.
 */
class ClientSession final
	: public SessionBase
	, public ChangeFeed::Listener
	, public BufferPool::Receiver
	, public SendGate::Sender
	, public LockTable::Waiter
	, public ParkedRequest::Owner
	, public RequestContext {
public:
	/// Messages up to this size use memory of the shard. For others, a session borrows a buffer.
	static constexpr styxe::size_type SmallMessageSize = Server::BaseConfig::InitialMessageSize;

	/// At least the size of a read or a write, or of its response, without the data.
	static constexpr size_t MaxFixedPart = 24;

	/// Requests for locks that can wait at once. More are answered at once.
	static constexpr size_t MaxLockWaits = 64;

	/// Requests that can wait for their files at once. More are refused.
	static constexpr size_t MaxFileWaits = 64;

	/// Counted for what a driver keeps for each of those.
	static constexpr size_t MaxFileWaitSize = 256;

	/// Largest answer to a read of news.
	static constexpr styxe::size_type MaxNewsSize = SmallMessageSize;

	/// @return An error if there is no memory for more sessions.
	[[nodiscard]]
	static Result<std::shared_ptr<ClientSession>>
	make(Connection&& connection, Auth::Peer peer, Shard& shard, std::shared_ptr<Endpoint> endpoint);

	ClientSession(Connection&& connection, Auth::Peer peer, Shard& shard, std::shared_ptr<Endpoint> endpoint,
				  ReservedMemory&& ownMemory) noexcept;

	ClientSession(ClientSession const&) = delete;
	ClientSession& operator= (ClientSession const&) = delete;

	void start() override;

	/// End the session, as there was no memory to go on.
	void endWithoutMemory() noexcept override;

#if defined(APSIO_WITH_TLS)
	void recheckPeer(TlsContext& credentials) override;
#endif

	// For the shard:

	/**
	 * Go as far as possible: send what waits, handle whole messages, and find out what to wait for next.
	 * @param event What the socket is ready for. More may be possible.
	 */
	void advance(Event const& event) override;

	/// A thread has finished a job of this session, which gets it back.
	void onJobDone(Job& job) noexcept;

	/// Send what the socket takes. For the thread that has a job of this session, which does nothing else meanwhile.
	asio::error_code sendFromThread(Job& job) noexcept;

	/// A thread has sent what it could.
	void onThreadSent(std::unique_ptr<Job>&& job);

	/// The gateway has closed the Unix socket through which it has handed the connection over.
	void onGatewayEvent(Event const& event) noexcept override;

	/// The clock has found this session.
	void onClock(TimePoint now) override;

	/// Whether to advance it can take as long as a handshake.
	bool isInHandshake() const noexcept override { return _connection.isInHandshake(); }

	/// News for the client, or nullptr if it did not ask for any.
	ChangeFeed* changeFeed() const noexcept;

	// Of what this waits for:

	void onNews() noexcept override;
	void onBuffer(Result<LentBuffer>&& result) override;
	void onRoom() noexcept override;
	void onSendTurn() noexcept override;
	void onLockFree() noexcept override;
	void onWaitOver() noexcept override;
	bool hasArrived() noexcept override;

	void onReplaced() noexcept override;

	// For handlers of requests:

	bool isPending(styxe::Tag tag) const noexcept override;
	Result<void> prepareNews() override;
	bool awaitNews(styxe::Tag tag, Solace::uint32 count) noexcept override;
	std::optional<NewsWait>& newsWait() noexcept override { return _newsWait; }
	bool					 awaitLock(styxe::Tag tag, LockTable::Lock const& wanted) override;
	void					 endLockWait(styxe::Tag tag) noexcept override;
	bool					 awaitFile(ParkedRequest::What const& what, int descriptor,
									   std::unique_ptr<kasofs::FileWait>&& wait) override;
	void					 endFileWait(styxe::Tag tag) noexcept override;
	std::optional<styxe::Tag> endReadWaits(styxe::Fid fid) noexcept override;
	OwnerNames& ownerNames() noexcept override;
	std::optional<PipedData> takePipe(size_t size) noexcept override;

private:
	void release() noexcept override;
	void close() noexcept override;

	using Timeout = std::chrono::milliseconds;

	std::shared_ptr<ClientSession> self() { return std::static_pointer_cast<ClientSession>(shared_from_this()); }

	/// Why the next request is not handled, although it is there. It stays in the text, and is looked at again later.
	enum class Waits : Solace::byte {
		Nothing,
		Slot,	  //!< As many requests as allowed are worked on, or there is no memory for another one
		Names,	  //!< Work on names has to be done, for later requests to find what it left
		Writes,	  //!< The request applies to a file as earlier writes leave it
		AllWork,  //!< A new session begins: nothing of the old one may happen after that
		Memory,	  //!< It needs a large buffer
		Room	  //!< There is no memory for what may arrive, so it stays in the kernel
	};

	/// What the client has to do before some time.
	enum class Expects : Solace::byte {
		Handshake,
		Nothing,  //!< It is not the client who takes time
		Request,
		Rest  //!< Of a request that has arrived in part
	};

	/// Bytes that have arrived and wait: first text, and then records that were not decrypted.
	struct Kept {
		Solace::MemoryResource	memory{};
		Solace::uint32			textSize{0};
		Solace::uint32			size{0};

		bool hasText() const noexcept { return textSize > 0; }
		Solace::MemoryView text() const noexcept { return memory.view().slice(0, textSize); }
		Solace::MemoryView records() const noexcept { return memory.view().slice(textSize, size); }
	};

	/// Text of the shard that is worked on now.
	struct Text {
		Solace::MutableMemoryView	space{};
		size_t						begin{0};
		size_t						end{0};
		Solace::MemoryView			records{};  //!< To be kept with the text that is left

		Solace::MutableMemoryView whole() noexcept { return space.slice(begin, end); }
		size_t size() const noexcept { return end - begin; }
	};

	/// A large request. It is received straight to a buffer of its own.
	struct LargeRequest {
		LentBuffer				buffer{};
		styxe::MessageHeader	header{};
		size_t					size{0};  //!< What has arrived of its payload

		bool isActive() const noexcept { return !buffer.empty(); }
		size_t missing() const noexcept { return header.payloadSize() - size; }
	};

	/// A request for a lock that is not answered yet.
	struct LockWait {
		styxe::Tag		tag;
		TimePoint		until;
		ReservedMemory	ownMemory;
		LockTable::Wait wait;
		bool			isOver{false};  //!< Answer it without a lock

		LockWait(styxe::Tag requestTag, TimePoint end, ReservedMemory&& memory, LockTable& table,
				 LockTable::Lock const& wanted, LockTable::Waiter& waiter)
			: tag{requestTag}
			, until{end}
			, ownMemory{Solace::mv(memory)}
			, wait{table, wanted, waiter} {}
	};

	/// A request that is handled now.
	struct Request {
		styxe::MessageHeader		header;
		Solace::MutableMemoryView	payload;
	};

	// Receiving

	/// Go on with what comes before the first request.
	void establish(Text& text);
	void onEstablished(bool wasHandshake);

	/// Get what was kept.
	void load(Text& text) const noexcept;

	/// Whether the next request is waited for, or the rest of it.
	bool canReceive() const noexcept { return !_isTerminated && !_isDisconnected && _waits == Waits::Nothing; }

	/// Receive once.
	void receive(Text& text);

	/// Whether what arrives can be kept. If not, the session waits until it can.
	bool hasRoomFor(Text const& text) noexcept;


	/// Take note of what was received, and decrypt all records that are whole.
	void takeReceived(Text& text, Received received, size_t wantedSize);
	void keep(Text& text);

	// Requests

	void handleRequests(Text& text);

	/// The next request if all of it is there. This can end the session.
	std::optional<Request> nextRequest(Text& text);

	/// A request that has arrived whole is there for the first time.
	void measureArrival() noexcept;

	/// Begin a large request with what there is of it. False if there is no buffer yet.
	bool beginLarge(styxe::MessageHeader header, Text& text);

	/// Why a request can not be handled now.
	Waits whatToWaitFor(styxe::MessageHeader header, Solace::MemoryView payload);

	void handleRequest(Request const& request);
	Result<SessionStateTransition> callHandler(Request const& request, Solace::MutableMemoryView output);

	/// Get a buffer for a large message. @return False if it comes later, or the session has ended
	bool borrow(size_t size, LentBuffer& dest);

	// Work

	bool hasUnfinished(FileWork::Reply kind) noexcept;

	/// @param job Has a copy of the request. Without one, the request is in the buffer of a large one, or not needed.
	void startWork(std::unique_ptr<Job>&& job, FileWork&& work, Solace::MemoryView output, RequestTiming const& timing);
	void hand(Job& job);

	/// Begin what had to wait for earlier work.
	void startHeldWork();
	void finishJobs();
	void finish(Job& job);
	Result<Solace::MemoryView> writeAnswer(Job& job);

	/// Drop work that nobody waits for any more, as far as it was not begun.
	void abandonWork(bool isEnd) noexcept;

	/// Whether there is a job for the next request that needs one.
	bool hasSpareJob();

	/// @throws std::bad_alloc if the limit of the memory does not allow for one more.
	std::unique_ptr<Job> takeJob();

	/// Counted memory for something that has to be kept. @throws std::bad_alloc
	Solace::MemoryResource obtain(size_t size);

	/// Add a job to those of this session, which owns it from now on.
	Job& adopt(std::unique_ptr<Job>&& job) noexcept;
	void drop(Job& job) noexcept;

	// Answers

	/// Where to write a small answer. Nothing else may be answered between this and answer.
	Solace::MutableMemoryView answerSpace();

	/// Send a small answer, after those that are to be sent already.
	void answer(Solace::MemoryView response, styxe::Tag tag, RequestTiming const& timing);

	/// Send an answer that is in the buffers of a job, after those that are to be sent already.
	void answerWith(Job& job, Solace::MemoryView response);
	void enqueue(Job& job, Solace::MemoryView response);

	/// Send answers that wait for this one.
	void answerWaiting(styxe::Tag tag);

	void answerNews();

	/// Answer requests for locks that are free now, or that have waited for long enough.
	void answerLocks();

	/// Take the lock of a request that has waited. False if it is taken still, or nothing if the request goes on
	/// waiting.
	std::optional<Result<bool>> tryLock(LockWait const& waiting);

	bool isSendBlocked() const noexcept { return !_unsent.empty() || _firstToSend != nullptr; }

	void flush();

	/// Send answers that are in jobs, as far as the socket takes them.
	void sendQueue();
	bool sendUnsent();
	void keepUnsent(Solace::MemoryView left);

	/// Whether all of it was sent, so that the next one can begin.
	bool sendAnswer(Job& job);
	bool sendInParts(Job& job);
	void sendOnThread(Job& job);

	/// Have the kernel encrypt a large answer, if that is possible now. @return Whether the connection is direct.
	bool prepareForLarge() noexcept;
	void onAnswerSent();
	void limitSending() noexcept;

	/// Answer requests whose files are ready, or that are given up.
	void answerWaits();

	/// Have a request wait for its file, unless it was given up already.
	void park(std::list<ParkedRequest>&& request) noexcept;

	/// Call a function for each request that waits for its file, or will when earlier writes are done.
	template <typename F>
	void forEachParked(F&& function) noexcept;

	// State

	void switchState(SessionHandler&& newHandler);
	bool isAttached() const noexcept { return std::holds_alternative<SessionProtocolHandler>(_protocolHandler); }
	styxe::size_type maxMessageSize() const noexcept;
	size_t largestRequest() const noexcept;
	size_t responseSizeOf(styxe::MessageHeader header, Solace::MemoryView payload) const noexcept;
	RequestEnvironment environment() noexcept {
		return {_shard, _endpoint->authPolicy, _endpoint->config, _client, *this};
	}

	// What to wait for

	/// @param event The last one. What is not wanted any more is only taken back when there is an event of it.
	void updateInterest(Event const& event) noexcept;
	void updateLimits() noexcept;
	void setClock() noexcept;
	void markReady() noexcept;

	/// End the session with an error, after the answers that are ready.
	void end(Error const& reason);
	void end(asio::error_code const& ec);

	void countEnd(Error const& reason) const noexcept;
	void logHeader(styxe::MessageHeader const& header, char const* direction) const noexcept;
	Server::BaseConfig const& config() const noexcept { return _endpoint->config; }
	MetricsSink* metrics() const noexcept;
	Log log() const noexcept;

	Kept										_kept{};
	LargeRequest								_large{};

	LentBuffer									_granted{};  //!< What the session has waited for
	LentBuffer									_answerBuffer{};  //!< For a large answer to the next request
	RequestTiming::Clock::time_point			_wantedAt{};  //!< Since when it waits for a buffer
	RequestTiming::Clock::duration				_memoryWait{};
	RequestTiming::Clock::time_point			_arrivedAt{};  //!< When the next request had arrived whole, if it has
	RequestTiming::Clock::duration				_receivingTime{};

	IntrusiveList<Job, ClientSession>			_jobs{};  //!< Requests that are not done, in the order of their arrival
	size_t										_jobCount{0};
	Job*										_firstDone{nullptr};  //!< Jobs that threads have finished
	Job*										_lastDone{nullptr};

	Job*										_firstToSend{nullptr};  //!< In this order. The first one is being sent
	Job*										_lastToSend{nullptr};
	Solace::MemoryResource						_unsent{};  //!< What has to go before those
	Solace::uint32								_unsentBegin{0};

	/// A read of news is no job, as it can wait for a long time. There is one at a time, and one answer.
	std::optional<NewsWait>						_newsWait{};

	/// They are no jobs either. In the order in which their time ends.
	std::list<LockWait> _lockWaits{};

	/// Nor these, as that can take for ever.
	std::list<ParkedRequest>					_parked{};

	TimePoint									_attachBy{};  //!< The beginning of time stands for no limit
	TimePoint									_receiveBy{};
	TimePoint									_sendBy{};
	TimePoint									_restSince{};  //!< When the rest of a request was missing first
	size_t										_restSize{0};  //!< What has arrived of it since then
	asio::error_code							_endReason{};  //!< Why there is nothing to receive any more

	ClientRecord								_client{};
	SessionHandler								_protocolHandler;

	Interest									_registered{};  //!< What the Reactor waits for
	Waits										_waits{Waits::Nothing};
	Expects										_expects{Expects::Handshake};
	bool										_isRegistered{false};
	bool										_hasProgress{false};  //!< Something has arrived since the limits were set
	bool										_isDisconnected{false};  //!< There is nothing to receive any more
	bool										_isReplaced{false};	 //!< The client uses another connection now
	bool										_isAdvancing{false};
	bool										_isBusy{false};  //!< Something was handled or sent since the limits were set
	bool										_isNamesWorkPending{false};
	bool _areLocksDue{false};  //!< Something has happened that they may have waited for
	bool										_areWaitsDue{false};  //!< Some are over
	bool										_isMemoryRefused{false};
	bool										_isThreadSending{false};
	bool										_hasSendTurn{false};
	bool										_isFullSocket{false};  //!< Wait until it takes more
	bool										_handshakeWants{false};  //!< To write
	RequestTiming::Clock::time_point			_startedAt{};
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_SESSION_HPP
