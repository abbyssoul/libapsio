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
 *	@file		src/session.cpp
 ******************************************************************************/
#include "session.hpp"

#include "shard.hpp"

#include <solace/assert.hpp>
#include <solace/byteReader.hpp>
#include <solace/byteWriter.hpp>
#include <solace/posixErrorDomain.hpp>

#include <algorithm>  // std::min, std::max
#include <cstring>  // std::memcpy, std::memmove
#include <new>  // std::bad_alloc
#include <utility>  // std::exchange, std::to_underlying


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


namespace /*anonymous*/ {

/// Room that a record of TLS can take, whose beginning was kept.
constexpr size_t MaxRecordText = 16 * 1024;

static_assert(Shard::TextSize >= ClientSession::SmallMessageSize + styxe::headerSize()
			  + Connection::ReceiveSize + 3 * MaxRecordText, "what is received has to fit after what was kept");
static_assert(Connection::SendSize >= ClientSession::SmallMessageSize);


/// Memory that a request can take until it is answered, if it needs no large buffer.
constexpr size_t MostForSmallRequest = sizeof(Job) + 2 * ClientSession::SmallMessageSize;

/// What a session takes besides its own size: its state with a few fids, its places in lists, and what the heap adds.
#if defined(__linux__) && !defined(APSIO_ASIO_REACTOR)
constexpr size_t TypicalStateSize = 520;
#else
constexpr size_t TypicalStateSize = 550;  // Asio has memory of its own for each socket
#endif


/// Whether a write would undo a part of the request, such as the time of modification, if it was done later.
constexpr bool
changesAttributes(styxe::MessageHeader header) noexcept {
	return header.type == styxe::messageCodeOf<styxe::_9P2000L::Request::SetAttr>()
			|| header.type == styxe::messageCodeOf<styxe::Request::WStat>();
}


/**
 * Whether a request is always done with when its handler returns, apart from data to write. The work of all others can
 * refer to names in the request, so they are copied before. @see NamesWork
 */
constexpr bool
usesNoNamesLater(byte type) noexcept {
	switch (type) {
	case styxe::messageCodeOf<styxe::Request::Version>():
	case styxe::messageCodeOf<styxe::Request::Auth>():
	case styxe::messageCodeOf<styxe::Request::Attach>():
	case styxe::messageCodeOf<styxe::Request::Flush>():
	case styxe::messageCodeOf<styxe::Request::Walk>():
	case styxe::messageCodeOf<styxe::Request::Read>():
	case styxe::messageCodeOf<styxe::Request::Write>():
	case styxe::messageCodeOf<styxe::Request::Clunk>():
	case styxe::messageCodeOf<styxe::Request::Stat>():
	case styxe::messageCodeOf<styxe::_9P2000E::Request::ShortRead>():
	case styxe::messageCodeOf<styxe::_9P2000E::Request::ShortWrite>():
	case styxe::messageCodeOf<styxe::_9P2000L::Request::StatFS>():
	case styxe::messageCodeOf<styxe::_9P2000L::Request::GetAttr>():
	case styxe::messageCodeOf<styxe::_9P2000L::Request::ReadDir>():
	case styxe::messageCodeOf<styxe::_9P2000L::Request::FSync>():
		return true;
	default:
		return false;
	}
}


void
copyTo(MutableMemoryView dest, MemoryView data) noexcept {
	if (!data.empty()) {
		std::memcpy(dest.dataAddress(), data.dataAddress(), data.size());
	}
}


/// What an answer says about its request.
RequestReport
reportOf(RequestTiming const& timing, MemoryView response) noexcept {
	auto report = RequestReport{
		.type		= timing.type,
		.usedThread = timing.usedThread,
		.receiving	= timing.receiving,
		.memoryWait = timing.memoryWait,
	};
	if (timing.usedThread) {
		report.queued = timing.begun - timing.handedOver;
		report.worked = timing.done - timing.begun;
	}

	// The answer was written by this server, so it is well-formed
	auto reader = ByteReader{response};
	auto const header = styxe::parseMessageHeader(reader);
	if (header) {
		auto const type = (*header).type;
		auto const isRead = type == styxe::messageCodeOf<styxe::Response::Read>()
				|| type == styxe::messageCodeOf<styxe::_9P2000E::Response::ShortRead>();
		auto const isWrite = type == styxe::messageCodeOf<styxe::Response::Write>()
				|| type == styxe::messageCodeOf<styxe::_9P2000E::Response::ShortWrite>();
		if (isRead || isWrite) {  // Both begin with the number of bytes
			auto size = styxe::size_type{0};
			if (reader.readLE(size)) {
				(isRead ? report.bytesRead : report.bytesWritten) = size;
			}
		}
		report.isError = type == styxe::messageCodeOf<styxe::Response::Error>()
				|| type == styxe::messageCodeOf<styxe::_9P2000L::Response::LError>();
	}

	return report;
}

}  // anonymous namespace


apsio::Result<std::shared_ptr<ClientSession>>
ClientSession::make(Connection&& connection, Auth::Peer peer, Shard& shard, std::shared_ptr<Endpoint> endpoint) {
	auto ownMemory = shard.buffers().reserve(sizeof(ClientSession) + TypicalStateSize + endpoint->memoryOfPlace());
	if (!ownMemory) {
		return ownMemory.moveError();
	}

	return apsio::Result<std::shared_ptr<ClientSession>>{
			types::okTag, std::make_shared<ClientSession>(mv(connection), peer, shard, mv(endpoint), ownMemory.moveResult())};
}


ClientSession::ClientSession(Connection&& connection, Auth::Peer peer, Shard& shard, std::shared_ptr<Endpoint> endpoint,
							 ReservedMemory&& ownMemory) noexcept
	: SessionBase{shard, mv(endpoint), mv(connection), mv(ownMemory)}
	, _protocolHandler{UnversionedSessionHandler{config().maxMessageSize}}
{
	_client.peer = peer;
	_client.name = PeerName{_connection.native()};
}


//----------------------------------------------------------------------------------------------------------------------
// Beginning and end
//----------------------------------------------------------------------------------------------------------------------

void
ClientSession::start() {
	_startedAt = RequestTiming::Clock::now();
	join();
	_expects = _connection.isBeginning() ? Expects::Handshake : Expects::Nothing;
	_isBusy = true;
	updateInterest({});
	updateLimits();
}


void
ClientSession::release() noexcept {
	_shard.gate().leave(*this);
	_shard.buffers().leave(*this);
	abandonWork(true);
	_granted.giveBack();
	_answerBuffer.giveBack();
	_large.buffer.giveBack();
	_kept = {};
	_unsent = {};
	_connection.endHandshake();
	_lockWaits.clear();
	_parked.clear();
	runsOutOfMemory([this]() { switchState(UnversionedSessionHandler{config().maxMessageSize}); });

	if (_isRegistered) {
		_shard.reactor().remove(_connection.native());
		_isRegistered = false;
	}
	if (_connection.gateway().isOpen()) {
		_shard.reactor().remove(_connection.gateway().native());
	}
}


void
ClientSession::close() noexcept {
	_connection.gateway().close();
	if (_isThreadSending) {
		// It notices, and then the socket is closed. If that was done now, another connection could get the same
		// descriptor, and the thread would send the data of this client to that one
		_connection.socket().shutdown();
	} else {
		_connection.socket().close();
	}
}


void
ClientSession::endWithoutMemory() noexcept {
	if (_isTerminated) {
		return;
	}

	runsOutOfMemory([this]() {
		log().warning("Session error: {}. Session will be closed", makeError(GenericError::NOMEM, "session"));
	});
	count(ClientEvent::NoMemory);
	terminate();
}


void
ClientSession::end(Error const& reason) {
	flush();
	if (_isTerminated) {
		return;
	}

	log().warning("Session error: {}. Session will be closed", reason);
	countEnd(reason);
	terminate();
}


void
ClientSession::end(asio::error_code const& ec) {
	flush();
	if (_isTerminated) {
		return;
	}

	if (!Connection::isUsualEnd(ec)) {
		log().warning("Session error: {}. Session will be closed", ec);
		count(ClientEvent::Failed);
	}
	terminate();
}


#if defined(APSIO_WITH_TLS)
void
ClientSession::recheckPeer(TlsContext& credentials) {
	if (_isTerminated) {
		return;
	}
	if (!_connection.isAcceptedBy(credentials)) {
		end(makeError(GenericError::ACCES, "certificate"));
		return;
	}
	forgetCertificateLook();
	setClock();
}
#endif


MetricsSink*
ClientSession::metrics() const noexcept {
	return _shard.metrics();
}


Log
ClientSession::log() const noexcept {
	return Log{_shard.log()}.of(_client.name.view());
}


OwnerNames&
ClientSession::ownerNames() noexcept {
	return _shard.ownerNames();
}


void
ClientSession::countEnd(Error const& reason) const noexcept {
	count(reason == makeError(SystemErrors::TIMEDOUT, "")  ? ClientEvent::TimedOut
		  : reason == makeError(GenericError::NOMEM, "") ? ClientEvent::NoMemory
														 : ClientEvent::Failed);
}


void
ClientSession::logHeader(styxe::MessageHeader const& header, char const* direction) const noexcept {
	if (config().logsMessages) {
		log().debug("{} [{:5}] {} {}", direction, header.messageSize,
					as_string(messageName(_protocolHandler, header.type)), header.tag);
	}
}


//----------------------------------------------------------------------------------------------------------------------
// What happens to it. All but advance only take note
//----------------------------------------------------------------------------------------------------------------------

void
ClientSession::markReady() noexcept {
	if (!_isTerminated && _isStarted && !_isAdvancing) {
		_shard.markReady(*this);
	}
}


void
ClientSession::advance(Event const& event) {
	if (_isTerminated) {
		return;
	}

	if (_isReplaced) {  // Nothing of it may happen any more, not even what has arrived
		log().info("The client has a new connection. This one will be closed");
		terminate();
		return;
	}

	struct Advancing {
		explicit Advancing(bool& flag) noexcept
			: isAdvancing{flag} { isAdvancing = true; }
		~Advancing() { isAdvancing = false; }

		bool& isAdvancing;
	} const advancing{_isAdvancing};

	auto const hasArrived = event.isReadable || event.isHungUp;
	if (event.isWritable || event.isHungUp) {
		_isFullSocket = false;
	}

	auto text = Text{.space = _shard.text()};
	if (_connection.isBeginning()) {
		if (hasArrived || event.isWritable || (_connection.isInHandshake() && !_connection.isUntouched())) {
			establish(text);
		}
		if (_isTerminated) {
			return;
		}
		if (_connection.isBeginning()) {
			updateInterest(event);
			updateLimits();
			return;
		}
	} else {
		load(text);
	}

	finishJobs();
	sendQueue();
	handleRequests(text);
	if (hasArrived && canReceive() && hasRoomFor(text)) {
		receive(text);
		handleRequests(text);
		if (_large.isActive() && canReceive()) {  // The rest of a large request has often arrived with its beginning
			receive(text);
			handleRequests(text);
		}
	}

	answerNews();
	answerLocks();
	answerWaits();
	if (_waits == Waits::Slot) {  // An answer that has waited for the news, a lock or a file has left one
		handleRequests(text);
	}
	flush();
	if (_isTerminated) {
		return;
	}
	if (_isDisconnected && _waits == Waits::Nothing && !isSendBlocked()) {
		end(_endReason);
		return;
	}

	keep(text);
	updateInterest(event);
	updateLimits();
}


void
ClientSession::onJobDone(Job& job) noexcept {
	job.state = Job::State::Done;
	(_lastDone ? _lastDone->nextDone : _firstDone) = &job;
	_lastDone = &job;
	markReady();
}


asio::error_code
ClientSession::sendFromThread(Job& job) noexcept {
#if defined(APSIO_WITH_TLS)
	if (job.sealer) {
		return _connection.sealAndSend(job.response, job.sentSize, *job.sealer);
	}
#endif
	return _connection.sendMessage(job.message);
}


void
ClientSession::onThreadSent(std::unique_ptr<Job>&& job) {
	_isThreadSending = false;
	if (_isTerminated) {
		_connection.socket().close();
		return;
	}

	auto const ec = job->sendError;
#if defined(APSIO_WITH_TLS)
	auto sealer = mv(job->sealer);
#endif
	static_cast<void>(job.release());  // It is in the lists still
#if defined(APSIO_WITH_TLS)
	if (sealer) {
		if (!sealer->left.empty()) {
			keepUnsent(sealer->left);
		}
		_shard.giveBack(mv(sealer));
	}
#endif
	if (isBusy(ec)) {
		_isFullSocket = true;
	} else if (ec) {
		end(ec);
		return;
	} else {
		onAnswerSent();
	}
	markReady();
}


void
ClientSession::onGatewayEvent([[maybe_unused]] Event const& event) noexcept {
	if (!_isTerminated && _connection.gateway().isOpen()) {
		_shard.reactor().remove(_connection.gateway().native());
		_connection.gateway().close();
		_connection.socket().shutdown();  // This is found when the session receives
	}
}


void
ClientSession::onClock(TimePoint now) {
	if (_isTerminated) {
		return;
	}

	for (auto const limit : {_attachBy, _receiveBy, _sendBy}) {
		if (limit != TimePoint{} && limit <= now) {
			end(makeError(SystemErrors::TIMEDOUT, "session"));
			return;
		}
	}
	if (!_connection.isBeginning() && hasExpiredCertificate()) {
		log().warning("TLS: the certificate of '{}' has expired", _connection.user());
		end(makeError(GenericError::ACCES, "certificate"));
		return;
	}
	if (!_lockWaits.empty() && _lockWaits.front().until <= now) {
		onLockFree();
	}
	setClock();
}


void
ClientSession::onLockFree() noexcept {
	_areLocksDue = true;
	markReady();
}


void
ClientSession::onWaitOver() noexcept {
	_areWaitsDue = true;
	markReady();
}


void
ClientSession::onNews() noexcept {
	// Not at once: the VFS is in the middle of something, and more changes may follow
	if (_newsWait) {
		markReady();
	}
}


void
ClientSession::onBuffer(apsio::Result<LentBuffer>&& result) {
	if (metrics()) {
		_memoryWait += RequestTiming::Clock::now() - _wantedAt;
	}
	if (result) {
		_granted = result.moveResult();
	} else {
		_isMemoryRefused = true;
	}
	markReady();
}


void
ClientSession::onRoom() noexcept {
	if (metrics()) {
		_memoryWait += RequestTiming::Clock::now() - _wantedAt;
	}
	markReady();
}


void
ClientSession::onSendTurn() noexcept {
	_hasSendTurn = true;
	markReady();
}


bool
ClientSession::hasArrived() noexcept {
	/// What can be left for a while although all has arrived: clients may wait for two packets before they acknowledge.
	constexpr int MaxUnacknowledged = 4096;

	return unacknowledgedSize(_connection.native()) <= MaxUnacknowledged;
}


//----------------------------------------------------------------------------------------------------------------------
// Receiving
//----------------------------------------------------------------------------------------------------------------------

void
ClientSession::establish(Text& text) {
	auto const wasHandshake = _connection.isInHandshake();
	auto const answer = _connection.askForPlace(_shard.handshakes(), *this, _shard.now());
	if (answer == HandshakeGate::Answer::Wait) {
		return;
	}

	auto records = MutableMemoryView{};
	auto ec = asio::error_code{};
	auto next = Next::Done;
	auto const socket = _connection.native();
	if (answer == HandshakeGate::Answer::TooLate) {
		ec = asio::error::timed_out;
	} else {
		next = _connection.establish(log(), records, ec);
	}
	if (ec && wasHandshake) {
		if (!Connection::isUsualEnd(ec)) {
			log().warning("Session error: {}. Session will be closed", ec);
		}
		count(ClientEvent::HandshakeFailed);
		terminate();
		return;
	}
	if (ec) {
		end(ec);
		return;
	}
	if (next != Next::Done) {
		_handshakeWants = (next == Next::Writable);
		return;
	}

	if (wasHandshake && !takePlace(log())) {
		terminate();
		return;
	}

	_handshakeWants = false;
	_isBusy = true;
	if (_connection.native() != socket) {  // The gateway has handed over another one. The session ends with the gateway
		auto gateway = handle;
		gateway.kind = Handle::Kind::Gateway;
		ec = _shard.reactor().change(socket, gateway, {.read = true});
		_isRegistered = false;
		if (ec) {
			end(ec);
			return;
		}
	}
	if (wasHandshake) {
		auto const& user = _connection.user();  // The session outlives the view: it has both
		_client.peer = {none, StringView{user.data(), static_cast<StringView::size_type>(user.size())}, true};
		if (metrics()) {
			metrics()->onHandshake(RequestTiming::Clock::now() - _startedAt);
		}
	}
	_client.name = PeerName{_connection.native()};
	if (!records.empty()) {  // No event tells of what has arrived with the end of the handshake
		takeReceived(text, {.records = records}, 0);
	}
}


void
ClientSession::load(Text& text) const noexcept {
	if (_kept.hasText()) {
		copyTo(text.space, _kept.text());
		text.end = _kept.textSize;
	}
	if (_kept.size > _kept.textSize) {
		text.records = _kept.records();
	}
}


bool
ClientSession::hasRoomFor(Text const& text) noexcept {
	auto& buffers = _shard.buffers();
	auto const isInRest = text.size() > 0 || !text.records.empty() || _large.isActive();
	if (isInRest || buffers.hasRoom()) {  // The memory of a part is only free again when the rest has come
		return true;
	}

	if (metrics()) {
		_wantedAt = RequestTiming::Clock::now();
	}
	_waits = Waits::Room;
	buffers.waitForRoom(*this);
	return false;
}


void
ClientSession::receive(Text& text) {
	auto dest = MutableMemoryView{};
	if (_large.isActive()) {
		dest = _large.buffer.view().slice(_large.size, _large.header.payloadSize());
	} else {
		if (text.begin > 0) {
			std::memmove(text.space.dataAddress(), text.whole().dataAddress(), text.size());
			text.end = text.size();
			text.begin = 0;
		}
		dest = text.space.slice(text.end, text.end + Connection::ReceiveSize + MaxRecordText);
	}

	takeReceived(text, _connection.receive(text.records, dest, log()), dest.size());
}


void
ClientSession::takeReceived(Text& text, Received received, size_t wantedSize) {
	auto const isForLarge = [this]() noexcept { return _large.isActive() && _large.missing() > 0; };
	for (;;) {
		auto const isFilled = received.size == wantedSize;
		(isForLarge() ? _large.size : text.end) += received.size;
		copyTo(text.space.slice(text.end, text.space.size()), received.rest);
		text.end += received.rest.size();
		text.records = received.records;
		_restSize += received.size + received.rest.size();
		_hasProgress = true;
		if (received.end) {
			_isDisconnected = true;
			_endReason = received.end;
			return;
		}
		if (!isFilled || received.records.empty()) {
			return;
		}

		// There was no room for more, so more records can be there
		auto const dest = isForLarge() ? _large.buffer.view().slice(_large.size, _large.header.payloadSize())
									   : text.space.slice(text.end, text.space.size());
		wantedSize = dest.size();
		received = _connection.open(received.records, dest, log());
	}
}


void
ClientSession::keep(Text& text) {
	auto const size = text.size() + text.records.size();
	if (size == 0) {
		_kept = {};
		return;
	}

	auto const isSame = !_kept.memory.empty() && text.begin == 0 && text.size() == _kept.textSize && size == _kept.size
			&& (text.records.empty() || text.records.dataAddress() == _kept.records().dataAddress());
	if (isSame) {
		return;
	}

	auto kept = Kept{obtain(size), static_cast<uint32>(text.size()), static_cast<uint32>(size)};
	copyTo(kept.memory.view(), text.whole());
	copyTo(kept.memory.view().slice(text.size(), size), text.records);
	_kept = mv(kept);
}


//----------------------------------------------------------------------------------------------------------------------
// Requests
//----------------------------------------------------------------------------------------------------------------------

void
ClientSession::handleRequests(Text& text) {
	while (!_isTerminated) {
		if (_shard.buffers().isWaiting(*this)) {
			return;
		}

		_waits = _isNamesWorkPending ? Waits::Names
				: _jobCount >= config().maxRequests ? Waits::Slot
				: Waits::Nothing;
		if (_waits != Waits::Nothing) {
			return;
		}

		auto const request = nextRequest(text);
		if (!request) {
			return;
		}

		_waits = whatToWaitFor(request->header, request->payload);
		if (_isTerminated || _waits != Waits::Nothing) {
			return;
		}

		if (!_large.isActive()) {
			text.begin += request->header.messageSize;
		}
		handleRequest(*request);
		if (_isTerminated) {
			return;
		}
		_large.buffer.giveBack();
		_answerBuffer.giveBack();
		_isBusy = true;
		_arrivedAt = {};
		_receivingTime = {};
		_memoryWait = {};
		if (_newsWait) {  // It may be over now, and others wait for its answer
			answerNews();
		}
		answerLocks();
		answerWaits();
		sendQueue();
	}
}


std::optional<ClientSession::Request>
ClientSession::nextRequest(Text& text) {
	while (!_large.isActive()) {
		if (text.size() < styxe::headerSize()) {
			return std::nullopt;
		}
		if (!isAttached() && _attachBy != TimePoint{} && _shard.now() >= _attachBy) {
			// Do not rely on the clock alone: a client that keeps sending requests has to attach too
			end(makeError(SystemErrors::TIMEDOUT, "attach"));
			return std::nullopt;
		}

		auto const whole = text.whole();
		auto reader = ByteReader{whole};
		auto const maybeHeader = styxe::parseMessageHeader(reader);
		if (!maybeHeader) {
			end(maybeHeader.getError());
			return std::nullopt;
		}

		auto const header = *maybeHeader;
		if (header.messageSize > largestRequest()) {  // Ill-formed: do not wait for the rest of it
			end(makeError(SystemErrors::MSGSIZE, "request"));
			return std::nullopt;
		}
		if (header.payloadSize() > SmallMessageSize) {
			if (!beginLarge(header, text)) {
				return std::nullopt;
			}
			continue;
		}
		if (text.size() < header.messageSize) {
			return std::nullopt;
		}

		measureArrival();
		return Request{header, text.whole().slice(styxe::headerSize(), header.messageSize)};
	}

	if (_large.missing() > 0) {
		return std::nullopt;
	}
	measureArrival();
	return Request{_large.header, _large.buffer.view().slice(0, _large.header.payloadSize())};
}


void
ClientSession::measureArrival() noexcept {
	if (!metrics() || _arrivedAt != RequestTiming::Clock::time_point{}) {
		return;
	}

	auto const now = RequestTiming::Clock::now();
	_arrivedAt = now - _memoryWait;  // It would have arrived earlier if it had not waited for memory
	if (_expects == Expects::Rest && !_isBusy) {
		_receivingTime = now - _restSince;
	}
}


bool
ClientSession::beginLarge(styxe::MessageHeader header, Text& text) {
	if (!borrow(header.payloadSize(), _large.buffer)) {
		_waits = Waits::Memory;
		return false;
	}

	_large.header = header;
	_large.size = std::min<size_t>(text.size() - styxe::headerSize(), header.payloadSize());
	text.begin += styxe::headerSize();
	copyTo(_large.buffer.view(), text.space.slice(text.begin, text.begin + _large.size));
	text.begin += _large.size;
	return true;
}


bool
ClientSession::borrow(size_t size, LentBuffer& dest) {
	if (_granted.empty() && !_isMemoryRefused) {
		if (metrics()) {
			_wantedAt = RequestTiming::Clock::now();
		}
		_shard.buffers().take(size, *this);
	}
	if (_isMemoryRefused) {
		end(makeError(GenericError::NOMEM, "buffer"));
		return false;
	}
	if (_granted.empty()) {
		return false;
	}

	dest = mv(_granted);
	return true;
}


ClientSession::Waits
ClientSession::whatToWaitFor(styxe::MessageHeader header, MemoryView payload) {
	if (header.type == styxe::messageCodeOf<styxe::Request::Version>() && _jobCount > 0) {
		// A new session begins: nothing of the old one may happen after that
		abandonWork(false);
		for (auto* job = _jobs.front(); job != nullptr; job = _jobs.after(*job)) {
			if (job->isUnfinished()) {
				return Waits::AllWork;
			}
		}
	}
	if (changesAttributes(header) && hasUnfinished(FileWork::Reply::Write)) {
		return Waits::Writes;  // It applies to the file as earlier writes leave it. Nothing after it may overtake it
	}
	if (isPending(header.tag)) {  // Ill-formed: which one would a response be for?
		end(makeError(GenericError::INVAL, "request: tag is in use"));
		return Waits::Nothing;
	}

	if (isAttached()) {
		// Without memory for one more request, there is still the memory of those that are worked on
		if (_jobCount > 0 && (!_shard.buffers().allowsMoreWork(MostForSmallRequest) || !hasSpareJob())) {
			return Waits::Slot;
		}
	}

	auto const size = responseSizeOf(header, payload);
	if (size > SmallMessageSize && _answerBuffer.empty() && !borrow(size, _answerBuffer)) {
		return Waits::Memory;
	}
	return Waits::Nothing;
}


void
ClientSession::handleRequest(Request const& request) {
	auto const header = request.header;
	auto timing = RequestTiming{};
	if (metrics()) {
		timing.isMeasured = true;
		timing.type = header.type;
		timing.arrived = _arrivedAt;
		timing.receiving = _receivingTime;
		timing.memoryWait = _memoryWait;
	}
	logHeader(header, "→");

	auto job = std::unique_ptr<Job>{};
	auto payload = request.payload;
	if (!_large.isActive() && isAttached() && _shard.hasThreadsForFiles() && !usesNoNamesLater(header.type)) {
		job = takeJob();
		job->request = obtain(payload.size());
		copyTo(job->request.view(), payload);
		payload = job->request.view();
	}

	// The size negotiated bounds every response, whatever writes it
	auto space = _answerBuffer.empty() ? answerSpace() : _answerBuffer.view();
	if (_isTerminated) {
		return;
	}
	auto const output = space.slice(0, std::min<size_t>(space.size(), maxMessageSize()));
	auto maybeOutcome = callHandler({header, payload}, output);
	if (!maybeOutcome) {
		end(maybeOutcome.getError());
		return;
	}

	if (header.type == styxe::messageCodeOf<styxe::Request::Clunk>() ||
		header.type == styxe::messageCodeOf<styxe::Request::Remove>()) {
		_areLocksDue = true;  // It can have been the fid of one
	}

	auto& outcome = *maybeOutcome;
	if (outcome.isHeld) {
		return;
	}
	if (outcome.work) {
		if (!job) {
			job = takeJob();
		}
		job->tag = header.tag;
		startWork(mv(job), mv(*outcome.work), output, timing);
		return;
	}

	logHeader(outcome.responseHeader, "←");
	if (outcome.newHandler) {
		switchState(mv(*outcome.newHandler));
	}
	if (timing.isMeasured) {
		timing.ready = RequestTiming::Clock::now();
	}

	auto const response = outcome.response;
	if (outcome.sendAfter) {
		auto& waiting = adopt(takeJob());
		waiting.state = Job::State::Waiting;
		waiting.tag = header.tag;
		waiting.waitsFor = *outcome.sendAfter;
		waiting.timing = timing;
		waiting.answer = obtain(response.size());
		copyTo(waiting.answer.view(), response);
		waiting.response = waiting.answer.view();
	} else if (_answerBuffer.empty()) {
		answer(response, header.tag, timing);
	} else if (response.size() <= SmallMessageSize && !isSendBlocked()) {
		auto const small = answerSpace();
		if (!_isTerminated) {
			copyTo(small, response);
			answer(small.slice(0, response.size()), header.tag, timing);
		}
	} else {
		auto& large = adopt(takeJob());
		large.tag = header.tag;
		large.timing = timing;
		large.largeAnswer = mv(_answerBuffer);
		answerWith(large, response);
	}
}


apsio::Result<SessionStateTransition>
ClientSession::callHandler(Request const& request, MutableMemoryView output) {
	auto writer = ByteWriter{output};
	auto const own = ChangeFeed::OwnChanges{changeFeed()};
	return handleMessage(_protocolHandler, request.header, request.payload, writer, environment());
}


//----------------------------------------------------------------------------------------------------------------------
// Work
//----------------------------------------------------------------------------------------------------------------------

MemoryResource
ClientSession::obtain(size_t size) {
	auto maybeMemory = _shard.buffers().allocate(size);
	if (!maybeMemory) {
		throw std::bad_alloc{};	 // It ends this session, @see Shard::guarded
	}
	return maybeMemory.moveResult();
}


bool
ClientSession::hasSpareJob() {
	auto& spare = _shard.spareJob();
	if (!spare) {
		auto maybeMemory = _shard.buffers().reserveForWork(sizeof(Job));
		if (!maybeMemory) {
			return false;
		}
		spare = std::make_unique<Job>();
		spare->ownMemory = maybeMemory.moveResult();
	}
	return true;
}


std::unique_ptr<Job>
ClientSession::takeJob() {
	if (!hasSpareJob()) {
		throw std::bad_alloc{};
	}
	return mv(_shard.spareJob());
}


Job&
ClientSession::adopt(std::unique_ptr<Job>&& job) noexcept {
	auto& adopted = *job.release();
	adopted.session = this;
	_jobs.push(adopted);
	_jobCount += 1;
	return adopted;
}


void
ClientSession::drop(Job& job) noexcept {
	_jobs.remove(job);
	_jobCount -= 1;
	auto const dropped = std::unique_ptr<Job>{&job};
}


bool
ClientSession::hasUnfinished(FileWork::Reply kind) noexcept {
	for (auto* job = _jobs.front(); job != nullptr; job = _jobs.after(*job)) {
		if (job->isUnfinished() && job->isOfKind(kind)) {
			return true;
		}
	}
	return false;
}


void
ClientSession::startWork(std::unique_ptr<Job>&& newJob,
						 FileWork&&				work,
						 MemoryView				output,
						 RequestTiming const&	timing) {
	// Nothing that the other thread uses may be in memory of the shard, which the next request needs
	auto const isCopied = !newJob->request.empty();
	newJob->timing = timing;
	if (_large.isActive()) {
		newJob->largeRequest = mv(_large.buffer);
	} else if (!work.data.empty() && !isCopied) {
		newJob->request = obtain(work.data.size());
		copyTo(newJob->request.view(), work.data);
		work.data = newJob->request.view();
	}
	assertTrue(!work.names || isCopied || !newJob->largeRequest.empty(), "ClientSession: names were not copied");

	if (!_answerBuffer.empty()) {
		newJob->largeAnswer = mv(_answerBuffer);
	} else if (!work.dest.empty()) {
		auto const offset = work.dest.begin() - output.begin();
		auto const size = work.dest.size();
		newJob->answer = obtain(offset + size);
		work.dest = newJob->answer.view().slice(offset, offset + size);
	}

	newJob->work.emplace(mv(work));
	_isNamesWorkPending = (newJob->work->names != nullptr);
	// fsync covers the writes that arrived before it, so clients need not wait for those
	auto const isHeld = newJob->isOfKind(FileWork::Reply::FSync) && hasUnfinished(FileWork::Reply::Write);
	auto& job = adopt(mv(newJob));
	job.state = Job::State::Held;
	if (!isHeld) {
		hand(job);
	}
}


void
ClientSession::hand(Job& job) {
	job.state = Job::State::Working;
	_shard.runFileWork(std::unique_ptr<Job>{&job});
}


void
ClientSession::startHeldWork() {
	auto hasWrite = false;
	for (auto* job = _jobs.front(); job != nullptr && !hasWrite;) {
		auto* const next = _jobs.after(*job);
		hasWrite = job->isUnfinished() && job->isOfKind(FileWork::Reply::Write);
		if (job->state == Job::State::Held) {
			if (!job->parked) {
				hand(*job);
			} else {
				auto const request = mv(job->parked);
				drop(*job);  // It is no work from now on
				park(mv(*request));
			}
			if (_isTerminated) {
				return;
			}
		}
		job = next;
	}
}


void
ClientSession::finishJobs() {
	while (_firstDone && !_isTerminated) {
		auto& job = *_firstDone;
		_firstDone = std::exchange(job.nextDone, nullptr);
		if (!_firstDone) {
			_lastDone = nullptr;
		}
		finish(job);
	}
}


void
ClientSession::finish(Job& job) {
	auto const wasWrite = job.isOfKind(FileWork::Reply::Write);
	if (job.work->names) {
		_isNamesWorkPending = false;
	}
	job.state = Job::State::Sending;  // Whatever comes of it, the work is done
	_isBusy = true;

	if (job.isAbandoned) {
		drop(job);
	} else {
		auto maybeResponse = writeAnswer(job);
		if (_isTerminated) {
			return;
		}
		if (!maybeResponse) {
			end(maybeResponse.getError());
			return;
		}

		if (job.timing.isMeasured) {
			job.timing.ready = RequestTiming::Clock::now();
		}
		answerWith(job, *maybeResponse);
	}

	if (wasWrite && !_isTerminated) {
		startHeldWork();
	}
}


apsio::Result<MemoryView>
ClientSession::writeAnswer(Job& job) {
	auto* const handler = std::get_if<SessionProtocolHandler>(&_protocolHandler);
	if (!handler) {
		return makeError(GenericError::PERM, "response");
	}

	auto& work = *job.work;
	auto& outcome = job.outcome;
	auto& piped = work.piped;
	if (piped && (!outcome || piped->size == 0)) {  // An error, or all of the data is in the buffer
		piped.reset();
	}

	// Data was read to where it belongs in the answer. All other answers are small
	auto const isRead = work.reply == FileWork::Reply::Read && outcome;
	auto space = !isRead ? answerSpace() : job.largeAnswer.empty() ? job.answer.view() : job.largeAnswer.view();
	auto const output = space.slice(0, std::min<size_t>(space.size(), maxMessageSize()));
	if (piped) {
		auto const inBuffer	   = *outcome - piped->size;
		auto const maybePrefix = styxe::encodeReadResponsePrefix(job.tag, *outcome, maxMessageSize());
		if (!maybePrefix) {
			return Error{maybePrefix.getError()};
		}

		auto const prefix = (*maybePrefix).data();
		auto response = MutableMemoryView{output}.slice(0, prefix.size() + inBuffer);
		copyTo(response, prefix);
		logHeader(styxe::makeHeaderWithPayload(styxe::messageCodeOf<styxe::Response::Read>(), job.tag,
											   narrow_cast<styxe::size_type>(prefix.size() - styxe::headerSize() + *outcome)),
				  "←");
		return Ok(MemoryView{response});
	}

	auto writer = ByteWriter{output};
	auto const own = ChangeFeed::OwnChanges{changeFeed()};
	return finishWork(*handler, job.tag, work, mv(outcome), writer, environment())
			.then([this](SessionStateTransition const& transition) {
				logHeader(transition.responseHeader, "←");
				return transition.response;
			});
}


void
ClientSession::abandonWork(bool isEnd) noexcept {
	for (auto* job = _jobs.front(); job != nullptr;) {
		auto& current = *std::exchange(job, _jobs.after(*job));
		auto const isWithThread = current.state == Job::State::Working || (_isThreadSending && &current == _firstToSend);
		if (current.state == Job::State::Working) {
			current.isAbandoned = true;
			if (auto const* const handler = std::get_if<SessionProtocolHandler>(&_protocolHandler);
				handler != nullptr && handler->connectionName()) {
				current.endedFor = handler->connectionName();
				_shard.creations().beginWork(*current.endedFor);
			}
		}
		if (!isEnd) {
			if (current.state == Job::State::Held || current.state == Job::State::Waiting) {
				drop(current);
			}
		} else if (isWithThread) {
			_jobs.remove(current);
			_jobCount -= 1;
			current.session = nullptr;
		} else {
			if (current.state == Job::State::Done) {
				_shard.finishEnded(current);
			}
			drop(current);
		}
	}

	if (isEnd) {
		_firstDone = _lastDone = nullptr;
		_firstToSend = _lastToSend = nullptr;
	}
}


//----------------------------------------------------------------------------------------------------------------------
// Answers
//----------------------------------------------------------------------------------------------------------------------

MutableMemoryView
ClientSession::answerSpace() {
	auto& batch = _shard.batch();
	if (batch.size + SmallMessageSize > Connection::SendSize || batch.reports.full()) {
		flush();
	}
	return wrapMemory(batch.memory).slice(batch.size, batch.size + SmallMessageSize);
}


void
ClientSession::answer(MemoryView response, styxe::Tag tag, RequestTiming const& timing) {
	if (isSendBlocked()) {
		auto& job = adopt(takeJob());
		job.state = Job::State::Sending;
		job.tag = tag;
		job.timing = timing;
		job.answer = obtain(response.size());
		copyTo(job.answer.view(), response);
		enqueue(job, job.answer.view());
	} else {
		auto& batch = _shard.batch();
		batch.size += response.size();
		if (timing.isMeasured) {
			[[maybe_unused]] auto const added = batch.reports.push_back(  // answerSpace has left room
					Shard::Batch::Answered{reportOf(timing, response), timing.arrived, timing.ready});
		}
	}

	answerWaiting(tag);
}


void
ClientSession::answerWith(Job& job, MemoryView response) {
	auto const& batch = _shard.batch();
	auto const isInBatch = response.dataAddress() == batch.memory + batch.size;
	auto const isPiped = job.work && job.work->piped;
	auto const isSmall = response.size() <= SmallMessageSize && !isPiped;
	if (isInBatch || (isSmall && !isSendBlocked())) {
		if (!isInBatch) {
			auto const space = answerSpace();
			if (_isTerminated) {
				return;
			}
			if (isSendBlocked()) {  // That has not sent all
				answerWith(job, response);
				return;
			}
			copyTo(space, response);
			response = space.slice(0, response.size());
		}
		auto const tag = job.tag;
		auto const timing = job.timing;
		drop(job);
		answer(response, tag, timing);
		return;
	}

	auto const tag = job.tag;
	job.state = Job::State::Sending;
	enqueue(job, response);
	if (!_isTerminated) {
		answerWaiting(tag);
	}
}


void
ClientSession::enqueue(Job& job, MemoryView response) {
	job.response = response;
	job.largeRequest.giveBack();
	job.request = {};
	flush();  // What was answered before goes first
	if (_isTerminated) {
		return;
	}

	job.nextToSend = nullptr;
	(_lastToSend ? _lastToSend->nextToSend : _firstToSend) = &job;
	_lastToSend = &job;
}


void
ClientSession::answerWaiting(styxe::Tag tag) {
	auto const findWaiting = [&]() noexcept {
		auto* job = _jobs.front();
		while (job && !(job->state == Job::State::Waiting && job->waitsFor == tag)) {
			job = _jobs.after(*job);
		}
		return job;
	};
	while (!_isTerminated) {
		auto* const job = findWaiting();
		if (!job) {
			return;
		}
		answerWith(*job, job->response);
	}
}


void
ClientSession::answerNews() {
	if (_isTerminated || !_newsWait || isSendBlocked()) {
		return;
	}
	auto* const feed = changeFeed();
	if (!_newsWait->isOver && !(feed && feed->hasNews())) {
		return;
	}

	auto const space = answerSpace();
	if (_isTerminated || isSendBlocked()) {
		return;
	}
	auto const wait = *_newsWait;
	auto writer = ByteWriter{MutableMemoryView{space}.slice(0, std::min<size_t>(MaxNewsSize, maxMessageSize()))};
	auto response = styxe::ResponseWriter{writer, wait.tag};
	auto dataWriter = response << styxe::Response::Partial::Read{};
	auto dest = dataWriter.viewRemainder();
	dataWriter.update(wait.isOver ? 0 : feed->write(dest.slice(0, std::min<size_t>(dest.size(), wait.count))));
	auto maybeResponse = response.finish();
	if (!maybeResponse) {
		end(maybeResponse.getError());
		return;
	}

	logHeader(response.header(), "←");
	_newsWait.reset();
	answer(*maybeResponse, wait.tag, {});
}


void
ClientSession::answerLocks() {
	while (_areLocksDue && !_isTerminated && !isSendBlocked()) {
		_areLocksDue = false;
		for (auto it = _lockWaits.begin(); it != _lockWaits.end();) {
			if (isSendBlocked()) {  // Nobody would know that the lock was taken
				_areLocksDue = true;
				return;
			}
			auto const maybeOutcome = tryLock(*it);
			if (!maybeOutcome) {
				++it;
				continue;
			}

			auto const tag	 = it->tag;
			it				 = _lockWaits.erase(it);
			auto const space = answerSpace();
			if (_isTerminated) {
				return;
			}
			auto writer		   = ByteWriter{space};
			auto maybeResponse = writeLockAnswer(tag, *maybeOutcome, writer);
			if (!maybeResponse) {
				end(maybeResponse.getError());
				return;
			}

			_isBusy = true;
			answer(*maybeResponse, tag, {});  // Not measured: it is not the server that took the time
			if (_isTerminated) {
				return;
			}
		}
	}
}


void
ClientSession::answerWaits() {
	while (_areWaitsDue && !_isTerminated && !isSendBlocked()) {
		_areWaitsDue = false;
		for (auto it = _parked.begin(); it != _parked.end();) {
			if (!it->isOver()) {
				++it;
				continue;
			}

			// What is read from some files can not be read again. So there has to be room for the answer before
			auto const space = answerSpace();
			if (_isTerminated) {
				return;
			}
			if (isSendBlocked()) {
				_areWaitsDue = true;
				return;
			}
			auto* const handler = std::get_if<SessionProtocolHandler>(&_protocolHandler);
			if (!handler) {
				return;
			}

			auto writer = ByteWriter{MutableMemoryView{space}.slice(
					0, std::min<size_t>({space.size(), SmallMessageSize, maxMessageSize()}))};
			auto const maybeOutcome = [&]() {
				auto const own = ChangeFeed::OwnChanges{changeFeed()};
				return finishWait(*handler, *it, writer, environment());
			}();
			if (!maybeOutcome) {
				end(maybeOutcome.getError());
				return;
			}
			if ((*maybeOutcome).isHeld) {
				++it;
				continue;
			}

			auto const tag = it->what.tag;
			it = _parked.erase(it);
			logHeader((*maybeOutcome).responseHeader, "←");
			_isBusy = true;
			answer((*maybeOutcome).response, tag, {});  // Not measured: it is not the server that took the time
			if (_isTerminated) {
				return;
			}
		}
	}
}


std::optional<apsio::Result<bool>>
ClientSession::tryLock(LockWait const& waiting) {
	auto const& wanted	   = waiting.wait.wanted();
	auto* const handler	   = std::get_if<SessionProtocolHandler>(&_protocolHandler);
	auto const	maybeEntry = handler ? handler->entryByFid(wanted.fid) : none;
	auto const	isGone	   = !maybeEntry || (*maybeEntry).nodeId != wanted.nodeId || !handler->findOpened(wanted.fid);
	if (waiting.isOver || isGone) {
		return apsio::Result<bool>{types::okTag, false};
	}

	auto&	   locks = _shard.locks();
	auto const now	 = _shard.now();
	if (locks.findConflict(wanted)) {
		return now >= waiting.until ? std::optional{apsio::Result<bool>{types::okTag, false}} : std::nullopt;
	}

	auto maybeAcquired = locks.acquire(wanted, config().maxLocks);
	if (maybeAcquired && *maybeAcquired) {
		locks.noteTaken(wanted, now);
	}
	return maybeAcquired;
}


void
ClientSession::flush() {
	if (_isTerminated) {
		return;
	}
	auto& batch = _shard.batch();
	if (batch.owner != this || batch.size == 0) {
		return;
	}

	auto const sent = _connection.send(batch.view(), log());
	if (!sent.error && metrics() && !batch.reports.empty()) {
		auto const now = RequestTiming::Clock::now();
		for (auto& answered : batch.reports) {
			answered.report.total = now - answered.arrived;
			answered.report.sending = now - answered.ready;
			metrics()->onRequest(answered.report);
		}
	}
	auto const left = sent.left;  // A copy of what is in the batch, or in memory of the listener
	batch.clear();
	if (sent.error) {
		end(sent.error);
	} else if (!left.empty()) {
		keepUnsent(left);
	}
}


void
ClientSession::keepUnsent(MemoryView left) {
	_unsent = obtain(left.size());
	_unsentBegin = 0;
	copyTo(_unsent.view(), left);
	_isFullSocket = true;
	if (_sendBy == TimePoint{}) {
		limitSending();
	}
}


void
ClientSession::limitSending() noexcept {
	auto const limit = config().requestTimeout;
	_sendBy = limit == Timeout{0} ? TimePoint{} : _shard.now() + limit;
}


bool
ClientSession::sendUnsent() {
	asio::error_code ec;
	auto const left = _unsent.view().slice(_unsentBegin, _unsent.size());
	auto const size = _connection.sendLeft(left, ec);
	if (ec) {
		end(ec);
		return false;
	}
	if (size < left.size()) {
		_unsentBegin += static_cast<uint32>(size);
		_isFullSocket = true;
		return false;
	}

	_unsent = {};
	_isBusy = true;
	if (!_firstToSend || !_firstToSend->isBegun) {
		_sendBy = {};
	}
	return true;
}


void
ClientSession::sendQueue() {
	while (!_isTerminated && !_isThreadSending && !_isFullSocket) {
		if (!_unsent.empty()) {
			if (!sendUnsent()) {
				return;
			}
		} else if (!_firstToSend || !sendAnswer(*_firstToSend)) {
			return;
		} else {
			onAnswerSent();
		}
	}
}


bool
ClientSession::sendAnswer(Job& job) {
	auto const isPiped = job.work && job.work->piped;
	if (!job.isBegun) {
		// A large one waits for its turn, without a limit: it is not the client who takes time. @see SendGate
		auto const isLarge = isPiped || job.response.size() > SmallMessageSize;
		if (isLarge && _connection.isRemote() && !_hasSendTurn) {
			if (_shard.gate().isWaiting(*this) || !_shard.gate().enter(*this)) {
				return false;
			}
			_hasSendTurn = true;
		}

		if (job.response.size() >= MinPipedSize) {
			prepareForLarge();
		}
		job.isBegun = true;
		limitSending();
		if (isPiped) {
			constexpr auto PrefixSize = styxe::ReadResponsePrefix::capacity();
			job.message = {job.response.slice(0, PrefixSize), &*job.work->piped,
						   job.response.slice(PrefixSize, job.response.size())};
		} else {
			job.message = {job.response};
		}
	}

	if (_connection.isDirect()) {
		if (_shard.hasThreadsToSend() && (isPiped || job.response.size() >= MinPipedSize)) {
			sendOnThread(job);
			return false;
		}
		if (isPiped) {
			auto const ec = _connection.sendMessage(job.message);
			if (isBusy(ec)) {
				_isFullSocket = true;
			} else if (ec) {
				end(ec);
			}
			return !ec;
		}
	}
#if defined(APSIO_WITH_TLS)
	if (!_connection.isDirect() && _shard.hasThreadsToSend() && job.response.size() - job.sentSize >= MinPipedSize) {
		job.sealer = _shard.takeSealer();
		if (job.sealer) {
			sendOnThread(job);
			return false;
		}
	}
#endif
	return sendInParts(job);
}


bool
ClientSession::sendInParts(Job& job) {
	while (job.sentSize < job.response.size()) {
		auto const end = std::min<size_t>(job.sentSize + Connection::SendSize, job.response.size());
		auto const part = job.response.slice(job.sentSize, end);
		auto const sent = _connection.send(part, log());
		if (sent.error) {
			this->end(sent.error);
			return false;
		}
		if (_connection.isDirect()) {  // What is left is still in the answer
			job.sentSize += part.size() - sent.left.size();
			_isFullSocket = !sent.left.empty();
		} else {
			job.sentSize = end;
			if (!sent.left.empty()) {
				keepUnsent(sent.left);
			}
		}
		if (_isFullSocket) {
			return false;
		}
	}
	return true;
}


void
ClientSession::sendOnThread(Job& job) {
	job.sender = self();
	_isThreadSending = true;
	_shard.runSend(std::unique_ptr<Job>{&job});
}


void
ClientSession::onAnswerSent() {
	auto& job = *_firstToSend;
	_firstToSend = job.nextToSend;
	if (!_firstToSend) {
		_lastToSend = nullptr;
	}
	_sendBy = {};
	_isBusy = true;
	if (_hasSendTurn) {
		_hasSendTurn = false;
		_shard.gate().onWritten(*this);
	}
	if (metrics() && job.timing.isMeasured) {
		auto const now = RequestTiming::Clock::now();
		auto report = reportOf(job.timing, job.response);
		report.total = now - job.timing.arrived;
		report.sending = now - job.timing.ready;
		metrics()->onRequest(report);
	}
	drop(job);
}


//----------------------------------------------------------------------------------------------------------------------
// State
//----------------------------------------------------------------------------------------------------------------------

ChangeFeed*
ClientSession::changeFeed() const noexcept {
	auto const* const attached = std::get_if<SessionProtocolHandler>(&_protocolHandler);
	return attached ? attached->changeFeed() : nullptr;
}


styxe::size_type
ClientSession::maxMessageSize() const noexcept {
	if (auto const* handler = std::get_if<SessionProtocolHandler>(&_protocolHandler)) {
		return handler->parser().maxMessageSize();
	}
	if (auto const* handler = std::get_if<UnauthenticatedSessionHandler>(&_protocolHandler)) {
		return handler->parser().maxMessageSize();
	}

	return std::min(config().maxMessageSize, Server::BaseConfig::InitialMessageSize);
}


size_t
ClientSession::largestRequest() const noexcept {
	auto const size = size_t{maxMessageSize()};
	if (isAttached()) {
		return size;
	}

	auto const maxProof = size_t{config().maxExchangeSize} + MaxFixedPart;
	return std::min(size, std::max<size_t>(SmallMessageSize, maxProof));
}


size_t
ClientSession::responseSizeOf(styxe::MessageHeader header, MemoryView payload) const noexcept {
	auto const isReading = header.type == styxe::messageCodeOf<styxe::Request::Read>()
			|| header.type == styxe::messageCodeOf<styxe::_9P2000L::Request::ReadDir>();
	if (header.type == styxe::messageCodeOf<styxe::_9P2000E::Request::ShortRead>()) {
		return std::min<size_t>(MaxShortReadSize + MaxFixedPart, maxMessageSize());
	}
	if (!isReading || !isAttached()) {  // Whatever else is asked for is small
		return 0;
	}

	auto fid = uint32{0};
	auto offset = uint64{0};
	auto count = uint32{0};
	auto reader = ByteReader{payload};
	auto const isRead = reader.readLE(fid) && reader.readLE(offset) && reader.readLE(count);

	return isRead ? std::min<size_t>(size_t{count} + MaxFixedPart, maxMessageSize()) : 0;
}


void
ClientSession::switchState(SessionHandler&& newHandler) {
	if (auto* attached = std::get_if<SessionProtocolHandler>(&_protocolHandler)) {
		attached->clunkAll(_shard.now());
	}

	_protocolHandler = mv(newHandler);
	if (auto* const feed = changeFeed()) {
		feed->setListener(*this);
	}
	if (isAttached() && _newsWait) {  // The client has attached again: its request gets an answer
		_newsWait->isOver = true;
	} else {
		_newsWait.reset();
	}
	if (isAttached()) {
		for (auto& waiting : _lockWaits) {
			waiting.isOver = true;
		}
		_areLocksDue = true;
		forEachParked([this](ParkedRequest& request) noexcept {
			request.end = ParkedRequest::End::Closed;
			_areWaitsDue = true;
		});
	} else {
		_lockWaits.clear();
		_parked.clear();
	}
}


bool
ClientSession::isPending(styxe::Tag tag) const noexcept {
	auto& jobs = const_cast<IntrusiveList<Job, ClientSession>&>(_jobs);
	for (auto* job = jobs.front(); job != nullptr; job = jobs.after(*job)) {
		if (job->isPending() && !job->isAbandoned && job->tag == tag) {
			return true;
		}
	}
	auto const isLockWait = [tag](LockWait const& waiting) noexcept { return waiting.tag == tag; };
	auto const isFileWait = [tag](ParkedRequest const& request) noexcept { return request.what.tag == tag; };
	return (_newsWait && _newsWait->tag == tag) || std::ranges::any_of(_lockWaits, isLockWait)
			|| std::ranges::any_of(_parked, isFileWait);
}


template <typename F>
void
ClientSession::forEachParked(F&& function) noexcept {
	for (auto& request : _parked) {
		function(request);
	}
	for (auto* job = _jobs.front(); job != nullptr; job = _jobs.after(*job)) {
		if (job->parked) {
			for (auto& request : *job->parked) {
				function(request);
			}
		}
	}
}


bool
ClientSession::awaitFile(ParkedRequest::What const& what, int descriptor, std::unique_ptr<kasofs::FileWait>&& wait) {
	auto count = size_t{0};
	forEachParked([&count](ParkedRequest const&) noexcept { count += 1; });
	if (count >= MaxFileWaits) {
		return false;
	}

	// Also what the heap and the list take that it is in
	auto maybeMemory = _shard.buffers().reserveForWork(sizeof(ParkedRequest) + MaxFileWaitSize + 8 * sizeof(void*));
	if (!maybeMemory) {
		return false;
	}
	auto watch = _shard.waits().watch(descriptor);
	if (!watch) {
		return false;
	}

	auto request = std::list<ParkedRequest>{};
	request.emplace_back(what, *this, _shard.levels().parked, maybeMemory.moveResult(), mv(watch), mv(wait));
	if (what.kind == kasofs::WaitKind::Sync && hasUnfinished(FileWork::Reply::Write)) {
		auto job = takeJob();  // That keeps its place behind them
		job->tag = what.tag;
		job->state = Job::State::Held;
		job->work.emplace(FileWork{.reply = FileWork::Reply::FSync, .content = {}});
		job->parked = std::make_unique<std::list<ParkedRequest>>();
		job->parked->splice(job->parked->end(), request);
		adopt(mv(job));
	} else {
		park(mv(request));
	}
	return true;
}


void
ClientSession::park(std::list<ParkedRequest>&& request) noexcept {
	_parked.splice(_parked.end(), request);
	auto& parked = _parked.back();
	if (parked.end == ParkedRequest::End::None) {
		parked.wait->start(parked);
	} else {
		onWaitOver();
	}
}


void
ClientSession::endFileWait(styxe::Tag tag) noexcept {
	forEachParked([this, tag](ParkedRequest& request) noexcept {
		if (request.what.tag == tag) {
			request.end = ParkedRequest::End::Flushed;
			_areWaitsDue = true;
		}
	});
}


std::optional<styxe::Tag>
ClientSession::endReadWaits(styxe::Fid fid) noexcept {
	auto last = std::optional<styxe::Tag>{};
	for (auto& request : _parked) {
		if (request.what.fid == fid && request.what.kind == kasofs::WaitKind::Data) {
			request.end = ParkedRequest::End::Closed;
			_areWaitsDue = true;
			last = request.what.tag;
		}
	}
	return last;
}


bool
ClientSession::awaitLock(styxe::Tag tag, LockTable::Lock const& wanted) {
	if (config().lockWait <= Timeout{0} || _lockWaits.size() >= MaxLockWaits ||
		!_shard.locks().hasRoomToWait(wanted.nodeId)) {
		return false;
	}

	// Also what the heap and the lists take that it is in
	auto const size		   = sizeof(LockWait) + wanted.owner.clientId.size() + 8 * sizeof(void*);
	auto	   maybeMemory = _shard.buffers().reserveForWork(size);
	if (!maybeMemory) {
		return false;
	}

	_lockWaits.emplace_back(tag, _shard.now() + config().lockWait, maybeMemory.moveResult(), _shard.locks(), wanted,
							*this);
	return true;
}


void
ClientSession::onReplaced() noexcept {
	_isReplaced = true;
	_shard.markReady(*this);
}


void
ClientSession::endLockWait(styxe::Tag tag) noexcept {
	for (auto& waiting : _lockWaits) {
		if (waiting.tag == tag) {
			waiting.isOver = true;
			_areLocksDue   = true;
		}
	}
}


apsio::Result<void>
ClientSession::prepareNews() {
	return Ok();  // News is written to memory of the shard
}


bool
ClientSession::awaitNews(styxe::Tag tag, uint32 count) noexcept {
	if (_newsWait) {
		return false;
	}

	_newsWait = NewsWait{tag, count};
	return true;
}


bool
ClientSession::prepareForLarge() noexcept {
	// What is encrypted already has to go first, and an answer that has begun goes on as it is
	auto const isInTheMiddle = _isThreadSending || !_unsent.empty() || (_firstToSend && _firstToSend->isBegun);
	return isInTheMiddle ? _connection.isDirect() : _connection.prepareForLarge(log());
}


std::optional<PipedData>
ClientSession::takePipe(size_t size) noexcept {
	// If the library encrypts, it needs the data in memory
	return size >= MinPipedSize && prepareForLarge() ? _shard.pipes().take() : std::nullopt;
}


//----------------------------------------------------------------------------------------------------------------------
// What to wait for
//----------------------------------------------------------------------------------------------------------------------

void
ClientSession::updateInterest(Event const& event) noexcept {
	auto const wanted = Interest{
		.read = _waits == Waits::Nothing && !_isDisconnected && !_connection.isWaitingForPlace(),
		.write = _handshakeWants || (_isFullSocket && !_isThreadSending),
	};
	auto const socket = _connection.native();
	if (!wanted.read && !wanted.write && event.isHungUp) {
		// That would be reported again and again. Requests that have arrived are still handled
		if (_isRegistered) {
			_shard.reactor().remove(socket);
			_isRegistered = false;
		}
		return;
	}

	auto ec = asio::error_code{};
	if (!_isRegistered) {
		if (!wanted.read && !wanted.write) {
			return;
		}
		ec = _shard.reactor().add(socket, handle, wanted);
		_isRegistered = !ec;
	} else {
		auto const isInTheWay = _registered.read && !wanted.read && event.isReadable;
		if ((wanted.read && !_registered.read) || wanted.write != _registered.write || isInTheWay) {
			ec = _shard.reactor().change(socket, handle, wanted);
		} else {
			return;
		}
	}
	_registered = wanted;
	if (ec) {
		runsOutOfMemory([&]() { end(ec); });
	}
}


void
ClientSession::updateLimits() noexcept {
	if (_isTerminated) {
		return;
	}

	auto const now = _shard.now();
	auto const after = [now](Timeout timeout) noexcept {
		return timeout == Timeout{0} ? TimePoint{} : now + timeout;
	};
	if (isAttached()) {
		_attachBy = {};
	} else if (_attachBy == TimePoint{}) {
		_attachBy = after(config().authTimeout);
	}

	auto const isInRest = _large.isActive() || _kept.size > 0;
	auto const expects = _connection.isBeginning() ? Expects::Handshake
			: _waits != Waits::Nothing || _isDisconnected ? Expects::Nothing
			: isInRest ? Expects::Rest
			: Expects::Request;
	auto const isNew = std::exchange(_isBusy, false) || expects != _expects;
	_expects = expects;
	switch (expects) {
	case Expects::Nothing:
		_receiveBy = {};
		break;
	case Expects::Handshake:
		if (isNew) {
			_receiveBy = after(config().requestTimeout);
		}
		break;
	case Expects::Request:
		if (isNew) {  // A client that waits for a response is not idle
			auto const isIdle = _jobCount == 0 && !isSendBlocked() && _lockWaits.empty() && _parked.empty();
			_receiveBy = after(!isAttached() ? config().requestTimeout
							   : isIdle ? config().idleTimeout : Timeout{0});
		}
		break;
	case Expects::Rest:
		if (isNew) {
			_restSince = now;
			_restSize = 0;
			_receiveBy = after(isAttached() ? config().stallTimeout : config().requestTimeout);
		} else if (_hasProgress && isAttached() && config().stallTimeout != Timeout{0}) {
			// More time, unless all of it together comes too slowly
			auto const atMinRate = _restSince
					+ std::chrono::milliseconds{_restSize * 1000 / Server::BaseConfig::MinRequestRate};
			_receiveBy = std::max(_receiveBy, std::min(now, atMinRate) + config().stallTimeout);
		}
		break;
	}
	_hasProgress = false;
	setClock();
}


void
ClientSession::setClock() noexcept {
	if (!_connection.isBeginning()) {
		hasExpiredCertificate();  // If so, it is due at once, and the clock finds it
	}
	auto earliest = TimePoint{};
	auto const lockBy	= _lockWaits.empty() || isSendBlocked() ? TimePoint{} : _lockWaits.front().until;
	for (auto const limit : {_attachBy, _receiveBy, _sendBy, lockBy, nextCertificateLook()}) {
		if (limit != TimePoint{} && (earliest == TimePoint{} || limit < earliest)) {
			earliest = limit;
		}
	}
	if (earliest != TimePoint{}) {
		_shard.clock().set(*this, earliest);
	}
}
