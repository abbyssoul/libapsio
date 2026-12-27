/*
*  Copyright (C) 2020 Ivan Ryabov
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
#include "asyncServerSession.hpp"

#include <styxe/styxe.hpp>

#include <solace/posixErrorDomain.hpp>

#include <algorithm>  // std::ranges::find_if
#include <new>  // std::bad_alloc
#include <optional>
#include <stdexcept>  // std::length_error


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


// NOTE: The only reason to have it here - is to not emit vtable in each translation unit.
void AsyncSessionBase::start() {}


styxe::size_type
AsyncSessionBase::maxMessageSize() const noexcept {
	if (auto const* handler = std::get_if<SessionProtocolHandler>(&_protocolHandler)) {
		return handler->parser().maxMessageSize();
	}
	if (auto const* handler = std::get_if<UnauthenticatedSessionHandler>(&_protocolHandler)) {
		return handler->parser().maxMessageSize();
	}

	return std::min(_config.maxMessageSize, Server::BaseConfig::InitialMessageSize);
}


apsio::Result<RequestSlot*>
AsyncSessionBase::findSlot() {
	auto const isFree = [](std::unique_ptr<RequestSlot> const& slot) noexcept {
		return slot->state == RequestSlot::State::Free;
	};
	auto const found = std::ranges::find_if(_slots, isFree);
	auto* slot = (found != _slots.end()) ? found->get() : nullptr;

	if (!slot) {
		if (_slots.size() >= _config.maxRequests) {
			return apsio::Result<RequestSlot*>{types::okTag, nullptr};
		}

		auto ownMemory = server().buffers().reserve(sizeof(RequestSlot));
		if (!ownMemory) {
			return withoutSlot(ownMemory.moveError());
		}
		try {
			slot = _slots.emplace_back(std::make_unique<RequestSlot>(MemoryResource{}, MemoryResource{})).get();
			slot->ownMemory = ownMemory.moveResult();
		} catch (std::bad_alloc const&) {
			return makeError(GenericError::NOMEM, "request");
		}
	}

	auto fits = fitBuffers(*slot);
	return fits ? apsio::Result<RequestSlot*>{types::okTag, slot} : withoutSlot(fits.moveError());
}


apsio::Result<RequestSlot*>
AsyncSessionBase::withoutSlot(apsio::Error&& reason) const {

	// Without memory for one more request, there is still the memory of those that are worked on
	auto const isInUse = [](std::unique_ptr<RequestSlot> const& other) noexcept {
		return other->state != RequestSlot::State::Free;
	};
	return std::ranges::any_of(_slots, isInUse) ? apsio::Result<RequestSlot*>{types::okTag, nullptr}
												: apsio::Result<RequestSlot*>{mv(reason)};
}


bool
AsyncSessionBase::isPending(styxe::Tag tag) const noexcept {
	return std::ranges::any_of(_slots,
							   [tag](std::unique_ptr<RequestSlot> const& slot) noexcept {
								   return slot->isPending() && !slot->isAbandoned && slot->tag == tag;
							   }) ||
		   (_newsWait && (*_newsWait).tag == tag);
}


apsio::Result<void>
AsyncSessionBase::fitBuffers(RequestSlot& slot) {
	auto const size = std::min(maxMessageSize(), SmallMessageSize);
	for (auto* buffer : {&slot.requestBuffer, &slot.responseBuffer}) {
		if (buffer->view().size() >= size) {
			continue;
		}

		auto maybeBuffer = server().buffers().allocate(size);
		if (!maybeBuffer) {
			return maybeBuffer.moveError();
		}
		*buffer = maybeBuffer.moveResult();
	}

	return Ok();
}


MutableMemoryView
AsyncSessionBase::responseSpace(RequestSlot& slot) const noexcept {
	auto space = slot.responseView();
	return space.slice(0, std::min<size_t>(space.size(), maxMessageSize()));
}


size_t
AsyncSessionBase::largestRequest() const noexcept {
	auto const size = size_t{maxMessageSize()};
	if (isAttached()) {
		return size;
	}

	auto const maxProof = size_t{_config.maxExchangeSize} + MaxFixedPart;
	return std::min(size, std::max<size_t>(SmallMessageSize, maxProof));
}


size_t
AsyncSessionBase::responseSizeOf(styxe::MessageHeader header, MemoryView payload) const noexcept {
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
AsyncSessionBase::switchState(SessionHandler&& newHandler) {
	if (auto* attached = std::get_if<SessionProtocolHandler>(&_protocolHandler)) {
		attached->clunkAll();
	}

	_protocolHandler = mv(newHandler);
	if (auto* const feed = changeFeed()) {
		feed->setListener(*this);
	}
	if (isAttached() && _newsWait) {  // The client has attached again: its request gets an answer
		(*_newsWait).isOver = true;
	} else {
		_newsWait.reset();
	}
}


apsio::Result<void>
AsyncSessionBase::prepareNews() {
	auto const size = std::min(maxMessageSize(), MaxNewsSize);
	if (_newsSlot.state == RequestSlot::State::Sending || _newsSlot.responseBuffer.view().size() >= size) {
		return Ok();
	}

	auto maybeBuffer = server().buffers().allocate(size);
	if (!maybeBuffer) {
		return maybeBuffer.moveError();
	}

	_newsSlot.responseBuffer = maybeBuffer.moveResult();
	return Ok();
}


bool
AsyncSessionBase::awaitNews(styxe::Tag tag, uint32 count) noexcept {
	if (_newsWait) {
		return false;
	}

	_newsWait = NewsWait{tag, count};
	return true;
}


apsio::Result<bool>
AsyncSessionBase::writeNews() {
	auto* const feed = changeFeed();
	auto const isReady = _newsWait && ((*_newsWait).isOver || (feed && feed->hasNews()));
	if (!isReady || _newsSlot.state == RequestSlot::State::Sending) {
		return Ok(false);
	}

	auto const wait = *_newsWait;
	auto buffer = _newsSlot.responseBuffer.view();
	auto writer = ByteWriter{buffer.slice(0, std::min<size_t>(buffer.size(), maxMessageSize()))};
	auto response = styxe::ResponseWriter{writer, wait.tag};
	auto dataWriter = response << styxe::Response::Partial::Read{};
	auto dest = dataWriter.viewRemainder();
	dataWriter.update(wait.isOver ? 0 : feed->write(dest.slice(0, std::min<size_t>(dest.size(), wait.count))));
	auto maybeResponse = response.finish();
	if (!maybeResponse) {
		return Error{maybeResponse.getError()};
	}

	logHeader(response.header(), "←");
	_newsWait.reset();
	_newsSlot.tag = wait.tag;
	_newsSlot.response = *maybeResponse;
	return Ok(true);
}


void
AsyncSessionBase::finishEnded(RequestSlot& slot) {
	auto const changes = _changes.lock();
	if (slot.work->names && changes && changes->hasSessions()) {  // Otherwise the VFS may be gone, and nobody has to know
		slot.work->names->finishEnded();
	}
}


void
AsyncSessionBase::tellOfWrite(kasofs::INode::Id id, bool hasEnded) {
	if (!hasEnded) {
		auto const own = ChangeFeed::OwnChanges{changeFeed()};
		server().vfs().changed(id, kasofs::ChangeKind::Content);
	} else if (auto const changes = _changes.lock()) {
		changes->writtenByEnded(id);
	}
}


apsio::Result<RequestOutcome>
AsyncSessionBase::handleRequest(RequestSlot& slot, styxe::MessageHeader header, MemoryView payload) {
	// The size negotiated bounds every response, whatever writes it
	auto responseWriter = ByteWriter{responseSpace(slot)};

	try {
		auto maybeTransition = [&]() {
			auto const own = ChangeFeed::OwnChanges{changeFeed()};
			return handleMessage(_protocolHandler, header, payload, responseWriter, environment());
		}();
		if (!maybeTransition) {
			return maybeTransition.moveError();
		}

		auto& transition = *maybeTransition;
		if (transition.work) {
			return Ok(RequestOutcome{{}, std::nullopt, mv(transition.work)});
		}
		if (transition.isHeld) {
			auto held = RequestOutcome{};
			held.isHeld = true;
			return Ok(mv(held));
		}

		logHeader(transition.responseHeader, "←");
		if (transition.newHandler) {
			switchState(mv(*transition.newHandler));
		}

		return Ok(RequestOutcome{transition.response, transition.sendAfter, std::nullopt});
	} catch (std::bad_alloc const&) {
		// An operation may have been left half done: end this session, but not the server.
		return makeError(GenericError::NOMEM, "request");
	} catch (std::length_error const&) {  // A size that no container can have
		return makeError(GenericError::NOMEM, "request");
	}
}


apsio::Result<MemoryView>
AsyncSessionBase::finishRequest(RequestSlot& slot, FileWork::Outcome&& outcome) {
	auto* const handler = std::get_if<SessionProtocolHandler>(&_protocolHandler);
	if (!handler) {
		return makeError(GenericError::PERM, "response");
	}

	auto& piped = slot.work->piped;
	if (piped && (!outcome || piped->size == 0)) {  // An error, or all of the data is in the buffer
		piped.reset();
	}
	if (piped) {
		auto const inBuffer	   = *outcome - piped->size;
		auto const maybePrefix = styxe::encodeReadResponsePrefix(slot.tag, *outcome, maxMessageSize());
		if (!maybePrefix) {
			return Error{maybePrefix.getError()};
		}

		auto const prefix = (*maybePrefix).data();
		auto response = responseSpace(slot).slice(0, prefix.size() + inBuffer);
		auto written = response.write(prefix);
		if (!written) {
			return written.moveError();
		}

		logHeader(styxe::makeHeaderWithPayload(styxe::messageCodeOf<styxe::Response::Read>(), slot.tag,
											   narrow_cast<styxe::size_type>(prefix.size() - styxe::headerSize() + *outcome)),
				  "←");
		return Ok(MemoryView{response});
	}

	auto writer = ByteWriter{responseSpace(slot)};
	auto const own = ChangeFeed::OwnChanges{changeFeed()};
	return finishWork(*handler, slot.tag, *slot.work, mv(outcome), writer, environment())
			.then([this](SessionStateTransition const& transition) {
				logHeader(transition.responseHeader, "←");
				return transition.response;
			});
}


void
AsyncSessionBase::endWithoutMemory() {
	runsOutOfMemory([this]() { logError(makeError(GenericError::NOMEM, "session")); });
	count(ClientEvent::NoMemory);
	terminate();
}


void
AsyncSessionBase::logError(asio::error_code const& ec) const {
	log().warning("Session error: {}. Session will be closed", ec);
}


void
AsyncSessionBase::logError(Error const& ec) const {
	log().warning("Session error: {}. Session will be closed", ec);
}


void
AsyncSessionBase::countEnd(Error const& reason) const noexcept {
	if (!_metrics) {
		return;
	}

	count(reason == makeError(SystemErrors::TIMEDOUT, "")  ? ClientEvent::TimedOut
		  : reason == makeError(GenericError::NOMEM, "") ? ClientEvent::NoMemory
														 : ClientEvent::Failed);
}


void
AsyncSessionBase::reportRequest(RequestSlot const& slot) const noexcept {
	auto const& timing = slot.timing;
	if (!_metrics || !timing.isMeasured) {
		return;
	}

	auto const now	  = RequestTiming::Clock::now();
	auto	   report = RequestReport{
		.type		= timing.type,
		.usedThread = timing.usedThread,
		.receiving	= timing.receiving,
		.total		= now - timing.arrived,
		.sending	= now - timing.ready,
		.memoryWait = timing.memoryWait,
	};
	if (timing.usedThread) {
		report.queued = timing.begun - timing.handedOver;
		report.worked = timing.done - timing.begun;
	}

	// The answer was written by this server, so it is well-formed
	auto reader = ByteReader{slot.response};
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

	_metrics->onRequest(report);
}


void
AsyncSessionBase::logHeader(styxe::MessageHeader const& header, char const* dirGlyph) const {
	if (!_config.logsMessages) {
		return;
	}

	log().debug("{} [{:5}] {} {}", dirGlyph, header.messageSize,
				as_string(messageName(_protocolHandler, header.type)), header.tag);
}
