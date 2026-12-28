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
 *	@file		src/gatewaySession.cpp
 ******************************************************************************/
#include "gatewaySession.hpp"

#include "handOver.hpp"
#include "handlerStorage.hpp"  // runsOutOfMemory
#include "shard.hpp"
#include "socketPath.hpp"

#include <asio/local/stream_protocol.hpp>

#include <algorithm>
#include <cstring>  // std::memcpy
#include <new>  // std::bad_alloc
#include <utility>  // std::exchange


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


namespace {

/// Only Linux has what it takes to give a connection to another process. Elsewhere everything is copied.
#if defined(__linux__)
constexpr bool CanHandOver = true;
#else
constexpr bool CanHandOver = false;
#endif

/// Until another attempt to connect to a server that has too many who wait.
constexpr std::chrono::milliseconds RetryDelay{50};


void
copyTo(MutableMemoryView dest, MemoryView data) noexcept {
	if (!data.empty()) {
		std::memcpy(dest.dataAddress(), data.dataAddress(), data.size());
	}
}

}  // anonymous namespace


bool
impl::isSocketName(std::string const& user) noexcept {
#ifdef _WIN32
	// These also lead to another directory, or stand for a file whose name is written in another way
	if (user.find_first_of("\\:") != user.npos || (!user.empty() && (user.back() == '.' || user.back() == ' '))) {
		return false;
	}
#endif
	return !user.empty() && user.front() != '.' && std::ranges::none_of(user, [](char c) noexcept {
		return c == '/' || static_cast<unsigned char>(c) < ' ' || c == '\x7f';
	});
}


GatewaySession::GatewaySession(Connection&& client, std::shared_ptr<std::string const> directory, Server& server,
							   std::shared_ptr<Auth::Policy> authPolicy, Observer& observer,
							   std::chrono::milliseconds timeout, std::shared_ptr<void> connectionToken,
							   ReservedMemory&& ownMemory) noexcept
	: Session{server, mv(authPolicy), observer}
	, _shard{&server.shard()}
	, _metrics{server.metrics()}
	, _connection{mv(client)}
	, _peerName{_connection.native()}
	, _timeout{timeout}
	, _directory{mv(directory)}
	, _connectionToken{mv(connectionToken)}
	, _ownMemory{mv(ownMemory)}
{}


GatewaySession::~GatewaySession() {
	if (!_isTerminated) {  // It was never started
		abandon();
	}
}


apsio::Result<std::shared_ptr<GatewaySession>>
GatewaySession::make(Connection&& client, std::shared_ptr<std::string const> directory, Server& server,
					 std::shared_ptr<Auth::Policy> authPolicy, Observer& observer, Server::BaseConfig const& config,
					 std::shared_ptr<void> connectionToken) {
	auto ownMemory = server.buffers().reserve(sizeof(GatewaySession));
	if (!ownMemory) {
		return ownMemory.moveError();
	}

	return apsio::Result<std::shared_ptr<GatewaySession>>{
			types::okTag,
			std::make_shared<GatewaySession>(mv(client), mv(directory), server, mv(authPolicy), observer,
											 config.requestTimeout, mv(connectionToken), ownMemory.moveResult())};
}


//----------------------------------------------------------------------------------------------------------------------
// Beginning and end
//----------------------------------------------------------------------------------------------------------------------

void
GatewaySession::start() {
	if (_isTerminated) {  // By the observer that was told of it
		return;
	}

	_shard->updateTime();
	_shard->add(shared_from_this());
	_isStarted = true;
	_startedAt = _shard->now();
	expectProgress();
	updateInterest({}, {});
}


apsio::Result<void>
GatewaySession::terminate() {
	if (_isTerminated) {
		return Ok();
	}
	_isTerminated = true;

	auto const keeper = std::static_pointer_cast<GatewaySession>(shared_from_this());
	auto& shard = *std::exchange(_shard, nullptr);
	shard.buffers().leave(*this);
	_records = {};
	_toBackend = {};
	_toClient = {};
	_connection.endHandshake();
	_connectionToken.reset();
	if (_isStarted) {
		if (_clientWatch.isRegistered) {
			shard.reactor().remove(_connection.native());
		}
		if (_backendWatch.isRegistered) {
			shard.reactor().remove(_backend.native());
		}
		shard.remove(*this);
	}
	runsOutOfMemory([&]() { observer().onSessionTerminated(keeper); });

	_backend.close();
	if (_state == State::HandedOver) {  // The other server may still have it
		_connection.socket().shutdown();
	}
	_connection.socket().close();
	return Ok();
}


void
GatewaySession::abandon() noexcept {
	_isTerminated = true;
	Clock::drop(*this);
	_shard = nullptr;
}


void
GatewaySession::shed() noexcept {
	if (_isTerminated) {
		return;
	}

	_connection.socket().resetOnClose();
	count(ClientEvent::Shed);
	runsOutOfMemory([this]() { terminate(); });
}


void
GatewaySession::endWithoutMemory() noexcept {
	if (_isTerminated) {
		return;
	}

	runsOutOfMemory([this]() { log().error("Forwarding ended: no memory"); });
	count(ClientEvent::NoMemory);
	runsOutOfMemory([this]() { terminate(); });
}


void
GatewaySession::end(char const* activity, asio::error_code const& ec) {
	if (_isTerminated) {
		return;
	}

	if (!Connection::isUsualEnd(ec)) {
		log().warning("Forwarding ended: {}: {}", activity, ec);
		count(ec == asio::error::timed_out ? ClientEvent::TimedOut : ClientEvent::Failed);
	}
	terminate();
}


void
GatewaySession::recheckPeer(TlsContext& credentials) {
	if (!_isTerminated && !_connection.isAcceptedBy(credentials)) {
		log().warning("Forwarding ended: the certificate of '{}' is not accepted any more", _connection.user());
		count(ClientEvent::Failed);
		terminate();
	}
}


//----------------------------------------------------------------------------------------------------------------------
// Turns
//----------------------------------------------------------------------------------------------------------------------

void
GatewaySession::advance(Event const& event) {
	auto const hasArrived = event.isReadable || event.isHungUp;
	auto const isWritable = event.isWritable || event.isHungUp;
	if (_state == State::Handshake) {
		if (hasArrived || isWritable || !_connection.isUntouched()) {
			shakeHands();
		}
	} else if (_state == State::Copying) {
		if (isWritable && !_toClient.empty()) {
			sendToClient();
		}
		if (!_isTerminated && hasArrived) {
			copyRequests();
		}
	}
	updateInterest(event, {});
}


void
GatewaySession::onGatewayEvent(Event const& event) {
	auto const hasArrived = event.isReadable || event.isHungUp;
	if (_state == State::Offered) {
		onAnswer();
	} else if (_state == State::HandedOver) {
		end("server of the user", asio::error::eof);
	} else if (_state == State::Copying) {
		if ((event.isWritable || event.isHungUp) && !_toBackend.empty()) {
			sendToBackend();
		}
		if (!_isTerminated && hasArrived) {
			copyResponses();
		}
	}
	updateInterest({}, event);
}


void
GatewaySession::onClock(TimePoint now) {
	if (_isTerminated) {
		return;
	}
	if (_deadline != TimePoint{} && _deadline <= now) {
		end("client", asio::error::timed_out);
		return;
	}
	if (_retryAt != TimePoint{} && _retryAt <= now) {
		connect();
		updateInterest({}, {});
		return;
	}
	setClock();
}


void
GatewaySession::onRoom() noexcept {
	_waitsForRoom = false;
	_shard->markReady(*this);
}


void
GatewaySession::expectProgress() noexcept {
	_deadline = _timeout.count() == 0 ? TimePoint{} : _shard->now() + _timeout;
	setClock();
}


void
GatewaySession::setClock() noexcept {
	auto const earliest = _deadline == TimePoint{} ? _retryAt
			: _retryAt == TimePoint{} ? _deadline : std::min(_deadline, _retryAt);
	if (earliest != TimePoint{}) {
		_shard->clock().set(*this, earliest);
	}
}


void
GatewaySession::updateInterest(Event const& ofClient, Event const& ofBackend) {
	if (_isTerminated) {
		return;
	}

	auto client = Interest{};
	auto backend = Interest{};
	switch (_state) {
	case State::Handshake:
		client = {.read = !_handshakeWants && !_connection.isWaitingForPlace(), .write = _handshakeWants};
		break;
	case State::Connecting:
		break;
	case State::Offered:
	case State::HandedOver:
		backend.read = true;
		break;
	case State::Copying:
		client = {.read = _toBackend.empty() && !_isBackendDeaf && !_clientEnd && !_waitsForRoom,
				  .write = !_toClient.empty()};
		backend = {.read = _toClient.empty() && !_waitsForRoom, .write = !_toBackend.empty()};
		break;
	}

	auto const clientError = watch(_clientWatch, _connection.native(), Handle::Kind::Member, client, ofClient);
	if (clientError) {
		end("client", clientError);
		return;
	}
	auto const backendError = _backend.isOpen()
			? watch(_backendWatch, _backend.native(), Handle::Kind::Gateway, backend, ofBackend) : asio::error_code{};
	if (backendError) {
		end("server of the user", backendError);
	}
}


asio::error_code
GatewaySession::watch(Watch& watch, NativeSocket socket, Handle::Kind kind, Interest wanted,
					  Event const& event) noexcept {
	auto const isWanted = wanted.read || wanted.write;
	if (!isWanted && event.isHungUp) {  // That would be reported again and again
		stopWatching(watch, socket);
		return {};
	}

	auto ec = asio::error_code{};
	auto ofSocket = handle;
	ofSocket.kind = kind;
	if (!watch.isRegistered) {
		if (!isWanted) {
			return {};
		}
		ec = _shard->reactor().add(socket, ofSocket, wanted);
		watch.isRegistered = !ec;
	} else {
		auto const isInTheWay = watch.interest.read && !wanted.read && event.isReadable;
		if ((!wanted.read || watch.interest.read) && wanted.write == watch.interest.write && !isInTheWay) {
			return {};
		}
		ec = _shard->reactor().change(socket, ofSocket, wanted);
	}
	watch.interest = wanted;
	return ec;
}


void
GatewaySession::stopWatching(Watch& watch, NativeSocket socket) noexcept {
	if (std::exchange(watch.isRegistered, false)) {
		_shard->reactor().remove(socket);
	}
}


//----------------------------------------------------------------------------------------------------------------------
// Before anything is copied
//----------------------------------------------------------------------------------------------------------------------

void
GatewaySession::shakeHands() {
	auto const answer = _connection.askForPlace(_shard->handshakes(), *this, _shard->now());
	if (answer == HandshakeGate::Answer::Wait) {
		return;
	}

	auto records = MutableMemoryView{};
	auto ec = asio::error_code{};
	auto next = Next::Done;
	if (answer == HandshakeGate::Answer::TooLate) {
		ec = asio::error::timed_out;
	} else {
		next = _connection.shakeHands(log(), records, ec);
	}
	if (ec) {
		if (!Connection::isUsualEnd(ec)) {
			log().warning("Forwarding ended: handshake: {}", ec);
		}
		count(ClientEvent::HandshakeFailed);
		terminate();
		return;
	}
	if (next != Next::Done) {
		_handshakeWants = (next == Next::Writable);
		return;
	}

	if (_metrics) {
		_metrics->onHandshake(Clock::Source::now() - _startedAt);
	}
	if (!isSocketName(_connection.user()) || pathOfBackend().size() > MaxSocketPathLength) {
		log().warning("Forwarding refused: a user can not have this name");
		count(ClientEvent::Failed);
		terminate();
		return;
	}
	if (!records.empty()) {	 // No event tells of them, and others use that memory too
		_records = keep(records);
	}
	_state = State::Connecting;
	expectProgress();
	connect();
}


void
GatewaySession::connect() {
	auto const path = pathOfBackend();
	auto const address = asio::local::stream_protocol::endpoint{path};
	asio::error_code ec;
	_retryAt = {};
	_backend = connectSocket(*address.data(), address.size(), ec);
	if (isBusy(ec)) {  // Too many wait there already
		_retryAt = _shard->now() + RetryDelay;
		setClock();
		return;
	}
	if (ec) {
		log().warning("Forwarding refused: user '{}' has no server at '{}': {}", _connection.user(), path, ec);
		count(ClientEvent::Failed);
		terminate();
		return;
	}

	if (CanHandOver && !_isRefused && _connection.canBeHandedOver()) {
		offer();
		return;
	}

	_connection.chooseSender(log());
	log().info("Forwarding user '{}' to '{}'", _connection.user(), path);
	startCopying();
}


void
GatewaySession::offer() {
#if defined(__linux__)
	// The Reactor would go on watching the connection, whoever has it
	stopWatching(_clientWatch, _connection.native());

	auto secrets = TlsSecrets{};
	_connection.describe(secrets);
	secrets.arrivedSize = static_cast<uint32>(_records.size());
	if (sendConnection(_backend.native(), _connection.native(), secrets, _records.view())) {
		onRefused();
	} else {
		_state = State::Offered;
	}
#endif
}


void
GatewaySession::onAnswer() {
#if defined(__linux__)
	auto answer = std::remove_const_t<decltype(HandOverMessage)>{};
	asio::error_code ec;
	auto const size = _backend.receive(wrapMemory(reinterpret_cast<byte*>(answer.data()), answer.size()), ec);
	if (isBusy(ec)) {
		return;
	}
	if (ec || size != answer.size() || answer != HandOverMessage) {	 // It is sent at once, so it arrives whole
		onRefused();
		return;
	}

	log().info("User '{}' was handed over", _connection.user());
	_state = State::HandedOver;
	_deadline = {};
	_records = {};
	_connection.forgetKeys();
#endif
}


void
GatewaySession::onRefused() {
	stopWatching(_backendWatch, _backend.native());
	_backend.close();
	_isRefused = true;
	_state = State::Connecting;
	expectProgress();
	connect();
}


//----------------------------------------------------------------------------------------------------------------------
// Copying
//----------------------------------------------------------------------------------------------------------------------

void
GatewaySession::startCopying() {
	_state = State::Copying;
	_deadline = {};
	if (!_records.empty()) {
		auto arrived = mv(_records);
		auto const dest = _shard->text().slice(0, CopySize);
		takeRequests(_connection.open(arrived.view(), dest, log()), dest.size());
	}
}


bool
GatewaySession::hasRoom() noexcept {
	// Who holds something already goes on: it is only given back when both sides do
	auto& buffers = _shard->buffers();
	if (!_records.empty() || !_toBackend.empty() || !_toClient.empty() || buffers.hasRoom()) {
		return true;
	}

	if (!_waitsForRoom) {
		_waitsForRoom = true;
		buffers.waitForRoom(*this);
	}
	return false;
}


MemoryResource
GatewaySession::keep(MemoryView data) {
	auto maybeMemory = _shard->buffers().allocate(data.size());
	if (!maybeMemory) {
		throw std::bad_alloc{};	 // It ends this session, @see Shard::guarded
	}
	copyTo((*maybeMemory).view(), data);
	return maybeMemory.moveResult();
}


void
GatewaySession::copyRequests() {
	if (!_toBackend.empty() || _isBackendDeaf || _clientEnd || !hasRoom()) {
		return;
	}

	auto const dest = _shard->text().slice(0, CopySize);
	auto const received = _connection.receive(_records.view(), dest, log());
	takeRequests(received, dest.size());
}


void
GatewaySession::takeRequests(Received received, size_t wantedSize) {
	auto space = _shard->text();
	auto size = received.size;
	for (;;) {
		copyTo(space.slice(size, space.size()), received.rest);
		size += received.rest.size();
		if (received.end || received.size < wantedSize || received.records.empty()) {
			break;
		}

		// There was no room for more, so more records can be there
		auto dest = space.slice(size, space.size());
		wantedSize = dest.size();
		received = _connection.open(received.records, dest, log());
		size += received.size;
	}

	_clientEnd = received.end;
	_records = (received.records.empty() || received.end) ? MemoryResource{} : keep(received.records);
	if (size > 0) {
		// There is no time limit: the other server takes no more requests while it is busy, and has limits of its own
		auto const text = MemoryView{space.slice(0, size)};
		asio::error_code ec;
		auto const sent = _backend.send(text, ec);
		if (ec && !isBusy(ec)) {
			_isBackendDeaf = true;  // If it has closed the connection, its last answers still have to reach the client
			return;
		}
		if (sent < size) {
			_toBackend = {keep(text.slice(sent, size))};
			return;
		}
	}
	if (_clientEnd) {
		end("client", _clientEnd);
	}
}


bool
GatewaySession::sendToBackend() {
	asio::error_code ec;
	auto const left = _toBackend.view();
	auto const sent = _backend.send(left, ec);
	if (ec && !isBusy(ec)) {
		_isBackendDeaf = true;
		_toBackend = {};
		return false;
	}
	if (sent < left.size()) {
		_toBackend.begin += sent;
		return false;
	}

	_toBackend = {};
	if (_clientEnd) {
		end("client", _clientEnd);
		return false;
	}
	return true;
}


void
GatewaySession::copyResponses() {
	if (!_toClient.empty() || !hasRoom()) {
		return;
	}

	auto const space = _shard->text().slice(0, CopySize);
	asio::error_code ec;
	auto const size = _backend.receive(space, ec);
	if (isBusy(ec)) {
		return;
	}
	if (ec) {
		end("server of the user", ec);
		return;
	}

	auto const sent = _connection.send(space.slice(0, size), log());
	if (sent.error) {
		end("client", sent.error);
	} else if (!sent.left.empty()) {
		_toClient = {keep(sent.left)};
		expectProgress();
	}
}


bool
GatewaySession::sendToClient() {
	asio::error_code ec;
	auto const left = _toClient.view();
	auto const sent = _connection.sendLeft(left, ec);
	if (ec) {
		end("client", ec);
		return false;
	}
	if (sent < left.size()) {
		_toClient.begin += sent;
		return false;
	}

	_toClient = {};
	_deadline = {};
	return true;
}
