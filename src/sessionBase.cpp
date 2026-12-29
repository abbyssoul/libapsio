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
 *	@file		src/sessionBase.cpp
 ******************************************************************************/
#include "sessionBase.hpp"

#include "keepAlive.hpp"
#include "log.hpp"
#include "outOfMemory.hpp"
#include "shard.hpp"


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


SessionBase::SessionBase(Shard& shard, std::shared_ptr<Endpoint> endpoint, Connection&& connection,
						 ReservedMemory&& ownMemory) noexcept
	: _shard{shard}
	, _endpoint{mv(endpoint)}
	, _connection{mv(connection)}
	, _ownMemory{mv(ownMemory)}
{
	_endpoint->clientCount += 1;
	_shard.onSessionMade(*this);
}


SessionBase::~SessionBase() {
	if (!_isTerminated) {  // It was never started
		leave();
	}
}


void
SessionBase::join() {
	_shard.add(shared_from_this());
	_isStarted = true;
}


void
SessionBase::leave() noexcept {
	_endpoint->clientCount -= 1;
	_shard.onSessionEnded(*this);
	if (_isStarted) {
		_shard.remove(*this);
	}
}


void
SessionBase::onProbeTurn(bool isBeginning) noexcept {
	if (!_isTerminated && _connection.isRemote()) {
		setKeepAliveIdle(_connection.native(), isBeginning ? KeepAliveIdleInTurn : KeepAliveIdle);
	}
}


void
SessionBase::terminate() noexcept {
	if (_isTerminated) {
		return;
	}

	_isTerminated = true;
	auto const keeper = shared_from_this();
	release();
	leave();
	close();
}


void
SessionBase::shed() noexcept {
	if (_isTerminated) {
		return;
	}

	_connection.socket().resetOnClose();
	count(ClientEvent::Shed);
	terminate();
}


void
SessionBase::count(ClientEvent event) const noexcept {
	if (auto* const metrics = _shard.metrics()) {
		metrics->onClient(event);
	}
}
