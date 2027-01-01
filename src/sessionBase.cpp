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

#include <utility>  // std::exchange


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
	if (!_connection.isInHandshake()) {
		_endpoint->clientCount += 1;
		_hasPlace = true;
	}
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


bool
SessionBase::takePlace(Log const& log) {
	auto const& config = _endpoint->config;
	if (_endpoint->clientCount >= config.maxConnections) {
		log.error("Connection refused: '{}' has too many clients", _endpoint->name);
		count(ClientEvent::RefusedFull);
		return false;
	}

	if (config.maxConnectionsPerUser != 0) {
		auto& places = *_endpoint->userPlaces.try_emplace(_connection.user(), 0).first;
		if (places.second >= config.maxConnectionsPerUser) {
			log.warning("Connection refused: user '{:.100}' has too many", places.first);
			count(ClientEvent::RefusedFull);
			return false;
		}
		places.second += 1;
		_userPlaces = &places;
	}

	_endpoint->clientCount += 1;
	_hasPlace = true;
	return true;
}


void
SessionBase::leave() noexcept {
	if (std::exchange(_hasPlace, false)) {
		_endpoint->clientCount -= 1;
	}
	if (auto* const places = std::exchange(_userPlaces, nullptr)) {
		places->second -= 1;
		if (places->second == 0) {
			_endpoint->userPlaces.erase(_endpoint->userPlaces.find(places->first));
		}
	}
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


bool
SessionBase::hasExpiredCertificate() noexcept {
#if defined(APSIO_WITH_TLS)
	// The computer's time can be changed, or stand still while it sleeps. So look now and then, not only at the end
	constexpr auto MaxPause = std::chrono::seconds{60};

	auto const now = _shard.now();
	if (_isCertificateForEver || now < _certificateLook) {
		return false;
	}

	auto const left = _connection.certificateTimeLeft();
	if (!left) {
		_isCertificateForEver = true;
		return false;
	}

	_certificateLook = now + std::clamp(*left, std::chrono::seconds{0}, MaxPause);
	return *left <= std::chrono::seconds{0};
#else
	_isCertificateForEver = true;
	return false;
#endif
}


void
SessionBase::count(ClientEvent event) const noexcept {
	if (auto* const metrics = _shard.metrics()) {
		metrics->onClient(event);
	}
}
