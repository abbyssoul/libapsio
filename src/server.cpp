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
#include "apsio/server.hpp"

#include "listener.hpp"
#include "buffers.hpp"
#include "apsio/server.hpp"

#include "shard.hpp"


using namespace Solace;
using namespace apsio;


static_assert(std::is_move_assignable_v<Server::Config>);
static_assert(std::is_move_constructible_v<Server::Config>);


Server::Server(std::unique_ptr<impl::Shard>&& shard) noexcept
	: _shard{mv(shard)}
{}


Server::~Server() = default;


apsio::Result<std::unique_ptr<Server>>
Server::make(kasofs::Vfs& vfs, MemoryManager& memManager, Workers workers, LogSink* log, MetricsSink* metrics) {
	auto maybeShard = impl::Shard::make(vfs, memManager, workers, log, metrics);
	if (!maybeShard) {
		return maybeShard.moveError();
	}

	auto server = std::unique_ptr<Server>{new (std::nothrow) Server{maybeShard.moveResult()}};
	if (!server) {
		return makeError(GenericError::NOMEM, "server");
	}
	return apsio::Result<std::unique_ptr<Server>>{types::okTag, mv(server)};
}


apsio::Result<void>
Server::listen(DialString endpoint, Config&& config) {
	return _shard->listen(endpoint, mv(config));
}


void
Server::run() {
	while (_shard->turn(impl::Shard::NoLimit)) {}
}


bool
Server::turn(std::chrono::milliseconds limit) {
	return _shard->turn(limit);
}


void
Server::stop() noexcept {
	_shard->stop();
}


void
Server::post(Task& task) noexcept {
	_shard->post(task);
}


apsio::Result<void>
Server::reloadCredentials() {
	return _shard->reloadCredentials();
}


size_t
Server::shedClients(size_t count) noexcept {
	return _shard->shedClients(count);
}


void
Server::refuseClients(bool isRefusing) noexcept {
	_shard->refuseClients(isRefusing);
}


size_t
Server::clientCount() const noexcept {
	return _shard->clientCount();
}


ServerStats
Server::takeStats() noexcept {
	return _shard->takeStats();
}
