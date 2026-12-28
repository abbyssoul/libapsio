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

#include "asyncConnectionListener.hpp"
#include "buffers.hpp"
#include "changeFeed.hpp"
#include "sendGate.hpp"
#include "shard.hpp"
#include "turnHost.hpp"

using namespace Solace;
using namespace apsio;


Observer::~Observer() = default;

Session::~Session() = default;

Server::ConnectionListener::~ConnectionListener() = default;


apsio::Result<void>
Server::ConnectionListener::reloadCredentials() {
	return Ok();
}


size_t
Server::ConnectionListener::shedClients([[maybe_unused]] size_t count) noexcept {
	return 0;
}


static_assert(std::is_move_assignable_v<Server::Config>);
static_assert(std::is_move_constructible_v<Server::Config>);


Server::Server(asio::io_context& iocontext, kasofs::Vfs& vfs, MemoryManager& memManager, Workers workers,
			   LogSink* log, MetricsSink* metrics)
	: _iocontext{iocontext}
	, _memManager{memManager}
	, _vfs{vfs}
	, _locks{std::make_shared<impl::LockTable>()}
	, _changes{std::make_shared<impl::ChangeHub>(iocontext, vfs)}
	, _pipes{std::make_shared<impl::PipePool>()}
	, _host{std::make_shared<impl::TurnHost>(iocontext)}
	, _buffers{std::make_shared<impl::BufferPool>(*_host, memManager)}
	, _sendGate{std::make_shared<impl::SendGate>(*_host)}
	, _ownerNames{std::make_shared<impl::OwnerNames>()}
	, _workers{mv(workers)}
	, _log{log}
	, _metrics{metrics}
	, _levels{std::make_shared<impl::Levels>()}
	, _shard{std::make_shared<impl::Shard>(iocontext, *_host, *_buffers, *_sendGate, _workers, _levels, _changes)}
{}


ServerStats
Server::takeStats() noexcept {
	return {
		.sessions	   = _levels->sessions,
		.fileWork	   = _levels->fileWork.take(),
		.sendWork	   = _levels->sendWork.take(),
		.waitForMemory = _buffers->takeWaiting(),
		.waitForTurn   = _sendGate->takeWaiting(),
		.memoryUsed	   = _memManager.size() - _buffers->idleSize() + _buffers->reservedSize(),
		.memoryLimit   = _memManager.capacity(),
	};
}


apsio::Result<std::shared_ptr<Server::ConnectionListener>>
Server::listen(DialString endpoint, Config&& config, Observer& sessionObserver) {
	if (config.maxMessageSize < BaseConfig::MinMessageSize || config.maxMessageSize > BaseConfig::MaxMessageSize) {
		return makeError(GenericError::INVAL, "listen: maxMessageSize");
	}
	if (config.maxRequests == 0) {
		return makeError(GenericError::INVAL, "listen: maxRequests");
	}

	auto opened = _shard->open();
	if (!opened) {
		return opened.moveError();
	}

	auto maybeServer = createServer(endpoint.protocol, *this, sessionObserver, mv(config));
	if (!maybeServer) {
		return maybeServer.moveError();
	}

	auto started = (*maybeServer)->listen(endpoint);
	if (!started) {
		return started.moveError();
	}

	return apsio::Result<std::shared_ptr<Server::ConnectionListener>>{types::okTag, maybeServer.moveResult()};
}
