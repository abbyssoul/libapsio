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
#include "forwardedSession.hpp"

#include "asio_utils.hpp"
#include "handOver.hpp"
#include "pipes.hpp"  // NoSigPipe
#include "socketPath.hpp"


#include <asio/read.hpp>
#include <asio/write.hpp>

#include <algorithm>
#include <array>

#if defined(__linux__)
#include <sys/socket.h>
#include <unistd.h>
#endif

using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


/// Only Linux has what it takes to give a connection to another process. Elsewhere everything is copied.
#if defined(__linux__)
static constexpr bool CanHandOver = true;
#else
static constexpr bool CanHandOver = false;
#endif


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


ForwardedSession::ForwardedSession(TlsSocket&& client,
								   std::string directory,
								   Server& server,
								   std::shared_ptr<Auth::Policy> authPolicy,
								   Observer& observer,
								   std::chrono::milliseconds timeout,
								   std::shared_ptr<void> connectionToken,
								   MemoryResource&& requests,
								   MemoryResource&& responses,
								   ReservedMemory&& ownMemory)
	: Session{server, mv(authPolicy), observer}
	, _metrics{server.metrics()}
	, _client{mv(client)}
	, _peerName{_client.next_layer().native_handle()}
	, _backend{server.iocontext()}
	, _deadline{server.iocontext()}
	, _timeout{timeout}
	, _directory{mv(directory)}
	, _connectionToken{mv(connectionToken)}
	, _requests{mv(requests)}
	, _responses{mv(responses)}
	, _ownMemory{mv(ownMemory)}
{}


ForwardedSession::~ForwardedSession() { closeHandedOver(); }


apsio::Result<std::shared_ptr<ForwardedSession>>
ForwardedSession::make(TlsSocket&& client,
					   std::string directory,
					   Server& server,
					   std::shared_ptr<Auth::Policy> authPolicy,
					   Observer& observer,
					   Server::BaseConfig const& config,
					   std::shared_ptr<void> connectionToken) {
	auto& memory = server.buffers();
	auto requests = memory.allocate(BufferSize);
	if (!requests) {
		return requests.moveError();
	}
	auto responses = memory.allocate(BufferSize);
	if (!responses) {
		return responses.moveError();
	}
	auto ownMemory = memory.reserve(sizeof(ForwardedSession));
	if (!ownMemory) {
		return ownMemory.moveError();
	}

	auto session = std::make_shared<ForwardedSession>(mv(client), mv(directory), server, mv(authPolicy), observer,
													  config.requestTimeout, mv(connectionToken),
													  requests.moveResult(), responses.moveResult(),
													  ownMemory.moveResult());
	return apsio::Result<std::shared_ptr<ForwardedSession>>{types::okTag, mv(session)};
}


void
ForwardedSession::start() {
	if (_isTerminated) {  // By the observer that was told of it
		return;
	}

	expectProgress();
	auto const begun = std::chrono::steady_clock::now();
	_client.asyncAccept(completion(_requestsStorage, [this, begun](asio::error_code const& ec) {
		if (_isTerminated) {
			return;
		}
		if (ec) {
			logEnd("handshake", ec);
			count(ClientEvent::HandshakeFailed);
			terminate();
			return;
		}
		if (_metrics) {
			_metrics->onHandshake(std::chrono::steady_clock::now() - begun);
		}

		connect();
	}));
}


void
ForwardedSession::connect() {
	auto const& user = _client.user();
	_backendPath = _directory + '/' + user;
	if (!isSocketName(user) || _backendPath.size() > MaxSocketPathLength) {
		log().warning("Forwarding refused: a user can not have this name");
		count(ClientEvent::Failed);
		terminate();
		return;
	}

	expectProgress();
	_backend.async_connect(asio::local::stream_protocol::endpoint{_backendPath},
						   completion(_requestsStorage, [this](asio::error_code const& ec) {
		if (_isTerminated) {
			return;
		}
		if (ec) {
			log().warning("Forwarding refused: user '{}' has no server at '{}': {}", _client.user(), _backendPath, ec);
			count(ClientEvent::Failed);
			terminate();
			return;
		}

		if (CanHandOver && !_isRefused && _client.canBeHandedOver()) {
			handOver();
			return;
		}

		_client.identifyPeer();
		log().info("Forwarding user '{}' to '{}'", _client.user(), _backendPath);
		cancelDeadline();
		copyRequests();
		copyResponses();
	}));
}


void
ForwardedSession::handOver() {
#if defined(__linux__)
	auto const refuse = [this]() {
		_isRefused = true;
		asio::error_code ignored;
		_backend.close(ignored);
		connect();
	};
	auto secrets = TlsSecrets{};
	_client.describe(secrets);
	if (sendConnection(_backend.native_handle(), _client.next_layer().native_handle(), secrets, _client.arrived())) {
		refuse();
		return;
	}

	auto const answer = std::make_shared<std::remove_const_t<decltype(HandOverMessage)>>();
	asio::async_read(_backend, asio::buffer(*answer),
					 completion(_requestsStorage, [this, answer, refuse](asio::error_code const& ec, std::size_t) {
		if (_isTerminated) {
			return;
		}
		if (ec || *answer != HandOverMessage) {
			refuse();
			return;
		}

		log().info("User '{}' was handed over", _client.user());
		cancelDeadline();
		_requests = {};
		_responses = {};

		// Without this, everything that happens to the connection would wake this process too
		asio::error_code releaseError;
		_handedOver = _client.next_layer().release(releaseError);
		if (releaseError) {
			_handedOver = -1;
			terminate("client", releaseError);
			return;
		}

		_backend.async_wait(asio::socket_base::wait_read,
							completion(_requestsStorage, [this](asio::error_code const& waitError) {
			if (!_isTerminated) {
				terminate("server of the user", waitError ? waitError : asio::error::eof);
			}
		}));
	}));
#endif
}


void
ForwardedSession::closeHandedOver() noexcept {
#if defined(__linux__)
	if (_handedOver >= 0) {
		auto const guard = NoSigPipe{};  // As with TlsSocket::close
		::shutdown(_handedOver, SHUT_RDWR);  // The other server may still have it
		::close(exchange(_handedOver, -1));
	}
#endif
}


void
ForwardedSession::copyRequests() {
	_client.async_read_some(asio_buffer(_requests.view()),
							completion(_requestsStorage, [this](asio::error_code const& ec, std::size_t size) {
		if (_isTerminated) {
			return;
		}
		if (ec) {
			terminate("client", ec);
			return;
		}

		// There is no time limit: the other server takes no more requests while it is busy, and has limits of its own
		asio::async_write(_backend, asio::buffer(_requests.view().dataAddress(), size),
						  completion(_requestsStorage, [this](asio::error_code const& writeError, std::size_t) {
			// If the other server has closed the connection, its last responses still have to reach the client
			if (!_isTerminated && !writeError) {
				copyRequests();
			}
		}));
	}));
}


void
ForwardedSession::copyResponses() {
	_backend.async_read_some(asio_buffer(_responses.view()),
							 completion(_responsesStorage, [this](asio::error_code const& ec, std::size_t size) {
		if (_isTerminated) {
			return;
		}
		if (ec) {
			terminate("server of the user", ec);
			return;
		}

		expectProgress();
		asio::async_write(_client, asio::buffer(_responses.view().dataAddress(), size),
						  completion(_responsesStorage, [this](asio::error_code const& writeError, std::size_t) {
			if (_isTerminated) {
				return;
			}
			if (writeError) {
				terminate("client", writeError);
				return;
			}

			cancelDeadline();
			copyResponses();
		}));
	}));
}


void
ForwardedSession::expectProgress() {
	_deadlineId += 1;  // A wait that has expired already, but whose handler has yet to run, does not count
	if (_timeout.count() == 0) {
		return;
	}

	_deadline.expires_after(_timeout);
	_deadline.async_wait([weakSelf = weak_from_this(), this, id = _deadlineId](asio::error_code const& ec) {
		auto self = weakSelf.lock();
		if (self && !ec && !_isTerminated && id == _deadlineId) {
			guarded(mv(self), [this]() { terminate("client", asio::error::timed_out); })();
		}
	});
}


void
ForwardedSession::cancelDeadline() {
	_deadlineId += 1;
	_deadline.cancel();
}


void
ForwardedSession::recheckPeer(TlsContext& credentials) {
	if (!_isTerminated && !_client.isAcceptedBy(credentials)) {
		log().warning("Forwarding ended: the certificate of '{}' is not accepted any more", _client.user());
		count(ClientEvent::Failed);
		terminate();
	}
}


bool
ForwardedSession::logEnd(char const* activity, asio::error_code const& ec) const {
	if (ec == asio::error::eof || ec == asio::error::operation_aborted || TlsSocket::isEndOfStream(ec)) {
		return false;
	}

	log().warning("Forwarding ended: {}: {}", activity, ec);
	return true;
}


void
ForwardedSession::terminate(char const* activity, asio::error_code const& ec) {
	if (logEnd(activity, ec)) {
		count(ec == asio::error::timed_out ? ClientEvent::TimedOut : ClientEvent::Failed);
	}
	terminate();
}


void
ForwardedSession::shed() noexcept {
	if (_isTerminated) {
		return;
	}

	asio::error_code ignored;
	_client.next_layer().set_option(asio::socket_base::linger{true, 0}, ignored);
	count(ClientEvent::Shed);
	runsOutOfMemory([this]() { terminate(); });
}


void
ForwardedSession::endWithoutMemory() {
	log().error("Forwarding ended: no memory");
	count(ClientEvent::NoMemory);
	terminate();
}


apsio::Result<void>
ForwardedSession::terminate() {
	if (_isTerminated) {
		return Ok();
	}
	_isTerminated = true;

	cancelDeadline();
	_connectionToken.reset();
	runsOutOfMemory([this]() { observer().onSessionTerminated(shared_from_this()); });

	asio::error_code ec;
	_backend.close(ec);
	closeHandedOver();
	_client.close(ec);
	if (ec) {
		return fromAsioError(ec);
	}

	return Ok();
}
