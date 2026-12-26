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
#include "apsio/simpleServer.hpp"

#include "log.hpp"

using namespace Solace;
using namespace apsio;



SimpleServer::~SimpleServer() {
	terminate();
}


void
SimpleServer::terminate() {
	for (auto const& weakListener : _listeners) {
		if (auto const listener = weakListener.lock()) {
			listener->terminate();
		}
	}
	_listeners.clear();

	auto const sessions = mv(_sessions);  // Terminated sessions are removed from the list
	_sessions.clear();
	for (auto const& session : sessions) {
		session->terminate();
	}
}


apsio::Result<std::shared_ptr<Server::ConnectionListener>>
SimpleServer::listen(DialString endpoint, Config&& config) {
	auto maybeListener = Server::listen(endpoint, mv(config), *this);
	if (maybeListener) {
		_listeners.emplace_back(*maybeListener);
	}

	return maybeListener;
}


void
SimpleServer::onError(DialString endpoint, Error error) {
	impl::Log{log()}.error("Can not accept connections on '{}': {}", as_string(endpoint.address), error);
}


void
SimpleServer::onSessionAccepted(DialString endpoint, std::shared_ptr<Session> session) {
	impl::Log{log()}.info("New session on '{}'", as_string(endpoint.address));
	_sessions.insert(mv(session));
}


void
SimpleServer::onSessionTerminated(std::shared_ptr<Session> session) {
	_sessions.erase(session);
	impl::Log{log()}.info("Session closed. Sessions now: {}", _sessions.size());
}
