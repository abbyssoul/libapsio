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
#pragma once
#ifndef APSIO_SIMPLESERVER_HPP
#define APSIO_SIMPLESERVER_HPP

#include "server.hpp"

#include <memory>
#include <unordered_set>
#include <vector>

namespace apsio {

/**
 * Simple version of a 9p server intended for testing.
 * SimpleSever is observer of session lifecycle event and stores all new sessions.
 */
struct SimpleServer final :
		public Server,
		public Observer
{

	SimpleServer(asio::io_context& iocontext,
				 kasofs::Vfs& vfs,
				 Solace::MemoryManager& memManager = Solace::getSystemHeapMemoryManager(),
				 Workers workers = {},
				 LogSink* log = nullptr,
				 MetricsSink* metrics = nullptr)
		: Server{iocontext, vfs, memManager, Solace::mv(workers), log, metrics}
	{}

	/// Terminates the server, @see terminate
	~SimpleServer() override;

	SimpleServer(SimpleServer const&) = delete;
	SimpleServer& operator= (SimpleServer const&) = delete;

	/**
	 * Stop listening and end all sessions. Files opened by the sessions are closed before this returns, so the VFS can
	 * be destroyed after it. Nothing of this server keeps the IO context busy any more: its run() can return.
	 */
	void terminate();


	// Connection listeners signals:
	void onError(Solace::DialString endpoint, Error error) override;

	void onSessionAccepted(Solace::DialString endpoint, std::shared_ptr<Session> newSession) override;
	void onSessionTerminated(std::shared_ptr<Session> session) override;


	/**
	 * Begin listening for incomming connections using given configuration
	 * @param endpoint Endpoint to listen on for connections.
	 * @param config Options for listening
	 * @return A new state of the server
	 */
	Result<std::shared_ptr<ConnectionListener>>
	listen(Solace::DialString endpoint, Config&& config);

private:
	std::unordered_set<std::shared_ptr<Session>> _sessions;
	std::vector<std::weak_ptr<ConnectionListener>> _listeners;
};

}  // end of namespace apsio
#endif  // APSIO_SIMPLESERVER_HPP
