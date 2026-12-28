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
 * Servers for tests that do everything on one thread: they work whenever a test waits for something
 *	@file		test/testServer.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_TEST_TESTSERVER_HPP
#define APSIO_TEST_TESTSERVER_HPP

#include "apsio/server.hpp"
#include "shard.hpp"

#include <solace/memoryManager.hpp>

#include <asio/io_context.hpp>

#include <algorithm>
#include <chrono>
#include <memory>
#include <stdexcept>
#include <thread>
#include <vector>


/// Something that has turns.
struct Turning {
	/// @return False if it will do nothing any more.
	virtual bool turn(std::chrono::milliseconds limit) = 0;

protected:
	~Turning() = default;
};


/// Looks like the IO context that the tests use, but also gives turns to servers.
class TestLoop : public asio::io_context {
public:
	using Clock = std::chrono::steady_clock;

	void add(Turning& item) { _items.push_back(&item); }
	void remove(Turning& item) noexcept { std::erase(_items, &item); }

	/// Do what is there to be done now.
	void
	poll() {
		turnAll(std::chrono::milliseconds{0});
		restart();
		asio::io_context::poll();
	}

	/// Wait until something happens, or for some time.
	void run_one_for(Clock::duration limit) { run_one_until(Clock::now() + limit); }

	void
	run_one_until(Clock::time_point end) {
		auto const left = std::chrono::ceil<std::chrono::milliseconds>(end - Clock::now());
		turnAll(std::clamp(left, std::chrono::milliseconds{0}, std::chrono::milliseconds{1}));
		restart();
		asio::io_context::poll();
	}

	void
	run_for(Clock::duration limit) {
		auto const end = Clock::now() + limit;
		while (Clock::now() < end) {
			run_one_until(end);
		}
	}

private:
	void
	turnAll(std::chrono::milliseconds limit) {
		if (_items.empty()) {
			std::this_thread::sleep_for(limit);
		}
		auto const items = _items;  // One that has ended leaves
		for (auto* const item : items) {
			item->turn(limit);
		}
	}

	std::vector<Turning*> _items;
};


/// A server that works in the turns of a loop.
class TestServer final : public Turning {
public:
	TestServer(TestLoop& loop, kasofs::Vfs& vfs,
			   Solace::MemoryManager& memory = Solace::getSystemHeapMemoryManager(), apsio::Workers workers = {},
			   apsio::LogSink* log = nullptr, apsio::MetricsSink* metrics = nullptr)
		: _loop{loop}
	{
		auto maybeServer = apsio::Server::make(vfs, memory, workers, log, metrics);
		if (!maybeServer) {
			throw std::runtime_error{"server"};
		}
		_server = maybeServer.moveResult();
		_loop.add(*this);
	}

	~TestServer() { _loop.remove(*this); }

	TestServer(TestServer const&) = delete;
	TestServer& operator= (TestServer const&) = delete;

	bool turn(std::chrono::milliseconds limit) override { return _server->turn(limit); }

	apsio::Result<void>
	listen(Solace::DialString endpoint, apsio::Server::Config&& config) {
		return _server->listen(endpoint, Solace::mv(config));
	}

	/// End it, which waits for the threads that work for it.
	void
	terminate() {
		_server->stop();
		_server->run();
	}

	/// The same on another thread, if this one has to do something meanwhile. The server has no more turns here.
	[[nodiscard]]
	std::thread
	terminateMeanwhile() {
		_loop.remove(*this);
		return std::thread{[this]() { terminate(); }};
	}

	apsio::ServerStats takeStats() noexcept { return _server->takeStats(); }
	apsio::impl::BufferPool& buffers() noexcept { return _server->shard().buffers(); }
	apsio::impl::PipePool& pipes() noexcept { return _server->shard().pipes(); }
	apsio::impl::Shard& shard() noexcept { return _server->shard(); }
	apsio::Server& operator* () noexcept { return *_server; }
	apsio::Server* operator-> () noexcept { return _server.get(); }

private:
	TestLoop&						_loop;
	std::unique_ptr<apsio::Server>	_server;
};


/// Takes note of being told that there is something to do, for objects that need a server for nothing else.
struct RecordedWakeups final : public apsio::impl::Wakeable {
	void wake() noexcept override { count += 1; }

	int count{0};
};

#endif  // APSIO_TEST_TESTSERVER_HPP
