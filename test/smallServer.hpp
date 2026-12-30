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
 * libapsio Unit Test Suite: files and a client for tests that make allocations of a server fail.
 *	@file		test/smallServer.hpp
 *
 * They use nothing of the server but its connection, so that the client can be on another thread.
 ******************************************************************************/
#pragma once
#ifndef APSIO_TEST_SMALLSERVER_HPP
#define APSIO_TEST_SMALLSERVER_HPP

#include <apsio/server.hpp>
#include <kasofs/vfs.hpp>

#include <solace/utils.hpp>
#include <styxe/styxe.hpp>

#include <chrono>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>


namespace smallServer {

using namespace Solace;  // NOLINT(build/namespaces): only tests include this

struct Content final : kasofs::SharedContent {
	kasofs::Result<size_type> read(size_type, MutableMemoryView dest) override { return Ok(size_type{dest.size()}); }
	kasofs::Result<size_type> write(size_type, MemoryView data) override { return Ok(size_type{data.size()}); }
	kasofs::Result<void>	  sync() override { return Ok(); }
};


/// What std::jthread does, which Apple's library does not have.
struct JoiningThread {
	JoiningThread() = default;
	explicit JoiningThread(std::thread&& thread) noexcept
		: _thread{Solace::mv(thread)} {}
	~JoiningThread() {
		if (_thread.joinable()) {
			_thread.join();
		}
	}

	JoiningThread(JoiningThread&&) = default;
	JoiningThread& operator= (JoiningThread&&) = default;  // Only for one that does not run

	void join() { _thread.join(); }

private:
	std::thread _thread{};
};


/// All of its files can be used by other threads.
struct ContentFs final : kasofs::Filesystem {
	kasofs::FilePermissions defaultFilePermissions(NodeType) const noexcept override { return {0666}; }

	kasofs::Result<kasofs::INode> createNode(NodeType type, kasofs::User owner,
											 kasofs::FilePermissions perms) override {
		return Ok(kasofs::INode{type, owner, perms});
	}

	kasofs::Result<void>	destroyNode(kasofs::INode&) override { return Ok(); }
	kasofs::Result<OpenFID> open(kasofs::INode&, kasofs::Permissions) override { return Ok(OpenFID{0}); }
	kasofs::Result<void>	close(OpenFID, kasofs::INode&) override { return Ok(); }

	kasofs::Result<size_type> seek(OpenFID, kasofs::INode&, size_type offset, SeekDirection) override {
		return Ok(size_type{offset});
	}

	kasofs::Result<size_type> read(OpenFID, kasofs::INode&, size_type, MutableMemoryView) override {
		return makeError(GenericError::IO, "not by the thread of the server");
	}

	kasofs::Result<size_type> write(OpenFID, kasofs::INode&, size_type, MemoryView) override {
		return makeError(GenericError::IO, "not by the thread of the server");
	}

	kasofs::Result<std::shared_ptr<kasofs::SharedContent>> share(OpenFID) override {
		return kasofs::Result<std::shared_ptr<kasofs::SharedContent>>{types::okTag, std::make_shared<Content>()};
	}
};


struct AnyUser final : apsio::Auth::Strategy {
	apsio::Result<kasofs::User> authenticate(apsio::Auth::Claim const&) override { return Ok(kasofs::User{1, 1}); }
};


/// The server did not answer, nor close the connection.
struct NoAnswer final : std::runtime_error {
	using std::runtime_error::runtime_error;
};


/// Sends requests, and only looks at the headers of the responses.
struct Client {
	explicit Client(std::string const& path)
		: _socket{::socket(AF_UNIX, SOCK_STREAM, 0)} {
		auto address	   = sockaddr_un{};
		address.sun_family = AF_UNIX;
		std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
		if (::connect(_socket, reinterpret_cast<sockaddr const*>(&address), sizeof(address)) != 0) {
			::close(_socket);
			throw std::runtime_error("connect");
		}
	}

	virtual ~Client() { ::close(_socket); }

	Client(Client const&)			  = delete;
	Client& operator= (Client const&) = delete;

	/// Send a request. @return Its tag.
	template <typename Request>
	styxe::Tag post(Request const& request) {
		byte buffer[1024];
		auto stream	 = ByteWriter{wrapMemory(buffer)};
		auto message = styxe::RequestWriter{stream, ++_tag};
		message << request;
		if (!message.finish()) {
			throw std::runtime_error("request");
		}

		auto const data = stream.viewWritten();
		if (send(data.dataAddress(), data.size()) != static_cast<ssize_t>(data.size())) {
			throw std::runtime_error("send");
		}
		return _tag;
	}

	/// Wait for a response. @return Size of its payload, or -1 if it is an error.
	int64 receive() {
		byte storage[styxe::headerSize()];  // NOLINT(runtime/arrays): that is constexpr
		receive(storage, sizeof(storage));
		auto	   reader = ByteReader{wrapMemory(storage)};
		auto const header = styxe::parseMessageHeader(reader).unwrap();
		_payload.resize(header.payloadSize());
		receive(_payload.data(), _payload.size());

		auto const isError = header.type == styxe::messageCodeOf<styxe::_9P2000L::Response::LError>();
		return isError ? -1 : static_cast<int64>(_payload.size());
	}

	/// Wait for a response that is not an error, and has at least as much data.
	void expect(int64 size = 0) {
		if (receive() < size) {
			throw std::runtime_error("response");
		}
	}

	void postWalk(styxe::Fid fid, styxe::Fid newFid, char const* name) {
		byte storage[64];
		auto names	 = ByteWriter{wrapMemory(storage)};
		auto encoder = styxe::Encoder{names};
		encoder << StringView{name};
		post(styxe::Request::Walk{{fid, newFid}, styxe::WalkPath{1, names.viewWritten()}});
	}

	/// What came with the last response.
	std::vector<byte> const& payload() const noexcept { return _payload; }

	/// Attach, and open the file as fid 2, to read and write.
	void open(char const* fileName) {
		post(styxe::Request::Version{1024 * 1024, styxe::_9P2000L::kProtocolVersion});
		expect();
		post(styxe::_9P2000U::Request::Attach{{1, styxe::kNoFID, "any", ""}, styxe::_9P2000U::kNonUid});
		expect();
		postWalk(1, 2, fileName);
		expect();
		post(styxe::_9P2000L::Request::LOpen{2, 2});
		expect();
	}

protected:
	/// Use a socket that is connected already.
	explicit Client(int socket) noexcept
		: _socket{socket} {}

	int socket() const noexcept { return _socket; }

	virtual ssize_t send(void const* data, size_t size) { return ::send(_socket, data, size, MSG_NOSIGNAL); }

	/// @throws NoAnswer if nothing arrives.
	virtual ssize_t receiveSome(void* dest, size_t size) {
		auto waited = pollfd{_socket, POLLIN, 0};
		if (::poll(&waited, 1, 3000) == 0) {
			throw NoAnswer{"no answer"};
		}
		return ::recv(_socket, dest, size, 0);
	}

private:
	void receive(byte* dest, size_t size) {
		while (size > 0) {
			auto const received = receiveSome(dest, size);
			if (received <= 0) {
				throw std::runtime_error("closed");
			}
			dest += received;
			size -= static_cast<size_t>(received);
		}
	}

	int				  _socket;
	std::vector<byte> _payload;
	styxe::Tag		  _tag{0};
};

}  // namespace smallServer
#endif  // APSIO_TEST_SMALLSERVER_HPP
