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
 * apsio: What clients have made whose answers they may not have got
 *	@file		src/creationLog.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_CREATIONLOG_HPP
#define APSIO_SRC_CREATIONLOG_HPP

#include "apsio/types.hpp"

#include "buffers.hpp"

#include <kasofs/vfs.hpp>

#include <chrono>
#include <deque>
#include <optional>
#include <unordered_map>
#include <vector>


namespace apsio::impl {

/**
 * Remembers which request of which connection has made a file, so that a client that has lost its connection can find
 * out whether it was its own request: see docs/lost-answers.md. A wrong "yes" would let two programs believe that they
 * have made the same lock file. So a file is told apart by the id of its node, which is never used for another one, and
 * the node is held for as long as somebody can ask.
 *
 * All sessions of a server share one. Only connections that have a name are in it.
 */
struct CreationLog {
	using TimePoint = std::chrono::steady_clock::time_point;

	/// How long it is known what a connection has made after its end.
	static constexpr std::chrono::seconds KeepTime{30};

	/// Files that are known of each connection, the last ones. Only what is not answered matters.
	static constexpr size_t MaxNoted = 64;

	/// Each of them can take a descriptor when the connection has ended.
	static constexpr size_t MaxHeld = 4096;

	/// A random number that a client has given to a connection.
	struct Name {
		Solace::uint64 high{0};
		Solace::uint64 low{0};

		constexpr bool operator== (Name const&) const noexcept = default;
	};

	/// A request to make something: the connection, and which one of such requests it is.
	struct Request {
		std::optional<Name> connection{};  //!< Nothing if the client does not want to know
		Solace::uint64		number{0};
	};

	/// Who serves a connection.
	struct Session {
		/// The client has made another connection, and wants this one to end. It must not do so at once.
		virtual void onReplaced() noexcept = 0;

	protected:
		~Session() = default;
	};

	/// Digits of a name.
	static constexpr Solace::uint32 NameSize = 32;

	/// Read a name: lower case hexadecimal digits.
	static std::optional<Name> parseName(Solace::StringView digits) noexcept;

	/**
	 * Begin to remember what a connection makes.
	 * @return An error if there is one with that name, or no memory for another one.
	 * @throws std::bad_alloc without a change.
	 */
	Result<void> open(Name name, kasofs::User user, Session& session, BufferPool& memory);

	/**
	 * Whether nothing that was asked for on a connection can happen any more. If it has not ended, it is told to.
	 * That is also so for connections that are not known, and for those of somebody else.
	 */
	bool isOver(Name name, kasofs::User user) const noexcept;

	/// A thread still works for a connection that ends, @see endWork
	void beginWork(Name name) noexcept;
	void endWork(Name name) noexcept;

	/// Something was made. It is forgotten if there is no memory for it.
	void note(Request request, kasofs::INode::Id made, kasofs::Vfs& vfs, BufferPool& memory) noexcept;

	/// The connection has ended. What it has made is known for a while. Its nodes must still be in use.
	void close(Name name, bool hasAsked, kasofs::Vfs& vfs, TimePoint now) noexcept;

	/// What a request has made, if that is known, and the same user asks.
	std::optional<kasofs::INode::Id> find(Request request, kasofs::User user) const noexcept;

	/// Forget connections that ended long enough ago.
	void expire(TimePoint now) noexcept;

	/// When to call expire next, or nothing if no connection has ended.
	std::optional<TimePoint> nextExpiry() const noexcept;

	/// Forget all connections that have ended: nobody can ask any more.
	void releaseClosed() noexcept { expire(TimePoint::max()); }

	/// Connections that are known.
	size_t size() const noexcept { return _connections.size(); }

private:
	struct Noted {
		Solace::uint64	  number;
		kasofs::INode::Id made;
	};

	struct Connection {
		kasofs::User				   user;
		ReservedMemory				   memory{};
		ReservedMemory				   notedMemory{};
		std::vector<Noted>			   noted{};
		size_t						   oldest{0};  //!< To be replaced next, once there are MaxNoted
		std::vector<kasofs::Vfs::Hold> holds{};
		Session*						   session{nullptr};
		size_t						   workCount{0};  //!< That goes on after its end
		bool						   isClosed{false};
	};

	struct NameHash {
		size_t operator() (Name name) const noexcept { return static_cast<size_t>(name.high ^ name.low); }
	};

	struct Closed {
		Name	  name;
		TimePoint until;
	};

	std::unordered_map<Name, Connection, NameHash> _connections{};
	std::deque<Closed>							   _closed{};  //!< In the order in which they expire
	size_t										   _heldCount{0};
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_CREATIONLOG_HPP
