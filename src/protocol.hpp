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
 * libapsio: what the requests of 9P mean. It knows nothing of connections, or of how requests and answers get here.
 *	@file		src/protocol.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_PROTOCOL_HPP
#define APSIO_SRC_PROTOCOL_HPP

#include "apsio/server.hpp"

#include "authFile.hpp"
#include "buffers.hpp"
#include "changeFeed.hpp"
#include "descriptorWatch.hpp"
#include "hostAccounts.hpp"
#include "creationLog.hpp"
#include "levels.hpp"
#include "lockTable.hpp"
#include "pipes.hpp"
#include "protocolConvert.hpp"
#include "socketPeer.hpp"

#include <styxe/styxe.hpp>
#include <kasofs/kasofs.hpp>

#include <solace/byteWriter.hpp>
#include <solace/memoryView.hpp>
#include <solace/mutableMemoryView.hpp>

#include <functional>  // std::reference_wrapper
#include <memory>
#include <optional>
#include <set>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <variant>


namespace apsio {
namespace impl {

/**
 * 9p Message handler until protocol version has been negotiated
 */
struct UnversionedSessionHandler {
	explicit constexpr UnversionedSessionHandler(styxe::size_type messageSize) noexcept
		: maxMessageSize{messageSize}
	{}

	/// Largest message the server is configured for: like every size negotiated by 9P, it includes the header.
	styxe::size_type maxMessageSize;
};


// UnversionedSessionHandler type requirements
static_assert(std::is_move_assignable_v<UnversionedSessionHandler>, "UnversionedSessionHandler should be movable");
static_assert(std::is_move_constructible_v<UnversionedSessionHandler>);


/**
 * 9p Message handler for un-authenticated state
 */
struct UnauthenticatedSessionHandler : public UnversionedSessionHandler {

	UnauthenticatedSessionHandler(styxe::RequestParser&& parser, Auth::Policy const& auth,
								  UnversionedSessionHandler&& baseHandler, Dialect sessionDialect = Dialect::Base,
								  bool tellsOfChanges = false, bool tellsOfCreations = false) noexcept
		: UnversionedSessionHandler{Solace::mv(baseHandler)}
		, _parser{Solace::mv(parser)}
		, _authPolicy{auth}
		, _dialect{sessionDialect}
		, _tellsChanges{tellsOfChanges}
		, _tellsCreations{tellsOfCreations} {}

	/// The dialect of 9P the session speaks.
	Dialect dialect() const noexcept { return _dialect; }

	/// Whether the client was promised to be told of changes.
	bool tellsChanges() const noexcept { return _tellsChanges; }

	/// Whether the client was promised that it can ask what it has made.
	bool tellsCreations() const noexcept { return _tellsCreations; }

	styxe::RequestParser&			parser() noexcept			{ return _parser; }
	styxe::RequestParser const&		parser() const noexcept		{ return _parser; }
	Auth::Policy const&				authPolicy() const noexcept { return _authPolicy.get(); }

	Auth::Strategy&
	findAuthStrategy(Auth::Claim const& claim) const noexcept {
		return authPolicy().findAuthStrategyFor({claim.uname, claim.resource});
	}

	void beginAuth(styxe::Fid fid, AuthFile&& file) { _fidToAuth.try_emplace(fid, Solace::mv(file)); }

	/// Forget an exchange. False if the fid is not that of one.
	bool endAuth(styxe::Fid fid) { return _fidToAuth.erase(fid) > 0; }

	/// The exchange that the fid of a Tauth request stands for, or nullptr.
	AuthFile*
	findAuth(styxe::Fid fid) noexcept {
		auto it = _fidToAuth.find(fid);
		return it == _fidToAuth.end() ? nullptr : &it->second;
	}

	bool   isAuthFid(styxe::Fid fid) const noexcept { return _fidToAuth.contains(fid); }
	size_t authFidCount() const noexcept { return _fidToAuth.size(); }

protected:

	styxe::RequestParser						_parser;
	std::reference_wrapper<Auth::Policy const>	_authPolicy;  //!< Owned by the enclosing Session
	Dialect										_dialect;
	bool										_tellsChanges;
	bool										_tellsCreations;

	/// Active auth 'files'
	std::unordered_map<styxe::Fid, AuthFile>   _fidToAuth;
};

// UnauthenticatedSessionHandler type requirements
static_assert(std::is_move_assignable_v<UnauthenticatedSessionHandler>);
static_assert(std::is_move_constructible_v<UnauthenticatedSessionHandler>);


/**
 * 9p Message handler for an established session
 */
struct SessionProtocolHandler final : public UnauthenticatedSessionHandler {
	using size_type = styxe::size_type;

	/**
	 * What a fid names: a node, the directory it was reached from and the link that was followed, as a directory may
	 * have several links to a node. The name is not kept: another session may rename or remove the link, so the name
	 * is looked up in the directory when it is needed, @see linkName.
	 */
	struct FidEntry {
		kasofs::INode::Id	nodeId;
		kasofs::INode::Id	parentId;
		kasofs::LinkId		linkId;

		constexpr FidEntry(kasofs::INode::Id id, kasofs::INode::Id pId, kasofs::LinkId link) noexcept
			: nodeId{id}
			, parentId{pId}
			, linkId{link}
		{}

		/// The root of an attached tree is its own parent.
		bool isRoot() const noexcept { return nodeId == parentId; }
	};

	/// How far a client has read the listing of a directory: the bytes it was sent, and the entry that comes next.
	struct ListingPosition {
		Solace::uint64	bytes{0};
		Solace::uint64	entry{0};
	};

	/// The file that a fid was opened for. What kind it is never changes, so there is no need to ask the VFS again.
	struct OpenedFile {
		kasofs::File		file;
		kasofs::NodeKind	kind;
		ListingPosition		listing{};

		bool isDirectory() const noexcept { return kind == kasofs::NodeKind::Directory; }
	};

	/// Nodes of a mounted tree, such as files on a disk, are only known to the VFS while something holds them.
	/// Opened file is declared after the holds so it is closed before the holds are released.
	struct HeldEntry {
		FidEntry					entry;
		kasofs::Vfs::Hold			node{};
		kasofs::Vfs::Hold			parent{};
		std::optional<OpenedFile>	opened{};
		bool						removeOnClunk{false};
	};

	SessionProtocolHandler(kasofs::User user, kasofs::Vfs& vfs,
						   styxe::Fid fid, kasofs::INode::Id id,
						   LockTable& locks, CreationLog& creations, ChangeHub& changes,
						   UnauthenticatedSessionHandler&& handler)
		: UnauthenticatedSessionHandler{Solace::mv(handler)}
		, _vfs{vfs}
		, _user{user}
		, _treeId{id}
		, _treeHold{vfs.hold(id)}
		, _locks{locks}
		, _lockSession{locks.newSession()}
		, _creations{creations}
		, _feed{tellsChanges() ? std::make_unique<ChangeFeed>(changes, vfs, user) : nullptr}
	{
		hashFid(fid, FidEntry{id, id, kasofs::NoLink});
	}

	kasofs::Vfs& vfs() noexcept		{ return _vfs; }
	kasofs::User user() noexcept	{ return _user; }

	/// Root of the tree the session attached to: '..' does not walk above it.
	kasofs::INode::Id treeId() const noexcept { return _treeId; }

	bool
	hashFid(styxe::Fid fid, FidEntry entry) {
		auto const [added, isNew] = _fidToEntry.try_emplace(fid, HeldEntry{entry});
		if (isNew) {
			added->second.node = vfs().hold(entry.nodeId);
			added->second.parent = vfs().hold(entry.parentId);
		}
		return isNew;
	}

	/// Whether a fid names a file or an authentication exchange, so that it can not be given another meaning.
	bool isInUse(styxe::Fid fid) const noexcept {
		return entryByFid(fid).isSome() || isAuthFid(fid) || isChangesFid(fid);
	}

	/// News for the client, or nullptr if it did not ask for any.
	ChangeFeed* changeFeed() const noexcept { return _feed.get(); }

	/// The fid that news is read from.
	bool isChangesFid(styxe::Fid fid) const noexcept { return _changesFid && *_changesFid == fid; }
	bool hasChangesFid() const noexcept { return _changesFid.has_value(); }
	void setChangesFid(styxe::Fid fid) noexcept { _changesFid = fid; }
	void dropChangesFid() noexcept { _changesFid.reset(); }

	size_t fidCount() const noexcept { return _fidToEntry.size(); }

	LockTable& locks() noexcept { return _locks; }
	LockTable::SessionId lockSession() const noexcept { return _lockSession; }

	/// The name that the client has given to its connection. What it makes from now on is remembered.
	std::optional<CreationLog::Name> connectionName() const noexcept { return _connectionName; }
	void setConnectionName(CreationLog::Name name) noexcept { _connectionName = name; }

	/// To be called for each request to make something, in the order in which they arrive.
	CreationLog::Request nextCreation() noexcept {
		return _connectionName ? CreationLog::Request{_connectionName, ++_creationCount} : CreationLog::Request{};
	}

	/// Make a fid mean nothing: its file is closed and the locks taken through it are released.
	void
	forget(styxe::Fid fid) {
		if (_feed) {
			_feed->unwatch(fid);
		}
		locks().releaseFid(_lockSession, fid);
		if (auto const it = _fidToEntry.find(fid); it != _fidToEntry.end()) {
			if (it->second.opened) {
				_openedNodes.erase({it->second.entry.nodeId.index, it->second.entry.nodeId.gen, fid});
			}
			_fidToEntry.erase(it);
		}
	}

	/**
	 * Clunk a fid: forget it, and remove its file if it was opened with ORCLOSE. The fid is clunked even if the file
	 * can no longer be removed. Every way for a fid to go comes here: a clunk, a new session and a disconnect.
	 * @return False if the fid is not in use.
	 */
	bool
	clunk(styxe::Fid fid);

	/// The session ends: clunk every fid that names a file. Locks can be kept for a client that comes back.
	void
	clunkAll(LockTable::TimePoint now);

	/// Remove the file a fid names when the fid is clunked: the fid was opened with ORCLOSE.
	void
	removeOnClunk(styxe::Fid fid) noexcept {
		if (auto const it = _fidToEntry.find(fid); it != _fidToEntry.end()) {
			it->second.removeOnClunk = true;
		}
	}

	bool isRemovedOnClunk(styxe::Fid fid) const noexcept {
		auto const it = _fidToEntry.find(fid);
		return it != _fidToEntry.end() && it->second.removeOnClunk;
	}

	/// Current name of the link a fid was reached by, or none if the link was removed. The root is named "/".
	Solace::Optional<Solace::StringView>
	linkName(FidEntry entry) const noexcept;

	Solace::Optional<FidEntry>
	entryByFid(styxe::Fid fid) const noexcept {
		auto it = _fidToEntry.find(fid);
		if (it == _fidToEntry.end()) {
			return Solace::none;
		}

		return {it->second.entry};
	}


	/// @throws std::bad_alloc without a change.
	void addOpened(styxe::Fid fid, kasofs::File&& file, kasofs::NodeKind kind) {
		if (auto const it = _fidToEntry.find(fid); it != _fidToEntry.end() && !it->second.opened) {
			_openedNodes.insert({it->second.entry.nodeId.index, it->second.entry.nodeId.gen, fid});
			it->second.opened.emplace(OpenedFile{Solace::mv(file), kind});
		}
	}

	/// A file of this session that is open and has the same node as a fid, by whatever name it was reached.
	Solace::Optional<OpenedFile*> findOpenedLike(FidEntry entry) noexcept {
		auto const it = _openedNodes.lower_bound({entry.nodeId.index, entry.nodeId.gen, 0});
		if (it == _openedNodes.end() || std::get<0>(*it) != entry.nodeId.index ||
			std::get<1>(*it) != entry.nodeId.gen) {
			return Solace::none;
		}

		return findOpened(std::get<2>(*it));
	}

	Solace::Optional<OpenedFile*>
	findOpened(styxe::Fid fid) noexcept {
		auto const it = _fidToEntry.find(fid);
		if (it == _fidToEntry.end() || !it->second.opened) {
			return Solace::none;
		}

		return {&*it->second.opened};
	}

private:

	std::reference_wrapper<kasofs::Vfs>		_vfs;
	kasofs::User							_user;
	kasofs::INode::Id						_treeId;
	kasofs::Vfs::Hold						_treeHold;

	std::reference_wrapper<LockTable>		_locks;
	LockTable::SessionId					_lockSession;

	std::reference_wrapper<CreationLog>		_creations;
	std::optional<CreationLog::Name>		_connectionName{};
	Solace::uint64							_creationCount{0};

	// Cache
	std::unordered_map<styxe::Fid, HeldEntry>		_fidToEntry;

	/// Index, generation and fid of all nodes that are open, @see findOpenedLike.
	std::set<std::tuple<Solace::uint32, Solace::uint32, styxe::Fid>> _openedNodes{};

	std::unique_ptr<ChangeFeed>						_feed;
	std::optional<styxe::Fid>						_changesFid;
};

// SessionProtocolHandler type requirements
static_assert(std::is_move_assignable_v<SessionProtocolHandler>, "SessionProtocolHandler should be movable");
static_assert(std::is_move_constructible_v<SessionProtocolHandler>);


/// What is known about a client apart from its session: a client can not get rid of it by starting a new one.
struct ClientRecord {
	Auth::Peer		peer{};
	PeerName		name{};
	Solace::uint32	authFailures{0};
};


/// Session handler state
using SessionHandler = std::variant<UnversionedSessionHandler, UnauthenticatedSessionHandler, SessionProtocolHandler>;

// SessionHandler type requirements
static_assert(std::is_move_assignable_v<SessionHandler>, "SessionHandler should be movable");
static_assert(std::is_move_constructible_v<SessionHandler>);


/**
 * An operation on names, or to open a file: what can wait for the disk. The session does nothing else until it is
 * finished, as further requests can depend on it.
 */
struct NamesWork {
	virtual ~NamesWork() = default;

	/// Do it, on any thread.
	virtual void run() noexcept = 0;

	/// Finish it for a session that has ended, and has nobody to answer: other clients have to be told.
	virtual void finishEnded() = 0;
};


/**
 * One file operation. The slot owns the work and both buffers until the worker posts its result.
 * The driver shares the file across clunks. Only this request owns its pipe, through the last send.
 */
struct FileWork {
	enum class Reply { Read, Write, FSync, Names };
	using Outcome = Result<Solace::uint64>;

	/// Consume the file reference on the worker, even on cancellation or a driver exception.
	Outcome run(bool isAbandoned) && noexcept;

	Reply								   reply{Reply::Read};
	std::shared_ptr<kasofs::SharedContent> content;
	Solace::uint64						   offset{};
	Solace::MutableMemoryView			   dest{};	   //!< Read into the response buffer
	Solace::MemoryView					   data{};	   //!< Write from the request buffer
	std::optional<PipedData>			   piped{};	   //!< First part of a large read
	std::optional<kasofs::INode::Id>	   written{};  //!< Notify watchers even if a write only partly succeeded
	std::unique_ptr<NamesWork>			   names{};	   //!< Instead of all of the above
};


/// A read of news about changes that waits for some.
struct NewsWait {
	styxe::Tag		tag;
	Solace::uint32	count;
	bool			isOver{false};  //!< Answer it without news
};


/**
 * A request that waits for a file without a thread, as the file's driver supports that. @see kasofs::Filesystem::wait
 * It does not count as one that is worked on, and has no buffers.
 */
struct ParkedRequest final : public kasofs::FileWait::Listener {
	struct What {
		styxe::Tag			tag;
		styxe::Fid			fid;
		kasofs::WaitKind	kind;
		Solace::uint64		offset{0};  //!< These two are for reads
		Solace::uint32		count{0};
	};

	/// Why nobody wants to have it any more.
	enum class End : Solace::byte {
		None,
		Flushed,  //!< By the client
		Closed  //!< Its fid, or the session it belongs to
	};

	/// Gets to know that a wait is over. It outlives the request.
	struct Owner {
		virtual void onWaitOver() noexcept = 0;

	protected:
		~Owner() = default;
	};

	ParkedRequest(What const& request, Owner& session, LevelCounter& counter, ReservedMemory&& memory,
				  std::shared_ptr<DescriptorWatch> descriptor, std::unique_ptr<kasofs::FileWait>&& fileWait) noexcept
		: what{request}
		, owner{session}
		, level{counter}
		, ownMemory{Solace::mv(memory)}
		, watch{Solace::mv(descriptor)}
		, wait{Solace::mv(fileWait)}
	{
		level.add();
	}

	~ParkedRequest() { level.remove(); }

	ParkedRequest(ParkedRequest const&) = delete;
	ParkedRequest& operator= (ParkedRequest const&) = delete;

	/// Whether there is something to answer.
	bool isOver() const noexcept { return isReady || end != End::None; }

	/// Wait once more, as another reader was faster.
	void
	restart(std::unique_ptr<kasofs::FileWait>&& next) noexcept {
		isReady = false;
		wait = Solace::mv(next);
		wait->start(*this);
	}

	void
	onReady() noexcept override {
		isReady = true;
		owner.onWaitOver();
	}

	What								what;
	Owner&								owner;
	LevelCounter&						level;
	ReservedMemory						ownMemory;
	std::shared_ptr<DescriptorWatch>	watch;  //!< Without this, nobody would notice that it is over
	std::unique_ptr<kasofs::FileWait>	wait;
	bool								isReady{false};
	End									end{End::None};
};


/**
 * What handlers of requests need from the session that got the request. This is all that they know of it: the state that
 * they work on is a SessionHandler.
 */
struct RequestContext : public CreationLog::Session {
	/**
	 * Reads of fewer bytes are copied. That is quicker than to use a pipe, which also takes another thread. For the same
	 * reason, the thread of the server sends smaller responses itself.
	 */
	static constexpr size_t MinPipedSize = 128 * 1024;

	/// Whether a request is worked on that was not answered yet.
	virtual bool
	isPending(styxe::Tag tag) const noexcept = 0;

	/// Allocate what is needed to send news.
	virtual Result<void>
	prepareNews() = 0;

	/// Have a read of news answered when there is some. False if there is one already.
	virtual bool
	awaitNews(styxe::Tag tag, Solace::uint32 count) noexcept = 0;

	/// The read of news that waits.
	virtual std::optional<NewsWait>&
	newsWait() noexcept = 0;

	/**
	 * Have a request for a lock answered when the lock is free, or after a while.
	 * @return False if it can not wait: it has to be answered now.
	 */
	virtual bool awaitLock(styxe::Tag tag, LockTable::Lock const& wanted) = 0;

	/// A request for a lock is not to wait any longer. Its answer follows this. No effect on other requests.
	virtual void endLockWait(styxe::Tag tag) noexcept = 0;

	/**
	 * Have a request answered when its file is ready. A sync begins to wait when all earlier writes are done.
	 * @param descriptor The one of the file's driver, @see kasofs::File::readyDescriptor
	 * @return False if it can not wait, as there are too many: it has to be refused now.
	 */
	virtual bool
	awaitFile(ParkedRequest::What const& what, int descriptor, std::unique_ptr<kasofs::FileWait>&& wait) = 0;

	/// A request is not to wait for its file any longer. Its answer follows this. No effect on other requests.
	virtual void endFileWait(styxe::Tag tag) noexcept = 0;

	/// The same for all reads of a fid that is clunked. @return The last one to be answered, or nothing if there is none.
	virtual std::optional<styxe::Tag> endReadWaits(styxe::Fid fid) noexcept = 0;

	/// Names of the owners of files.
	virtual OwnerNames&
	ownerNames() noexcept = 0;

	/// A pipe for data that is read, or nothing if it has to be copied, as the connection needs it in memory.
	virtual std::optional<PipedData>
	takePipe(size_t size) noexcept = 0;

protected:
	~RequestContext() = default;
};


/// What a request is handled with, besides the state of its session.
struct RequestEnvironment {
	Shard&						shard;
	Auth::Policy const&			authPolicy;
	Server::BaseConfig const&	config;
	ClientRecord&				client;
	RequestContext&				context;
};


/// Outcome of a request that is answered.
struct SessionStateTransition {
	Solace::MemoryView				response{};	 //!< The one message to send: a view into the output
	styxe::MessageHeader			responseHeader{};
	std::optional<SessionHandler>	newHandler{};  //!< The state to enter, or nothing to stay in the current one
	std::optional<styxe::Tag>		sendAfter{};  //!< The request that has to be answered first
	std::optional<FileWork>			work{};  //!< To be done instead of sending a response
	bool isHeld{false};						 //!< It is answered later on, @see NewsWait, RequestContext::awaitLock, awaitFile
};


/**
 * Handle a request, except for work on the content of a file, and on names if that can wait for the disk.
 * @param state State of the session. It does not change: the outcome has the new one, if there is one.
 * @param output Where the response is written. Its limit bounds the response.
 * @return What to do next, or an error if the request can not be answered and the connection is to be closed.
 * @throws std::bad_alloc or std::length_error if there is no memory. An operation may have been left half done.
 */
Result<SessionStateTransition>
handleMessage(SessionHandler& state, styxe::MessageHeader header, Solace::MemoryView payload,
			  Solace::ByteWriter& output, RequestEnvironment const& environment);

/// Write the response of a request whose work is done. It is an error if there can not be one.
Result<SessionStateTransition>
finishWork(SessionProtocolHandler& state, styxe::Tag tag, FileWork& work, FileWork::Outcome&& outcome,
		   Solace::ByteWriter& output, RequestEnvironment const& environment);

/**
 * Write the response of a request that has waited for its file.
 * @return It is held if the request waits again, as another reader was faster. An error if there can not be a response.
 */
Result<SessionStateTransition>
finishWait(SessionProtocolHandler& state, ParkedRequest& request, Solace::ByteWriter& output,
		   RequestEnvironment const& environment);

/// Write the response of a request for a lock that has waited. It is an error if there can not be one.
Result<Solace::MemoryView> writeLockAnswer(styxe::Tag tag, Result<bool> const& hasLock, Solace::ByteWriter& output);

/// Name of a type of message in the dialect of the session. For the log.
Solace::StringView
messageName(SessionHandler const& state, Solace::byte type) noexcept;

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_PROTOCOL_HPP
