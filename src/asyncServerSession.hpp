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
#ifndef APSIO_SRC_ASYNCSERVERSESSION_HPP
#define APSIO_SRC_ASYNCSERVERSESSION_HPP

#include "asio_utils.hpp"
#include "apsio/server.hpp"

#include "authFile.hpp"
#include "buffers.hpp"
#include "changeFeed.hpp"
#include "handlerStorage.hpp"
#include "hostAccounts.hpp"
#include "levels.hpp"
#include "lockTable.hpp"
#include "pipes.hpp"
#include "protocolConvert.hpp"
#include "sendGate.hpp"
#include "socketPeer.hpp"

#include <styxe/styxe.hpp>
#include <kasofs/kasofs.hpp>

#include <solace/memoryResource.hpp>
#include <solace/byteReader.hpp>
#include <solace/byteWriter.hpp>


#include <asio/ip/tcp.hpp>
#include <asio/local/stream_protocol.hpp>

#include <asio/executor_work_guard.hpp>
#include <asio/post.hpp>
#include <asio/read.hpp>
#include <asio/steady_timer.hpp>
#include <asio/write.hpp>

#include <algorithm>  // std::min, std::max
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>  // std::memcpy
#include <functional>
#include <memory>  // std::unique_ptr
#include <optional>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <utility>  // std::to_underlying
#include <variant>
#include <vector>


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
								  bool tellsOfChanges = false) noexcept
		: UnversionedSessionHandler{Solace::mv(baseHandler)}
		, _parser{Solace::mv(parser)}
		, _authPolicy{auth}
		, _dialect{sessionDialect}
		, _tellsChanges{tellsOfChanges} {}

	/// The dialect of 9P the session speaks.
	Dialect dialect() const noexcept { return _dialect; }

	/// Whether the client was promised to be told of changes.
	bool tellsChanges() const noexcept { return _tellsChanges; }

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
						   LockTable& locks, std::shared_ptr<ChangeHub> const& changes,
						   UnauthenticatedSessionHandler&& handler)
		: UnauthenticatedSessionHandler{Solace::mv(handler)}
		, _vfs{vfs}
		, _user{user}
		, _treeId{id}
		, _treeHold{vfs.hold(id)}
		, _locks{locks}
		, _lockSession{locks.newSession()}
		, _attachment{changes->attach()}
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

	/// Make a fid mean nothing: its file is closed and the locks taken through it are released.
	void
	forget(styxe::Fid fid) {
		if (_feed) {
			_feed->unwatch(fid);
		}
		locks().releaseFid(_lockSession, fid);
		_fidToEntry.erase(fid);
	}

	/**
	 * Clunk a fid: forget it, and remove its file if it was opened with ORCLOSE. The fid is clunked even if the file
	 * can no longer be removed. Every way for a fid to go comes here: a clunk, a new session and a disconnect.
	 * @return False if the fid is not in use.
	 */
	bool
	clunk(styxe::Fid fid);

	/// Clunk every fid that names a file.
	void
	clunkAll();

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


	void addOpened(styxe::Fid fid, kasofs::File&& file, kasofs::NodeKind kind) noexcept {
		if (auto const it = _fidToEntry.find(fid); it != _fidToEntry.end() && !it->second.opened) {
			it->second.opened.emplace(OpenedFile{Solace::mv(file), kind});
		}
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

	// Cache
	std::unordered_map<styxe::Fid, HeldEntry>		_fidToEntry;

	ChangeHub::Attachment							_attachment;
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


/// What to do about a request that was handled: one of these.
struct RequestOutcome {
	Solace::MemoryView			response{};  //!< Response to send: a view into the writer's buffer
	std::optional<styxe::Tag>	sendAfter{};  //!< Request, still worked on, that has to be answered before this one
	std::optional<FileWork>		work{};  //!< Work to be done before there is a response
	bool						isHeld{false};  //!< It is answered later on, from another buffer, @see NewsWait
};


/// A read of news about changes that waits for some.
struct NewsWait {
	styxe::Tag		tag;
	Solace::uint32	count;
	bool			isOver{false};  //!< Answer it without news
};


/// A request that is worked on, with its response. Small buffers are kept for further requests, large ones are lent.
struct RequestSlot {
	enum class State {
		Free,
		Receiving,
		Working,  //!< On another thread
		Waiting,  //!< For the answer to another request
		Sending
	};

	RequestSlot(Solace::MemoryResource&& inBuffer, Solace::MemoryResource&& outBuffer) noexcept
		: requestBuffer{Solace::mv(inBuffer)}
		, responseBuffer{Solace::mv(outBuffer)}
	{}

	bool isPending() const noexcept { return state == State::Working || state == State::Waiting; }

	/// Where the request is received.
	Solace::MutableMemoryView
	requestView() noexcept { return largeRequest.empty() ? requestBuffer.view() : largeRequest.view(); }

	/// Where the response is written.
	Solace::MutableMemoryView
	responseView() noexcept { return largeResponse.empty() ? responseBuffer.view() : largeResponse.view(); }

	/// The request is done. Whatever it has borrowed goes back.
	void release() noexcept {
		state = State::Free;
		timing.isMeasured = false;
		response = {};
		work.reset();
		priorWrite = nullptr;
		nextToSend = nullptr;
		largeRequest.giveBack();
		largeResponse.giveBack();
	}

	Solace::MemoryResource	requestBuffer;
	Solace::MemoryResource	responseBuffer;
	LentBuffer				largeRequest{};  //!< Used instead of requestBuffer if there is one
	LentBuffer				largeResponse{};  //!< Used instead of responseBuffer if there is one
	State					state{State::Free};
	styxe::Tag				tag{styxe::kNoTag};
	styxe::Tag				waitsFor{styxe::kNoTag};
	Solace::MemoryView		response{};
	std::atomic<bool>		isAbandoned{false};  //!< Nobody waits for the work any more: do not begin it
	std::optional<FileWork> work{};				 //!< Only the worker uses the content and pipe until completion
	RequestSlot*			priorWrite{nullptr};  //!< Previous outstanding write, for writes and fsyncs only
	RequestSlot*			nextToSend{nullptr};  //!< Intrusive FIFO link for queued responses
	ReservedMemory			ownMemory{};  //!< Of the slot itself. The first one is counted with its session
	RequestTiming			timing{};
	HandlerStorage			resultStorage;  //!< The worker has to be able to tell that it is done, even without memory
};


/**
 * Base class for Async sessions
 */
struct AsyncSessionBase
	: public Session
	, public ChangeFeed::Listener
	, public BufferPool::Receiver
	, public SendGate::Sender
	, public std::enable_shared_from_this<AsyncSessionBase> {

	AsyncSessionBase(Server& server,
					 std::shared_ptr<Auth::Policy> authPolicy,
					 Observer& observer,
					 Server::BaseConfig config,
					 Solace::MemoryResource&& inBuffer,
					 Solace::MemoryResource&& outBuffer)
		: Session{server, Solace::mv(authPolicy), observer}
		, _config{config}
		, _protocolHandler{UnversionedSessionHandler{config.maxMessageSize}}
		, _changes{server.changes()}
		, _sendGate{server.sendGate()}
		, _metrics{server.metrics()}
		, _levels{server.levels()}
	{
		_slots.emplace_back(std::make_unique<RequestSlot>(Solace::mv(inBuffer), Solace::mv(outBuffer)));
	}

	Result<void> terminate() override = 0;

	/// End the session, as there was no memory to go on. @see guarded
	void endWithoutMemory();

	/// The log of the application, for lines about this client.
	Log log() const noexcept { return Log{_server.log()}.of(_client.name.view()); }

	void logError(asio::error_code const& ec) const;
	void logError(Error const& ec) const;

	void logHeader(styxe::MessageHeader const& header, const char* dirGlyph) const;

	/// Tell the application what happened to the client, if it wants to know.
	void
	count(ClientEvent event) const noexcept {
		if (_metrics) {
			_metrics->onClient(event);
		}
	}

	/// Tell it that the session ends by an error.
	void
	countEnd(Error const& reason) const noexcept;

	virtual void start();

	/// Memory of this session besides its buffers.
	void setOwnMemory(ReservedMemory&& memory) noexcept { _ownMemory = Solace::mv(memory); }

	/// Whether a request is worked on that was not answered yet.
	bool
	isPending(styxe::Tag tag) const noexcept;

	/// Messages up to this size use the buffers of the session. For others, it borrows one.
	static constexpr styxe::size_type SmallMessageSize = Server::BaseConfig::InitialMessageSize;

	/// At least the size of a read or a write, or of its response, without the data.
	static constexpr size_t MaxFixedPart = 24;

	/// Largest answer to a read of news.
	static constexpr styxe::size_type MaxNewsSize = 8192;

	/// Allocate what is needed to send news.
	Result<void>
	prepareNews();

	/// Have a read of news answered when there is some. False if there is one already.
	bool
	awaitNews(styxe::Tag tag, Solace::uint32 count) noexcept;

	/// Names of the owners of files.
	OwnerNames&
	ownerNames() noexcept { return server().ownerNames(); }

	/// The read of news that waits.
	std::optional<NewsWait>&
	newsWait() noexcept { return _newsWait; }

	/**
	 * Reads of fewer bytes are copied. That is quicker than to use a pipe, which also takes another thread. For the same
	 * reason, the thread of the server sends smaller responses itself.
	 */
	static constexpr size_t MinPipedSize = 128 * 1024;

	/// A pipe for data that is read, or nothing if it has to be copied, as the connection needs it in memory.
	std::optional<PipedData> takePipe(size_t size) noexcept {
		return size >= MinPipedSize && canSendPipes() ? _server.pipes().take() : std::nullopt;
	}

protected:

	/// Whether data can go from a pipe to the connection.
	virtual bool
	canSendPipes() const noexcept = 0;

	/**
	 * Handle a request that was received, except for work on the content of a file.
	 * @return What to do next, or an error if the request can not be answered and the connection is to be closed.
	 */
	Result<RequestOutcome>
	handleRequest(RequestSlot& slot, styxe::MessageHeader header, Solace::MemoryView payload);

	/// Write the response of a request whose work is done. It is an error if there can not be one.
	Result<Solace::MemoryView>
	finishRequest(RequestSlot& slot, FileWork::Reply reply, FileWork::Outcome&& outcome);

	/// Tell the application about a request that was answered, if it was measured.
	void
	reportRequest(RequestSlot const& slot) const noexcept;

	/// Write the answer to the read of news that waits. False if there is nothing to send, or not yet.
	Result<bool>
	writeNews();

	/// Finish work on names after the session has ended.
	void
	finishEnded(RequestSlot& slot);

	/// Tell other clients that a write was made. After the session has ended, the VFS is not used.
	void
	tellOfWrite(kasofs::INode::Id id, bool hasEnded);

	ChangeFeed*
	changeFeed() const noexcept {
		auto const* const attached = std::get_if<SessionProtocolHandler>(&_protocolHandler);
		return attached ? attached->changeFeed() : nullptr;
	}

	/// A slot for the next request, or nullptr if one of those in use has to become free first.
	Result<RequestSlot*>
	findSlot();

	/// What findSlot returns if there is no memory for one.
	Result<RequestSlot*>
	withoutSlot(Error&& reason) const;

	/// Allocate the small buffers of a slot, unless they are large enough.
	Result<void>
	fitBuffers(RequestSlot& slot);

	/// The part of the buffer for a response that may be used: the size negotiated bounds it, whatever writes it.
	Solace::MutableMemoryView
	responseSpace(RequestSlot& slot) const noexcept;

	/// Size of the largest request that is accepted now. Before a client has attached, it can not borrow much.
	size_t
	largestRequest() const noexcept;

	/// Room that a response needs, or less if it is small in any case.
	size_t
	responseSizeOf(styxe::MessageHeader header, Solace::MemoryView payload) const noexcept;

	/// Size of the largest message that may be received or sent now: what was negotiated, if anything was.
	styxe::size_type
	maxMessageSize() const noexcept;

	bool
	isAttached() const noexcept { return std::holds_alternative<SessionProtocolHandler>(_protocolHandler); }

	/// Enter a new state. The fids of the state that is left are clunked.
	void
	switchState(SessionHandler&& newHandler);

	/// Clunk all fids and drop everything that refers to the VFS or the server, as the session has ended.
	void
	resetState() { switchState(UnversionedSessionHandler{_config.maxMessageSize}); }

protected:

	/// Configuration of the listener that accepted this session
	Server::BaseConfig		_config;

	ClientRecord			_client{};

	/// State of the session:
	SessionHandler			_protocolHandler;

	/// Requests that are worked on, and free slots. Work refers to a slot, so it does not move.
	std::vector<std::unique_ptr<RequestSlot>>	_slots;

	/// A read of news takes no slot, as it can wait for a long time. There is one at a time, and one answer.
	std::optional<NewsWait>		_newsWait{};
	RequestSlot					_newsSlot{Solace::MemoryResource{}, Solace::MemoryResource{}};
	std::weak_ptr<ChangeHub>	_changes;  //!< Gone with the server
	std::weak_ptr<SendGate>		_sendGate;  //!< Gone with the server
	MetricsSink*				_metrics;  //!< Or nullptr
	std::shared_ptr<Levels>		_levels;  //!< Not gone with the server
	ReservedMemory				_ownMemory{};

	/// Storage buffer to read inbound fixed-size message header
	Solace::byte			_headerStorage[styxe::headerSize()];
};


/// Whether a connection has to be set up by asyncAccept before it can be used.
template <typename Socket>
concept HasHandshake = requires(Socket& socket) { socket.identifyPeer(); };  // NOLINT(readability/braces)


template<typename ProtocolType>
class AsyncSession final :
		public AsyncSessionBase
{
public:
	using Socket = typename ProtocolType::socket;

	AsyncSession(AsyncSession const&) = delete;
	AsyncSession& operator= (AsyncSession const&) = delete;

	AsyncSession(Socket&& channel,
				Server& server,
				std::shared_ptr<Auth::Policy> authPolicy,
				Observer& observer,
				Server::BaseConfig config,
				std::shared_ptr<void> connectionToken,
				Solace::MemoryResource&& in,
				Solace::MemoryResource&& out)
		: AsyncSessionBase{server, Solace::mv(authPolicy), observer, config, Solace::mv(in), Solace::mv(out)}
		, _channel{Solace::mv(channel)}
		, _receiveDeadline{server.iocontext()}
		, _sendDeadline{server.iocontext()}
		, _connectionToken{Solace::mv(connectionToken)}
	{
		_client.peer = peerOf(_channel);
		_client.name = PeerName{socketOf(_channel).native_handle()};
	}

	/// Handlers are destroyed without being called if the IO context is. Then this can be all that closes the socket.
	~AsyncSession() override {
		asio::error_code ignored;
		_channel.close(ignored);
	}

	/**
	 * End the session. Operations in progress are cancelled: their handlers still run, or are destroyed, later on,
	 * but no longer use the server, its VFS or the observer, which may be gone by then. It ends even if there is no
	 * memory: nothing would end it later.
	 */
	Result<void> terminate() override {
		if (_isTerminated) {
			return Solace::Ok();
		}
		_isTerminated = true;

		_receiveDeadline.timer.cancel();
		_sendDeadline.timer.cancel();
		if (auto const gate = _sendGate.lock()) {
			gate->leave(*this);
		}
		abandonWork();
		_workGuard.reset();
		runsOutOfMemory([this]() { resetState(); });
		_connectionToken.reset();
		runsOutOfMemory([this]() { observer().onSessionTerminated(shared_from_this()); });

		asio::error_code ec;
		if (_isThreadSending) {
			// It notices, and then the socket is closed. If that was done now, another connection could get the same
			// descriptor, and the thread would send the data of this client to that one
			socketOf(_channel).shutdown(asio::socket_base::shutdown_both, ec);
			return Solace::Ok();
		}

		_channel.close(ec);
		if (ec) {
			return fromAsioError(ec);
		}

		return Solace::Ok();
	}

	void start() override {
		if (_isTerminated) {  // By the observer that was told of it
			return;
		}

		if constexpr (HasHandshake<Socket>) {
			doHandshake();
		} else {
			doRead();
		}
	}

	/// End the session, and have the system free at once what it keeps for the connection.
	void shed() noexcept {
		if (_isTerminated) {
			return;
		}

		asio::error_code ignored;
		socketOf(_channel).set_option(asio::socket_base::linger{true, 0}, ignored);
		count(ClientEvent::Shed);
		runsOutOfMemory([this]() { terminate(); });
	}

	/// End the session unless its client is accepted with new settings of the listener.
	template <typename Credentials>
	void
	recheckPeer(Credentials const& credentials) {
		if (!_isTerminated && !_channel.isAcceptedBy(credentials)) {
			terminate(makeError(Solace::GenericError::ACCES, "certificate"));
		}
	}

protected:

	/// A handler for an operation of this session, that uses the given storage. @see guarded, within
	template <size_t Size, typename Handler>
	auto
	completion(ReservedStorage<Size>& storage, Handler&& handler) noexcept {
		return within(storage, guarded(shared_from_this(), Solace::fwd<Handler>(handler)));
	}

	/// The TCP or Unix socket of the connection.
	static auto&
	socketOf(Socket& channel) noexcept {
		if constexpr (HasHandshake<Socket>) {
			return channel.next_layer();
		} else {
			return channel;
		}
	}

	bool canSendPipes() const noexcept override {
		if constexpr (HasHandshake<Socket>) {
			return _channel.sendsInKernel();  // Otherwise what goes past TLS would not be encrypted
		} else {
			return true;  // If there are pipes at all
		}
	}

	/// Whether the handshake is that of TLS. A gateway only says whether it hands a connection over.
	static constexpr bool HasTlsHandshake =
		HasHandshake<Socket> && !requires(Socket& socket) { socket.isHandedOver(); };  // NOLINT(readability/braces)

	using Timeout = std::chrono::milliseconds;
	static constexpr Timeout NoDeadline{0};

	/// Ends the session if the peer does not do what is expected in time.
	struct Deadline {
		explicit Deadline(asio::io_context& iocontext)
			: timer{iocontext}
		{}

		using TimePoint = std::chrono::steady_clock::time_point;

		asio::steady_timer			timer;
		std::optional<TimePoint>	at{};  //!< None if nothing is expected
		std::optional<TimePoint>	wakesAt{};  //!< When the timer expires, if it is set
		Solace::uint64				id{0};
	};

	/// End the session unless this is called again, for the same deadline, within the given time.
	void expectWithin(Deadline& deadline, Timeout timeout) {
		if (timeout == NoDeadline) {
			deadline.at.reset();
			return;
		}

		deadline.at = std::chrono::steady_clock::now() + timeout;
		if (!deadline.wakesAt || *deadline.at < *deadline.wakesAt) {
			wakeAtDeadline(deadline);
		}
	}

	/**
	 * Set the timer. Deadlines change with every message, and to set a timer takes a system call. So it stays as it is
	 * when a deadline is moved away or no longer applies: when it expires, it is set again if there is something to
	 * wait for.
	 */
	void wakeAtDeadline(Deadline& deadline) {
		deadline.id += 1;  // A wait that has expired already, but whose handler has yet to run, does not count
		deadline.wakesAt = deadline.at;
		deadline.timer.expires_at(*deadline.at);
		// It does not keep the session alive, so it can not use storage of the session
		deadline.timer.async_wait([weakSelf = weak_from_this(), this, &deadline, id = deadline.id]
								  (asio::error_code const& ec) {
			auto self = weakSelf.lock();
			if (!self || ec || _isTerminated || id != deadline.id) {
				return;
			}

			guarded(Solace::mv(self), [this, &deadline]() { onTimer(deadline); })();
		});
	}

	void onTimer(Deadline& deadline) {
		deadline.wakesAt.reset();
		if (!deadline.at) {
			return;
		}
		if (std::chrono::steady_clock::now() < *deadline.at) {
			wakeAtDeadline(deadline);
			return;
		}

		terminate(makeError(Solace::SystemErrors::TIMEDOUT, "session"));
	}

	void terminate(Error const& ec) {
		logError(ec);
		countEnd(ec);
		terminate();
	}

	void terminate(asio::error_code const& ec) {
		if (!isUsualEnd(ec)) {
			logError(ec);
			count(ClientEvent::Failed);
		}
		terminate();
	}

	static bool
	isUsualEnd(asio::error_code const& ec) noexcept {
		if constexpr (HasHandshake<Socket>) {
			if (Socket::isEndOfStream(ec)) {
				return true;
			}
		}
		return ec == asio::error::eof || ec == asio::error::operation_aborted;
	}

	/// Limit a time to what is left until the client must have attached, however busy it is until then.
	Timeout
	untilAttached(Timeout timeout) {
		if (isAttached()) {
			_attachBy.reset();
			return timeout;
		}
		if (_config.authTimeout == NoDeadline) {
			return timeout;
		}

		auto const now = std::chrono::steady_clock::now();
		if (!_attachBy) {
			_attachBy = now + _config.authTimeout;
		}

		auto const left = std::max(Timeout{1}, std::chrono::ceil<Timeout>(*_attachBy - now));
		return timeout == NoDeadline ? left : std::min(timeout, left);
	}

	/// Agree on keys and verify the client. There is no 9P before that.
	void doHandshake() {
		expectWithin(_receiveDeadline, untilAttached(_config.requestTimeout));
		auto const begun = std::chrono::steady_clock::now();
		_channel.asyncAccept(completion(_receiveStorage, [this, begun](asio::error_code const& ec) {
			if (_isTerminated) {
				return;
			}
			if constexpr (HasTlsHandshake) {
				if (ec) {
					if (!isUsualEnd(ec)) {
						logError(ec);
					}
					count(ClientEvent::HandshakeFailed);
					terminate();
					return;
				}
				if (_metrics) {
					_metrics->onHandshake(std::chrono::steady_clock::now() - begun);
				}
			} else if (ec) {
				terminate(ec);
				return;
			}

			_channel.identifyPeer();
			_client.peer = peerOf(_channel);
			_client.name = PeerName{socketOf(_channel).native_handle()};  // A gateway can have replaced the connection
			doRead();
		}));
	}

	/**
	 * Fill a buffer with what the client sends. If little is missing, more is received than that, for the next call: a
	 * client can send several small requests at once, and each of them is received in two parts.
	 * @param handler Need not keep the session alive.
	 */
	template <typename Handler>
	void
	receive(Solace::MutableMemoryView dest, Handler&& handler) {
		auto missing = takeReceived(dest);
		if (missing.empty()) {
			postWithin(_receiveStorage, server().iocontext(),
					   guarded(shared_from_this(), [handler = Solace::fwd<Handler>(handler)]() mutable {
						   handler({});
					   }));
		} else if (missing.size() >= _received.size()) {
			asio::async_read(_channel, asio_buffer(missing), Arriving{*this, missing.size()},
							 completion(_receiveStorage, [handler = Solace::fwd<Handler>(handler)]
										(asio::error_code const& ec, std::size_t) mutable { handler(ec); }));
		} else {
			asio::async_read(_channel, asio::buffer(_received), Arriving{*this, missing.size()},
							 completion(_receiveStorage, [this, missing, handler = Solace::fwd<Handler>(handler)]
										(asio::error_code const& ec, std::size_t bytesRead) mutable {
				if (!ec) {
					std::memcpy(missing.dataAddress(), _received.data(), missing.size());
					_receivedBegin = missing.size();
					_receivedEnd = bytesRead;
				}
				handler(ec);
			}));
		}
	}

	/// Decides how much Asio still has to receive, and takes note whenever something has arrived.
	struct Arriving {
		AsyncSession&	session;  //!< The handler of the operation keeps it alive
		size_t			missing;

		size_t operator() (asio::error_code const& ec, size_t received) const noexcept {
			auto const left = asio::transfer_at_least(missing)(ec, received);
			if (left > 0 && received > 0) {
				session.onPartReceived(received);
			}
			return left;
		}
	};

	/// Give a client more time for the rest of a request. The timer finds out: setting it again could need memory.
	void onPartReceived(size_t received) noexcept {
		if (!_payloadWantedAt || !_receiveDeadline.at || !isAttached()) {
			return;
		}

		using Seconds = std::chrono::duration<double>;
		auto const atMinRate = std::chrono::duration_cast<std::chrono::steady_clock::duration>(
				Seconds{static_cast<double>(received) / Server::BaseConfig::MinRequestRate});
		_receiveDeadline.at = std::min(std::chrono::steady_clock::now(), *_payloadWantedAt + atMinRate)
				+ _config.stallTimeout;
	}

	/// Copy what has arrived already to the front of a buffer. @return The rest of the buffer.
	Solace::MutableMemoryView
	takeReceived(Solace::MutableMemoryView dest) noexcept {
		auto const ready = std::min<size_t>(dest.size(), _receivedEnd - _receivedBegin);
		if (ready > 0) {
			std::memcpy(dest.dataAddress(), _received.data() + _receivedBegin, ready);
			_receivedBegin += ready;
		}

		return dest.slice(ready, dest.size());
	}

	/// Wait for the next request, unless that is done already, or as many as allowed are worked on.
	void doRead() {
		if (_isTerminated || _receiving || _isNamesWorkPending) {
			return;
		}

		auto maybeSlot = findSlot();
		if (!maybeSlot) {
			terminate(maybeSlot.getError());
			return;
		}
		if (!*maybeSlot) {  // Called again when a response is sent
			return;
		}

		_isAwaitingRequest = true;
		limitIdleTime();
		if (_attachBy && std::chrono::steady_clock::now() >= *_attachBy) {
			// Do not rely on the timer: a client that keeps sending requests would restart it each time
			terminate(makeError(Solace::SystemErrors::TIMEDOUT, "attach"));
			return;
		}

		_receiving = *maybeSlot;
		_receiving->state = RequestSlot::State::Receiving;
		receive(Solace::wrapMemory(_headerStorage),  // read fixed-size message header
				[this] (asio::error_code const& ec) {
					if (_isTerminated) {
						return;
					}
					if (ec) {  // Error, don't schedule more comms. drop session.
						terminate(ec);
						return;
					}

					_isAwaitingRequest = false;
					auto reader = Solace::ByteReader{Solace::wrapMemory(_headerStorage)};
					auto maybeHeader = styxe::parseMessageHeader(reader);
					if (!maybeHeader) {
						terminate(maybeHeader.getError());
						return;
					}

					auto const header = *maybeHeader;
					if (header.messageSize > largestRequest()) {  // Ill-formed: do not wait for the rest of it
						terminate(makeError(Solace::SystemErrors::MSGSIZE, "request"));
						return;
					}

					logHeader(header, "→");
					readPayload(header);
				});
	}

	/// Limit the time until the next request begins. A client that waits for a response is not idle.
	void limitIdleTime() {
		if (!_isAwaitingRequest) {
			return;
		}

		auto const isIdle = (_workCount == 0 && !_firstResponse);
		expectWithin(_receiveDeadline, untilAttached(!isAttached() ? _config.requestTimeout
														: isIdle ? _config.idleTimeout : NoDeadline));
	}

	enum class BufferUse { Request, Response };

	/// Keep the slot in _receiving while waiting. The pool may deliver the buffer immediately.
	void borrowBuffer(size_t size, styxe::MessageHeader header, BufferUse use) {
		_bufferHeader = header;
		_bufferUse	  = use;
		if (_metrics) {
			_bufferWantedAt = RequestTiming::Clock::now();
		}
		server().buffers().take(size, shared_from_this());
	}

	/// The pool calls this for any session, so it has a guard of its own.
	void onBuffer(Result<LentBuffer>&& maybeBuffer) override {
		if (_isTerminated) {
			return;
		}
		if (!maybeBuffer) {
			terminate(maybeBuffer.getError());
			return;
		}

		if (_metrics) {
			_receiving->timing.memoryWait += RequestTiming::Clock::now() - _bufferWantedAt;
		}
		guarded(shared_from_this(), [&]() {
			if (_bufferUse == BufferUse::Request) {
				_receiving->largeRequest = maybeBuffer.moveResult();
				receivePayload(_bufferHeader);
			} else {
				_receiving->largeResponse = maybeBuffer.moveResult();
				handle(_bufferHeader);
			}
		})();
	}

	void readPayload(styxe::MessageHeader header) {
		expectWithin(_receiveDeadline, untilAttached(NoDeadline));  // It is not the client who takes time for a buffer
		if (_metrics) {
			_receiving->timing = {};
		}
		if (header.payloadSize() > SmallMessageSize) {
			borrowBuffer(header.payloadSize(), header, BufferUse::Request);
		} else {
			receivePayload(header);
		}
	}

	void receivePayload(styxe::MessageHeader header) {
		auto const payload = _receiving->requestView().slice(0, header.payloadSize());
		auto	   onPayload = [this, header](asio::error_code const& ec) {
			if (_isTerminated) {
				return;
			}
			if (ec) {  // Error, don't schedule more comms. drop session.
				terminate(ec);
				return;
			}

			expectWithin(_receiveDeadline, NoDeadline);
			auto const wantedAt = std::exchange(_payloadWantedAt, std::nullopt);
			if (_metrics) {	 // It would have arrived earlier if it had not waited for memory
				auto& timing	  = _receiving->timing;
				timing.isMeasured = true;
				timing.type		  = header.type;
				auto const now	  = RequestTiming::Clock::now();
				timing.arrived	  = now - timing.memoryWait;
				if (wantedAt) {
					timing.receiving = now - *wantedAt;
				}
			}
			if (header.type == std::to_underlying(styxe::MessageType::TVersion) && _workCount > 0) {
				// A new session begins: nothing of the old one may happen after that
				abandonWork();
				_deferred = header;
				return;
			}
			if (changesAttributes(header) && _lastWrite) {
				// It applies to the file as earlier writes leave it. Nothing after it may overtake it, so do not read on
				_deferred = header;
				return;
			}

			onRequest(header);
		};

		auto const missing = takeReceived(payload);
		if (missing.empty()) {  // A small request arrives whole
			onPayload({});
		} else {
			expectWithin(_receiveDeadline, isAttached() ? _config.stallTimeout : untilAttached(_config.requestTimeout));
			_payloadWantedAt = std::chrono::steady_clock::now();
			receive(missing, Solace::mv(onPayload));
		}
	}

	/// Whether a write would undo a part of the request, such as the time of modification, if it was done later.
	static constexpr bool changesAttributes(styxe::MessageHeader header) noexcept {
		return header.type == styxe::messageCodeOf<styxe::_9P2000L::Request::SetAttr>()
				|| header.type == styxe::messageCodeOf<styxe::Request::WStat>();
	}

	void onRequest(styxe::MessageHeader header) {
		if (isPending(header.tag)) {  // Ill-formed: which one would a response be for?
			terminate(makeError(Solace::GenericError::INVAL, "request: tag is in use"));
			return;
		}

		_receiving->tag	   = header.tag;
		auto const payload = _receiving->requestView().slice(0, header.payloadSize());
		auto const size	   = responseSizeOf(header, payload);
		if (size > SmallMessageSize) {
			borrowBuffer(size, header, BufferUse::Response);
		} else {
			handle(header);
		}
	}

	void handle(styxe::MessageHeader header) {
		auto&	   slot			= *Solace::exchange(_receiving, nullptr);
		auto const payload		= slot.requestView().slice(0, header.payloadSize());
		auto maybeOutcome = handleRequest(slot, header, payload);
		if (!maybeOutcome) {
			terminate(maybeOutcome.getError());
			return;
		}

		auto& outcome = *maybeOutcome;
		slot.response = outcome.response;
		if (outcome.isHeld) {
			slot.release();
			sendNews();
			doRead();
		} else if (outcome.work) {
			_isNamesWorkPending = (outcome.work->names != nullptr);
			startWorkInOrder(slot, Solace::mv(*outcome.work));
			doRead();
		} else if (outcome.sendAfter) {
			slot.waitsFor = *outcome.sendAfter;
			slot.state = RequestSlot::State::Waiting;
			sendNews();  // It may be what this waits for
			doRead();
		} else {
			sendResponse(slot);  // The next request is read when it is sent
			sendNews();  // A new attach ends a read of news
		}
	}

	/// Answer the read of news, if there is one and something to tell.
	void sendNews() {
		if (_isTerminated) {
			return;
		}

		auto const maybeWritten = writeNews();
		if (!maybeWritten) {
			terminate(maybeWritten.getError());
		} else if (*maybeWritten) {
			sendResponse(_newsSlot);
		}
	}

	void onNews() noexcept override {
		if (_isTerminated || _isNewsPosted || !_newsWait) {
			return;
		}

		// Not at once: the VFS is in the middle of something, and more changes may follow
		_isNewsPosted = true;
		postWithin(_newsStorage, server().iocontext(), guarded(shared_from_this(), [this]() {
			_isNewsPosted = false;
			sendNews();
		}));
	}

	/// Start work, or hold it back: fsync covers the writes that arrived before it, so clients need not wait for those.
	void startWorkInOrder(RequestSlot& slot, FileWork&& work) {
		slot.isAbandoned = false;
		slot.work.emplace(Solace::mv(work));
		slot.state = RequestSlot::State::Working;
		if (slot.work->reply == FileWork::Reply::Write) {
			slot.priorWrite = Solace::exchange(_lastWrite, &slot);
		} else if (slot.work->reply == FileWork::Reply::FSync && _lastWrite) {
			slot.priorWrite = _lastWrite;
			return;
		}

		startWork(slot);
	}

	/// Unlink a completed write. Each fsync follows the chain it saw on arrival, never a later write.
	void finishWrite(RequestSlot& written) {
		auto* const previous = Solace::exchange(written.priorWrite, nullptr);
		if (_lastWrite == &written) {
			_lastWrite = previous;
		}
		for (auto const& slot : _slots) {
			if (slot->priorWrite != &written) {
				continue;
			}

			slot->priorWrite = previous;
			if (!previous && slot->work->reply == FileWork::Reply::FSync) {
				startWork(*slot);
			}
		}
	}

	/// Have another thread do the work of a request. The session continues when it is done.
	void startWork(RequestSlot& slot) {
		_workCount += 1;
		if (!_workGuard) {
			_workGuard.emplace(server().iocontext().get_executor());
		}
		if (slot.timing.isMeasured) {
			slot.timing.usedThread = true;
			slot.timing.handedOver = RequestTiming::Clock::now();
		}

		auto job = [self = shared_from_this(), this, &slot, &iocontext = server().iocontext()]() mutable {
			if (slot.timing.isMeasured) {
				slot.timing.begun = RequestTiming::Clock::now();
			}
			auto outcome = Solace::mv(*slot.work).run(slot.isAbandoned);
			if (slot.timing.isMeasured) {
				slot.timing.done = RequestTiming::Clock::now();
			}
			postWithin(slot.resultStorage, iocontext,
					   guarded(Solace::mv(self), [this, &slot, outcome = Solace::mv(outcome)]() mutable {
						   onWorkDone(slot, Solace::mv(outcome));
					   }));
		};

		try {
			asio::post(server().workers().files, Solace::mv(job));
			_levels->fileWork.add();
		} catch (std::exception const&) {
			slot.release();  // No worker took ownership of the operation.
			terminate(makeError(Solace::GenericError::AGAIN, "no threads for files"));
		}
	}

	/// Do not begin work that waits for a thread, nor answer the requests that are worked on.
	void abandonWork() noexcept {
		for (auto const& slot : _slots) {
			if (slot->priorWrite && slot->work->reply == FileWork::Reply::FSync) {
				slot->release();
			} else if (slot->state == RequestSlot::State::Working) {
				slot->isAbandoned = true;
			} else if (slot->state == RequestSlot::State::Waiting) {
				slot->release();
			}
		}
	}

	void onWorkDone(RequestSlot& slot, FileWork::Outcome&& outcome) {
		_levels->fileWork.remove();
		// Tell watchers before confirming a write. Even a failed write can have changed the file.
		if (auto const& written = slot.work->written) {
			tellOfWrite(*written, _isTerminated);
		}
		if (_isTerminated) {
			finishEnded(slot);
			return;
		}

		if (slot.work->names) {
			_isNamesWorkPending = false;
		}
		_workCount -= 1;
		if (_workCount == 0) {
			_workGuard.reset();
		}

		if (slot.work->reply == FileWork::Reply::Write) {
			finishWrite(slot);
			if (_isTerminated) {
				return;
			}
		}

		if (slot.isAbandoned) {
			slot.release();
		} else {
			auto maybeResponse = finishRequest(slot, slot.work->reply, Solace::mv(outcome));
			if (!maybeResponse) {
				terminate(maybeResponse.getError());
				return;
			}

			slot.response = *maybeResponse;
			sendResponse(slot);
		}

		if (_deferred && !_isTerminated && (changesAttributes(*_deferred) ? !_lastWrite : _workCount == 0)) {
			auto const header = *_deferred;
			_deferred.reset();
			onRequest(header);
		}
	}

	/// Send a response after those that are to be sent already, and then the ones that wait for it.
	void sendResponse(RequestSlot& slot) {
		slot.state = RequestSlot::State::Sending;
		if (slot.timing.isMeasured) {
			slot.timing.ready = RequestTiming::Clock::now();
		}
		slot.largeRequest.giveBack();
		slot.nextToSend = nullptr;
		auto const wasEmpty = (_firstResponse == nullptr);
		(_lastResponse ? _lastResponse->nextToSend : _firstResponse) = &slot;
		_lastResponse = &slot;
		if (wasEmpty) {
			writeResponse();
		}

		for (auto const& other : _slots) {
			if (other->state == RequestSlot::State::Waiting && other->waitsFor == slot.tag) {
				sendResponse(*other);
			}
		}
	}

	/// Whether the client is at the other end of a network, and not a process on this host.
	bool isRemote() const noexcept {
		if constexpr (requires { _channel.isHandedOver(); }) {
			return _channel.isHandedOver();
		} else {
			return !std::is_same_v<Socket, asio::local::stream_protocol::socket>;
		}
	}

	/**
	 * Whether the kernel decrypts what arrives. It hands over whole records only, and one is larger than what a client
	 * may send after a pause. The client then waits for an acknowledgement, which the kernel delays by 40 ms, as nobody
	 * has read anything.
	 */
	bool needsWholeRecords() const noexcept {
		if constexpr (requires { _channel.isHandedOver(); }) {
			return _channel.isHandedOver();
		} else if constexpr (requires { _channel.receivesInKernel(); }) {
			return _channel.receivesInKernel();
		} else {
			return false;
		}
	}

	/// Send the first of the responses, whole, then the next one. A large one waits for its turn. @see SendGate
	void writeResponse() {
		auto const& slot = *_firstResponse;
		auto const isLarge = slot.response.size() > SmallMessageSize || (slot.work && slot.work->piped);
		if (isLarge && isRemote() && !server().sendGate()->enter(shared_from_this())) {
			return;  // No deadline: it is not the client who takes time
		}

		beginResponse();
	}

	void onSendTurn() override {
		if (!_isTerminated) {
			guarded(shared_from_this(), [this]() { beginResponse(); })();
		} else if (auto const gate = _sendGate.lock()) {
			gate->leave(*this);
		}
	}

	/// What can be left for a while although all has arrived: clients may wait for two packets before they acknowledge.
	static constexpr int MaxUnacknowledged = 4096;

	bool hasArrived() noexcept override {
		return unacknowledgedSize(socketOf(_channel).native_handle()) <= MaxUnacknowledged;
	}

	void beginResponse() {
		expectWithin(_sendDeadline, untilAttached(_config.requestTimeout));
		auto& slot = *_firstResponse;
		if (slot.work && slot.work->piped) {
			constexpr auto PrefixSize = styxe::ReadResponsePrefix::capacity();
			_largeResponse			  = {slot.response.slice(0, PrefixSize), &*slot.work->piped,
										 slot.response.slice(PrefixSize, slot.response.size())};
			postWithin(_sendStorage, server().iocontext(),
					   guarded(shared_from_this(), [this]() { writeLargeResponse({}); }));
			return;
		}
		if (slot.response.size() >= MinPipedSize && canSendOnThread()) {
			_largeResponse = {slot.response};
			writeLargeResponse({});
			return;
		}

		asio::async_write(_channel, asio_buffer(slot.response),
				completion(_sendStorage, [this](asio::error_code const& ec, std::size_t /*bytesWriten*/) {
					onResponseSent(ec);
				}));
	}

	/// Whether there are other threads that can send to this connection.
	bool canSendOnThread() noexcept {
#if defined(__linux__)
		if (!server().workers().sends) {
			return false;
		}
		if constexpr (HasHandshake<Socket>) {
			return _channel.canSendFromThread();
		} else {
			return true;
		}
#else
		return false;
#endif
	}

	/// Send what the socket takes of a response that is large or in a pipe, and the rest when it takes more.
	void writeLargeResponse(asio::error_code ec) {
		if (_isTerminated) {
			return;
		}

		auto& socket = socketOf(_channel);
		if (!ec && !socket.native_non_blocking()) {
			socket.native_non_blocking(true, ec);
		}
		if (!ec && canSendOnThread()) {
			sendOnThread();
			return;
		}

		onPartSent(ec ? ec : _largeResponse.sendTo(socket.native_handle()));
	}

	/// Have another thread do what writeLargeResponse does. It never waits for the client.
	void sendOnThread() {
		// The IO context has to run until this is done, even if the session has ended meanwhile: the socket is closed then
		auto job = [self = shared_from_this(), this, socket = socketOf(_channel).native_handle(),
					guard = asio::make_work_guard(server().iocontext())]() mutable {
			auto ec = asio::error_code{};
			if constexpr (HasHandshake<Socket>) {
				ec = _channel.sendFromThread(_largeResponse, socket);
			} else {
				ec = _largeResponse.sendTo(socket);
			}

			postWithin(_sendStorage, guard.get_executor().context(), guarded(Solace::mv(self), [this, ec]() {
				_isThreadSending = false;
				_levels->sendWork.remove();
				if (_isTerminated) {
					asio::error_code ignored;
					_channel.close(ignored);
				} else {
					onPartSent(ec);
				}
			}));
		};

		_isThreadSending = true;
		try {
			asio::post(server().workers().sends, Solace::mv(job));
			_levels->sendWork.add();
		} catch (std::exception const&) {
			_isThreadSending = false;
			terminate(makeError(Solace::GenericError::AGAIN, "no threads to send"));
		}
	}

	/// Wait until the socket takes more of a large response, unless it was sent whole.
	void onPartSent(asio::error_code const& ec) {
		if (ec == asio::error::would_block || ec == asio::error::try_again) {
			socketOf(_channel).async_wait(asio::socket_base::wait_write,
										  completion(_sendStorage, [this](asio::error_code const& waitError) {
				writeLargeResponse(waitError);
			}));
			return;
		}

		onResponseSent(ec);
	}

	void onResponseSent(asio::error_code const& ec) {
		if (_isTerminated) {
			return;
		}
		if (ec) {  // Error, don't schedule more comms. drop session.
			terminate(ec);
			return;
		}

		expectWithin(_sendDeadline, NoDeadline);
		if (needsWholeRecords()) {
			acknowledgeAtOnce(socketOf(_channel).native_handle());
		}
		server().sendGate()->onWritten(*this);
		auto* const sent = _firstResponse;
		_firstResponse = sent->nextToSend;
		if (!_firstResponse) {
			_lastResponse = nullptr;
		}
		reportRequest(*sent);
		sent->release();
		if (_firstResponse) {
			writeResponse();
		}

		limitIdleTime();
		sendNews();
		doRead();
	}

private:
	Socket      _channel;
	Deadline				_receiveDeadline;
	Deadline				_sendDeadline;
	std::array<Solace::byte, 4096>	_received;  //!< Bytes that arrived with others, and were not looked at yet
	size_t					_receivedBegin{0};
	size_t					_receivedEnd{0};
	RequestSlot*			_receiving{nullptr};  //!< Request that is received now
	bool					_isAwaitingRequest{false};  //!< Nothing of the next request has arrived
	/// Since when the rest of a request is received, if it is
	std::optional<std::chrono::steady_clock::time_point>	_payloadWantedAt{};
	BufferUse						_bufferUse{BufferUse::Request};
	styxe::MessageHeader			_bufferHeader{};  //!< Only used while the pool holds this session as a receiver
	RequestTiming::Clock::time_point	_bufferWantedAt{};

	RequestSlot*			_firstResponse{nullptr};  //!< To send, in this order. The first one is being sent
	RequestSlot*			_lastResponse{nullptr};
	PipedMessage			_largeResponse{};  //!< What is left of the first one, if it is large or in a pipe
	bool					_isThreadSending{false};  //!< Another thread uses the socket and the large response
	OperationStorage		_receiveStorage;  //!< For the handshake, and then for what receives
	OperationStorage		_sendStorage;  //!< For what sends: one after another, on whatever thread
	HandlerStorage			_newsStorage;  //!< Used while _isNewsPosted
	bool					_isNamesWorkPending{false};  //!< No request is received until it is done
	size_t					_workCount{0};  //!< Number of requests worked on by other threads
	RequestSlot*				_lastWrite{nullptr};  //!< Head of the outstanding writes, newest first
	/// The payload stays in _receiving until earlier writes (attributes) or all work (version) finish.
	std::optional<styxe::MessageHeader> _deferred{};
	/// Keeps the IO context running while there is work, as the session may have nothing else to wait for
	std::optional<asio::executor_work_guard<asio::io_context::executor_type>>	_workGuard;
	std::optional<std::chrono::steady_clock::time_point>	_attachBy;  //!< Set as long as the client is not attached
	std::shared_ptr<void>	_connectionToken;  //!< Counts the session as a connection of its listener
	bool					_isNewsPosted{false};
	bool					_isTerminated{false};
};


template<typename Protocol>
std::shared_ptr<AsyncSession<Protocol>>
makeSession(typename Protocol::socket&& channel,
			Server& server,
			std::shared_ptr<Auth::Policy> authPolicy,
			Observer& observer,
			Server::BaseConfig config,
			std::shared_ptr<void> connectionToken,
			Solace::MemoryResource&& inBuf,
			Solace::MemoryResource&& outBuf) {
	return std::make_shared<AsyncSession<Protocol>>(Solace::mv(channel), server, Solace::mv(authPolicy), observer,
													config, Solace::mv(connectionToken), Solace::mv(inBuf),
													Solace::mv(outBuf));
}

}  // namespace impl



template<typename Protocol>
Result<std::shared_ptr<impl::AsyncSession<Protocol>>>
spawnSession(typename Protocol::socket&& channel,
			 Server& server,
			 std::shared_ptr<Auth::Policy> authPolicy,
			 Observer& observer,
			 Server::BaseConfig config,
			 std::shared_ptr<void> connectionToken)
{
	logConnection(impl::Log{server.log()}, channel);

	auto& buffers = server.buffers();
	// TODO(abbyssoul): Review memory allocation strategy used
	// For large messages, a session borrows a buffer, @see AsyncSession::borrowBuffer
	auto const bufferSize = std::min(config.maxMessageSize, Server::BaseConfig::InitialMessageSize);
	auto inBuf  = buffers.allocate(bufferSize);
	auto outBuf = buffers.allocate(bufferSize);
	if (!inBuf)
		return inBuf.moveError();
	if (!outBuf)
		return outBuf.moveError();

	using SessionType = impl::AsyncSession<Protocol>;
	constexpr auto OwnMemory = []() -> size_t {
		if constexpr (impl::HasHandshake<typename Protocol::socket>) {
			return Protocol::socket::OwnMemory;
		} else {
			return 0;
		}
	}();
	auto ownMemory = buffers.reserve(sizeof(SessionType) + sizeof(impl::RequestSlot) + OwnMemory);
	if (!ownMemory)
		return ownMemory.moveError();

	// TODO(abbyssoul): Can we avoid memory allocation here and re-use / garbege collect memory?
	auto session = impl::makeSession<Protocol>(Solace::mv(channel), server, Solace::mv(authPolicy), observer, config,
									   Solace::mv(connectionToken), inBuf.moveResult(), outBuf.moveResult());
	session->setOwnMemory(ownMemory.moveResult());

	return Result<std::shared_ptr<SessionType>>{Solace::types::okTag, Solace::mv(session)};
}


}  // namespace apsio
#endif  // APSIO_SRC_ASYNCSERVERSESSION_HPP
