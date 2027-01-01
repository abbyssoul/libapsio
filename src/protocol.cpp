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
#include "protocol.hpp"

#include "outOfMemory.hpp"
#include "shard.hpp"
#include "hostAccounts.hpp"

#include <styxe/styxe.hpp>

#include <solace/inplaceVector.hpp>
#include <solace/posixErrorDomain.hpp>

#include <algorithm>  // std::find_if
#include <cstring>	  // strlen
#include <limits>
#include <new>  // std::bad_alloc
#include <optional>
#include <stdexcept>  // std::length_error
#include <utility>	  // std::to_underlying


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


namespace /*anonymous*/ {

using MaybeTransition = apsio::Result<SessionStateTransition>;

apsio::Result<SessionStateTransition>
unsupportedMessage() /*noexcept */{
	return makeError(GenericError::PERM, "unsupported");
}


/// Record who was, or was not, let in. The names are the client's, so their size is limited.
void
logAuthDecision(Log log, Auth::Claim const& claim, bool isAllowed) noexcept {
	auto const user		   = as_string(claim.uname);
	auto const resource	   = as_string(claim.resource);
	auto const& peer	   = claim.peer;
	auto const certificate = as_string(peer.certificateUser);
	if (!isAllowed) {
		if (peer.user) {
			log.warning("Attach denied: user '{:.100}' resource '{:.100}' peer uid {}", user, resource, (*peer.user).uid);
		} else {
			log.warning("Attach denied: user '{:.100}' resource '{:.100}' certificate of '{:.100}'", user, resource,
						certificate);
		}
	} else if (peer.user) {
		log.info("Attach allowed: user '{:.100}' resource '{:.100}' peer uid {}", user, resource, (*peer.user).uid);
	} else {
		log.info("Attach allowed: user '{:.100}' resource '{:.100}' certificate of '{:.100}'", user, resource,
				 certificate);
	}
}


/**
 * Put data of a file into an empty pipe, and what does not get there to the front of the space given.
 * @return Size of both parts together.
 */
FileWork::Outcome
readPiped(kasofs::SharedContent& content, uint64 offset, MutableMemoryView dest, PipedData& piped) {
	piped.isBroken	= true;	 // Until it is known what is in it
	auto maybeMoved = content.splice(offset, dest.size(), piped.input());
	if (!maybeMoved) {
		return maybeMoved.moveError();
	}

	auto const moved = (*maybeMoved).isSome() ? uint64{**maybeMoved} : uint64{0};
	piped.size		 = moved;
	piped.isBroken	 = false;
	if (moved == dest.size()) {
		return Ok(uint64{moved});
	}

	// This is the end of the file, or the pipe is full. An error can wait for the next read, if there is some data
	auto maybeRest = content.read(offset + moved, dest.slice(0, dest.size() - moved));
	if (!maybeRest && moved == 0) {
		return maybeRest.moveError();
	}

	return Ok(uint64{moved + (maybeRest ? *maybeRest : 0)});
}

}  // anonymous namespace


FileWork::Outcome
FileWork::run(bool isAbandoned) && noexcept {
	if (names) {  // Also when the client has left: it has asked for it
		names->run();
		return Ok(uint64{0});
	}

	// Drop this reference before posting completion, even if the driver throws.
	auto file = mv(content);
	if (!isAbandoned && file) {
		try {
			switch (reply) {
			case Reply::Read: return piped ? readPiped(*file, offset, dest, *piped) : file->read(offset, dest);
			case Reply::Write: return file->write(offset, data);
			case Reply::FSync: return file->sync().then([]() { return uint64{0}; });
			case Reply::Names: break;
			}
		} catch (...) {
			// A driver failure without an error code is an I/O error.
		}
	}

	return makeError(GenericError::IO, "file");
}


Optional<StringView>
SessionProtocolHandler::linkName(FidEntry entry) const noexcept {
	if (entry.isRoot()) {
		return StringView{"/"};
	}

	auto const maybeLink = _vfs.get().entryByLink(entry.parentId, entry.linkId);
	if (!maybeLink) {
		return none;
	}

	return (*maybeLink).name;
}


bool
SessionProtocolHandler::clunk(styxe::Fid fid) {
	auto const maybeEntry = entryByFid(fid);
	if (!maybeEntry) {
		return endAuth(fid);
	}

	auto const removes = isRemovedOnClunk(fid);
	forget(fid);

	if (removes) {
		if (auto const maybeName = linkName(*maybeEntry)) {
			vfs().unlink(user(), (*maybeEntry).parentId, *maybeName);
		}
	}

	return true;
}


void
SessionProtocolHandler::clunkAll(LockTable::TimePoint now) {
	if (_connectionName) {  // While the fids still hold what was made
		_creations.get().close(*_connectionName, _creationCount > 0, vfs(), now);
		_connectionName.reset();
	}
	while (!_fidToEntry.empty()) {
		auto const fid = _fidToEntry.begin()->first;
		locks().keep(_lockSession, fid, _fidToEntry.begin()->second.node, now);
		if (runsOutOfMemory([&]() { clunk(fid); })) {
			forget(fid);  // Its file stays if it was to be removed. Others must not be locked out in any case
		}
	}
}


struct BaseRequestVisiter {
	template <typename T>
	MaybeTransition operator()(T const&) { return unsupportedMessage(); }
};


struct UnversionedRequestVisiter : public BaseRequestVisiter {
	using BaseRequestVisiter::operator();

	/// Negotiate a version and message size. This starts a new session: everything of an earlier one is dropped.
	MaybeTransition operator()(styxe::Request::Version const& req) {
		auto const messageSize = std::min(unversionedHandler.maxMessageSize, req.msize);
		auto const negotiated = selectProtocol(req.version);
		if (!negotiated || messageSize < Server::BaseConfig::MinMessageSize) {
			return refuseVersion(messageSize);
		}

		auto const [version, sessionDialect, announced, tellsChanges, tellsCreations] = *negotiated;
		auto versionedParser = styxe::createRequestParser(version, messageSize - styxe::headerSize());
		if (!versionedParser) {
			return refuseVersion(messageSize);
		}

		// Propose selected version and switch parser for a versioned one.
		reply() << styxe::Response::Version{messageSize, announced};
		return transitTo<UnauthenticatedSessionHandler>(versionedParser.moveResult(), authPolicy,
														UnversionedSessionHandler{unversionedHandler.maxMessageSize},
														sessionDialect, tellsChanges, tellsCreations);
	}

	/// The version or message size proposed is not supported: reply with 'unknown' and wait for another proposal.
	MaybeTransition
	refuseVersion(styxe::size_type messageSize) {
		reply() << styxe::Response::Version{messageSize, styxe::kUnknownProtocolVersion};
		if (reply().header().messageSize > messageSize) {  // Not even the refusal is what the client can receive
			return makeError(SystemErrors::MSGSIZE, "version");
		}

		return transitTo<UnversionedSessionHandler>(unversionedHandler.maxMessageSize);
	}


	/// Tag of the request.
	styxe::Tag tag() const noexcept { return _tag; }

	/// Writer of the response.
	styxe::ResponseWriter& reply() noexcept { return *_responseWriter; }

	/// Send the response written and stay in the current state.
	MaybeTransition
	responseOk() {
		auto maybeResponse = reply().finish();
		if (!maybeResponse) {
			return responseNAK(maybeResponse.getError());
		}

		return SessionStateTransition{.response = *maybeResponse, .responseHeader = reply().header()};
	}

	/// Send the response written and enter a new state. The state does not change if the response can not be written.
	template<typename NextState, typename...Args>
	MaybeTransition
	transitTo(Args&&...args) {
		auto maybeTransition = responseOk();
		if (maybeTransition) {
			(*maybeTransition).newHandler.emplace(std::in_place_type<NextState>, fwd<Args>(args)...);
		}

		return maybeTransition;
	}


	/**
	 * Reply with an error in the form of the session's dialect: a message, an errno code, or both. What was written of
	 * another response is dropped: a request gets one response. The session stays in its current state.
	 */
	MaybeTransition
	responseNAK(uint32 errorCode, StringView message) {
		if (auto rewound = _outputStream.position(_responseStart); !rewound) {
			return rewound.moveError();
		}
		_responseWriter.emplace(_outputStream, _tag);

		switch (dialect) {
		case Dialect::Linux:
			reply() << styxe::_9P2000L::Response::LError{errorCode};
			break;
		case Dialect::Unix:
			reply() << styxe::_9P2000U::Response::Error{{message}, errorCode};
			break;
		case Dialect::Base:
		case Dialect::Erlang:
			reply() << styxe::Response::Error{message};
			break;
		}

		auto maybeResponse = reply().finish();
		if (!maybeResponse) {  // Nothing can be said to the client: the connection is closed
			return maybeResponse.moveError();
		}

		return SessionStateTransition{.response = *maybeResponse, .responseHeader = reply().header()};
	}

	MaybeTransition
	responseNAK(StringView message) {
		return responseNAK(GenericError::IO, message);
	}

	MaybeTransition
	responseNAK(GenericError errCode, StringView message) {
		return responseNAK(static_cast<uint32>(errCode), message);
	}

	/// Largest data that fits into a response made of a 4-byte count and the data.
	size_t
	maxDataSize() const noexcept {
		return _outputStream.limit() - _responseStart - styxe::headerSize() - sizeof(uint32);
	}

	MaybeTransition
	responseNAK(Error const& err) {
		if (dialect == Dialect::Linux) {  // 9P2000.L sends only the error number, so skip formatting a message
			return responseNAK(errnoOf(err), {});
		}

		auto const domain = findErrorDomain(err.domain());
		if (domain) {
			auto const message = (*domain).message(err.value());
			return responseNAK(errnoOf(err), message.view());
		}

		// In case domain is not known: "<domain>: <tag>"
		constexpr auto const N = sizeof(AtomValue);
		char domainName[N + 1] = {0};
		atomToString(err.domain(), domainName);

		char message[128];
		auto writer = ByteWriter{wrapMemory(message)};
		auto const tag = err.tag();
		writer.write(wrapMemory(domainName, strlen(domainName)));
		writer.write(StringLiteral{": "}.view());
		writer.write(wrapMemory(tag.data(), std::min<size_t>(tag.size(), writer.remaining())));

		auto const written = writer.viewWritten();
		return responseNAK(errnoOf(err),
						   StringView{static_cast<char const*>(written.dataAddress()),
									  static_cast<StringView::size_type>(written.size())});
	}


	UnversionedRequestVisiter(styxe::Tag responseTag, ByteWriter& outputStream, UnversionedSessionHandler& handler,
							  Auth::Policy const& auth)
		: unversionedHandler{handler}
		, authPolicy{auth}
		, _outputStream{outputStream}
		, _responseStart{outputStream.position()}
		, _tag{responseTag}
		, _responseWriter{std::in_place, outputStream, responseTag} {}

	UnversionedSessionHandler&		unversionedHandler;
	Auth::Policy const&				authPolicy;
	Dialect							dialect{Dialect::Base};  //!< Until a version is negotiated, the base protocol

private:
	ByteWriter&							_outputStream;
	ByteWriter::size_type				_responseStart;
	styxe::Tag							_tag;
	std::optional<styxe::ResponseWriter>	_responseWriter;  //!< Replaced to start the response over
};


struct UnauthenticatedRequestVisiter: public UnversionedRequestVisiter {

	using UnversionedRequestVisiter::operator();

	MaybeTransition operator()(styxe::Request::Auth const& req) {
		return handleAuthRequest(req.afid, req.uname, none, req.aname);
	}

	MaybeTransition operator()(styxe::_9P2000U::Request::Auth const& req) {
		return handleAuthRequest(req.afid, req.uname, claimedUid(req.n_uname), req.aname);
	}

	MaybeTransition operator()(styxe::Request::Attach const& req) {
		return handleAttachRequest(req.fid, req.afid, req.uname, none, req.aname);
	}

	MaybeTransition operator()(styxe::_9P2000U::Request::Attach const& req) {
		return handleAttachRequest(req.fid, req.afid, req.uname, claimedUid(req.n_uname), req.aname);
	}


	/// Read what an authentication exchange has for the client.
	MaybeTransition operator()(styxe::Request::Read const& req) {
		auto* const exchange = _unauthenticatedHandler.findAuth(req.fid);
		if (!exchange) {
			return responseNAK(GenericError::BADF, "unknown fid");
		}

		auto dataWriter = reply() << styxe::Response::Partial::Read{};
		MutableMemoryView dest = dataWriter.viewRemainder();
		auto const hadFailed = exchange->hasFailed();
		auto maybeRead = exchange->read(dest.slice(0, std::min<size_t>(req.count, maxDataSize())));
		if (!maybeRead) {
			countFailure(!hadFailed);
			return responseNAK(maybeRead.getError());
		}
		dataWriter.update(*maybeRead);

		return responseOk();
	}


	/// Write to an authentication exchange.
	MaybeTransition operator()(styxe::Request::Write const& req) {
		auto* const exchange = _unauthenticatedHandler.findAuth(req.fid);
		if (!exchange) {
			return responseNAK(GenericError::BADF, "unknown fid");
		}

		auto const hadFailed = exchange->hasFailed();
		auto maybeWritten = exchange->write(req.data);
		if (!maybeWritten) {
			countFailure(!hadFailed);
			return responseNAK(maybeWritten.getError());
		}

		reply() << styxe::Response::Write{narrow_cast<styxe::size_type>(*maybeWritten)};
		return responseOk();
	}


	/// End an authentication exchange. Before attach there is nothing else to clunk, so other fids are ill-formed.
	MaybeTransition operator()(styxe::Request::Clunk const& req) {
		if (!_unauthenticatedHandler.endAuth(req.fid)) {
			return unsupportedMessage();
		}

		reply() << styxe::Response::Clunk{};
		return responseOk();
	}


	/**
	 * 9P2000.e session resumption. Sessions are not kept after their connection closes, so no key is known:
	 * the client authenticates and attaches anew, as the extension provides for.
	 */
	MaybeTransition operator()(styxe::_9P2000E::Request::Session const&) {
		return responseNAK(GenericError::NOENT, "session: unknown session key");
	}


	UnauthenticatedRequestVisiter(styxe::Tag responseTag,
								  ByteWriter& outputStream,
								  UnauthenticatedSessionHandler& handler,
								  Shard& shard,
								  Server::BaseConfig const& sessionConfig,
								  ClientRecord& client)
		: UnversionedRequestVisiter{responseTag, outputStream, handler, handler.authPolicy()}
		, config{sessionConfig}
		, _client{client}
		, _unauthenticatedHandler{handler}
		, _shard{shard}
		, _vfs{shard.vfs()}
	{
		dialect = handler.dialect();
	}

protected:

	MaybeTransition
	handleAuthRequest(styxe::Fid afid, StringView uname, Optional<uint32> uid, StringView aname) {
		if (hasFailedTooOften()) {
			return makeError(GenericError::ACCES, "auth: too many failures");
		}

		if (afid == styxe::kNoFID || _unauthenticatedHandler.isAuthFid(afid)) {
			return responseNAK(GenericError::BADF, "auth: fid can not be used");
		}
		if (_unauthenticatedHandler.authFidCount() >= config.maxExchanges) {
			return responseNAK(GenericError::MFILE, "auth: too many exchanges");
		}

		auto const claim = Auth::Claim{uname, uid, aname, _client.peer, _shard.log()};
		auto maybeName = makeString(uname);
		auto maybeResource = makeString(aname);
		if (!maybeName || !maybeResource) {
			return responseNAK(GenericError::NOMEM, "auth");
		}

		// Without an exchange, the client is to attach with NOFID for its afid.
		auto maybeExchange = _unauthenticatedHandler.findAuthStrategy(claim).begin(claim);
		if (!maybeExchange) {
			return responseNAK(maybeExchange.getError());
		}

		auto const expiresAt = config.authTimeout.count() == 0
				? AuthFile::Clock::time_point::max()
				: AuthFile::Clock::now() + config.authTimeout;
		_unauthenticatedHandler.beginAuth(afid, AuthFile{maybeName.moveResult(), uid, maybeResource.moveResult(),
														 maybeExchange.moveResult(),
														 {config.maxExchangeSize, expiresAt}, log()});
		reply() << styxe::Response::Auth{authQid()};
		return responseOk();
	}

	/// The log for lines about this client.
	Log log() const noexcept { return Log{_shard.log()}.of(_client.name.view()); }

	bool
	hasFailedTooOften() const noexcept {
		return config.maxAuthFailures > 0 && _client.authFailures >= config.maxAuthFailures;
	}

	/// Count a failed attempt to authenticate, unless it was counted already.
	void
	countFailure(bool isNew) noexcept {
		if (isNew && _client.authFailures < std::numeric_limits<uint32>::max()) {
			_client.authFailures += 1;
		}
	}


	/// Directory at the given path from the root of the VFS: '/'-separated names, empty for the root itself.
	apsio::Result<kasofs::INode::Id>
	findTree(kasofs::User user, StringView path) {
		auto treeId = _vfs.rootId();
		StringView::size_type start = 0;
		while (start < path.size()) {
			auto end = start;
			while (end < path.size() && path[end] != '/') {
				end += 1;
			}

			auto const name = path.substring(start, end);
			start = end + 1;
			if (name.empty() || name.equals(".")) {  // Repeated or trailing separators
				continue;
			}

			StringView const segment[] = {name};
			auto maybeEntry = _vfs.walk(user, treeId, segment, [](kasofs::Entry, kasofs::INode const&) {});
			if (!maybeEntry) {
				return maybeEntry.moveError();
			}
			treeId = (*maybeEntry).nodeId;
		}

		auto const maybeNode = _vfs.nodeById(treeId);
		if (!maybeNode || !kasofs::isDirectory(*maybeNode)) {
			return makeError(GenericError::NOTDIR, "attach");
		}

		return Ok(treeId);
	}

	MaybeTransition
	handleAttachRequest(styxe::Fid fid, styxe::Fid afid, StringView uname, Optional<uint32> uid, StringView aname) {
		if (hasFailedTooOften()) {
			return makeError(GenericError::ACCES, "attach: too many failures");
		}

		if (fid == styxe::kNoFID || _unauthenticatedHandler.isAuthFid(fid)) {
			return responseNAK(GenericError::BADF, "attach: fid can not be used");
		}

		auto const claim = Auth::Claim{uname, uid, aname, _client.peer, _shard.log()};
		auto* const exchange = _unauthenticatedHandler.findAuth(afid);
		auto const hadFailed = exchange && exchange->hasFailed();
		auto user = [&]() -> apsio::Result<kasofs::User> {
			if (afid == styxe::kNoFID) {
				return _unauthenticatedHandler.findAuthStrategy(claim).authenticate(claim);
			}
			if (!exchange) {
				return makeError(GenericError::ACCES, "attach");
			}
			return exchange->authenticate(uname, uid, aname);
		}();

		if (!user && user.getError() == makeError(GenericError::AGAIN, "attach")) {  // Nothing was decided
			return responseNAK(user.getError());
		}

		logAuthDecision(log(), claim, user.isOk());
		if (!user) {  // Authentication failed / incomplete
			if (auto* const metrics = _shard.metrics()) {
				metrics->onClient(ClientEvent::LoginDenied);
			}
			countFailure(!hadFailed);
			return responseNAK(GenericError::ACCES, "attach");
		}

		// The tree selected is the directory at the path 'aname' names, from the root of the VFS.
		auto maybeTree = findTree(*user, aname);
		if (!maybeTree) {
			return responseNAK(maybeTree.getError());
		}

		auto const treeId = *maybeTree;
		auto const maybeTreeNode = _vfs.nodeById(treeId);
		if (!maybeTreeNode) {
			return responseNAK(GenericError::NOENT, "attach");
		}

		reply() << styxe::Response::Attach{nodeToQid(treeId, *maybeTreeNode)};

		return transitTo<SessionProtocolHandler>(*user, _vfs, fid, treeId, _shard.locks(), _shard.creations(),
												 _shard.changes(), mv(_unauthenticatedHandler));
	}

protected:

	/// Whether there are other threads to wait for files.
	bool hasFileThreads() const noexcept { return _shard.hasThreadsForFiles(); }

	LockTable::TimePoint now() const noexcept { return _shard.now(); }

	CreationLog& creations() const noexcept { return _shard.creations(); }
	BufferPool& buffers() const noexcept { return _shard.buffers(); }

	Server::BaseConfig const&		config;

private:

	ClientRecord&					_client;

	UnauthenticatedSessionHandler&  _unauthenticatedHandler;
	Shard&							_shard;
	kasofs::Vfs&					_vfs;
};


/**
 * Handler for Styxe Request messages
 * It is to be used as a visiter of styxe::Request variant
 */
struct StyxeRequestVisiter;

/// A name that stays while an operation runs. Those of the VFS go when another session renames the file.
struct NameCopy {
	explicit NameCopy(StringView name)
		: _name{std::make_unique<std::string>(name.data(), name.size())}
	{}

	StringView view() const noexcept { return {_name->data(), static_cast<StringView::size_type>(_name->size())}; }

private:
	std::unique_ptr<std::string>	_name;  //!< Its characters do not move with this
};

/// Names work that ends with a response.
struct AnsweredWork : public NamesWork {
	/// Finish the operation, and write the response with a visitor made for that.
	virtual MaybeTransition finish(StyxeRequestVisiter& visiter) = 0;
};

/**
 * @tparam Then Writes the response: gets a visitor and the outcome. What it refers to must stay until then, such as the
 * request, but not the visitor that made it.
 * @tparam Ended Gets the outcome instead if the session has ended.
 */
template <typename T, typename Then, typename Ended>
struct NamesWorkOf final : public AnsweredWork {
	NamesWorkOf(kasofs::Vfs::Operation<T>&& operation, Then&& then, Ended&& ended)
		: _operation{mv(operation)}
		, _then{mv(then)}
		, _ended{mv(ended)}
	{}

	void run() noexcept override { _operation.run(); }

	MaybeTransition finish(StyxeRequestVisiter& visiter) override { return _then(visiter, mv(_operation).finish()); }

	void finishEnded() override { _ended(mv(_operation).finish()); }

private:
	kasofs::Vfs::Operation<T>	_operation;
	Then						_then;
	Ended						_ended;
};


struct StyxeRequestVisiter final : public UnauthenticatedRequestVisiter {

	using UnauthenticatedRequestVisiter::operator();

	MaybeTransition operator()(styxe::Request::Auth const& req) {
		return sessionHandler.entryByFid(req.afid)
				? responseNAK("Fid already in use")
				: UnauthenticatedRequestVisiter::operator()(req);
	}

	MaybeTransition operator()(styxe::_9P2000U::Request::Auth const& req) {
		return sessionHandler.entryByFid(req.afid)
				? responseNAK("Fid already in use")
				: UnauthenticatedRequestVisiter::operator()(req);
	}

	/**
	 * Walk from 'fid' along the path and make 'newfid' name the file reached. If the walk fails part way, the
	 * response has the qids of the elements walked, and 'newfid' is not created; if the first element fails, the
	 * response is an error.
	 */
	MaybeTransition operator()(styxe::Request::Walk const& req) {
		auto const maybeEntry = sessionHandler.entryByFid(req.fid);
		if (!maybeEntry) {
			return responseNAK(GenericError::BADF, "unknown fid");
		}
		if (sessionHandler.changeFeed() && req.path.size() == 1 && ChangesName.equals(*req.path.begin())) {
			return walkToChanges(req.newfid);
		}
		if (sessionHandler.tellsCreations() && req.path.size() == 1) {
			if ((*req.path.begin()).startsWith(ConnectionPrefix)) {
				return nameConnection(req);
			}
			if ((*req.path.begin()).startsWith(MadePrefix)) {
				return walkToMade(*maybeEntry, req);
			}
		}

		// 9P does not allow to walk from a fid that is open. But Linux copies one if a file has several names: it takes
		// any fid of the file then. The copy is not open, so it is just another fid of the file
		auto const isCopy = req.path.empty() && req.newfid != req.fid;
		if (!isCopy && sessionHandler.findOpened(req.fid)) {
			return responseNAK(GenericError::BADF, "walk: fid is open");
		}

		// The new fid may be the fid itself: then the fid is moved along the path.
		if (req.newfid != req.fid) {
			if (req.newfid == styxe::kNoFID || sessionHandler.isInUse(req.newfid)) {
				return responseNAK("Fid already in use");
			}
			if (sessionHandler.fidCount() >= config.maxFids) {
				return responseNAK(GenericError::MFILE, "walk: too many fids");
			}
		}

		if (req.path.size() > styxe::kMaxWalkElements) {
			return responseNAK(GenericError::INVAL, "walk: too many path elements");
		}

		if (req.path.empty()) {  // Requesting fid dup:
			if (req.newfid != req.fid) {
				sessionHandler.hashFid(req.newfid, *maybeEntry);
			}

			reply() << styxe::Response::Walk{};
			return responseOk();
		}

		styxe::Response::Walk resp{};
		auto walked = walkFrom(*maybeEntry, req.path, resp);
		if (!walked) {
			if (resp.qids.empty()) {  // Not even the first element could be walked
				return responseNAK(walked.getError());
			}

			reply() << resp;  // Partial walk: the client learns how far the path exists
			return responseOk();
		}

		sessionHandler.forget(req.newfid);  // When the fid itself is moved
		sessionHandler.hashFid(req.newfid, *walked);

		reply() << resp;
		return responseOk();
	}


	/**
	 * Remember what the client makes, under a name that it has chosen for its connection. The fid stays what it is.
	 * With the name of an earlier connection behind it, nothing of that one can happen any more afterwards. As long as
	 * it can, the client has to ask again.
	 */
	MaybeTransition
	nameConnection(styxe::Request::Walk const& req) {
		auto const names = (*req.path.begin()).substring(ConnectionPrefix.size());
		auto const isAgain = names.size() > CreationLog::NameSize && names[CreationLog::NameSize] == '/';
		auto const name = CreationLog::parseName(isAgain ? names.substring(0, CreationLog::NameSize) : names);
		auto const earlier = isAgain ? CreationLog::parseName(names.substring(CreationLog::NameSize + 1)) : std::nullopt;
		if (!name || (isAgain && !earlier) || req.newfid != req.fid || sessionHandler.connectionName()
			|| name == earlier) {
			return responseNAK(GenericError::INVAL, "walk: name of the connection");
		}
		if (earlier && !creations().isOver(*earlier, sessionHandler.user())) {
			return responseNAK(GenericError::BUSY, "walk: earlier connection");
		}
		if (auto opened = creations().open(*name, sessionHandler.user(), session, buffers()); !opened) {
			return responseNAK(opened.getError());
		}

		sessionHandler.setConnectionName(*name);
		reply() << styxe::Response::Walk{};
		return responseOk();
	}

	/// Walk to a name in a directory, but only if a request of an earlier connection has made the file that has it now.
	MaybeTransition
	walkToMade(SessionProtocolHandler::FidEntry const& directory, styxe::Request::Walk const& req) {
		auto const maybeQuestion = parseQuestion((*req.path.begin()).substring(MadePrefix.size()));
		if (!maybeQuestion || !isValidName((*maybeQuestion).name)) {
			return responseNAK(GenericError::INVAL, "walk: what was made");
		}
		if (req.newfid == req.fid || req.newfid == styxe::kNoFID || sessionHandler.isInUse(req.newfid)) {
			return responseNAK("Fid already in use");
		}
		if (sessionHandler.fidCount() >= config.maxFids) {
			return responseNAK(GenericError::MFILE, "walk: too many fids");
		}

		auto const made = creations().find((*maybeQuestion).request, sessionHandler.user());
		if (!made) {
			return responseNAK(GenericError::NOENT, "walk: what was made");
		}

		StringView const	  path[] = {(*maybeQuestion).name};
		styxe::Response::Walk response{};
		auto				  walked = walkFrom(directory, path, response);
		if (!walked) {
			return responseNAK(walked.getError());
		}
		if (!((*walked).nodeId == *made)) {	 // Somebody has replaced it
			return responseNAK(GenericError::NOENT, "walk: what was made");
		}

		sessionHandler.hashFid(req.newfid, *walked);
		reply() << response;
		return responseOk();
	}

	/// Whether a request has made what has a name now.
	struct MadeQuestion {
		CreationLog::Request request{};
		StringView			 name{};
	};

	/// Read "<name of the connection>/<number of the request>/<name of the file>".
	static std::optional<MadeQuestion>
	parseQuestion(StringView text) noexcept {
		constexpr auto MaxDigits = StringView::size_type{19};  // So that it fits

		if (text.size() <= CreationLog::NameSize || text[CreationLog::NameSize] != '/') {
			return std::nullopt;
		}
		auto question = MadeQuestion{};
		question.request.connection = CreationLog::parseName(text.substring(0, CreationLog::NameSize));
		auto at = CreationLog::NameSize + 1;
		auto const first = at;
		for (; at < text.size() && text[at] >= '0' && text[at] <= '9' && at - first < MaxDigits; ++at) {
			question.request.number = question.request.number * 10 + static_cast<uint64>(text[at] - '0');
		}
		if (!question.request.connection || at == first || at >= text.size() || text[at] != '/') {
			return std::nullopt;
		}
		question.name = text.substring(at + 1);
		return question;
	}


	/// Make a fid stand for the news about changes. There is one for each session.
	MaybeTransition
	walkToChanges(styxe::Fid newfid) {
		if (newfid == styxe::kNoFID || sessionHandler.isInUse(newfid)) {
			return responseNAK("Fid already in use");
		}
		if (sessionHandler.hasChangesFid()) {
			return responseNAK(GenericError::BUSY, "walk: changes");
		}
		if (auto prepared = session.prepareNews(); !prepared) {
			return responseNAK(prepared.getError());
		}

		sessionHandler.setChangesFid(newfid);
		styxe::Response::Walk response{};
		static_cast<void>(response.qids.push_back(
			styxe::Qid{uint64{1} << 62, 0, std::to_underlying(styxe::QidType::FILE)}));  // As no node has
		reply() << response;
		return responseOk();
	}

	/// Read news. This is answered when there is some.
	MaybeTransition
	readChanges(styxe::Request::Read const& req) {
		if (req.count < ChangeFeed::MinRecordSize) {
			return responseNAK(GenericError::INVAL, "read: count too small for a change");
		}
		if (!session.awaitNews(tag(), req.count)) {
			return responseNAK(GenericError::BUSY, "read: changes");
		}

		auto held = SessionStateTransition{};
		held.isHeld = true;
		return held;
	}

	/// Send the response that was written after the read of news.
	MaybeTransition
	responseAfterNews() {
		auto maybeTransition = responseOk();
		if (auto const& wait = session.newsWait(); maybeTransition && wait) {
			(*maybeTransition).sendAfter = (*wait).tag;
		}
		return maybeTransition;
	}

	/**
	 * Do an operation that can wait for the disk, on another thread if there is one. The session reads no further request
	 * until that is done, as those are to find what this one leaves. @see NamesWorkOf
	 */
	template <typename T, typename Then, typename Ended>
	MaybeTransition
	whenDone(kasofs::Vfs::Operation<T>&& operation, Then then, Ended ended) {
		if (operation.isDone() || !hasFileThreads()) {
			operation.run();
			return then(*this, mv(operation).finish());
		}

		return SessionStateTransition{
			.work = FileWork{.reply	  = FileWork::Reply::Names,
							 .content = {},
							 .names = std::make_unique<NamesWorkOf<T, Then, Ended>>(mv(operation), mv(then), mv(ended))}};
	}

	template <typename T, typename Then>
	MaybeTransition
	whenDone(kasofs::Vfs::Operation<T>&& operation, Then then) {
		return whenDone(mv(operation), mv(then), [](kasofs::Result<T>&&) {});
	}

	/// Do an operation that has no result, @see whenDone. @tparam Response Sent if it succeeds.
	template <typename Response>
	MaybeTransition
	respondWhenDone(kasofs::Vfs::Operation<void>&& operation) {
		return whenDone(mv(operation), [](StyxeRequestVisiter& visiter, kasofs::Result<void>&& result) {
			if (!result) {
				return visiter.responseNAK(result.getError());
			}

			visiter.reply() << Response{};
			return visiter.responseOk();
		});
	}

	/**
	 * Open the file 'fid' names. With OTRUNC, the file is truncated first, which needs write permission.
	 * With ORCLOSE, the file is removed when the fid is clunked, which needs write permission to its directory.
	 * @tparam Response With the qid: the dialects have their own.
	 */
	template <typename Response>
	MaybeTransition
	openFid(styxe::Request::Open const& req) {
		auto maybeOk = requiresNode(req.fid, "open");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [entry, node, user] = *maybeOk;
		if (sessionHandler.findOpened(req.fid)) {
			return responseNAK(GenericError::BADF, "open: fid is open");
		}

		auto const truncates = (req.mode.mode & styxe::OpenMode::TRUNC) != 0;
		auto const removesOnClunk = (req.mode.mode & styxe::OpenMode::RCLOSE) != 0;
		if (kasofs::isDirectory(node) && (truncates || removesOnClunk)) {
			return responseNAK(GenericError::ISDIR, "open: a directory can not be truncated or removed on close");
		}

		auto& vfs = sessionHandler.vfs();
		if (removesOnClunk) {
			auto const maybeParent = vfs.nodeById(entry.parentId);
			if (entry.isRoot() || !maybeParent || !vfs.userCan(user, *maybeParent, kasofs::Permissions::WRITE)) {
				return responseNAK(GenericError::PERM, "open: ORCLOSE");
			}
		}

		return whenDone(vfs.beginOpen(user, entry.nodeId, modeToOp(req.mode), truncates),
						[fid = req.fid, removesOnClunk](StyxeRequestVisiter& visiter, kasofs::Result<kasofs::File>&& file) {
			return visiter.onOpened<Response>(fid, mv(file), removesOnClunk);
		});
	}

	/// Keep a file that was opened for a fid.
	template <typename Response>
	MaybeTransition
	onOpened(styxe::Fid fid, kasofs::Result<kasofs::File>&& maybeFile, bool removesOnClunk) {
		if (!maybeFile) {
			return responseNAK(maybeFile.getError());
		}

		auto const nodeId = maybeFile.unwrap().nodeId();
		auto const maybeStats = maybeFile.unwrap().stat();
		if (!maybeStats) {
			return responseNAK(maybeStats.getError());
		}

		sessionHandler.addOpened(fid, maybeFile.moveResult(), (*maybeStats).kind);
		if (removesOnClunk) {
			sessionHandler.removeOnClunk(fid);
		}

		reply() << Response{nodeToQid(nodeId, *maybeStats), 0};
		return responseOk();
	}

	MaybeTransition operator()(styxe::Request::Open const& req) { return openFid<styxe::Response::Open>(req); }


	MaybeTransition operator()(styxe::Request::Stat const& req) {
		auto maybeOk = requiresFile(req.fid, "stat");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto& vfs = sessionHandler.vfs();
		auto const& [entry, node, user] = *maybeOk;
		auto const maybeName = sessionHandler.linkName(entry);
		if (!maybeName && !sessionHandler.findOpenedLike(entry)) {  // Another session removed the link
			return responseNAK(GenericError::NOENT, "stat");
		}

		auto const name = maybeName ? *maybeName : StringView{};  // An open file whose link was removed has no name
		auto nodeMeta = nodeStats(vfs, kasofs::Entry{name, entry.nodeId}, node, session.ownerNames());
		if (sessionHandler.dialect() == Dialect::Unix) {
			auto const extended = unixStats(nodeMeta, node);
			reply() << styxe::_9P2000U::Response::Stat{
								  narrow_cast<styxe::var_datum_size_type>(styxe::protocolSize(extended)),
								  extended};
			return responseOk();
		}

		auto const datumSize = styxe::protocolSize(nodeMeta);
		reply() << styxe::Response::Stat{
								  narrow_cast<styxe::var_datum_size_type>(datumSize),
								  nodeMeta};
		return responseOk();
	}


	/**
	 * A request that is worked on is not cancelled: it is answered, and after it the flush is. All others have been
	 * answered already, or never came.
	 */
	MaybeTransition operator()(styxe::Request::Flush const& req) {
		reply() << styxe::Response::Flush{};
		if (auto& wait = session.newsWait(); wait && (*wait).tag == req.oldtag) {
			(*wait).isOver = true;
			return responseAfterNews();
		}

		session.endLockWait(req.oldtag);
		session.endFileWait(req.oldtag);
		auto maybeTransition = responseOk();
		if (maybeTransition && session.isPending(req.oldtag)) {
			(*maybeTransition).sendAfter = req.oldtag;
		}
		return maybeTransition;
	}

	/// Reply to a request whose work is done. Data that was read is in the response's buffer already.
	MaybeTransition
	finish(FileWork::Reply kind, FileWork::Outcome&& outcome) {
		if (!outcome) {
			return responseNAK(outcome.getError());
		}

		switch (kind) {
		case FileWork::Reply::Read: {
			auto dataWriter = reply() << styxe::Response::Partial::Read{};
			dataWriter.update(*outcome);
		} break;
		case FileWork::Reply::Write:
			reply() << styxe::Response::Write{narrow_cast<styxe::size_type>(*outcome)};
			break;
		case FileWork::Reply::FSync:
			reply() << styxe::_9P2000L::Response::FSync{};
			break;
		case FileWork::Reply::Names:  // It writes its response itself
			return makeError(GenericError::IO, "response");
		}

		return responseOk();
	}

	/// Content of an open file for another thread, or a null pointer if this one has to do the work.
	kasofs::Result<std::shared_ptr<kasofs::SharedContent>>
	shareContent(kasofs::File& file, kasofs::Permissions op) {
		using Shared = std::shared_ptr<kasofs::SharedContent>;

		return hasFileThreads()
				? file.share(op)
				: kasofs::Result<Shared>{types::okTag, Shared{}};
	}


	/**
	 * Have a request wait for its file without a thread, if the driver supports that.
	 * @return What to do with the request then, or nothing if it has to be done in another way.
	 */
	std::optional<MaybeTransition>
	waitFor(kasofs::File& file, ParkedRequest::What const& what) {
		if (!DescriptorWatch::IsSupported) {
			return std::nullopt;
		}

		auto maybeWait = file.wait(what.kind);
		if (!maybeWait) {
			return responseNAK(maybeWait.getError());
		}
		if (!*maybeWait) {
			return std::nullopt;
		}
		if (!session.awaitFile(what, file.readyDescriptor(), maybeWait.moveResult())) {
			return responseNAK(GenericError::BUSY, "wait: too many requests");
		}

		auto held = SessionStateTransition{};
		held.isHeld = true;
		return MaybeTransition{types::okTag, mv(held)};
	}

	/// Reply to a request that has waited for its file, or have it wait again.
	MaybeTransition
	finishWait(ParkedRequest& request) {
		if (request.end == ParkedRequest::End::Flushed) {
			return responseNAK(makeError(GenericError::INTR, "wait"));
		}
		auto const& what = request.what;
		auto maybeOpened = sessionHandler.findOpened(what.fid);
		auto const isSync = what.kind == kasofs::WaitKind::Sync;
		if (request.end == ParkedRequest::End::Closed || (!isSync && !maybeOpened)) {
			return responseNAK(makeError(SystemErrors::CANCELED, "wait"));
		}

		if (auto outcome = request.wait->take(); !outcome) {
			return responseNAK(outcome.getError());
		}
		if (isSync) {
			reply() << styxe::_9P2000L::Response::FSync{};
			return responseOk();
		}

		auto& file = (*maybeOpened)->file;
		auto dataWriter = reply() << styxe::Response::Partial::Read{};
		auto const dest = dataWriter.viewRemainder().slice(0, std::min<size_t>(what.count, maxDataSize()));
		auto const maybeRead = file.readAtOnce(what.offset, dest);
		if (!maybeRead) {
			return responseNAK(maybeRead.getError());
		}
		if (auto const& bytesRead = *maybeRead) {
			dataWriter.update(*bytesRead);
			return responseOk();
		}

		auto maybeWait = file.wait(what.kind);
		if (!maybeWait) {
			return responseNAK(maybeWait.getError());
		}
		if (!*maybeWait) {
			return responseNAK(GenericError::IO, "wait: not supported any more");
		}
		request.restart(maybeWait.moveResult());

		auto held = SessionStateTransition{};
		held.isHeld = true;
		return MaybeTransition{types::okTag, mv(held)};
	}


	MaybeTransition operator()(styxe::Request::Clunk const& req) {
		if (sessionHandler.isChangesFid(req.fid)) {
			sessionHandler.dropChangesFid();
			if (auto& wait = session.newsWait()) {
				(*wait).isOver = true;
			}

			reply() << styxe::Response::Clunk{};
			return responseAfterNews();
		}

		auto const lastRead = session.endReadWaits(req.fid);  // They need the fid to read, unlike all that is with a thread
		if (!sessionHandler.clunk(req.fid)) {
			return responseNAK(GenericError::BADF, "unknown fid");
		}

		reply() << styxe::Response::Clunk{};
		auto maybeTransition = responseOk();
		if (maybeTransition) {
			(*maybeTransition).sendAfter = lastRead;
		}
		return maybeTransition;
	}


	MaybeTransition operator()(styxe::Request::Read const& req) {
		if (sessionHandler.isChangesFid(req.fid)) {
			return readChanges(req);
		}
		if (sessionHandler.isAuthFid(req.fid)) {
			return UnauthenticatedRequestVisiter::operator()(req);
		}

		auto const maybeOpened = sessionHandler.findOpened(req.fid);
		if (!maybeOpened || (*maybeOpened)->isDirectory()) {
			return readListing(req, maybeOpened ? &(*maybeOpened)->listing : nullptr);
		}

		// Case of 'regular' a file:
		auto& file = (*maybeOpened)->file;
		auto dataWriter = reply() << styxe::Response::Partial::Read{};
		auto dest = dataWriter.viewRemainder().slice(0, std::min<size_t>(req.count, maxDataSize()));

		auto isLarge = false;
		if (dest.size() >= RequestContext::MinPipedSize) {
			// Clients ask for more than small files have. A file that has data past its size is asked for all of it.
			auto const maybeSize = file.size();
			if (!maybeSize)
				return responseNAK(maybeSize.getError());
			auto const available = *maybeSize - std::min<uint64>(*maybeSize, req.offset);
			if (available > 0) {
				dest = dest.slice(0, std::min<uint64>(dest.size(), available));
			}
			isLarge = std::min<uint64>(dest.size(), available) >= RequestContext::MinPipedSize;

			if (auto maybePiped = session.takePipe(std::min<uint64>(dest.size(), available))) {
				auto maybeShared = shareContent(file, kasofs::Permissions::READ);
				if (!maybeShared)
					return responseNAK(maybeShared.getError());
				if (*maybeShared) {
					return SessionStateTransition{.work = FileWork{.reply	= FileWork::Reply::Read,
																   .content = maybeShared.moveResult(),
																   .offset	= req.offset,
																   .dest	= dest,
																   .piped	= mv(maybePiped)}};
				}
			}
		}

		if (!isLarge || !hasFileThreads()) {  // A large copy would delay all other clients
			auto maybeAtOnce = file.readAtOnce(req.offset, dest);
			if (!maybeAtOnce)
				return responseNAK(maybeAtOnce.getError());
			if (auto const& bytesRead = *maybeAtOnce) {
				dataWriter.update(*bytesRead);
				return responseOk();
			}

			if (auto waiting = waitFor(file, {tag(), req.fid, kasofs::WaitKind::Data, req.offset, req.count})) {
				return mv(*waiting);
			}
		}

		auto maybeContent = shareContent(file, kasofs::Permissions::READ);
		if (!maybeContent)
			return responseNAK(maybeContent.getError());
		if (*maybeContent) {
			return SessionStateTransition{.work = FileWork{.reply	= FileWork::Reply::Read,
														   .content = maybeContent.moveResult(),
														   .offset	= req.offset,
														   .dest	= dest}};
		}

		auto maybeOffset = file.seekRead(req.offset, kasofs::Filesystem::SeekDirection::FromStart);
		if (!maybeOffset)
			return responseNAK(maybeOffset.getError());

		auto maybeReader = file.read(dest);
		if (!maybeReader)
			return responseNAK(maybeReader.getError());
		dataWriter.update(*maybeReader);

		return responseOk();
	}


	/**
	 * Read a directory: whole stat records of its entries, as many as fit into 'count'.
	 * @param position How far the fid has read, or nullptr if it is not open. It saves going through the entries again
	 * that were read before: a client either goes on there, or starts from the beginning.
	 */
	MaybeTransition
	readListing(styxe::Request::Read const& req, SessionProtocolHandler::ListingPosition* position) {
		auto maybeOk = requiresNode(req.fid, "read");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [fidEntry, node, user] = *maybeOk;
		if (!kasofs::isDirectory(node)) {
			return responseNAK("not opened");
		}
		if (node.nLinks == 0) {
			return responseNAK(GenericError::NOENT, "read: directory was removed");
		}

		auto const start = (position && position->bytes == req.offset)
				? *position
				: SessionProtocolHandler::ListingPosition{};
		auto reached = start;
		auto& vfs = sessionHandler.vfs();
		auto dirWriter = styxe::DirListingWriter{reply(), req.count, req.offset - start.bytes};
		auto& names = session.ownerNames();  // Each record is encoded before the next one reuses the names

		auto isAll = true;
		auto maybeRead = vfs.readDirectory(user, fidEntry.nodeId, start.entry,
										   [&](kasofs::Entry const& entry, kasofs::INode const& entryNode,
											   uint64 next) {
			auto const stats = nodeStats(vfs, entry, entryNode, names);
			isAll = (sessionHandler.dialect() == Dialect::Unix)
					? dirWriter.encode(unixStats(stats, entryNode))
					: dirWriter.encode(stats);
			if (isAll) {
				reached = {start.bytes + dirWriter.bytesTraversed(), next};
			}
			return isAll;
		});
		if (!maybeRead) {
			return responseNAK(maybeRead.getError());
		}
		if (!isAll && dirWriter.bytesEncoded() == 0) {
			// No records at all would mean the end of the directory: tell the client that it is not
			return responseNAK(GenericError::INVAL, "read: bad offset, or count too small for the next entry");
		}

		if (position) {
			*position = reached;
		}
		return responseOk();
	}


	MaybeTransition operator()(styxe::Request::Write const& req) {
		if (sessionHandler.isAuthFid(req.fid)) {
			return UnauthenticatedRequestVisiter::operator()(req);
		}

		auto const maybeOpened = sessionHandler.findOpened(req.fid);
		if (!maybeOpened) {
			auto const maybeOk = requiresNode(req.fid, "write");
			if (!maybeOk)
				return responseNAK(maybeOk.getError());

			return kasofs::isDirectory(std::get<kasofs::INode>(*maybeOk))
					? responseNAK(GenericError::ISDIR, "write")
					: responseNAK("not opened");
		}
		if ((*maybeOpened)->isDirectory()) {  // Writing directories prohibited
			return responseNAK(GenericError::ISDIR, "write");
		}

		// Case of a file:
		auto& file = (*maybeOpened)->file;
		auto maybeContent = shareContent(file, kasofs::Permissions::WRITE);
		if (!maybeContent)
			return responseNAK(maybeContent.getError());
		if (*maybeContent) {
			return SessionStateTransition{.work = FileWork{.reply	= FileWork::Reply::Write,
														   .content = maybeContent.moveResult(),
														   .offset	= req.offset,
														   .data	= req.data,
														   .written = file.nodeId()}};
		}

		auto maybeOffset = file.seekWrite(req.offset, kasofs::Filesystem::SeekDirection::FromStart);
		if (!maybeOffset)
			return responseNAK(maybeOffset.getError());

		auto bytesWritten = file.write(req.data);
		if (!bytesWritten) {
			return responseNAK(bytesWritten.getError());
		}

		reply() << styxe::Response::Write{narrow_cast<styxe::size_type>(*bytesWritten)};
		return responseOk();
	}


	/**
	 * Create a file or directory in the directory 'fid' names, open it, and make 'fid' name the new file.
	 * Directories are always created. In a mounted tree so are files. In memory, regular files are created only if the
	 * server is configured with a kind of node for them, as a VFS can hold files served by several drivers.
	 */
	template <typename Response>
	MaybeTransition
	createInFid(styxe::Request::Create const& req) {
		auto const creation = sessionHandler.nextCreation();
		auto maybeOk = requiresNode(req.fid, "create");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [fidEntry, dirNode, user] = *maybeOk;
		if (!kasofs::isDirectory(dirNode)) {
			return responseNAK(GenericError::NOTDIR, "create");
		}

		if (sessionHandler.findOpened(req.fid)) {
			return responseNAK(GenericError::BADF, "create: fid is open");
		}

		if (!isValidName(req.name)) {
			return responseNAK(GenericError::INVAL, "create: invalid name");
		}

		auto const isDir	= (req.perm & std::to_underlying(styxe::DirMode::DIR)) != 0;
		auto const openMode = req.mode.mode;
		if (isDir && ((openMode & 0x03) != styxe::OpenMode::READ || (openMode & styxe::OpenMode::TRUNC) != 0)) {
			return responseNAK(GenericError::ISDIR, "create: a directory can only be opened for reading");
		}

		auto& vfs = sessionHandler.vfs();
		auto const dirId = fidEntry.nodeId;
		auto const isInTree = kasofs::Vfs::isInTree(dirId);
		auto const& newFileKind = config.newFileKind;
		if (!isDir && !isInTree && !newFileKind) {
			return responseNAK(GenericError::PERM, "create: server does not create files");
		}

		// The new node's permissions are limited by the directory's, as 9P requires. In memory, Vfs::mknode does it.
		// Linux clients have no such rule: they apply the umask of the process.
		auto perms = kasofs::FilePermissions{req.perm & 0777};
		if (isInTree && sessionHandler.dialect() != Dialect::Linux) {
			auto const limited = isDir ? 0777U : 0666U;
			perms.value &= ~limited | (dirNode.permissions.value & limited);
		}

		auto const created = NewFile{req.fid, dirId, req.name, modeToOp(req.mode),
									 (openMode & styxe::OpenMode::RCLOSE) != 0, creation};
		if (isInTree && !isDir) {
			// If the session has ended, there is no fid any more to remove the file with
			auto onEnded = [&vfs, &log = creations(), &memory = buffers(), user, created](
									kasofs::Result<kasofs::File>&& maybeFile) {
				if (maybeFile && created.removesOnClunk) {
					vfs.unlink(user, created.dirId, created.name);
				} else if (maybeFile) {
					log.note(created.creation, maybeFile.unwrap().nodeId(), vfs, memory);
				}
			};
			return whenDone(vfs.beginCreateFile(dirId, req.name, user, perms, created.op),
							[created](StyxeRequestVisiter& visiter, kasofs::Result<kasofs::File>&& maybeFile) {
				return visiter.onCreated<Response>(created, mv(maybeFile));
			}, mv(onEnded));
		}
		if (isDir) {
			return whenDone(vfs.beginCreateDirectory(dirId, req.name, user, perms),
							[created](StyxeRequestVisiter& visiter, kasofs::Result<kasofs::INode::Id>&& maybeId) {
				return maybeId ? visiter.openCreated<Response>(created, *maybeId)
							   : visiter.responseNAK(maybeId.getError());
			});
		}

		auto const maybeId = vfs.mknode(dirId, req.name, (*newFileKind).fsId, (*newFileKind).nodeType, user, perms);
		return maybeId ? openCreated<Response>(created, *maybeId) : responseNAK(maybeId.getError());
	}

	/// What a create request asks for.
	struct NewFile {
		styxe::Fid			fid;
		kasofs::INode::Id	dirId;
		StringView			name;
		kasofs::Permissions	op;
		bool				removesOnClunk{false};
		CreationLog::Request creation{};
	};

	template <typename Response>
	MaybeTransition
	openCreated(NewFile const& created, kasofs::INode::Id id) {
		auto& vfs = sessionHandler.vfs();
		auto opened = vfs.open(sessionHandler.user(), id, created.op);
		if (!opened) {  // The file can not be opened as asked: do not leave it behind.
			vfs.unlink(sessionHandler.user(), created.dirId, created.name);
		}
		return onCreated<Response>(created, mv(opened));
	}

	/// Make the fid name the file that was created.
	template <typename Response>
	MaybeTransition
	onCreated(NewFile const& created, kasofs::Result<kasofs::File>&& maybeFile) {
		if (!maybeFile) {
			return responseNAK(maybeFile.getError());
		}

		auto& vfs = sessionHandler.vfs();
		auto const nodeId = maybeFile.unwrap().nodeId();
		auto const maybeStats = maybeFile.unwrap().stat();
		if (!maybeStats) {
			vfs.unlink(sessionHandler.user(), created.dirId, created.name);
			return responseNAK(maybeStats.getError());
		}

		auto const maybeLink = vfs.lookup(created.dirId, created.name);
		sessionHandler.forget(created.fid);
		sessionHandler.hashFid(created.fid, SessionProtocolHandler::FidEntry{
								   nodeId, created.dirId, maybeLink ? (*maybeLink).linkId : kasofs::NoLink});
		sessionHandler.addOpened(created.fid, maybeFile.moveResult(), (*maybeStats).kind);
		if (created.removesOnClunk) {  // The creator may remove what it created
			sessionHandler.removeOnClunk(created.fid);
		}
		creations().note(created.creation, nodeId, vfs, buffers());

		reply() << Response{nodeToQid(nodeId, *maybeStats), 0};
		return responseOk();
	}

	MaybeTransition operator()(styxe::Request::Create const& req) { return createInFid<styxe::Response::Create>(req); }


	MaybeTransition operator()(styxe::Request::Remove const& req) {
		auto const maybeEntry = sessionHandler.entryByFid(req.fid);
		if (!maybeEntry) {
			return responseNAK(GenericError::BADF, "remove");
		}

		session.endReadWaits(req.fid);
		auto const fidEntry = *maybeEntry;
		if (fidEntry.isRoot()) {  // The attached root has no directory to be removed from
			sessionHandler.forget(req.fid);
			return responseNAK(GenericError::PERM, "remove: root");
		}

		auto const maybeName = sessionHandler.linkName(fidEntry);
		if (!maybeName) {  // Another session removed the link
			sessionHandler.forget(req.fid);
			return responseNAK(GenericError::NOENT, "remove");
		}

		// Remove clunks the fid, even if the file could not be removed. The directory is held until the file is gone
		auto name = NameCopy{*maybeName};
		auto removal = sessionHandler.vfs().beginUnlink(sessionHandler.user(), fidEntry.parentId, name.view());
		return whenDone(mv(removal), [name = mv(name), fid = req.fid](StyxeRequestVisiter& visiter,
																	  kasofs::Result<void>&& result) {
			visiter.sessionHandler.forget(fid);
			if (!result) {
				return visiter.responseNAK(result.getError());
			}

			visiter.reply() << styxe::Response::Remove{};
			return visiter.responseOk();
		});
	}


	/**
	 * Change a file's name, length, permissions or modification time. Fields set to 9P's "don't touch" values
	 * are left alone. Owner, group and the fields that 9P does not allow to change can not be changed.
	 *
	 * Every check that can be made in advance is made before anything changes. Then the length is changed, as the
	 * file's driver may not support it, then the name, then the permissions and modification time.
	 */
	MaybeTransition operator()(styxe::Request::WStat const& req) {
		auto maybeOk = requiresNode(req.fid, "wstat");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [fidEntry, node, user] = *maybeOk;
		auto const& stat = req.stat;
		auto const nodeId = fidEntry.nodeId;

		if (!isDontTouch(stat.type) || !isDontTouch(stat.dev) || !isDontTouch(stat.qid) || !isDontTouch(stat.atime)
			|| !stat.uid.empty() || !stat.gid.empty() || !stat.muid.empty()) {
			return responseNAK(GenericError::PERM, "wstat: field can not be changed");
		}

		auto const isOwner = (user.uid == node.owner.uid);
		Optional<kasofs::FilePermissions> newPermissions;
		if (!isDontTouch(stat.mode)) {
			if (!isOwner) {
				return responseNAK(GenericError::PERM, "wstat: mode");
			}

			auto const isDir = (stat.mode & std::to_underlying(styxe::DirMode::DIR)) != 0;
			if (isDir != kasofs::isDirectory(node)) {
				return responseNAK(GenericError::INVAL, "wstat: directory bit can not be changed");
			}

			newPermissions = kasofs::FilePermissions{stat.mode & 0777};
		}

		Optional<uint32> newMtime;
		if (!isDontTouch(stat.mtime)) {
			if (!isOwner) {
				return responseNAK(GenericError::PERM, "wstat: mtime");
			}

			newMtime = stat.mtime;
		}

		// A new length needs write permission to the file: open it to check.
		auto& vfs = sessionHandler.vfs();
		auto const resizes = !isDontTouch(stat.length) && stat.length != node.dataSize;
		Optional<kasofs::File> fileToResize;
		if (resizes) {
			if (kasofs::isDirectory(node)) {
				return responseNAK(GenericError::ISDIR, "wstat: length of a directory");
			}

			auto maybeFile = vfs.open(user, nodeId, kasofs::Permissions::WRITE);
			if (!maybeFile) {
				return responseNAK(maybeFile.getError());
			}
			fileToResize = maybeFile.moveResult();
		}

		// A new name needs write permission to the directory and a name that is free.
		Optional<NameCopy> oldName;	 // The VFS changes its own one before it tells others what was renamed
		if (!stat.name.empty()) {
			if (fidEntry.isRoot()) {
				if (!stat.name.equals("/")) {
					return responseNAK(GenericError::PERM, "wstat: root can not be renamed");
				}
			} else {
				auto const maybeName = sessionHandler.linkName(fidEntry);
				if (!maybeName) {  // Another session removed the link
					return responseNAK(GenericError::NOENT, "wstat");
				}

				if (!stat.name.equals(*maybeName)) {
					if (!isValidName(stat.name)) {
						return responseNAK(GenericError::INVAL, "wstat: invalid name");
					}

					auto const maybeDir = vfs.nodeById(fidEntry.parentId);
					if (!maybeDir || !vfs.userCan(user, *maybeDir, kasofs::Permissions::WRITE)) {
						return responseNAK(GenericError::PERM, "wstat: rename");
					}

					if (vfs.lookup(fidEntry.parentId, stat.name)) {
						return responseNAK(GenericError::EXIST, "wstat: rename");
					}

					oldName = NameCopy{*maybeName};
				}
			}
		}

		if (fileToResize) {
			auto resized = (*fileToResize).truncate(stat.length);
			if (!resized) {
				return responseNAK(resized.getError());
			}
		}

		if (oldName) {
			auto renamed = vfs.rename(user, fidEntry.parentId, (*oldName).view(), stat.name);
			if (!renamed) {
				return responseNAK(renamed.getError());
			}
		}

		if (newPermissions || newMtime) {
			// The node as it is now: resizing changed its size and version
			auto maybeNode = vfs.nodeById(nodeId);
			if (!maybeNode) {
				return responseNAK(GenericError::NOENT, "wstat");
			}

			auto updated = *maybeNode;
			if (newPermissions) updated.permissions = *newPermissions;
			if (newMtime) updated.mtime = *newMtime;

			auto result = vfs.updateNode(nodeId, updated);
			if (!result) {
				return responseNAK(result.getError());
			}
		}

		reply() << styxe::Response::WStat{};
		return responseOk();
	}


	/// 9P2000.u create: special files, which the extension string describes, are not served.
	MaybeTransition operator()(styxe::_9P2000U::Request::Create const& req) {
		constexpr auto SpecialFile =
			std::to_underlying(styxe::DirMode::SYMLINK) | std::to_underlying(styxe::DirMode::DEVICE) |
			std::to_underlying(styxe::DirMode::NAMEDPIPE) | std::to_underlying(styxe::DirMode::SOCKET);
		if ((req.perm & SpecialFile) != 0 || !req.extension.empty()) {
			return responseNAK(GenericError::PERM, "create: special files are not supported");
		}

		return (*this)(static_cast<styxe::Request::Create const&>(req));
	}

	/// 9P2000.u wstat: numeric owner ids can not be changed, like the owner names.
	MaybeTransition operator()(styxe::_9P2000U::Request::WStat const& req) {
		auto const& stat = req.stat;
		if (!isDontTouch(stat.n_uid) || !isDontTouch(stat.n_gid) || !isDontTouch(stat.n_muid)
			|| !stat.extension.empty()) {
			return responseNAK(GenericError::PERM, "wstat: field can not be changed");
		}

		return (*this)(styxe::Request::WStat{req.fid, static_cast<styxe::Stat const&>(stat)});
	}


	/**
	 * Walk from a fid's file along a path. The qids of the elements walked are recorded in 'walked', also when
	 * the walk fails part way. '..' of the attached tree's root is the root: a client can not leave its tree.
	 */
	template <typename Path>
	apsio::Result<SessionProtocolHandler::FidEntry>
	walkFrom(SessionProtocolHandler::FidEntry from, Path const& path, styxe::Response::Walk& walked) {
		auto& vfs = sessionHandler.vfs();
		auto const user = sessionHandler.user();
		auto const treeId = sessionHandler.treeId();
		auto parentId = from.parentId;
		auto currentId = from.nodeId;
		auto linkId = from.linkId;

		InplaceVector<StringView, styxe::kMaxWalkElements> names;
		for (auto name : path) {
			if (!names.push_back(name)) {
				return makeError(GenericError::INVAL, "walk: too many path elements");
			}
		}

		auto const addQid = [&walked](kasofs::INode::Id id, kasofs::INode const& node) {
			static_cast<void>(walked.qids.push_back(nodeToQid(id, node)));
		};
		auto const isParent = [](StringView name) { return kasofs::Vfs::kParentDir.equals(name); };
		auto const* const end = names.end();
		for (auto const* next = names.begin(); next != end;) {
			if (!isParent(*next)) {  // Walk down as far as possible at once: each walk looks at the node it starts from
				auto const* const last = std::ranges::find_if(next, end, isParent);
				auto step = vfs.walk(user, currentId, arrayView(next, static_cast<size_t>(last - next)),
									 [&](kasofs::Entry const& entry, kasofs::INode const& node) {
					if (!kasofs::Vfs::kThisDir.equals(entry.name)) {
						parentId = currentId;
						linkId = entry.linkId;
					}
					currentId = entry.nodeId;
					addQid(currentId, node);
				});
				if (!step) {
					return step.moveError();
				}
				next = last;
				continue;
			}

			++next;
			if (currentId == treeId) {
				auto const maybeNode = vfs.nodeById(currentId);
				if (!maybeNode) {
					return makeError(GenericError::NOENT, "walk");
				}
				addQid(currentId, *maybeNode);
				parentId = currentId;
				linkId = kasofs::NoLink;
				continue;
			}

			StringView const parent[] = {kasofs::Vfs::kParentDir};
			auto step = vfs.walk(user, currentId, parent, [&](kasofs::Entry const& entry, kasofs::INode const& node) {
				currentId = entry.nodeId;
				addQid(currentId, node);
			});
			if (!step) {
				return step.moveError();
			}

			// The parent of a directory is where it is linked from
			parentId = (currentId == treeId)
					? treeId
					: vfs.parentOf(currentId).orElse(currentId);
			auto const maybeLink = vfs.entryOf(parentId, currentId);  // The one link to the directory
			linkId = maybeLink ? (*maybeLink).linkId : kasofs::NoLink;
		}

		return Ok(SessionProtocolHandler::FidEntry{currentId, parentId, linkId});
	}


	/// Walk from 'fid' along the path and open the file reached: the walk and open of 9P2000.e short IO.
	apsio::Result<kasofs::File>
	walkAndOpen(styxe::Fid fid, styxe::WalkPath const& path, kasofs::Permissions op) {
		auto const maybeEntry = sessionHandler.entryByFid(fid);
		if (!maybeEntry) {
			return makeError(GenericError::BADF, "short IO: not attached fid");
		}

		styxe::Response::Walk walked{};
		auto maybeTarget = walkFrom(*maybeEntry, path, walked);
		if (!maybeTarget) {
			return maybeTarget.moveError();
		}

		auto const maybeNode = sessionHandler.vfs().nodeById((*maybeTarget).nodeId);
		if (!maybeNode) {
			return makeError(GenericError::NOENT, "short IO");
		}
		if (kasofs::isDirectory(*maybeNode)) {
			return makeError(GenericError::ISDIR, "short IO");
		}

		return sessionHandler.vfs().open(sessionHandler.user(), (*maybeTarget).nodeId, op);
	}


	/// 9P2000.e short read: walk to a file, open it, and read it whole into the response.
	MaybeTransition operator()(styxe::_9P2000E::Request::ShortRead const& req) {
		auto maybeFile = walkAndOpen(req.fid, req.path, kasofs::Permissions::READ);
		if (!maybeFile) {
			return responseNAK(maybeFile.getError());
		}

		// The whole file must fit into one response, after the message header and the data's 4-byte count.
		auto const capacity = std::min<size_t>(MaxShortReadSize, maxDataSize());
		byte data[MaxShortReadSize + 1];
		auto dest = wrapMemory(data, capacity + 1);  // One byte more tells a file that does not fit

		auto& file = *maybeFile;
		size_t bytesRead = 0;
		while (bytesRead < dest.size()) {
			auto maybeRead = file.read(dest.slice(bytesRead, dest.size()));
			if (!maybeRead) {
				return responseNAK(maybeRead.getError());
			}
			if (*maybeRead == 0) {  // End of the file
				break;
			}
			bytesRead += *maybeRead;
		}

		if (bytesRead > capacity) {
			return responseNAK(GenericError::FBIG, "short read: file does not fit into a message");
		}

		reply() << styxe::_9P2000E::Response::ShortRead{wrapMemory(data, bytesRead)};
		return responseOk();
	}


	/// 9P2000.e short write: walk to a file, open it truncated, and write the data.
	MaybeTransition operator()(styxe::_9P2000E::Request::ShortWrite const& req) {
		auto maybeFile = walkAndOpen(req.fid, req.path, kasofs::Permissions::WRITE);
		if (!maybeFile) {
			return responseNAK(maybeFile.getError());
		}

		auto& file = *maybeFile;
		auto truncated = file.truncate(0);
		if (!truncated) {
			return responseNAK(truncated.getError());
		}

		auto written = file.write(req.data);
		if (!written) {
			return responseNAK(written.getError());
		}

		reply() << styxe::_9P2000E::Response::ShortWrite{narrow_cast<styxe::size_type>(*written)};
		return responseOk();
	}


	//------------------------------------------------------------------------------------------------------------------
	// 9P2000.L: Linux file operations. Walk, read, write, clunk, remove and flush are the base protocol's.
	//------------------------------------------------------------------------------------------------------------------

	MaybeTransition operator()(styxe::_9P2000L::Request::LOpen const& req) {
		return openFid<styxe::_9P2000L::Response::LOpen>(styxe::Request::Open{req.fid, openModeOf(req.flags)});
	}

	MaybeTransition operator()(styxe::_9P2000L::Request::LCreate const& req) {
		return createInFid<styxe::_9P2000L::Response::LCreate>(
				styxe::Request::Create{req.fid, req.name, req.mode & 0777, openModeOf(req.flags)});
	}

	/// Create a directory. Unlike create, the fid keeps naming the parent directory.
	MaybeTransition operator()(styxe::_9P2000L::Request::MkDir const& req) {
		auto const creation = sessionHandler.nextCreation();
		auto maybeOk = requiresNode(req.dfid, "mkdir");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [dirEntry, dirNode, user] = *maybeOk;
		if (!kasofs::isDirectory(dirNode)) {
			return responseNAK(GenericError::NOTDIR, "mkdir");
		}
		if (!isValidName(req.name)) {
			return responseNAK(GenericError::INVAL, "mkdir: invalid name");
		}

		return makeNode<styxe::_9P2000L::Response::MkDir>(
				sessionHandler.vfs().beginCreateDirectory(dirEntry.nodeId, req.name, user,
														  kasofs::FilePermissions{req.mode & 0777}), creation);
	}

	/// Do an operation that makes a node which is not opened, and remember which request that was.
	template <typename Response>
	MaybeTransition
	makeNode(kasofs::Vfs::Operation<kasofs::INode::Id>&& operation, CreationLog::Request creation) {
		return whenDone(mv(operation),
						[creation](StyxeRequestVisiter& visiter, kasofs::Result<kasofs::INode::Id>&& maybeId) {
			if (maybeId) {
				visiter.creations().note(creation, *maybeId, visiter.sessionHandler.vfs(), visiter.buffers());
			}
			return visiter.onNodeCreated<Response>(mv(maybeId));
		}, [creation, &log = creations(), &vfs = sessionHandler.vfs(), &memory = buffers()](
				kasofs::Result<kasofs::INode::Id>&& maybeId) {
			if (maybeId) {
				log.note(creation, *maybeId, vfs, memory);
			}
		});
	}

	/// Tell the client the qid of a node that was created and not opened.
	template <typename Response>
	MaybeTransition
	onNodeCreated(kasofs::Result<kasofs::INode::Id>&& maybeId) {
		if (!maybeId) {
			return responseNAK(maybeId.getError());
		}

		auto const maybeNode = sessionHandler.vfs().nodeById(*maybeId);
		if (!maybeNode) {
			return responseNAK(GenericError::IO, "create");
		}

		reply() << Response{nodeToQid(*maybeId, *maybeNode)};
		return responseOk();
	}

	/**
	 * If the client is told of changes, all that are known until now are sent before this is answered. A file is watched
	 * before its attributes are read, so that no change is missed in between.
	 */
	MaybeTransition operator()(styxe::_9P2000L::Request::GetAttr const& req) {
		auto* const feed = sessionHandler.changeFeed();
		auto isWatched = false;
		if (feed) {
			feed->takeChanges();
			if (auto const maybeWatched = sessionHandler.entryByFid(req.fid);
				maybeWatched && (req.request_mask & WatchAttribute) != 0) {
				isWatched = feed->watch(req.fid, (*maybeWatched).nodeId);
			}
		}

		auto maybeOk = requiresFile(req.fid, "getattr");
		if (!maybeOk) {
			if (isWatched) {
				feed->unwatch(req.fid);
			}
			return responseNAK(maybeOk.getError());
		}

		auto [entry, node, user] = *maybeOk;
		styxe::_9P2000L::Response::GetAttr attr{};
		attr.qid = nodeToQid(entry.nodeId, node);
		attr.valid = styxe::_9P2000L::AttributesMask::GET_BASIC | (isWatched ? WatchAttribute : 0);
		attr.mode = Linux::fileType(node.kind) | (node.permissions.value & 0777);
		attr.uid = node.owner.uid;
		attr.gid = node.owner.gid;
		attr.nlink = node.nLinks;
		attr.size = node.dataSize;
		attr.blksize = Linux::BlockSize;
		attr.blocks = (node.dataSize + 511) / 512;
		attr.atime_sec = node.atime;
		attr.mtime_sec = node.mtime;
		attr.atime_nsec = node.atimeNsec;
		attr.mtime_nsec = node.mtimeNsec;
		attr.ctime_sec = node.mtime;  // Status changes are not tracked
		attr.ctime_nsec = node.mtimeNsec;
		if (isWatched) {
			feed->setQid(entry.nodeId, attr.qid);
		}

		reply() << attr;
		return (feed && feed->hasNews()) ? responseAfterNews() : responseOk();
	}

	/**
	 * Change a file's permissions, size or times. Owner and group can not be changed. Every check that can be made
	 * in advance is made before anything changes, then the size is changed, then the rest.
	 */
	MaybeTransition operator()(styxe::_9P2000L::Request::SetAttr const& req) {
		using Mask = styxe::_9P2000L::SetAttributesMaks;
		auto maybeOk = requiresFile(req.fid, "setattr");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [entry, node, user] = *maybeOk;
		auto const sets = [&req](uint32 bit) { return (req.valid & bit) != 0; };
		if ((sets(Mask::SET_UID) && req.uid != node.owner.uid) || (sets(Mask::SET_GID) && req.gid != node.owner.gid)) {
			return responseNAK(GenericError::PERM, "setattr: owner can not be changed");
		}

		auto const isOwner = (user.uid == node.owner.uid);
		auto const changesTimes = sets(Mask::SET_ATIME) || sets(Mask::SET_MTIME);
		auto const setsGivenTimes = sets(Mask::SET_ATIME_SET) || sets(Mask::SET_MTIME_SET);
		if ((sets(Mask::SET_MODE) || (changesTimes && setsGivenTimes)) && !isOwner) {
			return responseNAK(GenericError::PERM, "setattr");
		}
		// Touch needs write
		if (changesTimes && !isOwner && !sessionHandler.vfs().userCan(user, node, kasofs::Permissions::WRITE)) {
			return responseNAK(GenericError::ACCES, "setattr: times");
		}

		auto& vfs = sessionHandler.vfs();
		if (sets(Mask::SET_SIZE) && req.size != node.dataSize) {
			if (kasofs::isDirectory(node)) {
				return responseNAK(GenericError::ISDIR, "setattr: size");
			}

			// A file that was unlinked can not be opened anew, but it can be resized through the fid that has it open.
			auto const maybeOpened = sessionHandler.findOpened(req.fid);
			auto resized = (node.nLinks == 0 && maybeOpened)
					? (*maybeOpened)->file.truncate(req.size)
					: vfs.open(user, entry.nodeId, kasofs::Permissions::WRITE)
							.then([&req](kasofs::File&& file) { return file.truncate(req.size); });
			if (!resized) {
				return responseNAK(resized.getError());
			}
		}

		if (sets(Mask::SET_MODE) || changesTimes) {
			auto maybeNow = requiresFile(req.fid, "setattr");  // As it is now: resizing changed it
			if (!maybeNow) {
				return responseNAK(maybeNow.getError());
			}

			auto updated = std::get<kasofs::INode>(*maybeNow);
			auto const now = std::chrono::system_clock::now().time_since_epoch();
			auto const nowSec = std::chrono::duration_cast<std::chrono::seconds>(now);
			auto const nowNsec = std::chrono::duration_cast<std::chrono::nanoseconds>(now - nowSec);
			if (sets(Mask::SET_MODE)) updated.permissions = kasofs::FilePermissions{req.mode & 0777};
			if (sets(Mask::SET_ATIME)) {
				auto const isGiven = sets(Mask::SET_ATIME_SET);
				updated.atime = static_cast<uint32>(isGiven ? req.atime_sec : static_cast<uint64>(nowSec.count()));
				updated.atimeNsec = static_cast<uint32>(isGiven ? req.atime_nsec : static_cast<uint64>(nowNsec.count()));
			}
			if (sets(Mask::SET_MTIME)) {
				auto const isGiven = sets(Mask::SET_MTIME_SET);
				updated.mtime = static_cast<uint32>(isGiven ? req.mtime_sec : static_cast<uint64>(nowSec.count()));
				updated.mtimeNsec = static_cast<uint32>(isGiven ? req.mtime_nsec : static_cast<uint64>(nowNsec.count()));
			}

			auto result = vfs.updateNode(entry.nodeId, updated);
			if (!result) {
				return responseNAK(result.getError());
			}
		}

		reply() << styxe::_9P2000L::Response::SetAttr{};
		return responseOk();
	}

	/// Directory entries from the offset, which an earlier response gave with an entry, as many as fit into 'count'.
	MaybeTransition operator()(styxe::_9P2000L::Request::ReadDir const& req) {
		auto maybeOk = requiresNode(req.fid, "readdir");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [entry, node, user] = *maybeOk;
		if (!kasofs::isDirectory(node)) {
			return responseNAK(GenericError::NOTDIR, "readdir");
		}
		if (node.nLinks == 0) {
			return responseNAK(GenericError::NOENT, "readdir: directory was removed");
		}

		auto& vfs = sessionHandler.vfs();
		// Entries are encoded into a buffer that fits the response: the data's count takes 4 bytes.
		byte buffer[MaxListingSize];
		auto const limit = std::min<size_t>({sizeof(buffer), req.count, maxDataSize()});
		auto dataWriter = ByteWriter{wrapMemory(buffer, limit)};
		auto encoder = styxe::Encoder{dataWriter};

		// The kind and the identity of a file are enough: only the version in its qid would need more
		auto isAll = true;
		auto maybeRead = vfs.readDirectory(user, entry.nodeId, req.offset,
										   [&](kasofs::Entry const& dirEntry, kasofs::INode const& dirNode, uint64 next) {
			auto qid = nodeToQid(dirEntry.nodeId, dirNode);
			qid.version = 0;
			auto const record = styxe::_9P2000L::DirEntry{
					qid,
					next,
					static_cast<byte>(Linux::fileType(dirNode.kind) >> 12),  // As IFTODT(3) does
					dirEntry.name};
			auto const recordSize = 13 + sizeof(uint64) + sizeof(byte) + sizeof(uint16) + dirEntry.name.size();
			isAll = (dataWriter.remaining() >= recordSize);
			if (isAll) {
				encoder << record;
			}
			return isAll;
		}, kasofs::EntryDetail::Kind);
		if (!maybeRead) {
			return responseNAK(maybeRead.getError());
		}
		if (!isAll && dataWriter.position() == 0) {  // No entries at all would mean the end of the directory
			return responseNAK(GenericError::INVAL, "readdir: count too small for the next entry");
		}

		reply() << styxe::_9P2000L::Response::ReadDir{dataWriter.viewWritten()};
		return responseOk();
	}

	MaybeTransition operator()(styxe::_9P2000L::Request::StatFS const& req) {
		auto maybeOk = requiresNode(req.fid, "statfs");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		styxe::_9P2000L::Response::StatFS stats{};
		stats.type = Linux::V9fsMagic;
		stats.bsize = Linux::BlockSize;
		stats.files = sessionHandler.vfs().size();
		if (auto const maybeSpace = sessionHandler.vfs().space(std::get<0>(*maybeOk).nodeId)) {
			auto const& space = *maybeSpace;
			stats.bsize = narrow_cast<uint32>(space.blockSize);
			stats.blocks = space.blocks;
			stats.bfree = space.freeBlocks;
			stats.bavail = space.availableBlocks;
			stats.files = space.files;
			stats.ffree = space.freeFiles;
		}
		stats.namelen = Linux::MaxNameLength;

		reply() << stats;
		return responseOk();
	}

	/// Make a file's data durable. Only the file's driver can promise that: without its support, this is an error.
	MaybeTransition operator()(styxe::_9P2000L::Request::FSync const& req) {
		auto const maybeOpened = sessionHandler.findOpened(req.fid);
		if (!maybeOpened) {
			return responseNAK(GenericError::BADF, "fsync: not opened");
		}

		auto& file = (*maybeOpened)->file;
		if (auto waiting = waitFor(file, {tag(), req.fid, kasofs::WaitKind::Sync})) {
			return mv(*waiting);
		}

		auto maybeContent = shareContent(file, file.mode());
		if (!maybeContent) {
			return responseNAK(maybeContent.getError());
		}
		if (*maybeContent) {
			return SessionStateTransition{
				.work = FileWork{.reply = FileWork::Reply::FSync, .content = maybeContent.moveResult()}};
		}

		auto synced = file.sync();
		if (!synced) {
			return responseNAK(synced.getError());
		}

		reply() << styxe::_9P2000L::Response::FSync{};
		return responseOk();
	}

	MaybeTransition operator()(styxe::_9P2000L::Request::UnlinkAt const& req) {
		auto maybeOk = requiresNode(req.dfid, "unlinkat");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		auto [dirEntry, dirNode, user] = *maybeOk;
		auto& vfs = sessionHandler.vfs();
		auto const maybeEntry = vfs.lookup(dirEntry.nodeId, req.name);
		if (!maybeEntry) {
			return responseNAK(GenericError::NOENT, "unlinkat");
		}

		auto const maybeNode = vfs.nodeById((*maybeEntry).nodeId);
		auto const isDir = maybeNode && kasofs::isDirectory(*maybeNode);
		auto const removesDirectory = (req.flags & Linux::RemoveDirectory) != 0;
		if (removesDirectory && !isDir) {
			return responseNAK(GenericError::NOTDIR, "unlinkat");
		}
		if (!removesDirectory && isDir) {
			return responseNAK(GenericError::ISDIR, "unlinkat");
		}

		return respondWhenDone<styxe::_9P2000L::Response::UnlinkAt>(vfs.beginUnlink(user, dirEntry.nodeId, req.name));
	}

	MaybeTransition operator()(styxe::_9P2000L::Request::RenameAt const& req) {
		auto maybeOldDir = requiresNode(req.olddirfid, "renameat");
		if (!maybeOldDir)
			return responseNAK(maybeOldDir.getError());
		auto maybeNewDir = requiresNode(req.newdirfid, "renameat");
		if (!maybeNewDir)
			return responseNAK(maybeNewDir.getError());

		auto const oldDirId = std::get<0>(*maybeOldDir).nodeId;
		auto const newDirId = std::get<0>(*maybeNewDir).nodeId;
		return respondWhenDone<styxe::_9P2000L::Response::RenameAt>(
				beginRename(std::get<2>(*maybeOldDir), oldDirId, req.oldname, newDirId, req.newname));
	}

	MaybeTransition operator()(styxe::_9P2000L::Request::Rename const& req) {
		auto maybeOk = requiresNode(req.fid, "rename");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());
		auto maybeNewDir = requiresNode(req.dfid, "rename");
		if (!maybeNewDir)
			return responseNAK(maybeNewDir.getError());

		auto [entry, node, user] = *maybeOk;
		if (entry.isRoot()) {
			return responseNAK(GenericError::PERM, "rename: root");
		}

		auto const maybeName = sessionHandler.linkName(entry);
		if (!maybeName) {
			return responseNAK(GenericError::NOENT, "rename");
		}

		auto oldName = NameCopy{*maybeName};
		auto renaming = beginRename(user, entry.parentId, oldName.view(), std::get<0>(*maybeNewDir).nodeId, req.name);
		return whenDone(mv(renaming), [oldName = mv(oldName)](StyxeRequestVisiter& visiter, kasofs::Result<void>&& result) {
			if (!result) {
				return visiter.responseNAK(result.getError());
			}

			visiter.reply() << styxe::_9P2000L::Response::Rename{};
			return visiter.responseOk();
		});
	}

	/// Hard link to a file. Directories can not be linked: a directory has one parent.
	MaybeTransition operator()(styxe::_9P2000L::Request::Link const& req) {
		auto maybeDir = requiresNode(req.dfid, "link");
		if (!maybeDir)
			return responseNAK(maybeDir.getError());
		auto maybeTarget = requiresNode(req.fid, "link");
		if (!maybeTarget)
			return responseNAK(maybeTarget.getError());

		auto [dirEntry, dirNode, user] = *maybeDir;
		auto const& [targetEntry, targetNode, targetUser] = *maybeTarget;
		if (kasofs::isDirectory(targetNode)) {
			return responseNAK(GenericError::PERM, "link: directory");
		}
		if (targetNode.nLinks == 0) {  // Still open, but no longer in the tree
			return responseNAK(GenericError::NOENT, "link");
		}
		if (!isValidName(req.name)) {
			return responseNAK(GenericError::INVAL, "link: invalid name");
		}

		return respondWhenDone<styxe::_9P2000L::Response::Link>(
				sessionHandler.vfs().beginLink(user, req.name, dirEntry.nodeId, targetEntry.nodeId));
	}

	/**
	 * Advisory byte-range locks, @see LockTable. A lock that another process holds is reported as blocked, and the
	 * client asks again. If it says that it waits, that is only done after a while, @see BaseConfig::lockWait. Locks
	 * are released with the fid they were taken through. They can be kept for a client that has lost its connection,
	 * see docs/kept-locks.md.
	 */
	MaybeTransition operator()(styxe::_9P2000L::Request::Lock const& req) {
		using styxe::_9P2000L::LockStatus;
		using styxe::_9P2000L::LockType;

		auto maybeLock = lockOf(req, "lock");
		if (!maybeLock) {
			return responseNAK(maybeLock.getError());
		}

		auto& locks = sessionHandler.locks();
		auto const& lock = *maybeLock;
		if (req.type == LockType::Unlock) {
			auto released = locks.release(lock.nodeId, lock.range, lock.owner, config.maxLocks);
			if (!released) {
				return responseNAK(released.getError());
			}

			reply() << styxe::_9P2000L::Response::Lock{LockStatus::SUCCESS};
			return responseOk();
		}

		auto const now = this->now();
		if ((req.flags & styxe::_9P2000L::LockFlags::RECLAIM) != 0) {
			auto const isRecent = (req.flags & LockTable::RecentFlag) != 0;
			auto const maybeReclaimed = locks.reclaim(mv(*maybeLock), config.maxLocks, isRecent, now);
			if (!maybeReclaimed) {
				return responseNAK(maybeReclaimed.getError());
			}

			reply() << styxe::_9P2000L::Response::Lock{*maybeReclaimed ? LockStatus::SUCCESS : LockStatus::Failed};
			return responseOk();
		}

		auto const maybeAcquired = locks.acquire(lock, config.maxLocks);
		if (!maybeAcquired) {
			return responseNAK(maybeAcquired.getError());
		}
		if (*maybeAcquired) {
			locks.noteTaken(lock, now);
		} else if ((req.flags & styxe::_9P2000L::LockFlags::BLOCK) != 0 && session.awaitLock(tag(), lock)) {
			auto held	= SessionStateTransition{};
			held.isHeld = true;
			return held;
		}

		reply() << styxe::_9P2000L::Response::Lock{*maybeAcquired ? LockStatus::SUCCESS : LockStatus::BLOCKED};
		return responseOk();
	}

	/// Tell which lock, if any, keeps the given one from being taken.
	MaybeTransition operator()(styxe::_9P2000L::Request::GetLock const& req) {
		using styxe::_9P2000L::LockType;

		auto maybeLock = lockOf(req, "getlock");
		if (!maybeLock) {
			return responseNAK(maybeLock.getError());
		}

		if (auto const* held = sessionHandler.locks().findConflict(*maybeLock)) {
			auto const range = held->range;
			auto const isToEndOfFile = (range.last == std::numeric_limits<uint64>::max());
			auto const& clientId = held->owner.clientId;
			reply() << styxe::_9P2000L::Response::GetLock{
					held->isExclusive ? LockType::WriteLock : LockType::ReadLock,
					range.first,
					isToEndOfFile ? 0 : range.last - range.first + 1,
					held->owner.processId,
					StringView{clientId.data(), static_cast<StringView::size_type>(clientId.size())}};
			return responseOk();
		}

		reply() << styxe::_9P2000L::Response::GetLock{LockType::Unlock,
													  req.start, req.length, req.proc_id, req.client_id};
		return responseOk();
	}

	/// The lock that a request is about.
	template <typename LockRequest>
	apsio::Result<LockTable::Lock>
	lockOf(LockRequest const& req, StringLiteral tag) {
		using styxe::_9P2000L::LockType;

		auto const maybeEntry = sessionHandler.entryByFid(req.fid);
		if (!maybeEntry || !sessionHandler.findOpened(req.fid)) {
			return makeError(GenericError::BADF, tag);
		}
		if (req.type != LockType::ReadLock && req.type != LockType::WriteLock && req.type != LockType::Unlock) {
			return makeError(GenericError::INVAL, tag);
		}
		if (req.client_id.size() > Linux::MaxNameLength) {  // A host name: the server keeps a copy
			return makeError(GenericError::INVAL, tag);
		}

		auto maybeRange = LockTable::makeRange(req.start, req.length);
		if (!maybeRange) {
			return maybeRange.moveError();
		}

		auto path = uint64{0};
		if (sessionHandler.locks().isStarting(now())) {  // The disk is asked for the node
			if (auto const maybeNode = sessionHandler.vfs().nodeById((*maybeEntry).nodeId)) {
				path = nodeToQid((*maybeEntry).nodeId, *maybeNode).path;
			}
		}
		auto canReturn = false;
		if constexpr (requires { req.flags; }) {
			canReturn = (req.flags & LockTable::KeepFlag) != 0;
		}
		return Ok(LockTable::Lock{
				(*maybeEntry).nodeId,
				*maybeRange,
				req.type == LockType::WriteLock,
				LockTable::Owner{sessionHandler.lockSession(), req.proc_id,
								 std::string{req.client_id.data(), req.client_id.size()},
								 sessionHandler.user(), canReturn},
				req.fid,
				path});
	}

	/// Make a symbolic link, in a mounted tree only. The client resolves links: the server never follows them.
	MaybeTransition operator()(styxe::_9P2000L::Request::Symlink const& req) {
		auto const creation = sessionHandler.nextCreation();
		auto maybeOk = requiresNode(req.fid, "symlink");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());
		if (!isValidName(req.name)) {
			return responseNAK(GenericError::INVAL, "symlink: invalid name");
		}

		return makeNode<styxe::_9P2000L::Response::Symlink>(
				sessionHandler.vfs().beginCreateSymlink(std::get<0>(*maybeOk).nodeId, req.name, req.symtgt,
														std::get<2>(*maybeOk)), creation);
	}

	// The VFS has no device nodes or extended attributes.
	MaybeTransition operator()(styxe::_9P2000L::Request::MkNode const&) {
		return responseNAK(Linux::NotSupported, "mknod: not supported");
	}
	MaybeTransition operator()(styxe::_9P2000L::Request::ReadLink const& req) {
		auto maybeOk = requiresNode(req.fid, "readlink");
		if (!maybeOk)
			return responseNAK(maybeOk.getError());

		byte target[Linux::MaxPathLength];
		auto const maybeLength = sessionHandler.vfs().readSymlink(std::get<0>(*maybeOk).nodeId, wrapMemory(target));
		if (!maybeLength) {
			return responseNAK(maybeLength.getError());
		}
		if (*maybeLength > maxDataSize()) {
			return responseNAK(GenericError::RANGE, "readlink: message too small");
		}

		reply() << styxe::_9P2000L::Response::ReadLink{
				StringView{reinterpret_cast<char const*>(target), narrow_cast<StringView::size_type>(*maybeLength)}};
		return responseOk();
	}
	MaybeTransition operator()(styxe::_9P2000L::Request::XAttrWalk const&) {
		return responseNAK(Linux::NotSupported, "xattrwalk: not supported");
	}
	MaybeTransition operator()(styxe::_9P2000L::Request::XAttrCreate const&) {
		return responseNAK(Linux::NotSupported, "xattrcreate: not supported");
	}


	/**
	 * Rename a link, replacing a file that has the new name, as rename(2) does. In memory, links can only be renamed
	 * within their directory: moving a file between directories is EXDEV, which clients handle by copying.
	 */
	kasofs::Vfs::Operation<void>
	beginRename(kasofs::User user, kasofs::INode::Id oldDirId, StringView oldName,
				kasofs::INode::Id newDirId, StringView newName) {
		if (!isValidName(newName)) {
			return kasofs::Vfs::Operation<void>{makeError(GenericError::INVAL, "rename: invalid name")};
		}

		return sessionHandler.vfs().beginRename(user, oldDirId, oldName, newDirId, newName,
												kasofs::Vfs::RenameMode::Replace);
	}


	/**
	 * What a fid names, with the current state of its node. An open fid keeps its file after the last link to it is
	 * removed; the node then has no links. A fid that is not open needs its node to be in the tree.
	 */
	apsio::Result<std::tuple<SessionProtocolHandler::FidEntry, kasofs::INode, kasofs::User>>
	requiresNode(styxe::Fid fid, StringLiteral tag) {
		auto maybeEntry = sessionHandler.entryByFid(fid);
		if (!maybeEntry) {
			return makeError(GenericError::BADF, tag);
		}

		auto& entry = *maybeEntry;
		if (auto const maybeOpened = sessionHandler.findOpened(fid)) {
			auto maybeStats = (*maybeOpened)->file.stat();
			if (!maybeStats) {
				return maybeStats.moveError();
			}

			return Ok(std::make_tuple(entry, *maybeStats, sessionHandler.user()));
		}

		auto maybeNode = sessionHandler.vfs().nodeById(entry.nodeId);
		if (!maybeNode) {
			return makeError(GenericError::NOENT, tag);
		}

		return Ok(std::make_tuple(entry, *maybeNode, sessionHandler.user()));
	}

	/**
	 * The same for requests about attributes, which also work if the session has the removed file open with another
	 * fid. Linux asks with the one that it has for the name, even for a program that has the file open.
	 */
	apsio::Result<std::tuple<SessionProtocolHandler::FidEntry, kasofs::INode, kasofs::User>>
	requiresFile(styxe::Fid fid, StringLiteral tag) {
		auto	   maybeOk	  = requiresNode(fid, tag);
		auto const maybeEntry = sessionHandler.entryByFid(fid);
		if (maybeOk || !maybeEntry) {
			return maybeOk;
		}

		auto const maybeOpened = sessionHandler.findOpenedLike(*maybeEntry);
		if (!maybeOpened) {
			return maybeOk;
		}
		auto maybeStats = (*maybeOpened)->file.stat();
		if (!maybeStats) {
			return maybeStats.moveError();
		}

		return Ok(std::make_tuple(*maybeEntry, *maybeStats, sessionHandler.user()));
	}


	StyxeRequestVisiter(styxe::Tag tag, ByteWriter& outputStream, SessionProtocolHandler& handler, Shard& shard,
						Server::BaseConfig const& sessionConfig, ClientRecord& client, RequestContext& thisSession)
		: UnauthenticatedRequestVisiter{tag, outputStream, handler, shard, sessionConfig, client}
		, sessionHandler{handler}
		, session{thisSession}
	{}


	SessionProtocolHandler&		sessionHandler;
	RequestContext&			session;
};


struct SessionStateHandler {

	MaybeTransition operator()(UnversionedSessionHandler& handler) {
		return styxe::parseVersionRequest(messageHeader, payloadStream, handler.maxMessageSize)
				.then([this, &handler](styxe::Request::Version req) {
					UnversionedRequestVisiter visiter{messageHeader.tag, outputStream, handler, authenticationPolicy};
					return visiter(req);
				});
	}

	MaybeTransition operator()(UnauthenticatedSessionHandler& handler) {
		return handler.parser()
				.parseRequest(messageHeader, payloadStream)
				.then([this, &handler](styxe::RequestMessage const& req) {
					return std::visit(UnauthenticatedRequestVisiter{messageHeader.tag, outputStream, handler, shard,
																	config, client},
									  req);
				});
	}

	MaybeTransition operator()(SessionProtocolHandler& handler) {
		return handler.parser()
				.parseRequest(messageHeader, payloadStream)
				.then([this, &handler](styxe::RequestMessage&& req) {
					return std::visit(StyxeRequestVisiter{messageHeader.tag, outputStream, handler, shard, config, client,
														  session},
									  req);
				});
	}

	SessionStateHandler(styxe::MessageHeader header, ByteReader& input, ByteWriter& output, Shard& s,
						Auth::Policy const& policy, Server::BaseConfig const& sessionConfig, ClientRecord& clientRecord,
						RequestContext& thisSession) noexcept
		: messageHeader{header}
		, payloadStream{input}
		, outputStream{output}
		, shard{s}
		, authenticationPolicy{policy}
		, config{sessionConfig}
		, client{clientRecord}
		, session{thisSession} {}

	styxe::MessageHeader messageHeader;
	ByteReader& payloadStream;
	ByteWriter& outputStream;

	Shard& shard;
	Auth::Policy const&		  authenticationPolicy;
	Server::BaseConfig const& config;
	ClientRecord& client;
	RequestContext& session;
};


struct MessageTypeNamer {

	StringView operator()(UnversionedSessionHandler const&) noexcept {
		return styxe::messageTypeToString(_type);
	}

	StringView operator()(UnauthenticatedSessionHandler const& handler) noexcept {
		return handler.parser().messageName(_type);
	}

	constexpr MessageTypeNamer(byte type) noexcept
		: _type{type}
	{}

	byte _type;
};


apsio::Result<SessionStateTransition>
impl::handleMessage(SessionHandler& state, styxe::MessageHeader header, MemoryView payload, ByteWriter& output,
					RequestEnvironment const& environment) {
	auto payloadReader = ByteReader{payload};
	return std::visit(SessionStateHandler{header, payloadReader, output, environment.shard, environment.authPolicy,
										  environment.config, environment.client, environment.context},
					  state);
}


apsio::Result<SessionStateTransition>
impl::finishWork(SessionProtocolHandler& state, styxe::Tag tag, FileWork& work, FileWork::Outcome&& outcome,
				 ByteWriter& output, RequestEnvironment const& environment) {
	auto visiter = StyxeRequestVisiter{tag, output, state, environment.shard, environment.config, environment.client,
									   environment.context};
	return work.names ? static_cast<AnsweredWork&>(*work.names).finish(visiter)
					  : visiter.finish(work.reply, mv(outcome));
}


apsio::Result<SessionStateTransition>
impl::finishWait(SessionProtocolHandler& state, ParkedRequest& request, ByteWriter& output,
				 RequestEnvironment const& environment) {
	auto visiter = StyxeRequestVisiter{request.what.tag, output, state, environment.shard, environment.config,
									   environment.client, environment.context};
	return visiter.finishWait(request);
}


apsio::Result<MemoryView>
impl::writeLockAnswer(styxe::Tag tag, Result<bool> const& hasLock, ByteWriter& output) {
	using styxe::_9P2000L::LockStatus;

	auto response = styxe::ResponseWriter{output, tag};
	if (hasLock) {
		response << styxe::_9P2000L::Response::Lock{*hasLock ? LockStatus::SUCCESS : LockStatus::BLOCKED};
	} else {  // No other dialect has locks
		response << styxe::_9P2000L::Response::LError{errnoOf(hasLock.getError())};
	}

	return response.finish();
}


StringView
impl::messageName(SessionHandler const& state, byte type) noexcept {
	return std::visit(MessageTypeNamer{type}, state);
}
