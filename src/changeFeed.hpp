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
 * libapsio: news for clients about files that others have changed, @see docs/change-news.md
 *	@file		src/changeFeed.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_CHANGEFEED_HPP
#define APSIO_SRC_CHANGEFEED_HPP

#include <kasofs/kasofs.hpp>
#include <styxe/styxe.hpp>

#include <solace/mutableMemoryView.hpp>

#include <asio/io_context.hpp>

#include <deque>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <tuple>
#include <unordered_map>
#include <vector>


namespace apsio {
namespace impl {

struct ChangeFeed;

/// Makes the VFS report what others change in a mounted tree, as long as somebody holds it.
struct TreeNews;


/// What the sessions of a server share to learn of changes. It is used by the server's thread only.
struct ChangeHub {
	ChangeHub(asio::io_context& iocontext, kasofs::Vfs& vfs) noexcept
		: _iocontext{iocontext}
		, _vfs{vfs}
	{}

	ChangeHub(ChangeHub const&) = delete;
	ChangeHub& operator= (ChangeHub const&) = delete;

	/// Have changes reported when a descriptor is readable. A null pointer if that is not possible.
	std::shared_ptr<TreeNews>
	newsOf(int descriptor);

	/**
	 * Tell clients that a file was written by a session that has ended since. This does not use the VFS, which may be gone
	 * together with all sessions.
	 */
	void
	writtenByEnded(kasofs::INode::Id id) const;

	/// Each session keeps one of these while it is attached, @see hasSessions.
	using Attachment = std::shared_ptr<void>;

	Attachment attach() const noexcept { return _attachments; }

	/// Whether any session is attached. The VFS exists as long as there is one, @see Server.
	bool hasSessions() const noexcept { return _attachments.use_count() > 1; }

	/// Tell clients to forget what they know of all files, as some changes were lost.
	void
	forgetEverything() const noexcept;

private:
	friend struct ChangeFeed;

	asio::io_context&						_iocontext;
	kasofs::Vfs&							_vfs;
	std::map<int, std::weak_ptr<TreeNews>>	_trees;
	std::vector<ChangeFeed*>				_feeds;
	Attachment								_attachments{std::make_shared<char>()};
};


/**
 * Changes that a client was not told of yet, of the files it has asked to watch. Each is kept once, however often it
 * happens. What the client changes itself is left out: it has the answers to its requests.
 */
struct ChangeFeed {
	/// Number of changes that are kept. If there are more, the client is told to forget everything.
	static constexpr size_t MaxChanges = 1024;

	/// Size of a change without a name: kind[1] qid[13] name[s]. A name that does not fit is left out.
	static constexpr size_t MinRecordSize = 1 + 13 + 2;

	ChangeFeed(std::shared_ptr<ChangeHub> hub, kasofs::Vfs& vfs, kasofs::User user);
	~ChangeFeed();

	ChangeFeed(ChangeFeed const&) = delete;
	ChangeFeed& operator= (ChangeFeed const&) = delete;

	/// The owning session outlives the feed. Notification runs inside a VFS operation and must not use the VFS.
	struct Listener {
		virtual void onNews() noexcept = 0;

	protected:
		~Listener() = default;
	};

	void setListener(Listener& listener) noexcept { _listener = &listener; }

	/// Watch the file of a fid until unwatch is called. False if changes would not be noticed.
	bool
	watch(styxe::Fid fid, kasofs::INode::Id id);

	void
	unwatch(styxe::Fid fid);

	/// Set how the client knows a file that is watched.
	void
	setQid(kasofs::INode::Id id, styxe::Qid qid);

	/// Get what others have changed until now.
	void
	takeChanges();

	void
	onChange(kasofs::Change const& change) noexcept;

	bool
	hasNews() const noexcept { return _isEverything || !_order.empty(); }

	/// Encode changes, as many as fit, and forget them. @return Number of bytes written.
	size_t
	write(Solace::MutableMemoryView dest);

	/// While it exists, all changes are those of the client. The feed must outlive it.
	struct OwnChanges {
		explicit OwnChanges(ChangeFeed* feed) noexcept : _feed{feed} { set(true); }
		~OwnChanges() { set(false); }

		OwnChanges(OwnChanges const&) = delete;
		OwnChanges& operator= (OwnChanges const&) = delete;

	private:
		void set(bool isOwn) noexcept {
			if (_feed) {
				_feed->_isOwn = isOwn;
			}
		}

		ChangeFeed*	_feed;
	};

private:
	/// Node, kind, name. The node of a change of everything means nothing.
	using Record = std::tuple<Solace::uint64, kasofs::ChangeKind, std::string>;
	using Records = std::set<Record>;

	struct WatchedNode {
		size_t		fids{0};
		styxe::Qid	qid{};
	};

	struct WatchedFid {
		std::shared_ptr<TreeNews>	news;  //!< Null for nodes in memory
		kasofs::Vfs::Watch			watch;
	};

	static Solace::uint64
	keyOf(kasofs::INode::Id id) noexcept { return (Solace::uint64{id.gen} << 32) | id.index; }

	void forgetAll() noexcept;
	bool canList(Solace::uint64 key) const;

	std::shared_ptr<ChangeHub>		_hub;
	size_t							_hubIndex{0};  //!< Slot in _hub->_feeds for O(1) removal on disconnect
	kasofs::Vfs&					_vfs;
	kasofs::User					_user;
	kasofs::Vfs::ObserverId			_observer;
	Listener*												_listener{nullptr};
	std::unordered_map<styxe::Fid, WatchedFid>				_fids;
	std::unordered_map<Solace::uint64, WatchedNode>			_nodes;

	Records							_records;
	std::deque<std::pair<Records::const_iterator, styxe::Qid>>	_order;  //!< Changes, the first one is told first
	bool							_isEverything{false};  //!< There were too many, or some are not known
	bool							_isOwn{false};
};

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_CHANGEFEED_HPP
