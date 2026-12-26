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
#include "changeFeed.hpp"

#include "handlerStorage.hpp"

#include <solace/byteWriter.hpp>

#include <asio/error.hpp>
#include <asio/posix/descriptor_base.hpp>
#include <asio/posix/stream_descriptor.hpp>

#include <system_error>
#include <utility>  // std::pair


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


#if defined(ASIO_HAS_POSIX_STREAM_DESCRIPTOR)

struct apsio::impl::TreeNews : public std::enable_shared_from_this<TreeNews> {
	TreeNews(asio::io_context& iocontext, ChangeHub const& hub, kasofs::Vfs& vfs, int descriptor)
		: _descriptor{iocontext, descriptor}
		, _hub{hub}
		, _vfs{vfs}
	{}

	~TreeNews() { _descriptor.release(); }  // It belongs to the driver of the tree

	TreeNews(TreeNews const&) = delete;
	TreeNews& operator= (TreeNews const&) = delete;

	void wait() {
		// This may be gone before the handler is, so the handler shares the storage
		auto& storage = *_storage;
		_descriptor.async_wait(asio::posix::descriptor_base::wait_read,
							   within(storage, [weakSelf = weak_from_this(), kept = _storage](asio::error_code const& ec) {
			auto const self = weakSelf.lock();
			if (!self || ec) {
				return;
			}

			if (runsOutOfMemory([&self]() { self->_vfs.takeChanges(); })) {
				self->_hub.forgetEverything();  // Nobody knows what was lost
			}
			self->wait();
		}));
	}

private:
	asio::posix::stream_descriptor	_descriptor;
	ChangeHub const&				_hub;  //!< Shared by all who hold this
	kasofs::Vfs&					_vfs;
	std::shared_ptr<HandlerStorage>	_storage{std::make_shared<HandlerStorage>()};
};


std::shared_ptr<TreeNews>
ChangeHub::newsOf(int descriptor) {
	auto& known = _trees[descriptor];
	if (auto news = known.lock()) {
		return news;
	}

	try {
		auto news = std::make_shared<TreeNews>(_iocontext, *this, _vfs, descriptor);
		news->wait();
		known = news;
		return news;
	} catch (std::system_error const&) {  // Asio can not wait for it
		return nullptr;
	}
}

#else

struct apsio::impl::TreeNews {};

std::shared_ptr<TreeNews>
ChangeHub::newsOf(int) {
	return nullptr;
}

#endif  // ASIO_HAS_POSIX_STREAM_DESCRIPTOR


void
ChangeHub::writtenByEnded(kasofs::INode::Id id) const {
	for (auto* const feed : _feeds) {
		feed->onChange({kasofs::ChangeKind::Content, id});
	}
}


void
ChangeHub::forgetEverything() const noexcept {
	for (auto* const feed : _feeds) {
		feed->onChange({kasofs::ChangeKind::Everything, kasofs::INode::Id{0, 0}});
	}
}


ChangeFeed::ChangeFeed(std::shared_ptr<ChangeHub> hub, kasofs::Vfs& vfs, kasofs::User user)
	: _hub{mv(hub)}
	, _vfs{vfs}
	, _user{user}
{
	_hubIndex = _hub->_feeds.size();
	_hub->_feeds.push_back(this);
	try {
		_observer = _vfs.addObserver([this](kasofs::Change const& change) noexcept { onChange(change); });
	} catch (...) {
		_hub->_feeds.pop_back();  // There will be no destructor to do that
		throw;
	}
}


ChangeFeed::~ChangeFeed() {
	_vfs.removeObserver(_observer);
	auto& feeds = _hub->_feeds;
	auto* const last = feeds.back();
	feeds[_hubIndex] = last;
	last->_hubIndex = _hubIndex;
	feeds.pop_back();
}


bool
ChangeFeed::watch(styxe::Fid fid, kasofs::INode::Id id) {
	if (_fids.contains(fid)) {
		return true;
	}

	auto maybeWatch = _vfs.watch(id);
	if (!maybeWatch) {
		return false;
	}

	auto const descriptor = (*maybeWatch).descriptor();
	auto news = (descriptor < 0) ? nullptr : _hub->newsOf(descriptor);
	if (descriptor >= 0 && !news) {
		return false;
	}

	_nodes[keyOf(id)].fids += 1;
	_fids.emplace(fid, WatchedFid{mv(news), maybeWatch.moveResult()});
	return true;
}


void
ChangeFeed::unwatch(styxe::Fid fid) {
	auto const found = _fids.find(fid);
	if (found == _fids.end()) {
		return;
	}

	auto const node = _nodes.find(keyOf(found->second.watch.nodeId()));
	if (node != _nodes.end()) {
		node->second.fids -= 1;
		if (node->second.fids == 0) {
			_nodes.erase(node);
		}
	}
	_fids.erase(found);
}


void
ChangeFeed::setQid(kasofs::INode::Id id, styxe::Qid qid) {
	auto const node = _nodes.find(keyOf(id));
	if (node != _nodes.end()) {
		node->second.qid = qid;
	}
}


void
ChangeFeed::takeChanges() {
	auto const wasOwn = exchange(_isOwn, false);
	_vfs.takeChanges();
	_isOwn = wasOwn;
}


void
ChangeFeed::forgetAll() noexcept {
	_order.clear();
	_records.clear();
	_isEverything = true;
}


void
ChangeFeed::onChange(kasofs::Change const& change) noexcept {
	if (_isOwn || _isEverything) {
		return;
	}

	try {
		if (change.kind == kasofs::ChangeKind::Everything) {
			forgetAll();
		} else {
			auto const node = _nodes.find(keyOf(change.node));
			if (node == _nodes.end()) {
				return;
			}

			auto const [record, isNew] = _records.emplace(node->first, change.kind,
														  std::string{change.name.data(), change.name.size()});
			if (!isNew) {
				return;
			}
			if (_records.size() > MaxChanges) {
				forgetAll();
			} else {
				_order.emplace_back(record, node->second.qid);
			}
		}
	} catch (std::exception const&) {  // No memory: this one can not be told, so everything has to be forgotten
		forgetAll();
	}

	if (_listener) {
		_listener->onNews();
	}
}


bool
ChangeFeed::canList(uint64 key) const {
	auto const maybeNode = _vfs.nodeById({static_cast<uint32>(key), static_cast<uint32>(key >> 32)});
	return maybeNode && _vfs.userCan(_user, *maybeNode, kasofs::Permissions::READ);
}


size_t
ChangeFeed::write(MutableMemoryView dest) {
	auto writer = ByteWriter{dest};
	auto encoder = styxe::Encoder{writer};
	auto const encode = [&encoder](kasofs::ChangeKind kind, styxe::Qid qid, StringView name) {
		encoder << std::to_underlying(kind) << qid << name;
	};

	if (_isEverything) {
		if (writer.remaining() >= MinRecordSize) {
			encode(kasofs::ChangeKind::Everything, styxe::Qid{0, 0, 0}, {});
			_isEverything = false;
		}
		return writer.position();
	}

	auto checked = std::pair<uint64, bool>{0, false};  // Changes of one directory often follow each other
	auto isChecked = false;
	while (!_order.empty()) {
		auto const& [record, qid] = _order.front();
		auto const& [key, kind, name] = *record;
		if (!name.empty() && (!isChecked || checked.first != key)) {
			checked = {key, canList(key)};
			isChecked = true;
		}

		// Without a name, the client forgets all names of the directory
		auto const canTell = !name.empty() && checked.second && MinRecordSize + name.size() <= dest.size();
		auto const told = canTell ? StringView{name.data(), static_cast<StringView::size_type>(name.size())} : StringView{};
		if (writer.remaining() < MinRecordSize + told.size()) {
			break;
		}

		encode(kind, qid, told);
		_records.erase(record);
		_order.pop_front();
	}

	return writer.position();
}
