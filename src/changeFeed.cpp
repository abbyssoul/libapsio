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

#include "shard.hpp"

#include <solace/byteWriter.hpp>

#include <utility>  // std::pair


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


#if !defined(_WIN32)

namespace {

/// Has its turn when a descriptor that reports changes can be read.
class NewsReader final : public ShardMember {
public:
	NewsReader(ChangeHub const& hub, kasofs::Vfs& vfs) noexcept
		: _hub{hub}
		, _vfs{vfs}
	{}

	void advance([[maybe_unused]] Event const& event) override { _vfs.takeChanges(); }
	void onClock([[maybe_unused]] TimePoint now) override {}
	void endWithoutMemory() noexcept override { _hub.forgetEverything(); }  // Nobody knows what was lost

private:
	ChangeHub const&	_hub;
	kasofs::Vfs&		_vfs;
};

}  // anonymous namespace


struct apsio::impl::TreeNews {
	/// @param descriptor It belongs to the driver of the tree.
	TreeNews(Shard& shard, std::shared_ptr<ShardMember> reader, int descriptor)
		: _shard{shard}
		, _reader{mv(reader)}
		, _descriptor{descriptor}
	{
		_shard.add(_reader);
	}

	~TreeNews() {
		if (_isWaiting) {
			_shard.reactor().remove(_descriptor);
		}
		_shard.remove(*_reader);
	}

	TreeNews(TreeNews const&) = delete;
	TreeNews& operator= (TreeNews const&) = delete;

	/// @return False if the system does not allow that.
	bool
	wait() noexcept {
		_isWaiting = !_shard.reactor().add(_descriptor, _reader->handle, {.read = true});
		return _isWaiting;
	}

private:
	Shard&							_shard;
	std::shared_ptr<ShardMember>	_reader;
	int								_descriptor;
	bool							_isWaiting{false};
};


std::shared_ptr<TreeNews>
ChangeHub::newsOf(int descriptor) {
	auto& known = _trees[descriptor];
	if (auto news = known.lock()) {
		return news;
	}

	auto news = std::make_shared<TreeNews>(_shard, std::make_shared<NewsReader>(*this, _vfs), descriptor);
	if (!news->wait()) {
		return nullptr;
	}
	known = news;
	return news;
}

#else

struct apsio::impl::TreeNews {};

std::shared_ptr<TreeNews>
ChangeHub::newsOf(int) {
	return nullptr;
}

#endif  // _WIN32


void
ChangeHub::forgetEverything() const noexcept {
	for (auto* const feed : _feeds) {
		feed->onChange({kasofs::ChangeKind::Everything, kasofs::INode::Id{0, 0}});
	}
}


ChangeFeed::ChangeFeed(ChangeHub& hub, kasofs::Vfs& vfs, kasofs::User user)
	: _hub{hub}
	, _vfs{vfs}
	, _user{user}
{
	_hubIndex = _hub._feeds.size();
	_hub._feeds.push_back(this);
	try {
		_observer = _vfs.addObserver([this](kasofs::Change const& change) noexcept { onChange(change); });
	} catch (...) {
		_hub._feeds.pop_back();  // There will be no destructor to do that
		throw;
	}
}


ChangeFeed::~ChangeFeed() {
	_vfs.removeObserver(_observer);
	auto& feeds = _hub._feeds;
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
	auto news = (descriptor < 0) ? nullptr : _hub.newsOf(descriptor);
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
