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
 *	@file		src/descriptorWatch.cpp
 ******************************************************************************/
#include "descriptorWatch.hpp"

#include "shard.hpp"


using namespace Solace;
using namespace apsio::impl;


namespace {

/// Has its turn when the wait of a request can be over.
class ReadyReader final : public ShardMember {
public:
	explicit ReadyReader(kasofs::Vfs& vfs) noexcept
		: _vfs{vfs}
	{}

	void advance([[maybe_unused]] Event const& event) override { _vfs.takeReady(); }
	void onClock([[maybe_unused]] TimePoint now) override {}
	void endWithoutMemory() noexcept override {}  // takeReady needs none

private:
	kasofs::Vfs&	_vfs;
};

}  // anonymous namespace


DescriptorWatch::DescriptorWatch(Shard& shard, std::shared_ptr<ShardMember> reader, int descriptor)
	: _shard{shard}
	, _reader{mv(reader)}
	, _descriptor{descriptor}
{
	_shard.add(_reader);
}


DescriptorWatch::~DescriptorWatch() {
#if !defined(_WIN32)
	if (_isWaiting) {
		_shard.reactor().remove(_descriptor);
	}
#endif
	_shard.remove(*_reader);
}


std::shared_ptr<DescriptorWatch>
DescriptorWatch::make(Shard& shard, std::shared_ptr<ShardMember> reader, int descriptor) {
	if (!IsSupported || descriptor < 0) {
		return nullptr;
	}

	auto watch = std::make_shared<DescriptorWatch>(shard, mv(reader), descriptor);
#if !defined(_WIN32)
	watch->_isWaiting = !shard.reactor().add(descriptor, watch->_reader->handle, {.read = true});
#endif
	return watch->_isWaiting ? watch : nullptr;
}


std::shared_ptr<DescriptorWatch>
WaitHub::watch(int descriptor) {
	auto& known = _watches[descriptor];
	auto watch = known.lock();
	if (!watch) {
		watch = DescriptorWatch::make(_shard, std::make_shared<ReadyReader>(_vfs), descriptor);
		known = watch;
	}
	return watch;
}
