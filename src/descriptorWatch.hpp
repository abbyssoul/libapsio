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
 * libapsio: descriptors of drivers that tell when there is something to ask them for
 *	@file		src/descriptorWatch.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_DESCRIPTORWATCH_HPP
#define APSIO_SRC_DESCRIPTORWATCH_HPP

#include "shardMember.hpp"

#include <kasofs/vfs.hpp>

#include <map>
#include <memory>


namespace apsio::impl {

class Shard;


/// Gives a member a turn whenever a descriptor can be read, as long as this exists. The driver has the descriptor.
class DescriptorWatch {
public:
	/// Windows can not wait for the descriptors that drivers have.
#if defined(_WIN32)
	static constexpr bool IsSupported = false;
#else
	static constexpr bool IsSupported = true;
#endif

	/// @return A null pointer if the system does not allow that. @throws std::bad_alloc
	static std::shared_ptr<DescriptorWatch>
	make(Shard& shard, std::shared_ptr<ShardMember> reader, int descriptor);

	/// For make. @throws std::bad_alloc
	DescriptorWatch(Shard& shard, std::shared_ptr<ShardMember> reader, int descriptor);
	~DescriptorWatch();

	DescriptorWatch(DescriptorWatch const&) = delete;
	DescriptorWatch& operator= (DescriptorWatch const&) = delete;

private:
	Shard&							_shard;
	std::shared_ptr<ShardMember>	_reader;
	int								_descriptor;
	bool							_isWaiting{false};
};


/// Has drivers tell of requests whose wait is over, @see kasofs::Filesystem::takeReady. For the server's thread only.
class WaitHub {
public:
	WaitHub(Shard& shard, kasofs::Vfs& vfs) noexcept
		: _shard{shard}
		, _vfs{vfs}
	{}

	WaitHub(WaitHub const&) = delete;
	WaitHub& operator= (WaitHub const&) = delete;

	/**
	 * Have waits of a driver noticed while somebody holds the result.
	 * @param descriptor The one of kasofs::File::readyDescriptor.
	 * @return A null pointer if that is not possible. @throws std::bad_alloc
	 */
	std::shared_ptr<DescriptorWatch>
	watch(int descriptor);

private:
	Shard&											_shard;
	kasofs::Vfs&									_vfs;
	std::map<int, std::weak_ptr<DescriptorWatch>>	_watches{};  //!< As many as there are drivers with waits
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_DESCRIPTORWATCH_HPP
