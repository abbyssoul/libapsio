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
 * libapsio Unit Test Suite: a driver whose files have to be waited for, like that of libkasofs.
 *	@file		test/deviceFs.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_TEST_DEVICEFS_HPP
#define APSIO_TEST_DEVICEFS_HPP

#include <kasofs/fs.hpp>

#include <solace/posixErrorDomain.hpp>

#include <algorithm>  // std::min, std::copy_n
#include <array>
#include <atomic>
#include <condition_variable>
#include <list>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string_view>
#include <utility>  // std::exchange

#include <fcntl.h>
#include <unistd.h>


namespace deviceFs {

using kasofs::FilePermissions;
using kasofs::FileWait;
using kasofs::INode;
using kasofs::Permissions;
using kasofs::Result;
using kasofs::SharedContent;
using kasofs::User;
using kasofs::WaitKind;


/**
 * What is behind the files: bytes that arrive, and writes that are done some time after they were accepted. All functions
 * can be called on any thread.
 */
class Device {
public:
	Device() {
		if (::pipe(_event) != 0) {
			throw std::runtime_error("pipe");
		}
		for (auto const end : _event) {
			::fcntl(end, F_SETFL, O_NONBLOCK);
		}
	}

	~Device() {
		for (auto const end : _event) {
			::close(end);
		}
	}

	Device(Device const&)			  = delete;
	Device& operator= (Device const&) = delete;

	/// Data has arrived. What does not fit is lost.
	void
	arrive(std::string_view data) noexcept {
		auto const lock	 = std::lock_guard{_mutex};
		auto const count = std::min(data.size(), _data.size() - _size);
		std::copy_n(data.data(), count, _data.data() + _size);
		_size += count;
		endWaits();
	}

	/// The oldest writes that are not done are done now.
	void
	complete(Solace::uint64 count) noexcept {
		auto const lock = std::lock_guard{_mutex};
		_done			= std::min(_done + count, _accepted);
		endWaits();
	}

	/// Nothing arrives or is done any more.
	void
	remove() noexcept {
		auto const lock = std::lock_guard{_mutex};
		_isGone			= true;
		endWaits();
	}

	/// Keep writes waiting on their threads, or let them go on.
	void
	holdWrites(bool isHolding) noexcept {
		auto const lock = std::lock_guard{_mutex};
		_holdsWrites	= isHolding;
		_writesCanGo.notify_all();
	}

	/// Take a write, which is not done until complete is called.
	void
	accept() {
		auto lock = std::unique_lock{_mutex};
		_writesCanGo.wait(lock, [this]() { return !_holdsWrites; });
		_accepted += 1;
	}

	/// Requests that had to use a thread although they could have waited without one.
	void noteThread() noexcept { _threads += 1; }
	int	 threads() const noexcept { return _threads; }

	/// Waits that are neither over nor given up.
	size_t
	waiting() const noexcept {
		auto const lock = std::lock_guard{_mutex};
		return _waiting.size();
	}

	/// Writes that were accepted and are not done.
	Solace::uint64
	unfinished() const noexcept {
		auto const lock = std::lock_guard{_mutex};
		return _accepted - _done;
	}

private:
	friend class DeviceFs;
	friend struct DeviceWait;

	using Waits = std::list<struct DeviceWait*>;

	inline bool isOver(struct DeviceWait const& wait) const noexcept;
	inline void endWaits() noexcept;

	void
	signal() noexcept {
		[[maybe_unused]] auto const written = ::write(_event[1], "", 1);  // It only fails if the other end is readable
	}

	mutable std::mutex	  _mutex{};
	int					  _event[2]{-1, -1};
	std::array<char, 256> _data{};
	size_t				  _size{0};
	Solace::uint64		  _accepted{0};
	Solace::uint64		  _done{0};
	bool				  _isGone{false};
	bool				  _holdsWrites{false};
	std::condition_variable _writesCanGo{};
	std::atomic<int>	  _threads{0};
	Waits				  _waiting{};
	Waits				  _ready{};	 //!< Over, and the listener does not know yet
};


struct DeviceWait final : public FileWait {
	DeviceWait(std::shared_ptr<Device> source, WaitKind what)
		: device{Solace::mv(source)}
		, kind{what} {}

	~DeviceWait() override {
		auto const lock = std::lock_guard{device->_mutex};
		leave();
	}

	void
	start(Listener& whom) noexcept override {
		auto const lock = std::lock_guard{device->_mutex};
		listener		= &whom;
		target			= device->_accepted;
		list			= &device->_waiting;
		list->splice(list->end(), link);
		device->endWaits();
	}

	auto
	take() -> Result<void> override {
		auto const lock = std::lock_guard{device->_mutex};
		if (device->_isGone && (kind == WaitKind::Data || device->_done < target)) {
			return makeError(Solace::GenericError::NODEV, "DeviceWait");
		}
		return Solace::Ok();
	}

	/// Leave the list that it is in, if any. The mutex has to be held.
	void
	leave() noexcept {
		if (auto* const from = std::exchange(list, nullptr)) {
			link.splice(link.end(), *from, position);
		}
	}

	std::shared_ptr<Device> device;
	WaitKind				kind;
	Solace::uint64			target{0};  //!< Writes that it waits for
	Listener*				listener{nullptr};
	Device::Waits			link{this};	 //!< Its entry of a list, so that none has to be allocated to move it
	Device::Waits::iterator position{link.begin()};
	Device::Waits*			list{nullptr};
};


inline bool
Device::isOver(DeviceWait const& wait) const noexcept {
	return _isGone || (wait.kind == WaitKind::Data ? _size > 0 : _done >= wait.target);
}


inline void
Device::endWaits() noexcept {
	auto hasEnded = false;
	for (auto it = _waiting.begin(); it != _waiting.end();) {
		auto const current = it++;
		if (isOver(**current)) {
			(*current)->list = &_ready;
			_ready.splice(_ready.end(), _waiting, current);
			hasEnded = true;
		}
	}
	if (hasEnded) {
		signal();
	}
}


/// For threads of the server.
struct DeviceContent final : public SharedContent {
	explicit DeviceContent(std::shared_ptr<Device> target)
		: device{Solace::mv(target)} {}

	Result<size_type>
	read(size_type, Solace::MutableMemoryView) override {
		device->noteThread();
		return makeError(Solace::GenericError::IO, "DeviceContent");
	}

	Result<size_type>
	write(size_type, Solace::MemoryView src) override {
		device->accept();
		return Result<size_type>{Solace::types::okTag, src.size()};
	}

	Result<void>
	sync() override {
		device->noteThread();
		return makeError(Solace::GenericError::IO, "DeviceContent");
	}

	std::shared_ptr<Device> device;
};


/// Every file of it is the same device.
class DeviceFs : public kasofs::Filesystem {
public:
	static constexpr NodeType Type = 1;

	explicit DeviceFs(std::shared_ptr<Device> device)
		: _device{Solace::mv(device)} {}

	FilePermissions defaultFilePermissions(NodeType) const noexcept override { return FilePermissions{0666}; }

	Result<INode>
	createNode(NodeType type, User owner, FilePermissions perms) override {
		return Result<INode>{Solace::types::okTag, INode{type, owner, perms}};
	}

	Result<void> destroyNode(INode&) override { return Solace::Ok(); }
	Result<OpenFID> open(INode&, Permissions) override { return Result<OpenFID>{Solace::types::okTag, OpenFID{1}}; }
	Result<void> close(OpenFID, INode&) override { return Solace::Ok(); }

	Result<size_type>
	read(OpenFID fid, INode&, size_type offset, Solace::MutableMemoryView dest) override {
		return readAtOnce(fid, offset, dest).then([](Solace::Optional<size_type> const& size) {
			return size ? *size : size_type{0};
		});
	}

	Result<size_type>
	write(OpenFID, INode&, size_type, Solace::MemoryView src) override {
		_device->accept();
		return Result<size_type>{Solace::types::okTag, src.size()};
	}

	Result<size_type>
	seek(OpenFID, INode&, size_type offset, SeekDirection) override {
		return Result<size_type>{Solace::types::okTag, offset};
	}

	Result<Solace::Optional<size_type>>
	readAtOnce(OpenFID, size_type, Solace::MutableMemoryView dest) override {
		using Size		= Solace::Optional<size_type>;
		auto const lock = std::lock_guard{_device->_mutex};
		if (_device->_size == 0) {
			return Result<Size>{Solace::types::okTag, _device->_isGone ? Size{size_type{0}} : Size{Solace::none}};
		}

		auto&	   data	 = _device->_data;
		auto const count = std::min<size_type>(dest.size(), _device->_size);
		std::copy_n(data.data(), count, reinterpret_cast<char*>(dest.dataAddress()));
		std::copy(data.begin() + count, data.begin() + _device->_size, data.begin());
		_device->_size -= count;
		return Result<Size>{Solace::types::okTag, Size{count}};
	}

	Result<std::shared_ptr<SharedContent>>
	share(OpenFID) override {
		return Result<std::shared_ptr<SharedContent>>{Solace::types::okTag, std::make_shared<DeviceContent>(_device)};
	}

	Result<std::unique_ptr<FileWait>>
	wait(OpenFID, WaitKind kind) override {
		return Result<std::unique_ptr<FileWait>>{Solace::types::okTag, std::make_unique<DeviceWait>(_device, kind)};
	}

	void
	takeReady() noexcept override {
		char signals[64];  // Taken first, so that what is over later makes it readable again
		while (::read(_device->_event[0], signals, sizeof(signals)) > 0) {}
		while (auto* const listener = nextReady()) {
			listener->onReady();  // Without the mutex, as it can destroy waits
		}
	}

	int readyDescriptor() const noexcept override { return _device->_event[0]; }

private:
	FileWait::Listener*
	nextReady() noexcept {
		auto const lock = std::lock_guard{_device->_mutex};
		if (_device->_ready.empty()) {
			return nullptr;
		}

		auto& wait = *_device->_ready.front();
		wait.leave();
		return wait.listener;
	}

	std::shared_ptr<Device> _device;
};

}  // namespace deviceFs
#endif  // APSIO_TEST_DEVICEFS_HPP
