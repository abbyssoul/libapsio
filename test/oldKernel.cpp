/*
*  Copyright (C) 2027 Ivan Ryabov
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
 * libapsio: makes the kernel look like Linux before 6.14, which takes the keys of TLS only once for each socket.
 * Load it before a program with LD_PRELOAD. Developers have newer kernels, and would not see what goes wrong there.
 *	@file		test/oldKernel.cpp
 ******************************************************************************/
#include <dlfcn.h>
#include <linux/tls.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cerrno>


namespace {

constexpr int TlsLevel = 282;  // SOL_TLS, which not every C library has

/// For each descriptor, whether it has keys.
std::array<std::atomic<bool>, 65536> hasKeys{};

bool
isKnown(int descriptor) {
	return descriptor >= 0 && static_cast<size_t>(descriptor) < hasKeys.size();
}

template <typename Function>
Function
next(char const* name) {
	return reinterpret_cast<Function>(dlsym(RTLD_NEXT, name));
}

}  // anonymous namespace


extern "C" int
setsockopt(int socket, int level, int option, void const* value, socklen_t size) noexcept {
	static auto const original = next<int (*)(int, int, int, void const*, socklen_t)>("setsockopt");
	auto const isKeys = level == TlsLevel && option == TLS_TX && isKnown(socket);
	if (isKeys && hasKeys[static_cast<size_t>(socket)]) {
		errno = EBUSY;
		return -1;
	}

	auto const result = original(socket, level, option, value, size);
	if (isKeys && result == 0) {
		hasKeys[static_cast<size_t>(socket)] = true;
	}
	return result;
}


extern "C" int
close(int descriptor) {
	static auto const original = next<int (*)(int)>("close");
	if (isKnown(descriptor)) {
		hasKeys[static_cast<size_t>(descriptor)] = false;
	}
	return original(descriptor);
}
