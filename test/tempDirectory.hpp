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
#ifndef APSIO_TEST_TEMPDIRECTORY_HPP
#define APSIO_TEST_TEMPDIRECTORY_HPP

#include <cstdlib>  // mkdtemp on Linux
#include <filesystem>
#include <random>
#include <stdexcept>
#include <string>

#ifndef _WIN32
#include <unistd.h>  // mkdtemp on macOS
#endif


/// A new directory for the files of one test, so that tests can run side by side. Removed with its content.
struct TempDirectory {
	TempDirectory() {
#ifdef _WIN32
		std::random_device random;
		do {  // Until the name is a new one
			_path = std::filesystem::temp_directory_path() / ("apsio-test-" + std::to_string(random()));
		} while (!std::filesystem::create_directory(_path));
#else
		auto pattern = (std::filesystem::temp_directory_path() / "apsio-test-XXXXXX").string();
		if (!mkdtemp(pattern.data())) {
			throw std::runtime_error("mkdtemp");
		}
		_path = pattern;
#endif
	}

	~TempDirectory() {
		std::error_code ignored;
		std::filesystem::remove_all(_path, ignored);
	}

	TempDirectory(TempDirectory const&) = delete;
	TempDirectory& operator= (TempDirectory const&) = delete;

	std::string file(char const* name) const { return (_path / name).string(); }

private:
	std::filesystem::path _path;
};

#endif  // APSIO_TEST_TEMPDIRECTORY_HPP
