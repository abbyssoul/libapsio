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
#pragma once
#ifndef APSIO_TEST_RECORDEDLOG_HPP
#define APSIO_TEST_RECORDEDLOG_HPP

#include <apsio/log.hpp>

#include <algorithm>
#include <string>
#include <utility>
#include <vector>


/// Keeps what a server logs, for a test to look at.
struct RecordedLog final : public apsio::LogSink {
	void write(apsio::LogLevel level, Solace::StringView text) noexcept override {
		lines.emplace_back(level, std::string{text.data(), text.size()});
	}

	/// Whether there is a line of a level that contains a text.
	bool has(apsio::LogLevel level, std::string const& text) const {
		return std::ranges::any_of(lines,
								   [&](auto const& line) { return line.first == level && line.second.contains(text); });
	}

	std::vector<std::pair<apsio::LogLevel, std::string>> lines;
};

#endif  // APSIO_TEST_RECORDEDLOG_HPP
