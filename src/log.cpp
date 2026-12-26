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
#include "log.hpp"

using namespace Solace;
using namespace apsio;


LogSink::~LogSink() = default;


char*
apsio::impl::Log::beginLine(char* line) const noexcept {
	if (_client.empty()) {
		return line;
	}

	auto* end = std::copy_n(_client.data(), std::min(_client.size(), MaxLineSize / 2), line);
	*end++	  = ':';
	*end++	  = ' ';
	return end;
}


void
apsio::impl::Log::finish(LogLevel level, char* line, size_t size) const noexcept {
	std::replace_if(line, line + size, [](char c) { return static_cast<unsigned char>(c) < 0x20 || c == 0x7f; }, '?');

	_sink->write(level, StringView{line, static_cast<StringView::size_type>(size)});
}
