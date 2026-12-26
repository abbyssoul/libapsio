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
#ifndef APSIO_EXAMPLES_CONSOLELOG_HPP
#define APSIO_EXAMPLES_CONSOLELOG_HPP

#include <apsio/log.hpp>

#include <solace/output_utils.hpp>

#include <iostream>


/**
 * Writes the log of a server to the terminal. This is only good for examples: if nobody reads what is written, such as
 * when the terminal is stopped with Ctrl-S, all clients wait. A real server queues the lines, and drops some if it has
 * to.
 */
struct ConsoleLog final : public apsio::LogSink {
	void write(apsio::LogLevel, Solace::StringView text) noexcept override { std::clog << text << '\n'; }
};

#endif  // APSIO_EXAMPLES_CONSOLELOG_HPP
