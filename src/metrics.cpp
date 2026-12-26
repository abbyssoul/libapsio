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
#include "apsio/metrics.hpp"

#include <styxe/9p2000L.hpp>
#include <styxe/9p2000e.hpp>

#include <utility>  // std::to_underlying

using namespace Solace;


apsio::MetricsSink::~MetricsSink() = default;


StringView
apsio::requestName(byte type) noexcept {
	using enum styxe::_9P2000E::MessageType;

	// No other dialect uses these numbers
	auto const isOf9P2000e = type == std::to_underlying(TSession) || type == std::to_underlying(TShortRead) ||
							 type == std::to_underlying(TShortWrite);

	return isOf9P2000e ? styxe::_9P2000E::messageTypeToString(type) : styxe::_9P2000L::messageTypeToString(type);
}
