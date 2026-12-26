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
#ifndef APSIO_TEST_RECORDEDMETRICS_HPP
#define APSIO_TEST_RECORDEDMETRICS_HPP

#include <apsio/metrics.hpp>

#include <algorithm>
#include <chrono>
#include <string>
#include <vector>


/// Keeps what a server tells about its work, for a test to look at.
struct RecordedMetrics final : public apsio::MetricsSink {
	void onRequest(apsio::RequestReport const& report) noexcept override { requests.push_back(report); }
	void onHandshake(std::chrono::nanoseconds duration) noexcept override { handshakes.push_back(duration); }
	void onClient(apsio::ClientEvent event) noexcept override { events.push_back(event); }

	/// Reports about requests of one type.
	std::vector<apsio::RequestReport> of(std::string const& name) const {
		auto found = std::vector<apsio::RequestReport>{};
		std::ranges::copy_if(requests, std::back_inserter(found), [&](apsio::RequestReport const& report) {
			return apsio::requestName(report.type).equals(Solace::StringView{name.c_str()});
		});
		return found;
	}

	auto count(apsio::ClientEvent event) const { return std::ranges::count(events, event); }

	std::vector<apsio::RequestReport>	  requests;
	std::vector<std::chrono::nanoseconds> handshakes;
	std::vector<apsio::ClientEvent>		  events;
};

#endif  // APSIO_TEST_RECORDEDMETRICS_HPP
