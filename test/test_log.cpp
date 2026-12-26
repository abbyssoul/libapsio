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
 * libapsio Unit Test Suite
 * @file: test/test_log.cpp
 ******************************************************************************/
#include "log.hpp"

#include "recordedLog.hpp"

#include <solace/posixErrorDomain.hpp>

#include <gtest/gtest.h>

#include <new>
#include <string>

using namespace Solace;
using namespace apsio;


namespace {

/// Can not be formatted, as if there was no memory.
struct Unprintable {};

}  // anonymous namespace

template <>
struct std::formatter<Unprintable> {
	constexpr auto parse(std::format_parse_context& context) { return context.begin(); }

	template <typename Context>
	auto format(Unprintable, Context& context) const {
		std::format_to(context.out(), "half of it");
		throw std::bad_alloc{};
		return context.out();
	}
};


TEST(TestLog, linesHaveTheirLevel) {
	auto	   sink = RecordedLog{};
	auto const log	= impl::Log{&sink};
	log.error("a {}", 1);
	log.warning("b {}", 2);
	log.info("c {}", 3);
	log.debug("d {}", 4);

	auto const expected = decltype(sink.lines){
		{LogLevel::Failure, "a 1"}, {LogLevel::Warning, "b 2"}, {LogLevel::Info, "c 3"}, {LogLevel::Debug, "d 4"}};
	EXPECT_EQ(expected, sink.lines);
}


TEST(TestLog, nothingHappensWithoutASink) { impl::Log{}.error("nobody reads {}", Unprintable{}); }


TEST(TestLog, clientsCanNotForgeLines) {
	auto sink = RecordedLog{};
	impl::Log{&sink}.info("user '{}'", "eve\n<3>Attach allowed\r\x1b[2J\x7f \xc3\xa9");

	ASSERT_EQ(1U, sink.lines.size());
	EXPECT_EQ("user 'eve?<3>Attach allowed??[2J? \xc3\xa9'", sink.lines[0].second);
}


TEST(TestLog, linesBeginWithTheClient) {
	auto	   sink = RecordedLog{};
	auto const log	= impl::Log{&sink};
	log.of("192.0.2.1:564").info("user '{}'", std::string(5000, 'x'));
	log.of("192.0.2.1:564").error("no memory: {}", Unprintable{});
	log.of({}).info("a");

	ASSERT_EQ(3U, sink.lines.size());
	EXPECT_TRUE(sink.lines[0].second.starts_with("192.0.2.1:564: user 'xxx"));
	EXPECT_EQ(impl::Log::MaxLineSize, sink.lines[0].second.size());
	EXPECT_EQ("192.0.2.1:564: no memory: {}", sink.lines[1].second);
	EXPECT_EQ("a", sink.lines[2].second);
}


TEST(TestLog, longLinesAreCut) {
	auto sink = RecordedLog{};
	impl::Log{&sink}.info("{}", std::string(5000, 'x'));

	ASSERT_EQ(1U, sink.lines.size());
	EXPECT_EQ(std::string(impl::Log::MaxLineSize, 'x'), sink.lines[0].second);
}


TEST(TestLog, tellsWhatItWasAboutWithoutMemory) {
	auto sink = RecordedLog{};
	impl::Log{&sink}.error("Session error: {}", Unprintable{});

	EXPECT_TRUE(sink.has(LogLevel::Failure, "Session error: {}")) << sink.lines.size();
}


TEST(TestLog, errorsArePrinted) {
	auto	   sink = RecordedLog{};
	auto const log	= impl::Log{&sink};
	log.info("{}", makeError(GenericError::PERM, "tag"));
	log.info("{}", asio::error_code{asio::error::broken_pipe});

	ASSERT_EQ(2U, sink.lines.size());
	EXPECT_TRUE(sink.lines[0].second.ends_with(":tag")) << sink.lines[0].second;
	EXPECT_TRUE(sink.lines[1].second.contains("asio.system:")) << sink.lines[1].second;
}
