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
 * libapsio: formatting of log lines
 *	@file		src/log.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_LOG_HPP
#define APSIO_SRC_LOG_HPP

#include "asio_utils.hpp"  // as_string

#include "apsio/log.hpp"
#include "apsio/types.hpp"

#include <solace/errorDomain.hpp>
#include <solace/string.hpp>

#include <algorithm>  // std::min
#include <array>
#include <exception>
#include <format>
#include <string_view>


namespace apsio { namespace impl {

/**
 * Formats lines for the application's log, if it has one. It never allocates by itself, and never throws: what is
 * logged can be that there is no memory.
 */
class Log {
public:
	/// Longer lines are cut.
	static constexpr size_t MaxLineSize = 1024;

	/// @param sink Has to outlive this and all copies of it. Nothing is logged without one.
	constexpr Log(LogSink* sink = nullptr) noexcept	 // NOLINT(runtime/explicit)
		: _sink{sink} {}

	/**
	 * The same log, for lines about one client: they begin with its name. What a client chose comes after that, so it
	 * can neither pretend to be another one nor cut the name off.
	 * @param client Not longer than PeerName. Nothing is added if it is empty. It has to outlive the result.
	 */
	constexpr Log of(std::string_view client) const noexcept {
		auto log	= *this;
		log._client = client;
		return log;
	}

	/// Give at most 100 characters of each name that a client chose, "{:.100}", or it could cut off what follows.
	template <typename... Args>
	void error(std::format_string<Args...> format, Args&&... args) const noexcept {
		write(LogLevel::Failure, format, Solace::fwd<Args>(args)...);
	}

	template <typename... Args>
	void warning(std::format_string<Args...> format, Args&&... args) const noexcept {
		write(LogLevel::Warning, format, Solace::fwd<Args>(args)...);
	}

	template <typename... Args>
	void info(std::format_string<Args...> format, Args&&... args) const noexcept {
		write(LogLevel::Info, format, Solace::fwd<Args>(args)...);
	}

	template <typename... Args>
	void debug(std::format_string<Args...> format, Args&&... args) const noexcept {
		write(LogLevel::Debug, format, Solace::fwd<Args>(args)...);
	}

private:
	template <typename... Args>
	void write(LogLevel level, std::format_string<Args...> format, Args&&... args) const noexcept {
		if (!_sink) {
			return;
		}

		std::array<char, MaxLineSize> line;
		auto* const text = beginLine(line.data());
		auto const	room = line.size() - static_cast<size_t>(text - line.data());
		auto*		end	 = text;
		try {
			end = std::format_to_n(text, room, format, Solace::fwd<Args>(args)...).out;
		} catch (std::exception const&) {  // The text of an error needs memory. This still tells what it was about
			end = std::copy_n(format.get().data(), std::min(format.get().size(), room), text);
		}
		finish(level, line.data(), static_cast<size_t>(end - line.data()));
	}

	/// Write the name of the client, if there is one. @return Where the rest of the line goes.
	char* beginLine(char* line) const noexcept;

	/// Make a line safe to read, and pass it on.
	void finish(LogLevel level, char* line, size_t size) const noexcept;

	LogSink*		 _sink;
	std::string_view _client{};
};

}  // namespace impl
}  // namespace apsio


/// Prints as "<domain>:<code>:<message>:<tag>"
template <>
struct std::formatter<Solace::Error> {
	constexpr auto parse(std::format_parse_context& context) { return context.begin(); }

	template <typename Context>
	auto format(Solace::Error const& error, Context& context) const {
		auto	   out	  = context.out();
		auto const domain = Solace::findErrorDomain(error.domain());
		if (domain) {
			auto const message = (*domain).message(error.value());
			out =
				std::format_to(out, "{}:{}:{}", as_string((*domain).name()), error.value(), as_string(message.view()));
		} else {
			out = std::format_to(out, "error {}", error.value());
		}

		return error.tag().empty() ? out : std::format_to(out, ":{}", as_string(error.tag()));
	}
};


/// Prints as "<message> (<category>:<code>)"
template <>
struct std::formatter<asio::error_code> {
	constexpr auto parse(std::format_parse_context& context) { return context.begin(); }

	template <typename Context>
	auto format(asio::error_code const& error, Context& context) const {
		return std::format_to(context.out(), "{} ({}:{})", error.message(), error.category().name(), error.value());
	}
};

#endif  // APSIO_SRC_LOG_HPP
