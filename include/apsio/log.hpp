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
 * libapsio: log interface
 *	@file		apsio/log.hpp
 *	@brief		Where the server tells the application what happens.
 ******************************************************************************/
#pragma once
#ifndef APSIO_LOG_HPP
#define APSIO_LOG_HPP

#include <solace/stringView.hpp>
#include <solace/types.hpp>


namespace apsio {

/// How much a line of the log matters, the most important first.
enum class LogLevel : Solace::byte {
	Failure,  //!< Something does not work, and an administrator has to look at it
	Warning,  //!< A client was refused, or its session ended by a mistake
	Info,	  //!< Who comes and goes
	Debug,	  //!< Every message, @see Server::BaseConfig::logsMessages
};


/**
 * Takes the log of a server. The application implements it, and decides what becomes of the lines: the library itself
 * never writes to a terminal or file. Without one, nothing is logged.
 */
struct LogSink {
	virtual ~LogSink();

	/**
	 * Take a line.
	 * It is called by the thread that serves all clients, who wait as long as this takes: do not wait for a disk or for
	 * whoever reads the log. There may be no memory left. Other threads of the application can call it too.
	 * @param text One line without its end, only valid during the call. Control characters are replaced, as clients
	 * choose a part of the text, and must not be able to forge a line. Very long lines are cut.
	 */
	virtual void write(LogLevel level, Solace::StringView text) noexcept = 0;
};

}  // namespace apsio
#endif  // APSIO_LOG_HPP
