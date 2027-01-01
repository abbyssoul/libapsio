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
 * libapsio: numbers about a server at work.
 *	@file		apsio/metrics.hpp
 *	@brief		What an application can measure: requests and their times, clients, queues and memory.
 ******************************************************************************/
#pragma once
#ifndef APSIO_METRICS_HPP
#define APSIO_METRICS_HPP

#include <solace/stringView.hpp>
#include <solace/types.hpp>

#include <chrono>


namespace apsio {

/// Something that happened to a client.
enum class ClientEvent : Solace::byte {
	Connected,		  //!< It was accepted, and its session began
	AcceptFailed,	  //!< The system could not accept connections, such as without file descriptors
	RefusedFull,	  //!< There were as many connections as allowed
	HandshakeFailed,  //!< It has no certificate that is accepted, does not speak TLS, or has left meanwhile
	LoginDenied,	  //!< It asked to attach as a user that it is not
	NoMemory,		  //!< There was no memory for it: its session did not begin, or ended
	TimedOut,		  //!< It did not send or receive in time, and its session ended
	Failed,			  //!< Its session ended by another error, such as an ill-formed request or a lost connection
	RefusedBusy,	  //!< The application wanted no more clients, @see Server::refuseClients
	Shed,			  //!< The application had its session ended, @see Server::shedClients
};

/// Number of different events.
inline constexpr size_t ClientEventCount = 10;


/**
 * A request that was answered. All times but receiving and memoryWait are parts of the total. What is left of that is
 * the work of the server's thread, and the time that the request waited for this thread or for earlier requests.
 */
struct RequestReport {
	using Duration = std::chrono::nanoseconds;

	Solace::byte   type{};			   //!< Type of the message, @see requestName
	bool		   isError{false};	   //!< The answer was an error
	bool		   usedThread{false};  //!< It was done by one of Workers::files
	Solace::uint64 bytesRead{0};	   //!< Content that the client got
	Solace::uint64 bytesWritten{0};	   //!< Content that the client changed

	/// From when the beginning of the request had arrived, and there was memory for the rest, until the rest was there.
	/// Zero if it was already, as with small requests. The client or the network is slow if this is long.
	Duration receiving{};

	/// From when the request had arrived whole, or would have if there had been memory for it, until the system took
	/// the last byte of the answer. A client that receives slowly makes this longer.
	Duration total{};
	Duration queued{};	 //!< Waiting for one of Workers::files
	Duration worked{};	 //!< On that thread: mostly waiting for the disk
	Duration sending{};	 //!< Since the answer was ready: it waits for earlier ones, for its turn, and for the network
	Duration memoryWait{};  //!< Waiting for buffers for a large request or answer
};


/**
 * Takes numbers about a server. The application implements it, and decides what becomes of them. Without one, nothing
 * is measured.
 *
 * All functions are called by the thread that serves all clients, who wait as long as they take. There may be no memory
 * left.
 */
struct MetricsSink {
	virtual ~MetricsSink();

	/// A request was answered. Those that have waited for something are left out, as it is not the server
	/// that took the time: reads of news about changes, locks, and files that have to be waited for.
	virtual void onRequest(RequestReport const& report) noexcept = 0;

	/// A client has completed the TLS handshake. @param duration Since it was accepted.
	virtual void onHandshake(std::chrono::nanoseconds duration) noexcept = 0;

	virtual void onClient(ClientEvent event) noexcept = 0;
};


/// How many there are of something.
struct Level {
	size_t now{0};
	size_t peak{0};	 //!< Most at a time, since the peak was last asked for
};


/// The state of a server at one moment.
struct ServerStats {
	size_t		   sessions{0};		 //!< Connections, also those that have not attached yet
	Level		   fileWork{};		 //!< Given to Workers::files and not done: what is worked on, and what waits
	Level		   sendWork{};		 //!< The same for Workers::sends
	Level		   parked{};		 //!< Requests that wait for a file without a thread, @see kasofs::Filesystem::wait
	Level		   waitForMemory{};	 //!< Sessions that wait for a buffer for a large message
	Level		   waitForTurn{};	 //!< Sessions that wait to send a large answer, as many others do that
	Solace::uint64 memoryUsed{0};	 //!< Counted towards the limit, without what is only kept for further messages
	Solace::uint64 memoryLimit{0};
};


/// Name of a type of request, such as "TRead", or "Tgetattr" of 9P2000.L.
[[nodiscard]]
Solace::StringView requestName(Solace::byte type) noexcept;

}  // namespace apsio
#endif  // APSIO_METRICS_HPP
