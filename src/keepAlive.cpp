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
 *	@file		src/keepAlive.cpp
 ******************************************************************************/
#include "keepAlive.hpp"

#ifndef _WIN32
#include <netinet/in.h>  // IPPROTO_TCP
#include <netinet/tcp.h>  // TCP_KEEPIDLE
#include <sys/socket.h>
#endif


using namespace apsio::impl;


void
apsio::impl::setKeepAliveIdle([[maybe_unused]] NativeSocket connection, [[maybe_unused]] int seconds) noexcept {
#if defined(TCP_KEEPIDLE)
	setOption(connection, IPPROTO_TCP, TCP_KEEPIDLE, seconds);
#elif defined(TCP_KEEPALIVE)
	setOption(connection, IPPROTO_TCP, TCP_KEEPALIVE, seconds);
#endif
}


void
apsio::impl::enableKeepAlive(NativeSocket connection) noexcept {
	setOption(connection, SOL_SOCKET, SO_KEEPALIVE, 1);
	// By default, the system waits for two hours. On Windows it still does
	setKeepAliveIdle(connection, KeepAliveIdle);
#if defined(TCP_KEEPINTVL) && defined(TCP_KEEPCNT)
	setOption(connection, IPPROTO_TCP, TCP_KEEPINTVL, KeepAliveInterval);
	setOption(connection, IPPROTO_TCP, TCP_KEEPCNT, KeepAliveCount);
#endif
}
