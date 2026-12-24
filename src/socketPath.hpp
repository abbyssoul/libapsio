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
#ifndef APSIO_SRC_SOCKETPATH_HPP
#define APSIO_SRC_SOCKETPATH_HPP

#include <cstddef>

#ifndef _WIN32
#include <sys/un.h>  // sockaddr_un
#endif


namespace apsio {
namespace impl {

/// Number of characters that the path of a Unix socket can have on this host, without the zero that ends it.
#ifdef _WIN32
inline constexpr std::size_t MaxSocketPathLength = 107;  // UNIX_PATH_MAX of <afunix.h>, which old SDKs do not have
#else
inline constexpr std::size_t MaxSocketPathLength = sizeof(sockaddr_un::sun_path) - 1;
#endif

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_SOCKETPATH_HPP
