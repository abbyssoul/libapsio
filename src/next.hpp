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
#ifndef APSIO_SRC_NEXT_HPP
#define APSIO_SRC_NEXT_HPP


namespace apsio::impl {

/// What an operation on a socket needs before it can go on.
enum class Next { Done, Readable, Writable };

}  // namespace apsio::impl
#endif  // APSIO_SRC_NEXT_HPP
