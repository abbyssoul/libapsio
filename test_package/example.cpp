/*
*  Copyright (C) 2020 Ivan Ryabov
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
#include <apsio/server.hpp>
#include <kasofs/vfs.hpp>

#include <cstdlib>  // EXIT_SUCCESS


int main() {
	auto const owner = kasofs::User{0, 0};
	auto vfs = kasofs::Vfs{owner, kasofs::FilePermissions{0777}};

	// Construct a server without listening: this checks that headers and libraries link together.
	auto const server = apsio::Server::make(vfs, Solace::getSystemHeapMemoryManager());

	return server ? EXIT_SUCCESS : EXIT_FAILURE;
}
