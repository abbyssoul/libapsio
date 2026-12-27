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
// OpenSSL may allocate nothing for a record: there can be a hundred thousand each second.
#include "tlsRecords.hpp"

#include <openssl/crypto.h>

#include <cstdio>
#include <cstdlib>


using namespace Solace;
using namespace apsio::impl;


namespace {

int allocationCount = 0;

void*
allocate(size_t size, char const*, int) {
	++allocationCount;
	return std::malloc(size);
}

void*
reallocate(void* address, size_t size, char const*, int) {
	++allocationCount;
	return std::realloc(address, size);
}

void
release(void* address, char const*, int) {
	std::free(address);
}


/// Seal and open some records, beginning with the first ones of these keys.
bool
exchangeRecords(TlsCiphers& ciphers, TlsCipher cipher) {
	byte const secret[48]  = {1, 2, 3};
	auto const size		   = cipher == TlsCipher::Aes256Gcm ? 48 : 32;
	auto	   maybeOurs   = TlsTrafficKeys::make(cipher, wrapMemory(secret).slice(0, size));
	auto	   maybeTheirs = TlsTrafficKeys::make(cipher, wrapMemory(secret).slice(0, size));
	if (!maybeOurs || !maybeTheirs) {
		return false;
	}

	auto writer = TlsRecordWriter{maybeOurs.moveResult()};
	auto reader = TlsRecordReader{maybeTheirs.moveResult()};
	byte text[1000]{};
	byte record[sizeof(text) + TlsRecord::Overhead];
	allocationCount = 0;
	for (int i = 0; i < 10; ++i) {
		auto const maybeRecord = writer.seal(ciphers, TlsContent::Data, wrapMemory(text), wrapMemory(record));
		if (!maybeRecord) {
			return false;
		}
		auto const maybeOpened = reader.open(ciphers, wrapMemory(record), wrapMemory(text));
		if (!maybeOpened || !*maybeOpened) {
			return false;
		}
	}
	if (allocationCount != 0) {
		std::fprintf(stderr, "Cipher %d: %d allocations\n", static_cast<int>(cipher), allocationCount);
	}

	return allocationCount == 0;
}

}  // anonymous namespace


int
main() {
	if (CRYPTO_set_mem_functions(allocate, reallocate, release) != 1) {
		return EXIT_FAILURE;
	}

	auto maybeCiphers = TlsCiphers::make();
	if (!maybeCiphers) {
		return EXIT_FAILURE;
	}

	for (auto const cipher : {TlsCipher::Aes128Gcm, TlsCipher::Aes256Gcm, TlsCipher::ChaCha20Poly1305}) {
		if (!exchangeRecords(*maybeCiphers, cipher)) {
			return EXIT_FAILURE;
		}
	}

	return EXIT_SUCCESS;
}
