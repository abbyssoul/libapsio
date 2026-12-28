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
 * libapsio: records of TLS 1.3 after the handshake (RFC 8446, chapters 5 and 7). No I/O here.
 *	@file		src/tlsRecords.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_TLSRECORDS_HPP
#define APSIO_SRC_TLSRECORDS_HPP

#include "apsio/types.hpp"

#include <solace/memoryView.hpp>
#include <solace/mutableMemoryView.hpp>
#include <solace/optional.hpp>
#include <solace/types.hpp>

#include <openssl/evp.h>

#include <array>
#include <memory>


namespace apsio {
namespace impl {

/// The ciphers that OpenSSL offers for TLS 1.3 unless told otherwise.
enum class TlsCipher : Solace::byte { Aes128Gcm, Aes256Gcm, ChaCha20Poly1305 };

/// What a record is for.
enum class TlsContent : Solace::byte { Alert = 21, Handshake = 22, Data = 23 };

/// Sizes in bytes.
struct TlsRecord {
	static constexpr size_t HeaderSize	= 5;
	static constexpr size_t TagSize		= 16;
	static constexpr size_t MaxTextSize = 16384;

	/// What sealing adds to a text: the header, the type of the content and the tag.
	static constexpr size_t Overhead = HeaderSize + 1 + TagSize;

	/// The largest record that a peer may send, with its header.
	static constexpr size_t MaxSize = HeaderSize + MaxTextSize + 256;
};


/**
 * What OpenSSL needs to encrypt and decrypt: one context for each cipher, for all connections of a thread. Each
 * record sets its own key, and the last one stays in its context. To seal and open records allocates nothing.
 */
struct TlsCiphers {
	/// @return An error if there is no memory, or OpenSSL lacks a cipher.
	[[nodiscard]]
	static Result<TlsCiphers> make() noexcept;

private:
	friend struct TlsRecordReader;
	friend struct TlsRecordWriter;

	struct Deleter {
		void operator() (EVP_CIPHER* cipher) const noexcept { EVP_CIPHER_free(cipher); }
		void operator() (EVP_CIPHER_CTX* context) const noexcept { EVP_CIPHER_CTX_free(context); }
	};

	TlsCiphers() noexcept = default;

	EVP_CIPHER_CTX* contextOf(TlsCipher cipher) noexcept { return _contexts[static_cast<size_t>(cipher)].get(); }

	std::array<std::unique_ptr<EVP_CIPHER_CTX, Deleter>, 3> _contexts{};  //!< In the order of TlsCipher
};


/**
 * Keys of one direction, and the number of the next record. To use a number twice would break the encryption, so there
 * are no copies: whoever has the keys is the only one who can use them. They are zeroed when they are not needed.
 */
struct TlsTrafficKeys {
	static constexpr size_t MaxSecretSize = 48;
	static constexpr size_t MaxKeySize	  = 32;
	static constexpr size_t NonceSize	  = 12;

	/**
	 * Keys from the secret that the handshake has agreed on for a direction.
	 * @param secret Its size has to be that of the hash of the cipher: 48 bytes for AES-256, 32 for the others.
	 * @param number That of the next record, if there were others already.
	 */
	[[nodiscard]]
	static Result<TlsTrafficKeys> make(TlsCipher cipher, Solace::MemoryView secret, Solace::uint64 number = 0) noexcept;

	/// Size of the secrets of a cipher.
	static constexpr size_t secretSizeOf(TlsCipher cipher) noexcept { return cipher == TlsCipher::Aes256Gcm ? 48 : 32; }

	TlsTrafficKeys(TlsTrafficKeys&& rhs) noexcept;
	TlsTrafficKeys& operator= (TlsTrafficKeys&& rhs) noexcept;
	~TlsTrafficKeys();

	TlsTrafficKeys(TlsTrafficKeys const&)			  = delete;
	TlsTrafficKeys& operator= (TlsTrafficKeys const&) = delete;

	TlsCipher cipher() const noexcept { return _cipher; }

	Solace::MemoryView key() const noexcept;
	Solace::MemoryView iv() const noexcept { return Solace::wrapMemory(_iv); }

	/// What the keys were made of.
	Solace::MemoryView secret() const noexcept { return Solace::wrapMemory(_secret).slice(0, secretSize()); }

	/// Go on to the next secret, after a KeyUpdate.
	Result<void> update() noexcept;

	/// Number of the next record.
	Solace::uint64 number() const noexcept { return _number; }

private:
	friend struct TlsRecordReader;
	friend struct TlsRecordWriter;

	explicit TlsTrafficKeys(TlsCipher cipher) noexcept
		: _cipher{cipher} {}

	size_t secretSize() const noexcept { return secretSizeOf(_cipher); }

	/// The key and the IV of the secret. Numbers begin anew.
	Result<void> derive() noexcept;

	/// The nonce of the next record. Its number is used up.
	std::array<Solace::byte, NonceSize> takeNonce() noexcept;

	void clear() noexcept;

	Solace::byte   _secret[MaxSecretSize]{};
	Solace::byte   _key[MaxKeySize]{};
	Solace::byte   _iv[NonceSize]{};
	TlsCipher	   _cipher;
	Solace::uint64 _number{0};
};


/// A record that was decrypted.
struct TlsOpened {
	enum class Kind : Solace::byte {
		Data,
		KeysChanged,  //!< The peer has new keys. Nothing has to be done
		KeysWanted,  //!< As above, and we have to send a KeyUpdate before the next data
		End,  //!< The peer sends no more
	};

	Kind					  kind{};
	size_t					  size{0};  //!< Of the whole record: what follows it is the next one
	size_t					  written{0};  //!< Size of the text in the buffer for it
	Solace::MutableMemoryView rest;  //!< Text that did not fit there. It is where the record was
};


/// Decrypts what a peer sends. It is strict: whatever does not belong in a connection of 9P is an error.
struct TlsRecordReader {
	/// How many records in a row may bring nothing: empty ones, and changes of keys.
	static constexpr Solace::uint32 MaxEmpty = 32;

	explicit TlsRecordReader(TlsTrafficKeys&& keys) noexcept
		: _keys{Solace::mv(keys)} {}

	/**
	 * Decrypt the first record of what has arrived, if it is whole.
	 * @param arrived Begins with a record, which is overwritten.
	 * @param dest Where the text goes, as far as it fits. Empty to decrypt in place. It must not overlap the record. It
	 * can be written to even if the record brings no text, or is refused.
	 * @return None if there has to arrive more. After an error the connection has to be closed: all later calls fail.
	 */
	[[nodiscard]]
	Result<Solace::Optional<TlsOpened>> open(TlsCiphers& ciphers, Solace::MutableMemoryView arrived,
											 Solace::MutableMemoryView dest) noexcept;

	TlsTrafficKeys const& keys() const noexcept { return _keys; }

	/// Give the keys to somebody else. There is no way back.
	TlsTrafficKeys release() && noexcept { return Solace::mv(_keys); }

private:
	Result<Solace::Optional<TlsOpened>> refuse(Solace::StringLiteral why) noexcept;

	/// What to do about a record that is not data.
	Result<Solace::Optional<TlsOpened>> openControl(TlsContent type, Solace::MemoryView text,
													size_t recordSize) noexcept;

	TlsTrafficKeys _keys;
	Solace::uint32 _emptyCount{0};
	bool		   _isBroken{false};
};


/// Encrypts what we send.
struct TlsRecordWriter {
	explicit TlsRecordWriter(TlsTrafficKeys&& keys) noexcept
		: _keys{Solace::mv(keys)} {}

	/**
	 * Encrypt a text as one record. What is returned has to be sent, before the results of later calls.
	 * @param text At most MaxTextSize bytes.
	 * @param dest Needs Overhead bytes more than the text, and must not overlap it.
	 * @return The record, at the beginning of dest. After an error the connection has to be closed: all later calls
	 * fail.
	 */
	[[nodiscard]]
	Result<Solace::MemoryView> seal(TlsCiphers& ciphers, TlsContent type, Solace::MemoryView text,
									Solace::MutableMemoryView dest) noexcept;

	/// Seal the answer to TlsOpened::Kind::KeysWanted. Later records have new keys.
	[[nodiscard]]
	Result<Solace::MemoryView> sealKeyUpdate(TlsCiphers& ciphers, Solace::MutableMemoryView dest) noexcept;

	TlsTrafficKeys const& keys() const noexcept { return _keys; }

	/// Give the keys to somebody else, such as the kernel. All records that were sealed go first. There is no way back.
	TlsTrafficKeys release() && noexcept { return Solace::mv(_keys); }

private:
	TlsTrafficKeys _keys;
	bool		   _isBroken{false};
};

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_TLSRECORDS_HPP
