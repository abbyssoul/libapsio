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
#include "tlsRecords.hpp"

#include <solace/posixErrorDomain.hpp>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/hmac.h>

#include <algorithm>
#include <cstring>  // memcpy
#include <string_view>


using namespace Solace;
using namespace apsio::impl;


namespace {

/// Names of the ciphers, in the order of TlsCipher.
constexpr char const* CipherNames[] = {"AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305"};

constexpr byte VersionMajor = 3;  // All records say that they are of TLS 1.2, for the sake of old devices
constexpr byte VersionMinor = 3;

/// A handshake message of one byte: its type, the size in three bytes, and whether the other side has to answer.
constexpr size_t KeyUpdateSize = 5;
constexpr byte	 KeyUpdateType = 24;

constexpr size_t AlertSize	 = 2;
constexpr byte	 CloseNotify = 0;


/// HKDF-Expand-Label without a context. One block of the hash is enough for everything that is needed here.
apsio::Result<void>
expand(MemoryView secret, std::string_view label, MutableMemoryView dest) noexcept {
	constexpr std::string_view Prefix = "tls13 ";
	byte					   info[32]{};
	size_t					   size = 0;
	info[size++]					= 0;
	info[size++]					= static_cast<byte>(dest.size());
	info[size++]					= static_cast<byte>(Prefix.size() + label.size());
	std::memcpy(info + size, Prefix.data(), Prefix.size());
	size += Prefix.size();
	std::memcpy(info + size, label.data(), label.size());
	size += label.size();
	info[size++] = 0;  // Size of the context
	info[size++] = 1;  // Number of the block

	byte			  block[EVP_MAX_MD_SIZE];
	unsigned int	  blockSize = 0;
	auto const* const hash		= secret.size() == 48 ? EVP_sha384() : EVP_sha256();
	auto const		  isOk =
		HMAC(hash, secret.dataAddress(), static_cast<int>(secret.size()), info, size, block, &blockSize) &&
		dest.size() <= blockSize;
	if (isOk) {
		std::memcpy(dest.dataAddress(), block, dest.size());
	}
	OPENSSL_cleanse(block, sizeof(block));
	if (!isOk) {
		ERR_clear_error();
		return makeError(GenericError::NOMEM, "TLS keys");
	}

	return Ok();
}


/// Size of the content with its type, without the zeros that may follow it. The text is in two parts. 0 if all is zero.
size_t
sizeWithoutPadding(MemoryView first, MemoryView second) noexcept {
	for (auto size = second.size(); size > 0; --size) {
		if (second.begin()[size - 1] != 0) {
			return first.size() + size;
		}
	}
	for (auto size = first.size(); size > 0; --size) {
		if (first.begin()[size - 1] != 0) {
			return size;
		}
	}
	return 0;
}

}  // anonymous namespace


apsio::Result<TlsCiphers>
TlsCiphers::make() noexcept {
	auto ciphers = TlsCiphers{};
	for (size_t i = 0; i < ciphers._contexts.size(); ++i) {
		auto const cipher  = std::unique_ptr<EVP_CIPHER, Deleter>{EVP_CIPHER_fetch(nullptr, CipherNames[i], nullptr)};
		auto&	   context = ciphers._contexts[i];
		context.reset(EVP_CIPHER_CTX_new());
		if (!cipher || !context || EVP_CipherInit_ex2(context.get(), cipher.get(), nullptr, nullptr, 0, nullptr) != 1) {
			ERR_clear_error();
			return makeError(GenericError::NOMEM, "TLS ciphers");
		}
	}

	return apsio::Result<TlsCiphers>{types::okTag, mv(ciphers)};
}


apsio::Result<TlsTrafficKeys>
TlsTrafficKeys::make(TlsCipher cipher, MemoryView secret, uint64 number) noexcept {
	auto keys = TlsTrafficKeys{cipher};
	if (secret.size() != keys.secretSize()) {
		return makeError(GenericError::INVAL, "TLS secret");
	}

	std::memcpy(keys._secret, secret.dataAddress(), secret.size());
	if (auto derived = keys.derive(); !derived) {
		return derived.moveError();
	}
	keys._number = number;

	return apsio::Result<TlsTrafficKeys>{types::okTag, mv(keys)};
}


TlsTrafficKeys::TlsTrafficKeys(TlsTrafficKeys&& rhs) noexcept
	: _cipher{rhs._cipher} {
	*this = mv(rhs);
}


TlsTrafficKeys&
TlsTrafficKeys::operator= (TlsTrafficKeys&& rhs) noexcept {
	if (this != &rhs) {
		std::memcpy(_secret, rhs._secret, sizeof(_secret));
		std::memcpy(_key, rhs._key, sizeof(_key));
		std::memcpy(_iv, rhs._iv, sizeof(_iv));
		_cipher = rhs._cipher;
		_number = rhs._number;
		rhs.clear();
	}

	return *this;
}


TlsTrafficKeys::~TlsTrafficKeys() { clear(); }


void
TlsTrafficKeys::clear() noexcept {
	OPENSSL_cleanse(_secret, sizeof(_secret));
	OPENSSL_cleanse(_key, sizeof(_key));
	OPENSSL_cleanse(_iv, sizeof(_iv));
	_number = 0;
}


MemoryView
TlsTrafficKeys::key() const noexcept {
	return wrapMemory(_key).slice(0, _cipher == TlsCipher::Aes128Gcm ? 16 : 32);
}


apsio::Result<void>
TlsTrafficKeys::derive() noexcept {
	auto const secret = wrapMemory(_secret).slice(0, secretSize());
	if (auto expanded = expand(secret, "key", wrapMemory(_key).slice(0, key().size())); !expanded) {
		return expanded;
	}
	_number = 0;

	return expand(secret, "iv", wrapMemory(_iv));
}


apsio::Result<void>
TlsTrafficKeys::update() noexcept {
	byte	   next[MaxSecretSize];
	auto const size		= secretSize();
	auto	   expanded = expand(wrapMemory(_secret).slice(0, size), "traffic upd", wrapMemory(next).slice(0, size));
	if (expanded) {
		std::memcpy(_secret, next, size);
	}
	OPENSSL_cleanse(next, sizeof(next));

	return expanded ? derive() : mv(expanded);
}


std::array<byte, TlsTrafficKeys::NonceSize>
TlsTrafficKeys::takeNonce() noexcept {
	std::array<byte, NonceSize> nonce;
	std::memcpy(nonce.data(), _iv, NonceSize);
	for (size_t i = 0; i < sizeof(_number); ++i) {
		nonce[NonceSize - 1 - i] ^= static_cast<byte>(_number >> (8 * i));
	}
	++_number;  // Of 64 bits: no connection can use them up

	return nonce;
}


apsio::Result<Optional<TlsOpened>>
TlsRecordReader::refuse(StringLiteral why) noexcept {
	_isBroken = true;
	return makeError(GenericError::IO, why);
}


apsio::Result<Optional<TlsOpened>>
TlsRecordReader::open(TlsCiphers& ciphers, MutableMemoryView arrived, MutableMemoryView dest) noexcept {
	if (_isBroken) {
		return refuse("TLS: closed after an error");
	}
	if (arrived.size() < TlsRecord::HeaderSize) {
		return apsio::Result<Optional<TlsOpened>>{types::okTag, none};
	}

	// The version is not looked at, as RFC 8446 wants it: the tag covers it
	auto* const record	 = arrived.begin();
	auto const	bodySize = static_cast<size_t>(record[3]) << 8 | record[4];
	auto const	size	 = TlsRecord::HeaderSize + bodySize;
	if (record[0] != static_cast<byte>(TlsContent::Data)) {
		return refuse("TLS: record that is not encrypted");
	}
	if (size > TlsRecord::MaxSize || bodySize <= TlsRecord::TagSize) {
		return refuse("TLS: size of a record");
	}
	if (arrived.size() < size) {
		return apsio::Result<Optional<TlsOpened>>{types::okTag, none};
	}

	// The last byte is the type or padding. It never goes to the reader, so that a buffer can end with the text
	auto const	innerSize  = bodySize - TlsRecord::TagSize;
	auto const	directSize = std::min<size_t>(dest.size(), innerSize - 1);
	auto		rest	   = arrived.slice(TlsRecord::HeaderSize + directSize, TlsRecord::HeaderSize + innerSize);
	auto* const body	   = record + TlsRecord::HeaderSize;
	auto const	nonce	   = _keys.takeNonce();
	auto* const context	   = ciphers.contextOf(_keys.cipher());
	int			written	   = 0;
	// The context has its cipher already: to name it again would make OpenSSL allocate memory for each record
	auto const isOk = EVP_DecryptInit_ex2(context, nullptr, _keys.key().begin(), nonce.data(), nullptr) == 1 &&
					  EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_SET_TAG, TlsRecord::TagSize, body + innerSize) == 1 &&
					  EVP_DecryptUpdate(context, nullptr, &written, record, TlsRecord::HeaderSize) == 1 &&
					  (directSize == 0 ||
					   EVP_DecryptUpdate(context, dest.begin(), &written, body, static_cast<int>(directSize)) == 1) &&
					  EVP_DecryptUpdate(context, body + directSize, &written, body + directSize,
										static_cast<int>(innerSize - directSize)) == 1 &&
					  EVP_DecryptFinal_ex(context, body + innerSize, &written) == 1;
	if (!isOk) {
		ERR_clear_error();
		return refuse("TLS: record that was changed");
	}

	auto	   direct	   = dest.slice(0, directSize);
	auto const contentSize = sizeWithoutPadding(direct, rest);
	if (contentSize == 0) {
		return refuse("TLS: record without a type");
	}

	auto const textSize = contentSize - 1;
	auto const type =
		static_cast<TlsContent>(textSize < directSize ? direct.begin()[textSize] : rest.begin()[textSize - directSize]);
	if (textSize > TlsRecord::MaxTextSize) {
		return refuse("TLS: size of a text");
	}

	if (type == TlsContent::Data) {
		_emptyCount = textSize > 0 ? 0 : _emptyCount + 1;
		if (_emptyCount > MaxEmpty) {
			return refuse("TLS: too many empty records");
		}

		auto const directText = std::min<size_t>(textSize, directSize);
		auto const opened	  = TlsOpened{.kind	   = TlsOpened::Kind::Data,
										  .size	   = size,
										  .written = directText,
										  .rest	   = rest.slice(0, textSize - directText)};
		return apsio::Result<Optional<TlsOpened>>{types::okTag, opened};
	}

	// All that is accepted is short. It can be in two parts, too
	byte control[KeyUpdateSize]{};
	if (textSize > sizeof(control)) {
		return refuse("TLS: message that is not for data");
	}
	for (size_t i = 0; i < textSize; ++i) {
		control[i] = i < directSize ? direct.begin()[i] : rest.begin()[i - directSize];
	}
	return openControl(type, wrapMemory(control).slice(0, textSize), size);
}


apsio::Result<Optional<TlsOpened>>
TlsRecordReader::openControl(TlsContent type, MemoryView text, size_t recordSize) noexcept {
	auto const* const bytes	 = text.begin();
	auto			  opened = TlsOpened{.kind = TlsOpened::Kind::End, .size = recordSize, .written = 0, .rest = {}};
	if (type == TlsContent::Alert && text.size() == AlertSize && bytes[1] == CloseNotify) {
		_isBroken = true;  // Whatever follows does not count
		return apsio::Result<Optional<TlsOpened>>{types::okTag, opened};
	}
	if (type == TlsContent::Alert) {
		return refuse("TLS: alert");
	}

	auto const isKeyUpdate = type == TlsContent::Handshake && text.size() == KeyUpdateSize &&
							 bytes[0] == KeyUpdateType && bytes[1] == 0 && bytes[2] == 0 && bytes[3] == 1 &&
							 bytes[4] <= 1;
	if (!isKeyUpdate) {
		return refuse("TLS: message that is not for data");
	}
	if (++_emptyCount > MaxEmpty) {
		return refuse("TLS: too many new keys");
	}
	if (!_keys.update()) {
		return refuse("TLS: no memory for new keys");
	}

	opened.kind = bytes[4] == 1 ? TlsOpened::Kind::KeysWanted : TlsOpened::Kind::KeysChanged;
	return apsio::Result<Optional<TlsOpened>>{types::okTag, opened};
}


apsio::Result<MemoryView>
TlsRecordWriter::seal(TlsCiphers& ciphers, TlsContent type, MemoryView text, MutableMemoryView dest) noexcept {
	if (_isBroken) {
		return makeError(GenericError::IO, "TLS: closed after an error");
	}
	if (text.size() > TlsRecord::MaxTextSize || dest.size() < text.size() + TlsRecord::Overhead) {
		return makeError(GenericError::INVAL, "TlsRecordWriter::seal()");
	}

	auto* const record	 = dest.begin();
	auto const	bodySize = text.size() + 1 + TlsRecord::TagSize;
	record[0]			 = static_cast<byte>(TlsContent::Data);
	record[1]			 = VersionMajor;
	record[2]			 = VersionMinor;
	record[3]			 = static_cast<byte>(bodySize >> 8);
	record[4]			 = static_cast<byte>(bodySize);

	auto* const body	= record + TlsRecord::HeaderSize;
	auto const	last	= static_cast<byte>(type);
	auto const	nonce	= _keys.takeNonce();
	auto* const context = ciphers.contextOf(_keys.cipher());
	int			written = 0;
	auto const	isOk =
		EVP_EncryptInit_ex2(context, nullptr, _keys.key().begin(), nonce.data(), nullptr) == 1 &&
		EVP_EncryptUpdate(context, nullptr, &written, record, TlsRecord::HeaderSize) == 1 &&
		(text.empty() ||
		 EVP_EncryptUpdate(context, body, &written, text.begin(), static_cast<int>(text.size())) == 1) &&
		EVP_EncryptUpdate(context, body + text.size(), &written, &last, 1) == 1 &&
		EVP_EncryptFinal_ex(context, body + text.size() + 1, &written) == 1 &&
		EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_GET_TAG, TlsRecord::TagSize, body + text.size() + 1) == 1;
	if (!isOk) {
		_isBroken = true;
		ERR_clear_error();
		return makeError(GenericError::IO, "TlsRecordWriter::seal()");
	}

	return apsio::Result<MemoryView>{types::okTag, dest.slice(0, TlsRecord::HeaderSize + bodySize)};
}


apsio::Result<MemoryView>
TlsRecordWriter::sealKeyUpdate(TlsCiphers& ciphers, MutableMemoryView dest) noexcept {
	constexpr byte Message[KeyUpdateSize] = {KeyUpdateType, 0, 0, 1, 0};  // We do not ask for new keys in return
	auto		   sealed				  = seal(ciphers, TlsContent::Handshake, wrapMemory(Message), dest);
	if (sealed && !_keys.update()) {
		_isBroken = true;
		return makeError(GenericError::NOMEM, "TLS keys");
	}

	return sealed;
}
