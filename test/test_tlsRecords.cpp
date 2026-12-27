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
 * apsio Unit Test Suit
 *	@file test/test_tlsRecords.cpp
 *	@brief		Records of TLS 1.3: against RFC 8448 and OpenSSL, and what has to be refused
 ******************************************************************************/
#include "tlsRecords.hpp"  // Class being tested.

#include "testPki.hpp"

#include <openssl/ssl.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>


using namespace Solace;
using namespace apsio::impl;


namespace /*anonymous*/ {

using Bytes = std::vector<byte>;
using Kind	= TlsOpened::Kind;

// Two owners would use the same numbers
static_assert(!std::is_copy_constructible_v<TlsTrafficKeys> && !std::is_copy_assignable_v<TlsTrafficKeys>);
static_assert(!std::is_copy_constructible_v<TlsRecordReader> && !std::is_copy_constructible_v<TlsRecordWriter>);
static_assert(std::is_nothrow_move_constructible_v<TlsTrafficKeys>);

constexpr TlsCipher AllCiphers[] = {TlsCipher::Aes128Gcm, TlsCipher::Aes256Gcm, TlsCipher::ChaCha20Poly1305};

/// Bytes of hexadecimal digits. Spaces are skipped.
Bytes
fromHex(std::string_view digits) {
	std::string text{digits};
	std::erase(text, ' ');
	Bytes bytes;
	for (size_t i = 0; i + 1 < text.size(); i += 2) {
		bytes.push_back(static_cast<byte>(std::stoul(text.substr(i, 2), nullptr, 16)));
	}
	return bytes;
}

MutableMemoryView
viewOf(Bytes& bytes) {
	return wrapMemory(bytes.data(), static_cast<MutableMemoryView::size_type>(bytes.size()));
}

MemoryView
viewOf(Bytes const& bytes) {
	return wrapMemory(bytes.data(), static_cast<MemoryView::size_type>(bytes.size()));
}

Bytes
copyOf(MemoryView view) {
	return {view.begin(), view.end()};
}

/// A text in which each part is different.
Bytes
textOf(size_t size) {
	Bytes text(size);
	for (size_t i = 0; i < size; ++i) {
		text[i] = static_cast<byte>(i * 31 + i / 251 + 1);
	}
	return text;
}

Bytes
secretFor(TlsCipher cipher) {
	return textOf(cipher == TlsCipher::Aes256Gcm ? 48 : 32);
}

TlsTrafficKeys
keysOf(TlsCipher cipher, Bytes const& secret) {
	auto maybeKeys = TlsTrafficKeys::make(cipher, viewOf(secret));
	if (!maybeKeys) {
		throw std::runtime_error{"no keys"};
	}
	return maybeKeys.moveResult();
}

TlsTrafficKeys
keysOf(TlsCipher cipher) {
	return keysOf(cipher, secretFor(cipher));
}


class TestTlsRecords : public ::testing::Test {
protected:
	static TlsCiphers makeCiphers() {
		auto maybeCiphers = TlsCiphers::make();
		if (!maybeCiphers) {
			throw std::runtime_error{"no ciphers"};
		}
		return maybeCiphers.moveResult();
	}

	/// Seal a text of any type, also one with padding or without a type, which TlsRecordWriter can not do.
	Bytes sealRaw(TlsTrafficKeys const& keys, uint64 number, Bytes const& inner) {
		Bytes	   record{23, 3, 3, 0, 0};
		auto const bodySize = inner.size() + TlsRecord::TagSize;
		record[3]			= static_cast<byte>(bodySize >> 8);
		record[4]			= static_cast<byte>(bodySize);
		record.resize(TlsRecord::HeaderSize + bodySize);

		auto nonce = copyOf(keys.iv());
		for (size_t i = 0; i < 8; ++i) {
			nonce[11 - i] ^= static_cast<byte>(number >> (8 * i));
		}
		auto const* const cipher  = keys.cipher() == TlsCipher::Aes128Gcm	? EVP_aes_128_gcm()
									: keys.cipher() == TlsCipher::Aes256Gcm ? EVP_aes_256_gcm()
																			: EVP_chacha20_poly1305();
		auto* const		  context = EVP_CIPHER_CTX_new();
		int				  size	  = 0;
		EVP_EncryptInit_ex(context, cipher, nullptr, keys.key().begin(), nonce.data());
		EVP_EncryptUpdate(context, nullptr, &size, record.data(), 5);
		EVP_EncryptUpdate(context, record.data() + 5, &size, inner.data(), static_cast<int>(inner.size()));
		EVP_EncryptFinal_ex(context, record.data() + 5 + inner.size(), &size);
		EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_GET_TAG, 16, record.data() + 5 + inner.size());
		EVP_CIPHER_CTX_free(context);
		return record;
	}

	Bytes sealed(TlsRecordWriter& writer, TlsContent type, Bytes const& text) {
		Bytes dest(text.size() + TlsRecord::Overhead);
		auto  maybeRecord = writer.seal(_ciphers, type, viewOf(text), viewOf(dest));
		EXPECT_TRUE(maybeRecord.isOk());
		return maybeRecord ? copyOf(*maybeRecord) : Bytes{};
	}

	/// Open one record. The text is put together from both places.
	struct Got {
		bool   isOk{false};
		bool   isWhole{false};
		Kind   kind{Kind::End};
		size_t size{0};
		size_t written{0};
		Bytes  text{};
	};

	Got open(TlsRecordReader& reader, Bytes record, size_t destSize = 0) {
		constexpr byte Untouched = 0xA5;
		Bytes		   dest(destSize + 1, Untouched);
		auto		   maybeOpened = reader.open(_ciphers, viewOf(record), viewOf(dest).slice(0, destSize));
		EXPECT_EQ(Untouched, dest.back());
		if (!maybeOpened) {
			return {};
		}
		if (!*maybeOpened) {
			return {.isOk = true};
		}

		auto& opened = **maybeOpened;
		auto  got =
			Got{.isOk = true, .isWhole = true, .kind = opened.kind, .size = opened.size, .written = opened.written};
		got.text.assign(dest.begin(), dest.begin() + static_cast<std::ptrdiff_t>(opened.written));
		got.text.insert(got.text.end(), opened.rest.begin(), opened.rest.end());
		return got;
	}

	/// What a new reader says about the first record with this content.
	Got openInner(Bytes const& inner, size_t destSize = 0) {
		auto const keys	  = keysOf(TlsCipher::Aes128Gcm);
		auto	   reader = TlsRecordReader{keysOf(TlsCipher::Aes128Gcm)};
		return open(reader, sealRaw(keys, 0, inner), destSize);
	}

	TlsCiphers _ciphers{makeCiphers()};
};


/// A client of OpenSSL in memory, after its handshake with a server of OpenSSL, whose secrets we then use.
class TestTlsRecordsWithOpenSsl : public TestTlsRecords {
protected:
	struct Free {
		void operator() (SSL* ssl) const noexcept { SSL_free(ssl); }
		void operator() (SSL_CTX* context) const noexcept { SSL_CTX_free(context); }
	};

	static int secretsIndex() {
		static int const index = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
		return index;
	}

	static void onSecret(SSL const* ssl, char const* line) {
		auto* const self = static_cast<TestTlsRecordsWithOpenSsl*>(SSL_get_ex_data(ssl, secretsIndex()));
		auto const	text = std::string_view{line};
		if (text.starts_with("CLIENT_TRAFFIC_SECRET_0 ")) {
			self->_clientSecret = fromHex(text.substr(text.rfind(' ') + 1));
		} else if (text.starts_with("SERVER_TRAFFIC_SECRET_0 ")) {
			self->_serverSecret = fromHex(text.substr(text.rfind(' ') + 1));
		}
	}

	void connect(TlsCipher cipher, size_t padding = 0) {
		constexpr char const* Names[]	  = {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384",
											 "TLS_CHACHA20_POLY1305_SHA256"};
		auto const			  key		  = pki::Key{EVP_EC_gen("P-256")};
		auto const			  certificate = pki::Certificate{X509_new()};
		X509_gmtime_adj(X509_getm_notBefore(certificate.get()), 0);
		X509_gmtime_adj(X509_getm_notAfter(certificate.get()), 3600);
		X509_set_pubkey(certificate.get(), key.get());
		X509_sign(certificate.get(), key.get(), EVP_sha256());

		_clientContext.reset(SSL_CTX_new(TLS_client_method()));
		_serverContext.reset(SSL_CTX_new(TLS_server_method()));
		SSL_CTX_use_certificate(_serverContext.get(), certificate.get());
		SSL_CTX_use_PrivateKey(_serverContext.get(), key.get());
		SSL_CTX_set_num_tickets(_serverContext.get(), 0);
		SSL_CTX_set_keylog_callback(_serverContext.get(), onSecret);
		SSL_CTX_set_ciphersuites(_clientContext.get(), Names[static_cast<size_t>(cipher)]);
		if (padding > 0) {
			SSL_CTX_set_block_padding(_clientContext.get(), padding);
		}

		_client.reset(SSL_new(_clientContext.get()));
		auto const server = std::unique_ptr<SSL, Free>{SSL_new(_serverContext.get())};
		SSL_set_ex_data(server.get(), secretsIndex(), this);
		_toClient	= BIO_new(BIO_s_mem());
		_fromClient = BIO_new(BIO_s_mem());
		BIO_up_ref(_toClient);
		BIO_up_ref(_fromClient);
		SSL_set_bio(_client.get(), _toClient, _fromClient);
		SSL_set_bio(server.get(), _fromClient, _toClient);
		SSL_set_connect_state(_client.get());
		SSL_set_accept_state(server.get());
		for (int i = 0; i < 4 && !(SSL_is_init_finished(_client.get()) && SSL_is_init_finished(server.get())); ++i) {
			SSL_do_handshake(_client.get());
			SSL_do_handshake(server.get());
		}
		ASSERT_TRUE(SSL_is_init_finished(_client.get()) && SSL_is_init_finished(server.get()));
		ASSERT_EQ(0U, BIO_ctrl_pending(_fromClient));
	}

	Bytes takeSent() {
		Bytes sent(BIO_ctrl_pending(_fromClient));
		if (!sent.empty()) {
			BIO_read(_fromClient, sent.data(), static_cast<int>(sent.size()));
		}
		return sent;
	}

	void clientWrites(Bytes const& text) {
		ASSERT_EQ(static_cast<int>(text.size()), SSL_write(_client.get(), text.data(), static_cast<int>(text.size())));
	}

	void give(Bytes const& records) {
		ASSERT_EQ(static_cast<int>(records.size()),
				  BIO_write(_toClient, records.data(), static_cast<int>(records.size())));
	}

	Bytes clientReads(size_t size) {
		Bytes  text(size);
		size_t done = 0;
		while (done < size) {
			auto const n = SSL_read(_client.get(), text.data() + done, static_cast<int>(size - done));
			if (n <= 0) {
				break;
			}
			done += static_cast<size_t>(n);
		}
		text.resize(done);
		return text;
	}

	std::unique_ptr<SSL_CTX, Free> _clientContext;
	std::unique_ptr<SSL_CTX, Free> _serverContext;
	std::unique_ptr<SSL, Free>	   _client;
	BIO*						   _toClient{nullptr};
	BIO*						   _fromClient{nullptr};
	Bytes						   _clientSecret;
	Bytes						   _serverSecret;
};

}  // anonymous namespace


/// RFC 8448, chapter 3: a connection with TLS_AES_128_GCM_SHA256
TEST_F(TestTlsRecords, vectorsOfRfc8448) {
	auto const clientSecret = fromHex("9e40646ce79a7f9dc05af8889bce6552 875afa0b06df0087f792ebb7c17504a5");
	auto const serverSecret = fromHex("a11af9f05531f856ad47116b45a95032 8204b4f44bfb6b3a4b4f1f3fcb631643");
	auto const serverKeys	= keysOf(TlsCipher::Aes128Gcm, serverSecret);
	EXPECT_EQ(fromHex("9f02283b6c9c07efc26bb9f2ac92e356"), copyOf(serverKeys.key()));
	EXPECT_EQ(fromHex("cf782b88dd83549aadf1e984"), copyOf(serverKeys.iv()));

	Bytes text(50);
	for (size_t i = 0; i < text.size(); ++i) {
		text[i] = static_cast<byte>(i);
	}
	auto const data = fromHex("1703030043 a23f7054b62c94d0affafe8228ba55cbefacea42f914aa66bcab3f2b9819a8a5"
							  "b46b395bd54a9a20441e2b62974e1f5a6292a2977014bd1e3deae63aeebb21694915e4");
	auto const end	= fromHex("1703030013 c9872760655666b74d7ff1153efd6db6d0b0e3");

	auto writer = TlsRecordWriter{keysOf(TlsCipher::Aes128Gcm, clientSecret)};
	EXPECT_EQ(data, sealed(writer, TlsContent::Data, text));
	EXPECT_EQ(end, sealed(writer, TlsContent::Alert, {1, 0}));

	auto	   reader = TlsRecordReader{keysOf(TlsCipher::Aes128Gcm, clientSecret)};
	auto const got	  = open(reader, data);
	EXPECT_EQ(Kind::Data, got.kind);
	EXPECT_EQ(text, got.text);
	auto const last = open(reader, end);
	EXPECT_TRUE(last.isWhole);
	EXPECT_EQ(Kind::End, last.kind);
}


TEST_F(TestTlsRecords, secretMustFitTheCipher) {
	EXPECT_FALSE(TlsTrafficKeys::make(TlsCipher::Aes256Gcm, viewOf(textOf(32))).isOk());
	EXPECT_FALSE(TlsTrafficKeys::make(TlsCipher::Aes128Gcm, viewOf(textOf(48))).isOk());
	EXPECT_FALSE(TlsTrafficKeys::make(TlsCipher::ChaCha20Poly1305, {}).isOk());
}


TEST_F(TestTlsRecords, keysAreZeroedWhenMoved) {
	auto	   keys	 = keysOf(TlsCipher::Aes256Gcm);
	auto const key	 = copyOf(keys.key());
	auto const taken = mv(keys);
	EXPECT_EQ(key, copyOf(taken.key()));
	EXPECT_EQ(Bytes(32), copyOf(keys.key()));  // It was moved: that is the question
	EXPECT_EQ(Bytes(12), copyOf(keys.iv()));
}


/// The text can go anywhere: the buffer can be missing, end within the text, right after it, or later.
TEST_F(TestTlsRecords, textIsDividedBetweenBufferAndRecord) {
	for (auto const cipher : AllCiphers) {
		auto writer = TlsRecordWriter{keysOf(cipher)};
		auto reader = TlsRecordReader{keysOf(cipher)};
		for (size_t const size : {1, 2, 15, 16, 17, 100, 4096, 16383, 16384}) {
			auto const text = textOf(size);
			for (size_t const destSize : {size_t{0}, size_t{1}, size / 2, size - 1, size, size + 1, size + 100}) {
				auto const record = sealed(writer, TlsContent::Data, text);
				auto const got	  = open(reader, record, destSize);
				ASSERT_TRUE(got.isWhole) << size << " into " << destSize;
				EXPECT_EQ(Kind::Data, got.kind);
				EXPECT_EQ(std::min(size, destSize), got.written);
				EXPECT_EQ(record.size(), got.size);
				EXPECT_EQ(text, got.text);
			}
		}
	}
}


TEST_F(TestTlsRecords, partOfRecordChangesNothing) {
	auto	   writer = TlsRecordWriter{keysOf(TlsCipher::Aes128Gcm)};
	auto	   reader = TlsRecordReader{keysOf(TlsCipher::Aes128Gcm)};
	auto const text	  = textOf(40);
	auto	   record = sealed(writer, TlsContent::Data, text);
	for (size_t size = 0; size < record.size(); ++size) {
		auto const got = open(reader, {record.begin(), record.begin() + static_cast<std::ptrdiff_t>(size)}, 10);
		EXPECT_TRUE(got.isOk);
		EXPECT_FALSE(got.isWhole);
	}

	record.push_back(23);  // Part of the next one
	auto const got = open(reader, record, 10);
	EXPECT_EQ(record.size() - 1, got.size);
	EXPECT_EQ(text, got.text);
}


/// Every bit counts, but for the version, which is only covered by the tag. After that nothing is accepted any more.
TEST_F(TestTlsRecords, changedRecordIsRefused) {
	for (auto const cipher : AllCiphers) {
		auto	   writer = TlsRecordWriter{keysOf(cipher)};
		auto const record = sealed(writer, TlsContent::Data, textOf(40));
		for (size_t i = 0; i < record.size(); ++i) {
			auto changed = record;
			changed[i] ^= 1;
			changed.resize(changed.size() + 1);  // If the size is one more
			if (i == 3) {
				changed.resize(400);
			}
			auto reader = TlsRecordReader{keysOf(cipher)};
			EXPECT_FALSE(open(reader, changed, 20).isOk) << "byte " << i;
			EXPECT_FALSE(open(reader, record).isOk);
		}
	}
}


TEST_F(TestTlsRecords, recordsMustComeInTheirOrder) {
	auto	   writer = TlsRecordWriter{keysOf(TlsCipher::Aes256Gcm)};
	auto const first  = sealed(writer, TlsContent::Data, textOf(10));
	auto const second = sealed(writer, TlsContent::Data, textOf(10));
	EXPECT_NE(first, second);

	auto early = TlsRecordReader{keysOf(TlsCipher::Aes256Gcm)};
	EXPECT_FALSE(open(early, second).isOk);

	auto twice = TlsRecordReader{keysOf(TlsCipher::Aes256Gcm)};
	EXPECT_TRUE(open(twice, first).isOk);
	EXPECT_FALSE(open(twice, first).isOk);
}


/// Refused by the header alone, before all of it was received
TEST_F(TestTlsRecords, headerIsCheckedAtOnce) {
	auto const isAccepted = [this](Bytes const& header) {
		auto reader = TlsRecordReader{keysOf(TlsCipher::Aes128Gcm)};
		return open(reader, header).isOk;
	};
	EXPECT_TRUE(isAccepted({23, 3, 3, 0x41, 0x00}));  // 16,384 + 256
	EXPECT_FALSE(isAccepted({23, 3, 3, 0x41, 0x01}));
	EXPECT_FALSE(isAccepted({23, 3, 3, 0xff, 0xff}));
	EXPECT_TRUE(isAccepted({23, 3, 3, 0, 17}));
	EXPECT_FALSE(isAccepted({23, 3, 3, 0, 16}));  // No room for a type
	EXPECT_FALSE(isAccepted({23, 3, 3, 0, 0}));
	for (byte const type : {0, 20, 21, 22, 24, 255}) {  // 20 is ChangeCipherSpec, 21 an alert that is not encrypted
		EXPECT_FALSE(isAccepted({type, 3, 3, 0, 20})) << int{type};
	}
}


TEST_F(TestTlsRecords, paddingIsRemoved) {
	auto const text = textOf(20);
	for (size_t const padding : {1, 15, 16, 200}) {
		auto inner = Bytes(text.size() + 1 + padding);
		std::ranges::copy(text, inner.begin());
		inner[text.size()] = 23;
		for (size_t const destSize : {0, 10, 19, 20, 21, 22, 30, 1000}) {
			auto const got = openInner(inner, destSize);
			ASSERT_TRUE(got.isWhole);
			EXPECT_EQ(text, got.text);
			EXPECT_EQ(std::min<size_t>(20, destSize), got.written);
		}
	}

	for (size_t const destSize : {0, 5, 1000}) {
		EXPECT_FALSE(openInner(Bytes(20), destSize).isOk) << "only padding";
		EXPECT_FALSE(openInner(Bytes(1), destSize).isOk) << "only padding";
	}
}


TEST_F(TestTlsRecords, textCanNotBeLargerThanARecordMayHave) {
	auto inner = textOf(TlsRecord::MaxTextSize);
	inner.push_back(23);
	EXPECT_TRUE(openInner(inner).isOk);
	inner.resize(TlsRecord::MaxTextSize + 240);
	EXPECT_TRUE(openInner(inner).isOk);

	inner = textOf(TlsRecord::MaxTextSize + 1);
	inner.push_back(23);
	EXPECT_FALSE(openInner(inner).isOk);
	EXPECT_FALSE(openInner(inner, 20000).isOk);
}


TEST_F(TestTlsRecords, onlyWhatBelongsToDataIsAccepted) {
	for (size_t const destSize : {0, 1, 3, 100}) {  // Also if the message is in two parts
		auto const isAccepted = [&](Bytes const& inner) { return openInner(inner, destSize).isOk; };
		EXPECT_TRUE(isAccepted({1, 0, 21}));
		EXPECT_TRUE(isAccepted({2, 0, 21}));  // RFC 8446, 6: the level can be ignored
		EXPECT_FALSE(isAccepted({2, 20, 21}));  // bad_record_mac
		EXPECT_FALSE(isAccepted({1, 21}));
		EXPECT_FALSE(isAccepted({1, 0, 0, 21}));
		EXPECT_FALSE(isAccepted({21}));

		EXPECT_EQ(Kind::KeysChanged, openInner({24, 0, 0, 1, 0, 22}, destSize).kind);
		EXPECT_EQ(Kind::KeysWanted, openInner({24, 0, 0, 1, 1, 22}, destSize).kind);
		EXPECT_EQ(Kind::KeysWanted, openInner({24, 0, 0, 1, 1, 22, 0, 0, 0}, destSize).kind);
		EXPECT_FALSE(isAccepted({24, 0, 0, 1, 2, 22}));
		EXPECT_FALSE(isAccepted({24, 0, 0, 2, 1, 22}));
		EXPECT_FALSE(isAccepted({24, 0, 0, 1, 22}));  // Goes on in the next record
		EXPECT_FALSE(isAccepted({24, 0, 0, 1, 0, 24, 22}));  // Something follows in the old keys
		EXPECT_FALSE(isAccepted({4, 0, 0, 1, 0, 22}));  // NewSessionTicket
		EXPECT_FALSE(isAccepted({22}));
		EXPECT_FALSE(isAccepted({1, 20}));  // ChangeCipherSpec
		EXPECT_FALSE(isAccepted({1, 99}));
	}
}


TEST_F(TestTlsRecords, nothingFollowsTheEnd) {
	auto writer = TlsRecordWriter{keysOf(TlsCipher::Aes128Gcm)};
	auto reader = TlsRecordReader{keysOf(TlsCipher::Aes128Gcm)};
	EXPECT_EQ(Kind::End, open(reader, sealed(writer, TlsContent::Alert, {1, 0})).kind);
	EXPECT_FALSE(open(reader, sealed(writer, TlsContent::Data, textOf(5))).isOk);
}


TEST_F(TestTlsRecords, recordsWithoutDataAreLimited) {
	auto	   writer = TlsRecordWriter{keysOf(TlsCipher::Aes128Gcm)};
	auto	   reader = TlsRecordReader{keysOf(TlsCipher::Aes128Gcm)};
	Bytes	   dest(TlsRecord::Overhead + 5);
	auto const useUp = [&]() {
		for (uint32 i = 0; i < TlsRecordReader::MaxEmpty; ++i) {
			if (i % 2 == 0) {
				EXPECT_TRUE(open(reader, sealed(writer, TlsContent::Data, {})).isWhole);
			} else {
				auto maybeRecord = writer.sealKeyUpdate(_ciphers, viewOf(dest));
				ASSERT_TRUE(maybeRecord.isOk());
				EXPECT_EQ(Kind::KeysChanged, open(reader, copyOf(*maybeRecord)).kind);
			}
		}
	};
	useUp();
	EXPECT_EQ(textOf(9), open(reader, sealed(writer, TlsContent::Data, textOf(9))).text);
	useUp();
	EXPECT_FALSE(open(reader, sealed(writer, TlsContent::Data, {})).isOk);
}


/// Against nonces that were made in another way, past the first byte of the number
TEST_F(TestTlsRecords, eachRecordHasItsNumber) {
	auto const keys	  = keysOf(TlsCipher::Aes128Gcm);
	auto	   writer = TlsRecordWriter{keysOf(TlsCipher::Aes128Gcm)};
	for (uint64 number = 0; number < 300; ++number) {
		EXPECT_EQ(sealRaw(keys, number, {7, 23}), sealed(writer, TlsContent::Data, {7}));
	}
	EXPECT_EQ(300U, mv(writer).release().number());
}


TEST_F(TestTlsRecords, sealNeedsRoom) {
	auto	   writer = TlsRecordWriter{keysOf(TlsCipher::Aes128Gcm)};
	auto const text	  = textOf(100);
	Bytes	   dest(100 + TlsRecord::Overhead - 1);
	EXPECT_FALSE(writer.seal(_ciphers, TlsContent::Data, viewOf(text), viewOf(dest)).isOk());

	auto const large = textOf(TlsRecord::MaxTextSize + 1);
	Bytes	   largeDest(large.size() + TlsRecord::Overhead);
	EXPECT_FALSE(writer.seal(_ciphers, TlsContent::Data, viewOf(large), viewOf(largeDest)).isOk());

	// No number was used up
	auto reader = TlsRecordReader{keysOf(TlsCipher::Aes128Gcm)};
	EXPECT_EQ(text, open(reader, sealed(writer, TlsContent::Data, text)).text);
}


TEST_F(TestTlsRecords, keysGoOnElsewhere) {
	auto first	= TlsRecordWriter{keysOf(TlsCipher::Aes256Gcm)};
	auto reader = TlsRecordReader{keysOf(TlsCipher::Aes256Gcm)};
	EXPECT_TRUE(open(reader, sealed(first, TlsContent::Data, textOf(5))).isWhole);

	auto second		 = TlsRecordWriter{mv(first).release()};
	auto otherReader = TlsRecordReader{mv(reader).release()};
	EXPECT_EQ(textOf(6), open(otherReader, sealed(second, TlsContent::Data, textOf(6))).text);
}


TEST_F(TestTlsRecordsWithOpenSsl, understandEachOther) {
	for (auto const cipher : AllCiphers) {
		connect(cipher);
		auto reader = TlsRecordReader{keysOf(cipher, _clientSecret)};
		auto writer = TlsRecordWriter{keysOf(cipher, _serverSecret)};
		for (size_t const size : {1, 23, 4096, 16384, 100000}) {
			auto const text = textOf(size);
			clientWrites(text);
			auto   arrived = takeSent();
			Bytes  got(size);
			size_t used = 0;
			size_t done = 0;
			while (used < arrived.size()) {
				auto maybeOpened = reader.open(_ciphers, viewOf(arrived).slice(used, arrived.size()),
											   viewOf(got).slice(done, got.size()));
				ASSERT_TRUE(maybeOpened.isOk() && (*maybeOpened).isSome());
				auto const& opened = **maybeOpened;
				EXPECT_TRUE(opened.rest.empty());
				used += opened.size;
				done += opened.written;
			}
			EXPECT_EQ(text, got);

			for (size_t from = 0; from < size; from += TlsRecord::MaxTextSize) {
				auto const to = std::min(size, from + TlsRecord::MaxTextSize);
				give(sealed(writer, TlsContent::Data,
							{text.begin() + static_cast<std::ptrdiff_t>(from),
							 text.begin() + static_cast<std::ptrdiff_t>(to)}));
			}
			EXPECT_EQ(text, clientReads(size));
		}

		SSL_shutdown(_client.get());
		EXPECT_EQ(Kind::End, open(reader, takeSent()).kind);
	}
}


TEST_F(TestTlsRecordsWithOpenSsl, paddingOfOthers) {
	connect(TlsCipher::Aes256Gcm, 512);
	auto reader = TlsRecordReader{keysOf(TlsCipher::Aes256Gcm, _clientSecret)};
	clientWrites(textOf(77));
	auto const sent = takeSent();
	EXPECT_LT(512U, sent.size());
	EXPECT_EQ(textOf(77), open(reader, sent, 200).text);
}


TEST_F(TestTlsRecordsWithOpenSsl, newKeys) {
	for (auto const cipher : AllCiphers) {
		connect(cipher);
		auto reader = TlsRecordReader{keysOf(cipher, _clientSecret)};
		auto writer = TlsRecordWriter{keysOf(cipher, _serverSecret)};
		for (int i = 0; i < 3; ++i) {
			ASSERT_EQ(1, SSL_key_update(_client.get(), SSL_KEY_UPDATE_REQUESTED));
			ASSERT_EQ(1, SSL_do_handshake(_client.get()));
			EXPECT_EQ(Kind::KeysWanted, open(reader, takeSent()).kind);

			Bytes dest(100);
			auto  maybeAnswer = writer.sealKeyUpdate(_ciphers, viewOf(dest));
			ASSERT_TRUE(maybeAnswer.isOk());
			give(copyOf(*maybeAnswer));
			give(sealed(writer, TlsContent::Data, textOf(500)));
			EXPECT_EQ(textOf(500), clientReads(500));

			clientWrites(textOf(600));
			EXPECT_EQ(textOf(600), open(reader, takeSent()).text);
		}
	}
}
