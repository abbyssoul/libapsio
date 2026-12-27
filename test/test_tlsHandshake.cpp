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
 *	@file test/test_tlsHandshake.cpp
 *	@brief		The server's part of a handshake, in memory, with OpenSSL as the client
 ******************************************************************************/
#include "tlsHandshake.hpp"	 // Class being tested.

#include "recordedLog.hpp"
#include "tempDirectory.hpp"
#include "testPki.hpp"
#include "tls.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <memory>
#include <string>
#include <vector>


using namespace Solace;
using namespace apsio::impl;


namespace {

using State = TlsHandshake::State;

/// A client in memory.
struct Client {
	Client(pki::Identity const* identity, char const* cipher, X509* intermediate = nullptr) {
		SSL_CTX_set_ciphersuites(context.get(), cipher);
		if (identity) {
			SSL_CTX_use_certificate(context.get(), identity->certificate.get());
			SSL_CTX_use_PrivateKey(context.get(), identity->key.get());
		}
		if (intermediate) {
			SSL_CTX_add1_chain_cert(context.get(), intermediate);
		}
		ssl.reset(SSL_new(context.get()));
		SSL_set_bio(ssl.get(), arrived, sent);
	}

	std::string takeSent() {
		auto bytes = std::string(BIO_ctrl_pending(sent), '\0');
		BIO_read(sent, bytes.data(), static_cast<int>(bytes.size()));
		return bytes;
	}

	std::unique_ptr<SSL_CTX, pki::Deleter<SSL_CTX_free>> context{SSL_CTX_new(TLS_client_method())};
	std::unique_ptr<SSL, pki::Deleter<SSL_free>>		 ssl{};
	BIO*												 arrived{BIO_new(BIO_s_mem())};
	BIO*												 sent{BIO_new(BIO_s_mem())};
};


struct TestTlsHandshake : public ::testing::Test {
	void SetUp() override {
		auto authority		  = pki::Spec{};
		authority.commonName  = "users";
		authority.isAuthority = true;
		users				  = pki::issue(authority);
		auto server			  = pki::Spec{};
		server.usage		  = "serverAuth";
		pki::issue(server).writeTo(directory.file("server.crt"), directory.file("server.key"));
		users.writeTo(directory.file("users.crt"), directory.file("users.key"));

		auto config					= apsio::TlsConfig{};
		config.certificateChainFile = directory.file("server.crt");
		config.privateKeyFile		= directory.file("server.key");
		config.userAuthoritiesFile	= directory.file("users.crt");
		config.userDomain			= "example.org";
		auto maybeContext			= TlsContext::make(config, Log{&log});
		ASSERT_TRUE(maybeContext.isOk());
		context = maybeContext.moveResult();

		auto maybeHandshake = TlsHandshake::make(context->sslContext().native_handle(), PeerName{});
		ASSERT_TRUE(maybeHandshake.isOk());
		handshake = maybeHandshake.moveResult();
	}

	pki::Identity issueFor(std::string const& user, pki::Identity const* issuer = nullptr) const {
		auto spec	= pki::Spec{};
		spec.emails = {user + "@example.org"};
		return pki::issue(spec, issuer ? issuer : &users);
	}

	/// Let both sides talk until the client is done, or one of them has failed.
	/// @param last What the client sends with the end of the handshake.
	State run(Client& client, size_t pieceSize, std::string const& last = {}) {
		auto state = State::Going;
		for (int round = 0; round < 10 && state == State::Going; ++round) {
			if (SSL_connect(client.ssl.get()) == 1 && !last.empty()) {
				SSL_write(client.ssl.get(), last.data(), static_cast<int>(last.size()));
			}
			auto const bytes = client.takeSent();
			for (size_t offset = 0; offset < bytes.size() && state != State::Failed; offset += pieceSize) {
				auto const size = std::min(pieceSize, bytes.size() - offset);
				state			= handshake->advance(wrapMemory(bytes.data() + offset, size));
			}
			passToClient(client);
		}
		return state;
	}

	void passToClient(Client& client) {
		while (!handshake->unsent().empty()) {  // A socket may not take all of it
			auto const part = handshake->unsent().slice(0, std::min<size_t>(1000, handshake->unsent().size()));
			BIO_write(client.arrived, part.dataAddress(), static_cast<int>(part.size()));
			handshake->onSent(part.size());
		}
	}

	TempDirectory				  directory;
	RecordedLog					  log;
	pki::Identity				  users{};
	std::shared_ptr<TlsContext>	  context;
	std::unique_ptr<TlsHandshake> handshake;
};

struct TestTlsHandshakeOf : public TestTlsHandshake, public ::testing::WithParamInterface<char const*> {};

}  // namespace


TEST_P(TestTlsHandshakeOf, keysAreThoseOfTheClient) {
	for (size_t const pieceSize : {1, 7, 100000}) {
		SetUp();
		auto const mine = issueFor("ann");
		auto client = Client{&mine, GetParam()};
		// All together in the largest case, so that data comes with the end of the handshake
		ASSERT_EQ(State::Done, run(client, pieceSize, pieceSize > 1000 ? "early" : ""));
		if (pieceSize <= 1000) {
			SSL_write(client.ssl.get(), "early", 5);
			auto const bytes = client.takeSent();
			EXPECT_EQ(0U, handshake->leftSize());
			BIO_write(client.sent, bytes.data(), static_cast<int>(bytes.size()));
		}

		auto maybeEstablished = handshake->finish();
		ASSERT_TRUE(maybeEstablished.isOk());
		auto established = maybeEstablished.moveResult();
		EXPECT_EQ("ann", established.user);

		auto arrived = std::vector<byte>(handshake->leftSize());
		handshake->takeLeft(wrapMemory(arrived.data(), arrived.size()));
		for (auto const next : client.takeSent()) {
			arrived.push_back(static_cast<byte>(next));
		}
		handshake.reset();  // Nothing depends on it

		auto ciphers	 = TlsCiphers::make().moveResult();
		auto reader		 = TlsRecordReader{mv(established.received)};
		byte text[16]	 = {};
		auto maybeOpened = reader.open(ciphers, wrapMemory(arrived.data(), arrived.size()), wrapMemory(text));
		ASSERT_TRUE(maybeOpened.isOk());
		ASSERT_TRUE(*maybeOpened);
		EXPECT_EQ(5U, (**maybeOpened).written);
		EXPECT_EQ(0, memcmp("early", text, 5));

		auto		writer = TlsRecordWriter{mv(established.sent)};
		byte		sealed[64];
		auto const	maybeSealed = writer.seal(ciphers, TlsContent::Data, wrapMemory("answer", 6), wrapMemory(sealed));
		char		answer[16] = {};
		ASSERT_TRUE(maybeSealed.isOk());
		BIO_write(client.arrived, (*maybeSealed).dataAddress(), static_cast<int>((*maybeSealed).size()));
		EXPECT_EQ(6, SSL_read(client.ssl.get(), answer, sizeof(answer)));
		EXPECT_STREQ("answer", answer);
	}
}

INSTANTIATE_TEST_SUITE_P(Ciphers, TestTlsHandshakeOf,
						 ::testing::Values("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384",
										   "TLS_CHACHA20_POLY1305_SHA256"));


TEST_F(TestTlsHandshake, certificatesCanBeVerifiedAgain) {
	auto spec		   = pki::Spec{};
	spec.commonName	   = "intermediate";
	spec.isAuthority   = true;
	auto const between = pki::issue(spec, &users);
	auto const mine	   = issueFor("ann", &between);
	auto	   client  = Client{&mine, "TLS_AES_256_GCM_SHA384", between.certificate.get()};
	ASSERT_EQ(State::Done, run(client, 100000));
	auto maybeEstablished = handshake->finish();
	ASSERT_TRUE(maybeEstablished.isOk());

	auto const& certificates = (*maybeEstablished).certificates;
	EXPECT_EQ("ann", context->userOf(certificates, Log{}));
	EXPECT_EQ("", context->userOf(std::string_view{certificates}.substr(0, certificates.size() - 1), Log{}));
	EXPECT_EQ("", context->userOf(std::string_view{}, Log{}));
	auto const first = static_cast<size_t>(i2d_X509(mine.certificate.get(), nullptr));
	EXPECT_EQ("", context->userOf(std::string_view{certificates}.substr(0, first), Log{}));	 // Needs the other one
}

TEST_F(TestTlsHandshake, clientIsToldWhyItIsRefused) {
	auto const stranger = pki::issue(pki::Spec{});
	auto	   client	= Client{&stranger, "TLS_AES_256_GCM_SHA384"};
	EXPECT_EQ(State::Failed, run(client, 100000));
	EXPECT_NE(0U, handshake->error());

	char ignored;
	EXPECT_GE(0, SSL_read(client.ssl.get(), &ignored, 1));
	EXPECT_EQ(SSL_AD_REASON_OFFSET, ERR_GET_REASON(ERR_peek_error()) / SSL_AD_REASON_OFFSET * SSL_AD_REASON_OFFSET);
	ERR_clear_error();
}

TEST_F(TestTlsHandshake, clientNeedsACertificate) {
	auto client = Client{nullptr, "TLS_AES_256_GCM_SHA384"};
	EXPECT_EQ(State::Failed, run(client, 100000));
}

TEST_F(TestTlsHandshake, otherBytesAreRefused) {
	EXPECT_EQ(State::Going, handshake->advance({}));
	EXPECT_EQ(State::Failed, handshake->advance(wrapMemory("GET / HTTP/1.0\r\n\r\n", 18)));
	EXPECT_NE(0U, handshake->error());
	EXPECT_TRUE(handshake->finish().isError());
}

TEST_F(TestTlsHandshake, nothingIsKnownBeforeTheEnd) {
	EXPECT_TRUE(handshake->finish().isError());
}
