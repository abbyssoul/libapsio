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
#include <cstdio>  // std::remove
#include <ctime>
#include <fstream>
#include <memory>
#include <string>
#include <utility>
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
		users				  = makeAuthority();
		auto server			  = pki::Spec{};
		server.usage		  = "serverAuth";
		pki::issue(server).writeTo(directory.file("server.crt"), directory.file("server.key"));
		users.writeTo(directory.file("users.crt"), directory.file("users.key"));

		config.certificateChainFile = directory.file("server.crt");
		config.privateKeyFile		= directory.file("server.key");
		config.userAuthoritiesFile	= directory.file("users.crt");
		config.userDomain			= "example.org";
		context						= read(config);
		ASSERT_TRUE(context);
		begin();
	}

	void begin() {
		auto maybeHandshake = TlsHandshake::make(context->sslContext().native_handle(), PeerName{});
		ASSERT_TRUE(maybeHandshake.isOk());
		handshake = maybeHandshake.moveResult();
	}

	std::shared_ptr<TlsContext> read(apsio::TlsConfig const& settings) {
		auto maybeContext = TlsContext::make(settings, Log{&log});
		return maybeContext ? maybeContext.moveResult() : nullptr;
	}

	static pki::Identity makeAuthority(pki::Identity const* issuer = nullptr) {
		auto spec		 = pki::Spec{};
		spec.commonName	 = issuer ? "department" : "users";
		spec.isAuthority = true;
		return pki::issue(spec, issuer);
	}

	/// What a session keeps of a client.
	TlsIdentity connect(pki::Identity const& identity, X509* intermediate = nullptr) {
		begin();
		auto client = Client{&identity, "TLS_AES_256_GCM_SHA384", intermediate};
		EXPECT_EQ(State::Done, run(client, 100000));
		auto maybeEstablished = handshake->finish();
		EXPECT_TRUE(maybeEstablished.isOk());
		return maybeEstablished ? maybeEstablished.moveResult().identity : TlsIdentity{};
	}

	/// Whether the client would still be accepted with these settings.
	bool isAccepted(TlsIdentity const& identity, apsio::TlsConfig const& settings) {
		auto const other = read(settings);
		EXPECT_TRUE(other);
		auto copy = identity;
		return other && other->accepts(copy, PeerName{}) && other->accepts(copy, PeerName{});  // Also the second time
	}

	/// Settings with a list of revoked certificates.
	template <typename... Lists>
	apsio::TlsConfig withLists(Lists const&... lists) {
		auto settings				= config;
		settings.revocationListFile = directory.file("revoked");
		std::remove(settings.revocationListFile.c_str());
		(pki::writeRevoked(settings.revocationListFile, *lists.first, lists.second), ...);
		return settings;
	}

	using Revoked = std::pair<pki::Identity const*, std::vector<X509 const*>>;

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
	apsio::TlsConfig			  config{};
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
		EXPECT_EQ("ann", established.identity.user);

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


TEST_F(TestTlsHandshake, clientStaysWithTheSameSettings) {
	auto const between = makeAuthority(&users);
	auto const mine	   = connect(issueFor("ann"));
	auto const others  = connect(issueFor("bob", &between), between.certificate.get());
	EXPECT_EQ("bob", others.user);
	EXPECT_NE(mine.authority, others.authority);
	EXPECT_EQ(mine.authority, connect(issueFor("eve")).authority);  // There is one for all of its clients

	EXPECT_TRUE(isAccepted(mine, config));
	EXPECT_TRUE(isAccepted(others, config));  // The certificate between is not in any file
	EXPECT_FALSE(isAccepted(TlsIdentity{}, config));
}

TEST_F(TestTlsHandshake, clientOfAnotherAuthorityDoesNotStay) {
	auto const between = makeAuthority(&users);
	auto const mine	   = connect(issueFor("ann"));
	auto const others  = connect(issueFor("bob", &between), between.certificate.get());

	auto settings				 = config;
	settings.userAuthoritiesFile = directory.file("new.crt");
	makeAuthority().writeTo(directory.file("new.crt"), directory.file("new.key"));  // Its name is the same
	EXPECT_FALSE(isAccepted(mine, settings));
	EXPECT_FALSE(isAccepted(others, settings));

	settings			= config;
	settings.userDomain = "example.com";
	EXPECT_FALSE(isAccepted(mine, settings));
}

TEST_F(TestTlsHandshake, revokedClientDoesNotStay) {
	auto const between = makeAuthority(&users);
	auto const first   = issueFor("ann");
	auto const second  = issueFor("bob", &between);
	auto const ann	   = connect(first);
	auto const bob	   = connect(second, between.certificate.get());

	EXPECT_TRUE(isAccepted(ann, withLists(Revoked{&users, {}})));
	EXPECT_FALSE(isAccepted(bob, withLists(Revoked{&users, {}})));  // There has to be a list of each authority
	EXPECT_TRUE(isAccepted(bob, withLists(Revoked{&users, {}}, Revoked{&between, {}})));

	EXPECT_FALSE(isAccepted(ann, withLists(Revoked{&users, {first.certificate.get()}})));
	EXPECT_FALSE(isAccepted(bob, withLists(Revoked{&users, {}}, Revoked{&between, {second.certificate.get()}})));
	EXPECT_FALSE(isAccepted(bob, withLists(Revoked{&users, {between.certificate.get()}}, Revoked{&between, {}})));

	auto const stranger = makeAuthority();  // Has the name of the authority, but not its key
	EXPECT_FALSE(isAccepted(ann, withLists(Revoked{&stranger, {}})));

	auto const outdated = withLists();
	pki::writeRevoked(outdated.revocationListFile, users, {}, -pki::Day);
	EXPECT_FALSE(isAccepted(ann, outdated));
}

TEST_F(TestTlsHandshake, expiredClientDoesNotStay) {
	auto client = connect(issueFor("ann"));
	EXPECT_NEAR(static_cast<double>(std::time(nullptr) + pki::Day), static_cast<double>(client.validUntil), 5);
	client.validUntil = std::time(nullptr) - 1;
	EXPECT_FALSE(isAccepted(client, config));
}

TEST_F(TestTlsHandshake, clientLastsNoLongerThanTheAuthorityBetween) {
	auto spec = pki::Spec{};
	spec.commonName = "between";
	spec.isAuthority = true;
	spec.validUntil = 60 * 60;
	auto const between = pki::issue(spec, &users);
	auto const client = connect(issueFor("bob", &between), between.certificate.get());
	EXPECT_NEAR(static_cast<double>(std::time(nullptr) + 60 * 60), static_cast<double>(client.validUntil), 5);
}

TEST_F(TestTlsHandshake, listedKeyStaysWithItsUser) {
	auto const mine		 = issueFor("ann");
	auto const client	 = connect(mine);
	auto	   settings	 = config;
	settings.pinnedKeysFile = directory.file("keys");
	std::ofstream{settings.pinnedKeysFile} << mine.keyDigest() << " ann\n";
	EXPECT_TRUE(isAccepted(client, settings));
	settings.userAuthoritiesFile.clear();
	settings.userDomain.clear();
	EXPECT_TRUE(isAccepted(client, settings));

	std::ofstream{settings.pinnedKeysFile} << mine.keyDigest() << " bob\n";
	EXPECT_FALSE(isAccepted(client, settings));
	std::ofstream{settings.pinnedKeysFile} << "";
	EXPECT_FALSE(isAccepted(client, settings));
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
