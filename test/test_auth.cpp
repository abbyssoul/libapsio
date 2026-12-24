/*
*  Copyright 2020 Ivan Ryabov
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
 *	@file test/test_auth.cpp
 *	@brief		Test suit for apsio::Auth
 ******************************************************************************/
#include <apsio/auth.hpp>    // Class being tested.

#include "hostUser.hpp"

#include <gtest/gtest.h>

#include <string>

using namespace Solace;
using namespace apsio::Auth;


TEST(AuthMatch, matchExact) {
	auto m = Match{"user", "resource"};
	// Match username and resource exactly
	EXPECT_TRUE(m.matches(m));

	// Does not match any other user name or resource name
	EXPECT_FALSE(m.matches({"user-x", "resource"}));
	EXPECT_FALSE(m.matches({"user", "other-resource"}));
	EXPECT_FALSE(m.matches({"user-x", "other-resource"}));
}


TEST(AuthMatch, matchWildcardUsername) {
	auto anyUser = Match{"*", "resource"};
	// Wildcard matches itself
	EXPECT_TRUE(anyUser.matches(anyUser));

	// Wildcard matches any user name
	EXPECT_TRUE(anyUser.matches({"user", "resource"}));
	EXPECT_TRUE(anyUser.matches({"user-x", "resource"}));
	// Wildcard DOES NOT maatch other resources
	EXPECT_FALSE(anyUser.matches({"user", "resource-xyz"}));
}


TEST(AuthMatch, matchWildcardResource) {
	auto anyResource = Match{"user-x", "*"};
	// Wildcard matches itself
	EXPECT_TRUE(anyResource.matches(anyResource));

	// Wildcard matches any user name
	EXPECT_TRUE(anyResource.matches({"user-x", "resource-12"}));
	EXPECT_TRUE(anyResource.matches({"user-x", "resource"}));
	// Wildcard DOES NOT maatch other users
	EXPECT_FALSE(anyResource.matches({"user", "resource"}));
}


TEST(AuthMatch, matchWildcardAny) {
	auto any = Match{"*", "*"};
	// Wildcard matches itself
	EXPECT_TRUE(any.matches(any));

	// Wildcard matches any user name
	EXPECT_TRUE(any.matches({"user-x", "resource-12"}));
	EXPECT_TRUE(any.matches({"user-x", "resource"}));
	EXPECT_TRUE(any.matches({"user", "resource"}));
}


namespace {

/// Name of the account that the tests run as. "root" if there is none, as in some containers.
std::string
ownAccount() {
	auto const account = currentUser();
	return account ? account->name : "root";
}

Claim
claimOf(std::string const& name, Optional<uint32> uid = none, Peer peer = {}) {
	return {StringView{name.data(), static_cast<StringView::size_type>(name.size())}, uid, "resource", peer};
}

/// A strategy that implements nothing.
struct Unfinished final : public Strategy {};

}  // namespace


TEST(AuthPolicy, deniesWithoutMatchingRule) {
	// The user has an account on this host: it is the policy that keeps them out
	auto const name = ownAccount();
	auto const claim = claimOf(name);
	Policy const policy;
	auto& strategy = policy.findAuthStrategyFor({claim.uname, claim.resource});
	EXPECT_TRUE(strategy.authenticate(claim).isError());

	auto exchange = strategy.begin(claim);
	ASSERT_TRUE(exchange.isOk());
	byte buffer[8] = {};
	EXPECT_TRUE((*exchange)->user().isNone());
	EXPECT_TRUE((*exchange)->read(wrapMemory(buffer)).isError());
	EXPECT_TRUE((*exchange)->write(wrapMemory(buffer)).isError());
	EXPECT_TRUE((*exchange)->user().isNone());
}

TEST(AuthStrategy, refusesWhatItDoesNotImplement) {
	Unfinished strategy;
	EXPECT_TRUE(strategy.authenticate(claimOf("root")).isError());
	EXPECT_TRUE(strategy.begin(claimOf("root")).isError());
}


#ifdef _WIN32

TEST(AuthStrategy, acceptsNobodyWithoutHostAccounts) {
	auto const root = Peer{kasofs::User{0, 0}, "root", true};
	EXPECT_TRUE(TrustedLocalUsers{}.authenticate(claimOf("root", none, root)).isError());
	EXPECT_TRUE(PeerCredentials{PeerCredentials::Root::Anyone}.authenticate(claimOf("root", none, root)).isError());
	EXPECT_TRUE(CertificateUsers{CertificateUsers::Root::Allowed}.authenticate(claimOf("root", none, root)).isError());
}

#else

TEST(AuthTrustedLocalUsers, acceptsHostAccountsOnly) {
	TrustedLocalUsers strategy;

	auto const root = strategy.authenticate(claimOf("root"));
	ASSERT_TRUE(root.isOk());
	EXPECT_EQ(0U, (*root).uid);
	EXPECT_TRUE(strategy.authenticate(claimOf("root", 0U)).isOk());
	EXPECT_TRUE(strategy.authenticate(claimOf("root", 1U)).isError());

	EXPECT_TRUE(strategy.authenticate(claimOf("")).isError());
	EXPECT_TRUE(strategy.authenticate(claimOf("no such account")).isError());

	// A name with a zero byte is not the name before it
	EXPECT_TRUE(strategy.authenticate(claimOf(std::string{"root\0x", 6})).isError());
	EXPECT_TRUE(strategy.authenticate(claimOf(std::string(300, 'r'))).isError());
}


TEST(AuthPeerCredentials, acceptsTheUserOfThePeerOnly) {
	PeerCredentials strategy;
	auto const root = Peer{kasofs::User{0, 0}};
	auto const nobodyKnown = Peer{kasofs::User{3999999, 0}};

	auto const user = strategy.authenticate(claimOf("root", none, root));
	ASSERT_TRUE(user.isOk());
	EXPECT_EQ((kasofs::User{0, 0}), *user);
	EXPECT_TRUE(strategy.authenticate(claimOf("root", 0U, root)).isOk());

	EXPECT_TRUE(strategy.authenticate(claimOf("root", none, nobodyKnown)).isError());
	EXPECT_TRUE(strategy.authenticate(claimOf("root")).isError());  // Not a local connection
	EXPECT_TRUE(strategy.authenticate(claimOf("root", 1U, root)).isError());  // The uid is not that of the name

	// The names that rules are matched with can not be left out
	EXPECT_TRUE(strategy.authenticate(claimOf("", none, root)).isError());
	EXPECT_TRUE(strategy.authenticate(claimOf("", 0U, root)).isError());
	EXPECT_TRUE(strategy.authenticate(claimOf("no such account", none, nobodyKnown)).isError());
}

TEST(AuthPeerCredentials, rootActsForOthersOnlyIfAllowed) {
	auto const* daemon = getpwnam("daemon");  // NOLINT(runtime/threadsafe_fn): tests run on one thread
	if (!daemon || daemon->pw_uid == 0) {
		GTEST_SKIP() << "no account other than root to try";
	}

	auto const expected = kasofs::User{daemon->pw_uid, daemon->pw_gid};
	auto const root = Peer{kasofs::User{0, 0}};
	EXPECT_TRUE(PeerCredentials{}.authenticate(claimOf("daemon", none, root)).isError());

	auto trusting = PeerCredentials{PeerCredentials::Root::Anyone};
	auto const user = trusting.authenticate(claimOf("daemon", none, root));
	ASSERT_TRUE(user.isOk());
	EXPECT_EQ(expected, *user);

	// That is for root only, and only for accounts that exist
	EXPECT_TRUE(trusting.authenticate(claimOf("root", none, Peer{expected})).isError());
	EXPECT_TRUE(trusting.authenticate(claimOf("no such account", none, root)).isError());
	EXPECT_TRUE(trusting.authenticate(claimOf("daemon")).isError());
}


TEST(AuthCertificateUsers, acceptsTheUserOfTheCertificateOnly) {
	CertificateUsers strategy;
	auto trusting = CertificateUsers{CertificateUsers::Root::Allowed};
	auto const withCertificate = [](StringView user) {
		return Peer{none, user, true};
	};

	EXPECT_TRUE(strategy.authenticate(claimOf("root", none, withCertificate("root"))).isError());
	EXPECT_TRUE(trusting.authenticate(claimOf("root", none, withCertificate("root"))).isOk());
	EXPECT_TRUE(trusting.authenticate(claimOf("root", 1U, withCertificate("root"))).isError());
	EXPECT_TRUE(trusting.authenticate(claimOf("root", none, withCertificate("other"))).isError());
	EXPECT_TRUE(trusting.authenticate(claimOf("", none, withCertificate(""))).isError());

	// Who a process on this host runs as is not a certificate, and the reverse
	EXPECT_TRUE(trusting.authenticate(claimOf("root", none, Peer{kasofs::User{0, 0}})).isError());
	EXPECT_TRUE(PeerCredentials{}.authenticate(claimOf("root", none, withCertificate("root"))).isError());
}

#endif  // _WIN32
