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
#include "apsio/auth.hpp"

#include <algorithm>
#include <string.h>
#include <pwd.h>


using namespace Solace;
using namespace apsio;


const StringLiteral kWildcardMatch{"*"};
static Auth::DenyAll denyAll;


Auth::Exchange::~Exchange() = default;

Auth::Strategy::~Strategy() = default;


namespace  {

Optional<kasofs::User>
lookup(StringView uname) {
	char uNameBuffer[256];
	char pwdBuffer[4096];

	// A name must be looked up as it is given: one that is cut short could be the name of another user.
	auto const nameSize = uname.size();
	if (nameSize == 0 || nameSize >= sizeof(uNameBuffer) || memchr(uname.data(), 0, nameSize)) {
		return none;
	}

	memcpy(uNameBuffer, uname.data(), nameSize);
	uNameBuffer[nameSize] = 0;

	passwd pass;
	passwd* result;
	if (getpwnam_r(uNameBuffer, &pass, pwdBuffer, sizeof(pwdBuffer), &result) != 0)
		return none;  // Error retrieving record. Probably buffer too small :(

	if (result != &pass)
		return none;  // Could not find an entry

	return kasofs::User{result->pw_uid, result->pw_gid};
}

/**
 * The account a client names. If it gives a uid too, that must be the account's. A uid alone is not enough: the rules
 * of a policy are for names, so one that denies a user would not apply.
 */
Optional<kasofs::User>
lookup(Auth::Claim const& claim) {
	auto const maybeUser = lookup(claim.uname);
	if (maybeUser && claim.uid && *claim.uid != (*maybeUser).uid) {
		return none;
	}

	return maybeUser;
}


/// An exchange that nobody can complete.
struct Refusal final : public Auth::Exchange {
	apsio::Result<size_type> write(MemoryView) override { return makeError(GenericError::ACCES, "auth"); }
	apsio::Result<size_type> read(MutableMemoryView) override { return makeError(GenericError::ACCES, "auth"); }
	Optional<kasofs::User> user() const noexcept override { return none; }
};

}  // namespace


bool
Auth::Match::matches(Match other) const noexcept {
	bool const matchesResource = resource.equals(kWildcardMatch) || other.resource == resource;
	bool const matchesUser = uname.equals(kWildcardMatch) || other.uname == uname;

	return matchesUser && matchesResource;
}


apsio::Result<kasofs::User>
Auth::Strategy::authenticate(Claim const&) {
	return makeError(GenericError::ACCES, "auth");
}


apsio::Result<std::unique_ptr<Auth::Exchange>>
Auth::Strategy::begin(Claim const&) {
	return makeError(SystemErrors::OPNOTSUPP, "auth: no exchange");
}


apsio::Result<std::unique_ptr<Auth::Exchange>>
Auth::DenyAll::begin(Claim const&) {
	return apsio::Result<std::unique_ptr<Exchange>>{types::okTag, std::make_unique<Refusal>()};
}


apsio::Result<kasofs::User>
Auth::PeerCredentials::authenticate(Claim const& claim) {
	auto const maybeAccount = lookup(claim);
	auto const& maybePeer = claim.peer.user;
	if (!maybeAccount || !maybePeer) {
		return makeError(GenericError::ACCES, "auth");
	}

	auto const& peer = *maybePeer;
	auto const isTrustedRoot = peer.uid == 0 && _root == Root::Anyone;
	if (peer.uid != (*maybeAccount).uid && !isTrustedRoot) {
		return makeError(GenericError::ACCES, "auth");
	}

	return Ok(*maybeAccount);
}


apsio::Result<kasofs::User>
Auth::CertificateUsers::authenticate(Claim const& claim) {
	auto const maybeAccount = lookup(claim);
	if (!maybeAccount || claim.peer.certificateUser.empty() || !(claim.peer.certificateUser == claim.uname)) {
		return makeError(GenericError::ACCES, "auth");
	}
	if ((*maybeAccount).uid == 0 && _root != Root::Allowed) {
		return makeError(GenericError::ACCES, "auth");
	}

	return Ok(*maybeAccount);
}


apsio::Result<kasofs::User>
Auth::TrustedLocalUsers::authenticate(Claim const& claim) {
	auto maybeUser = lookup(claim);
	if (!maybeUser) {
		return makeError(GenericError::ACCES, "auth");
	}

	return Ok(*maybeUser);
}


Auth::Strategy&
Auth::Policy::findAuthStrategyFor(Match userReq) const noexcept {
	auto it = std::find_if(std::begin(_authPolicies), std::end(_authPolicies), [userReq](Auth::Policy::ACL const& acl) {
		return acl.match.matches(userReq);
	});

	if (it == std::end(_authPolicies) || !it->strategy) {
		return denyAll;
	}

	return *(it->strategy.get());
}

