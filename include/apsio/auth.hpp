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
#pragma once
#ifndef APSIO_AUTH_HPP
#define APSIO_AUTH_HPP

#include "log.hpp"
#include "types.hpp"

#include <kasofs/kasofs.hpp>

#include <solace/array.hpp>
#include <solace/memoryView.hpp>
#include <solace/mutableMemoryView.hpp>
#include <solace/optional.hpp>
#include <solace/stringView.hpp>

#include <memory>  // std::unique_ptr


namespace apsio {

namespace Auth {

/// Aux structure to represent ACL entry: who can access what
struct Match {
	Solace::StringView uname{};		/// Who has access to a resource.
	Solace::StringView resource{};  /// What resource access is required to.

	bool matches(Match other) const noexcept;
};

static_assert(std::is_move_constructible_v<Match>);
static_assert(std::is_move_assignable_v<Match>);

/// What the transport knows about the other end of a connection. Unlike a Claim, this is not the client's word.
struct Peer {
	/**
	 * User that the process on the other end of a Unix socket ran as when it connected, as reported by the kernel.
	 * None if it is not known, as for all network connections.
	 */
	Solace::Optional<kasofs::User> user{};

	/// Name of the account that the client's certificate was issued to, as verified by TLS. Empty without one.
	Solace::StringView certificateUser{};

	/// Whether nobody on the path can read or change the messages. Do not let a client send a password otherwise.
	bool isEncrypted{false};
};


/// A request to be let in: who a client says it is, and what it wants access to.
struct Claim {
	Solace::StringView					uname;  //!< User name, as sent by the client
	Solace::Optional<Solace::uint32>	uid;  //!< Numeric user id, if the client sent one
	Solace::StringView					resource;  //!< Name of the tree to attach to, as sent by the client
	Peer								peer;
	LogSink*							log{nullptr};  //!< Where to explain a refusal, or nullptr: see the server's
};


/**
 * An authentication exchange: the messages by which a client proves one claim. The client writes to and reads from the
 * fid it gave in its Tauth request, and these are the other end of it. An exchange is only used by the session it was
 * begun in.
 *
 * An error ends an exchange for good, and is not shown to the client. The session bounds the time an exchange takes and
 * the amount of data, @see Server::BaseConfig. Methods run on the thread of the server: they must not block.
 *
 * Implementations should
 * - challenge the client with a fresh random value, so that messages recorded earlier are of no use,
 * - compare secrets in constant time,
 * - go through the same steps for a user that does not exist, and fail at the same point as for a wrong proof.
 */
struct Exchange {
	using size_type = Solace::MemoryView::size_type;

	virtual ~Exchange();

	/**
	 * Take data that the client wrote. It is a stream: messages can arrive in pieces.
	 * @return Number of bytes taken, or an error to end the exchange, such as for a wrong proof.
	 */
	virtual Result<size_type>
	write(Solace::MemoryView data) = 0;

	/**
	 * Produce data for the client to read.
	 * @return Number of bytes written to dest: 0 if it is the client's turn to write.
	 */
	virtual Result<size_type>
	read(Solace::MutableMemoryView dest) = 0;

	/// The user that the client has proven to be, or none as long as it has not.
	virtual Solace::Optional<kasofs::User>
	user() const noexcept = 0;
};


/**
 * Pluggable Authentication strategy: decides if a claim is true. There are two ways to do it, and a strategy implements
 * at least one of them. What it does not implement is refused.
 *
 * The strategy must outlive the exchanges it began: a Policy does.
 */
struct Strategy {

	virtual ~Strategy();

	/**
	 * Decide without an exchange of messages, when a client attaches without having authenticated.
	 * @param claim What the client says, and what is known about it.
	 * @return The user to serve the client as, or an error to refuse it. GenericError::AGAIN means that this can not be
	 * decided now, such as for lack of file descriptors: the client is told so, and it does not count as a failure.
	 */
	virtual Result<kasofs::User>
	authenticate(Claim const& claim);

	/**
	 * Begin an exchange for a client that asks for one.
	 * @param claim What the client wants to prove. The names are only valid during the call.
	 * @return A new exchange, or an error if this strategy has none.
	 */
	virtual Result<std::unique_ptr<Exchange>>
	begin(Claim const& claim);
};


/**
 * Refuses everyone. It begins an exchange when asked to, which fails, so that a client learns no more than that.
 * This is what a policy selects when no rule matches.
 */
struct DenyAll final : public Strategy {
	Result<std::unique_ptr<Exchange>>
	begin(Claim const& claim) override;
};


/**
 * Accepts clients on the same host as the user their process runs as, which the kernel vouches for. A client must name
 * that user's account. Everyone else is refused, and so is everyone who connects over a network.
 */
struct PeerCredentials final : public Strategy {
	/// Who a process that runs as root (uid 0) can attach as.
	enum class Root {
		Itself,  //!< Only root, like any other user
		/// Any account of this host. The Linux kernel's 9P client needs it to mount for others, as root runs mount.
		Anyone
	};

	explicit PeerCredentials(Root root = Root::Itself) noexcept
		: _root{root}
	{}

	Result<kasofs::User>
	authenticate(Claim const& claim) override;

private:
	Root	_root;
};


/**
 * Accepts clients as the user that their TLS certificate was issued to, who must have an account on this host.
 * Everyone else is refused, and so is everyone who connects without TLS. @see TlsConfig for who may issue certificates.
 */
struct CertificateUsers final : public Strategy {
	/// Whether a certificate can be used to attach as root (uid 0).
	enum class Root {
		Refused,  //!< Never: otherwise an authority that issues certificates to users could make any of them root
		Allowed
	};

	explicit CertificateUsers(Root root = Root::Refused) noexcept
		: _root{root}
	{}

	Result<kasofs::User>
	authenticate(Claim const& claim) override;

private:
	Root	_root;
};


/**
 * Takes a client's word for who it is: any name that has an account on this host is accepted, without a proof.
 * Use it only where every client that can connect is trusted, such as for tests. On a Unix socket use PeerCredentials.
 */
struct TrustedLocalUsers final : public Strategy {
	Result<kasofs::User>
	authenticate(Claim const& claim) override;
};


/**
 * Configured authentication policy.
 * If defines authenication method to be used for eash resource/user combination.
 */
struct Policy {
	struct ACL {
		Match						match{};
		std::unique_ptr<Strategy>	strategy{};
	};

	Policy() noexcept
	{}

	Policy(Solace::Array<ACL>&& policies) noexcept
		: _authPolicies{Solace::mv(policies)}
	{}

	/**
	 * Select authentication strategy for a given user / resource combination: that of the first rule that matches.
	 * Without a match, or if the rule has no strategy, access is denied, @see DenyAll.
	 * @param match User name to be used for authentication
	 * @return A strategy to be used for authentication.
	 */
	Strategy& findAuthStrategyFor(Match match) const noexcept;

protected:

	Solace::Array<ACL>	_authPolicies{};
};

static_assert(std::is_move_constructible_v<Policy>);
static_assert(std::is_move_assignable_v<Policy>);

}  // namespace Auth
}  // end of namespace apsio
#endif  // APSIO_AUTH_HPP
