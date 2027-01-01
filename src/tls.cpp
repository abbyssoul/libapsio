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
#include "tls.hpp"

#include "tlsHandshake.hpp"
#include "tlsLink.hpp"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <fstream>
#include <optional>
#include <sstream>
#include <string_view>
#include <vector>


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


namespace /*anonymous*/ {

/// Most bytes of the certificates that a client sends, with those of authorities in between. Three that are signed with
/// RSA 4096 take about 6 KiB, and three with ML-DSA 17 KiB. OpenSSL would take 100 KiB.
constexpr auto MaxCertificatesSize = 32 * 1024L;

template <auto Free>
struct Deleter {
	template <typename T>
	void operator() (T* value) const noexcept { Free(value); }
};

using GeneralNamesPtr = std::unique_ptr<GENERAL_NAMES, Deleter<GENERAL_NAMES_free>>;
using CertificatePtr = std::unique_ptr<X509, Deleter<X509_free>>;
using IntegerPtr = std::unique_ptr<ASN1_INTEGER, Deleter<ASN1_INTEGER_free>>;
using ListPtr = std::unique_ptr<X509_CRL, Deleter<X509_CRL_free>>;
using StoreContextPtr = std::unique_ptr<X509_STORE_CTX, Deleter<X509_STORE_CTX_free>>;

struct StackDeleter {
	void operator() (STACK_OF(X509)* certificates) const noexcept { sk_X509_pop_free(certificates, X509_free); }
	void operator() (STACK_OF(X509_CRL)* lists) const noexcept { sk_X509_CRL_pop_free(lists, X509_CRL_free); }
};
using CertificatesPtr = std::unique_ptr<STACK_OF(X509), StackDeleter>;
using ListsPtr = std::unique_ptr<STACK_OF(X509_CRL), StackDeleter>;

/// What became of an authority with the settings of a context.
struct Standing {
	bool					isTrusted{false};
	bool					needsLists{false};  //!< Whether clients are only accepted if a list of the revoked exists
	std::vector<ListPtr>	lists{};  //!< Those of the authority that are valid
};

}  // anonymous namespace


/// Whoever issued certificates of clients. It is shared by the sessions of all of them.
struct apsio::impl::TlsAuthority {
	CertificatePtr			certificate;
	CertificatesPtr			chain;  //!< All of the way to the root that is trusted, if there are others
	TlsDigest				digest{};  //!< Of all of these
	std::string				domain;	 //!< Of users, when it was trusted
	std::optional<Standing>	standing{};	 //!< Once somebody has asked for it
};


namespace /*anonymous*/ {

/// Refuse a configuration. The log tells the administrator why: an Error only has a fixed text.
Error
refuse(Log log, StringLiteral what, std::string const& file) {
	if (auto const code = ERR_peek_last_error()) {
		char reason[256];
		ERR_error_string_n(code, reason, sizeof(reason));
		log.error("TLS: can not use the {} '{}': {}", as_string(what), file, std::string_view{reason});
	} else {
		log.error("TLS: can not use the {} '{}'", as_string(what), file);
	}
	ERR_clear_error();

	return makeError(GenericError::INVAL, "tls");
}


/// Never ask for the passphrase of a key: that would stop the server until someone types it.
int
noPassphrase(char*, int, int, void*) {
	return -1;
}


/// Read a SHA-256 in lower case hexadecimal digits.
std::optional<TlsDigest>
parseDigest(std::string const& text) noexcept {
	auto digest = TlsDigest{};
	if (text.size() != 2 * digest.size()) {
		return std::nullopt;
	}
	for (size_t i = 0; i < digest.size(); ++i) {
		auto const* const digits = text.data() + 2 * i;
		auto const [end, ec] = std::from_chars(digits, digits + 2, digest[i], 16);
		if (ec != std::errc{} || end != digits + 2) {
			return std::nullopt;
		}
	}
	return digest;
}

/// Convert ASCII letters to lower case, whatever the locale is.
std::string
toLower(std::string text) {
	std::ranges::transform(text, text.begin(), [](char c) noexcept {
		return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
	});
	return text;
}


/**
 * Read a list of keys and their users: a SHA-256 in hexadecimal digits and a name on each line, '#' begins a comment.
 * A line that is not understood is an error. If it was skipped, an administrator could not tell.
 */
apsio::Result<std::map<TlsDigest, std::string>>
readPinnedKeys(Log log, std::string const& fileName) {
	auto file = std::ifstream{fileName};
	if (!file) {
		return refuse(log, "list of keys", fileName);
	}

	std::map<TlsDigest, std::string> keys;
	std::string line;
	while (std::getline(file, line)) {
		auto words = std::istringstream{line.substr(0, line.find('#'))};
		std::string digest;
		std::string user;
		std::string rest;
		if (!(words >> digest)) {
			continue;
		}

		auto const key = parseDigest(toLower(mv(digest)));
		if (!key || !(words >> user) || (words >> rest)) {
			return refuse(log, "list of keys", fileName);
		}
		if (!keys.try_emplace(*key, mv(user)).second) {  // Whose key is it?
			return refuse(log, "list of keys, as a key is repeated,", fileName);
		}
	}
	if (!file.eof()) {
		return refuse(log, "list of keys", fileName);
	}

	return apsio::Result<std::map<TlsDigest, std::string>>{types::okTag, mv(keys)};
}


/// SHA-256 of the public key of a certificate, or none on failure.
std::optional<TlsDigest>
keyDigest(X509 const* certificate) noexcept {
	unsigned char* der = nullptr;
	auto const size = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(certificate), &der);
	if (size <= 0) {
		return std::nullopt;
	}

	auto digest = TlsDigest{};
	auto const isOk = EVP_Digest(der, static_cast<size_t>(size), digest.data(), nullptr, EVP_sha256(), nullptr) == 1;
	OPENSSL_free(der);
	return isOk ? std::optional{digest} : std::nullopt;
}


/// One digest for the first of some certificates, and all that follow it.
std::optional<TlsDigest>
digestFrom(STACK_OF(X509) const* chain, int first) noexcept {
	auto digest = TlsDigest{};
	for (int i = first; i < sk_X509_num(chain); ++i) {
		std::array<TlsDigest, 2> both{digest};
		if (X509_digest(sk_X509_value(chain, i), EVP_sha256(), both[1].data(), nullptr) != 1 ||
			EVP_Digest(both.data(), sizeof(both), digest.data(), nullptr, EVP_sha256(), nullptr) != 1) {
			return std::nullopt;
		}
	}
	return digest;
}


/// Seconds since 1970, or 0 if it is not known.
int64
secondsOf(ASN1_TIME const* time) noexcept {
	int days = 0;
	int seconds = 0;
	auto const now = std::chrono::system_clock::now();
	if (ASN1_TIME_diff(&days, &seconds, nullptr, time) != 1) {
		return 0;
	}
	return std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count() +
		   int64{days} * 24 * 60 * 60 + seconds;
}


/// Keep the number of a certificate. That of one that is not positive, or too long, is not valid: none is kept.
void
keepSerial(X509 const* certificate, TlsIdentity& identity) noexcept {
	auto const* const serial = X509_get0_serialNumber(certificate);
	auto const size = ASN1_STRING_length(serial);
	if (ASN1_STRING_type(serial) == V_ASN1_INTEGER && size > 0 && static_cast<size_t>(size) <= identity.serial.size()) {
		std::copy_n(ASN1_STRING_get0_data(serial), size, identity.serial.begin());
		identity.serialSize = static_cast<byte>(size);
	}
}


/**
 * Whether a list of an authority tells which of all its certificates are revoked, as of now. OpenSSL knows other kinds,
 * that only list some of them.
 */
bool
isUsable(X509_CRL* list, X509* authority) noexcept {
	auto* const key = X509_get0_pubkey(authority);
	auto const* const nextUpdate = X509_CRL_get0_nextUpdate(list);
	if (!key || X509_CRL_verify(list, key) != 1 || X509_cmp_current_time(X509_CRL_get0_lastUpdate(list)) >= 0 ||
		(nextUpdate && X509_cmp_current_time(nextUpdate) <= 0)) {
		return false;
	}
	if (X509_CRL_get_ext_by_NID(list, NID_issuing_distribution_point, -1) >= 0) {
		return false;
	}
	return X509_CRL_get_ext_by_critical(list, 1, -1) < 0;  // Also that of a list that only has changes
}


/// Decide whether an authority may still issue certificates of clients.
Standing
judge(TlsAuthority const& authority, X509_STORE* store, Log const& log) {
	auto standing = Standing{};
	auto const verification = StoreContextPtr{X509_STORE_CTX_new()};
	// All of the chain but the certificate of the client was made for authorities, so there is no purpose to check
	if (!verification ||
		X509_STORE_CTX_init(verification.get(), store, authority.certificate.get(), authority.chain.get()) != 1 ||
		X509_STORE_CTX_set_trust(verification.get(), X509_TRUST_SSL_CLIENT) != 1) {
		return standing;
	}
	if (X509_verify_cert(verification.get()) != 1) {
		log.warning("TLS: an authority is not accepted any more: {}",
					X509_verify_cert_error_string(X509_STORE_CTX_get_error(verification.get())));
		return standing;
	}
	standing.isTrusted = true;

	auto const flags = X509_VERIFY_PARAM_get_flags(X509_STORE_CTX_get0_param(verification.get()));
	standing.needsLists = (flags & X509_V_FLAG_CRL_CHECK) != 0;
	if (standing.needsLists) {
		auto const lists = ListsPtr{
			X509_STORE_CTX_get1_crls(verification.get(), X509_get_subject_name(authority.certificate.get()))};
		while (lists && sk_X509_CRL_num(lists.get()) > 0) {
			auto list = ListPtr{sk_X509_CRL_pop(lists.get())};
			if (isUsable(list.get(), authority.certificate.get())) {
				standing.lists.push_back(mv(list));
			}
		}
	}
	return standing;
}


/// Whether the certificate of a client is on a list. True if that can not be told.
bool
isRevoked(TlsIdentity const& identity, Standing const& standing) noexcept {
	if (!standing.needsLists) {
		return false;
	}

	auto const serial = IntegerPtr{ASN1_INTEGER_new()};
	if (standing.lists.empty() || identity.serialSize == 0 || !serial ||
		ASN1_STRING_set(serial.get(), identity.serial.data(), identity.serialSize) != 1) {
		return true;
	}
	return std::ranges::any_of(standing.lists, [&](ListPtr const& list) {
		X509_REVOKED* entry = nullptr;
		return X509_CRL_get0_by_serial(list.get(), &entry, serial.get()) != 0;
	});
}


/**
 * User that a certificate names in its email address. There must be exactly one address: with two, it would depend on
 * their order who the client is. The common name is not looked at.
 */
std::string
userInAddress(X509* certificate, std::string const& domain) {
	auto const names = GeneralNamesPtr{static_cast<GENERAL_NAMES*>(
						   X509_get_ext_d2i(certificate, NID_subject_alt_name, nullptr, nullptr))};
	if (!names) {
		return {};
	}

	std::string address;
	for (int i = 0; i < sk_GENERAL_NAME_num(names.get()); ++i) {
		auto const* name = sk_GENERAL_NAME_value(names.get(), i);
		if (name->type != GEN_EMAIL) {
			continue;
		}
		if (!address.empty()) {
			return {};
		}

		auto const* text = name->d.rfc822Name;
		address.assign(reinterpret_cast<char const*>(ASN1_STRING_get0_data(text)),
					   static_cast<size_t>(ASN1_STRING_length(text)));
		if (address.empty()) {
			return {};
		}
	}

	auto const at = address.find('@');
	if (at == address.npos || address.contains('\0')) {
		return {};
	}
	if (toLower(address.substr(at + 1)) != domain) {
		return {};
	}

	return address.substr(0, at);
}

}  // anonymous namespace


TlsContext::TlsContext(std::string domain, Log const& log)
	: _context{asio::ssl::context::tls_server}
	, _domain{toLower(mv(domain))}
	, _log{log}
{
}


apsio::Result<std::shared_ptr<TlsContext>>
TlsContext::make(TlsConfig const& config, Log log) {
	ERR_clear_error();
	if (config.userAuthoritiesFile.empty() && config.pinnedKeysFile.empty()) {
		log.error("TLS: there is no way to verify clients: set userAuthoritiesFile or pinnedKeysFile");
		return makeError(GenericError::INVAL, "tls");
	}
	if (config.userAuthoritiesFile.empty() != config.userDomain.empty()) {
		log.error("TLS: userAuthoritiesFile and userDomain need each other");
		return makeError(GenericError::INVAL, "tls");
	}
	if (config.userAuthoritiesFile.empty() && !config.revocationListFile.empty()) {
		log.error("TLS: revocationListFile has no use without userAuthoritiesFile");
		return makeError(GenericError::INVAL, "tls");
	}

	auto context = std::shared_ptr<TlsContext>{new TlsContext{config.userDomain, log}};
	auto* const ssl = context->_context.native_handle();

	SSL_CTX_set_default_passwd_cb(ssl, noPassphrase);
	if (SSL_CTX_set_min_proto_version(ssl, TLS1_3_VERSION) != 1) {
		return refuse(log, "version", "1.3");
	}

	// The kernel's 9P client can take over a connection. It understands no TLS message but data, and a session ticket
	// is one. Without tickets there is also no resumption, so that every client is verified by its certificate.
	SSL_CTX_set_num_tickets(ssl, 0);
	SSL_CTX_set_session_cache_mode(ssl, SSL_SESS_CACHE_OFF);

	// The server's thread looks at them before it knows who the client is
	SSL_CTX_set_max_cert_list(ssl, MaxCertificatesSize);

	if (config.usesKernel) {
		auto const kernel = probeKernelTls();
		context->_usesKernel = (kernel == KernelTls::Full);
		if (kernel == KernelTls::FixedKeys) {
			log.info("The library encrypts for TLS: this kernel can not change keys, as Linux 6.14 and newer can");
		} else if (kernel == KernelTls::None) {
			log.info("The library encrypts for TLS: the kernel can not, or its module 'tls' is not loaded");
		}
	}

	if (SSL_CTX_use_certificate_chain_file(ssl, config.certificateChainFile.c_str()) != 1) {
		return refuse(log, "certificate", config.certificateChainFile);
	}
	if (SSL_CTX_use_PrivateKey_file(ssl, config.privateKeyFile.c_str(), SSL_FILETYPE_PEM) != 1 ||
		SSL_CTX_check_private_key(ssl) != 1) {
		return refuse(log, "private key", config.privateKeyFile);
	}

	auto* const store = SSL_CTX_get_cert_store(ssl);
	if (!config.userAuthoritiesFile.empty()) {
		if (SSL_CTX_load_verify_file(ssl, config.userAuthoritiesFile.c_str()) != 1) {
			return refuse(log, "authorities", config.userAuthoritiesFile);
		}
		context->_hasAuthorities = true;
	}

	if (!config.revocationListFile.empty()) {
		auto* const lookup = X509_STORE_add_lookup(store, X509_LOOKUP_file());
		if (!lookup || X509_load_crl_file(lookup, config.revocationListFile.c_str(), X509_FILETYPE_PEM) <= 0 ||
			X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL) != 1) {
			return refuse(log, "revocation list", config.revocationListFile);
		}
	}

	if (!config.pinnedKeysFile.empty()) {
		auto maybeKeys = readPinnedKeys(log, config.pinnedKeysFile);
		if (!maybeKeys) {
			return maybeKeys.moveError();
		}
		context->_pinnedKeys = maybeKeys.moveResult();
	}

	SSL_CTX_set_keylog_callback(ssl, &TlsHandshake::onSecret);
	SSL_CTX_set_verify(ssl, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
	SSL_CTX_set_cert_verify_callback(ssl, &TlsContext::verifyPeer, context.get());

	return apsio::Result<std::shared_ptr<TlsContext>>{types::okTag, mv(context)};
}


TlsIdentity
TlsContext::verify(X509* certificate, X509_STORE_CTX* verification, Log const& log) {
	auto identity = TlsIdentity{};
	auto const digest = keyDigest(certificate);
	if (!digest) {
		log.warning("TLS: certificate refused: it has no key that can be used");
		return {};
	}
	identity.keyDigest = *digest;

	// A key that is listed belongs to its user, whoever signed the certificate and until when: the list is what counts
	auto const pinned = _pinnedKeys.find(*digest);
	if (pinned != _pinnedKeys.end()) {
		identity.user = pinned->second;
		identity.isListed = true;
		return identity;
	}

	if (!_hasAuthorities) {
		log.warning("TLS: certificate refused: its key is not listed");
		return {};
	}
	if (X509_verify_cert(verification) != 1) {
		log.warning("TLS: certificate refused: {}",
					X509_verify_cert_error_string(X509_STORE_CTX_get_error(verification)));
		return {};
	}

	auto user = userInAddress(certificate, _domain);
	if (user.empty()) {
		log.warning("TLS: certificate refused: it does not have one email address in the domain of users");
		return {};
	}

	auto* const chain = X509_STORE_CTX_get0_chain(verification);
	auto const hasIssuer = sk_X509_num(chain) > 1;  // Otherwise the certificate is trusted itself
	auto* const issuer = sk_X509_value(chain, hasIssuer ? 1 : 0);
	auto const authorityDigest = digestFrom(chain, hasIssuer ? 1 : 0);
	if (!issuer || !authorityDigest) {
		return {};
	}
	auto& shared = authority(*authorityDigest);
	if (!shared) {
		auto found = std::make_shared<TlsAuthority>();
		found->chain.reset(X509_chain_up_ref(chain));
		if (!found->chain || X509_up_ref(issuer) != 1) {
			return {};
		}
		found->certificate.reset(issuer);
		if (hasIssuer) {  // The next client has another one
			X509_free(sk_X509_shift(found->chain.get()));
		}
		found->digest = *authorityDigest;
		found->domain = _domain;
		shared = mv(found);
	}

	identity.authority = shared;
	// The next connection is refused as soon as any of them has expired, so this one should not last longer
	identity.validUntil = secondsOf(X509_get0_notAfter(certificate));
	for (int i = 0; i < sk_X509_num(chain); ++i) {
		identity.validUntil = std::min(identity.validUntil, secondsOf(X509_get0_notAfter(sk_X509_value(chain, i))));
	}
	keepSerial(certificate, identity);
	identity.user = mv(user);
	return identity;
}


int
TlsContext::verifyPeer(X509_STORE_CTX* verification, void* self) {
	try {
		auto const* const ssl =
			static_cast<SSL*>(X509_STORE_CTX_get_ex_data(verification, SSL_get_ex_data_X509_STORE_CTX_idx()));
		auto& context = *static_cast<TlsContext*>(self);
		if (auto* const handshake = TlsHandshake::of(ssl)) {
			auto identity = context.verify(X509_STORE_CTX_get0_cert(verification), verification,
										   context._log.of(handshake->client().view()));
			if (!identity.user.empty()) {
				handshake->identity(mv(identity));
				X509_STORE_CTX_set_error(verification, X509_V_OK);
				return 1;
			}
		}
	} catch (std::exception const&) {  // Out of memory. OpenSSL is C: an exception must not pass through it.
	}

	if (X509_STORE_CTX_get_error(verification) == X509_V_OK) {
		X509_STORE_CTX_set_error(verification, X509_V_ERR_APPLICATION_VERIFICATION);
	}
	return 0;
}


bool
TlsContext::accepts(TlsIdentity& identity, PeerName const& client) {
	ERR_clear_error();
	auto const log = _log.of(client.view());
	auto const refuse = [&log](std::string_view why) {
		ERR_clear_error();
		log.warning("TLS: certificate not accepted any more: {}", why);
		return false;
	};

	auto const pinned = _pinnedKeys.find(identity.keyDigest);
	identity.isListed = pinned != _pinnedKeys.end();
	if (identity.isListed) {
		return pinned->second == identity.user || refuse("its key is listed for somebody else");
	}
	if (!identity.authority) {
		return refuse("its key is not listed");
	}
	if (!_hasAuthorities || identity.authority->domain != _domain) {
		return refuse("the settings for authorities are others");
	}

	auto const now = std::chrono::system_clock::now().time_since_epoch();
	if (std::chrono::duration_cast<std::chrono::seconds>(now).count() >= identity.validUntil) {
		return refuse("it has expired");
	}

	auto& shared = authority(identity.authority->digest);
	if (!shared) {
		auto const& known = *identity.authority;
		auto same = std::make_shared<TlsAuthority>();
		same->chain.reset(X509_chain_up_ref(known.chain.get()));
		if (!same->chain || X509_up_ref(known.certificate.get()) != 1) {
			return refuse("there is no memory");
		}
		same->certificate.reset(known.certificate.get());
		same->digest = known.digest;
		same->domain = known.domain;
		shared = mv(same);
	}
	if (!shared->standing) {
		shared->standing = judge(*shared, SSL_CTX_get_cert_store(_context.native_handle()), _log);
	}

	if (!shared->standing->isTrusted) {
		return refuse("nor is its authority");
	}
	if (isRevoked(identity, *shared->standing)) {
		return refuse("it is revoked, or there is no valid list of its authority");
	}
	identity.authority = shared;  // What is known of the old settings is not needed any more
	return true;
}
