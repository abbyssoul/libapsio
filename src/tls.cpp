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

#include "socketPeer.hpp"
#include "tlsHandshake.hpp"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <fstream>
#include <sstream>
#include <string_view>


using namespace Solace;
using namespace apsio;
using namespace apsio::impl;


namespace /*anonymous*/ {

template <auto Free>
struct Deleter {
	template <typename T>
	void operator() (T* value) const noexcept { Free(value); }
};

using GeneralNamesPtr = std::unique_ptr<GENERAL_NAMES, Deleter<GENERAL_NAMES_free>>;
using CertificatePtr = std::unique_ptr<X509, Deleter<X509_free>>;
using StoreContextPtr = std::unique_ptr<X509_STORE_CTX, Deleter<X509_STORE_CTX_free>>;

struct CertificatesDeleter {
	void operator() (STACK_OF(X509)* certificates) const noexcept { sk_X509_pop_free(certificates, X509_free); }
};
using CertificatesPtr = std::unique_ptr<STACK_OF(X509), CertificatesDeleter>;

void
freeVerifiedUser(void*, void* ptr, CRYPTO_EX_DATA*, int, long, void*) noexcept {  // NOLINT(runtime/int)
	delete static_cast<std::string*>(ptr);
}

int
verifiedUserIndex() noexcept {
	static int const index = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, freeVerifiedUser);
	return index;
}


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


bool
isHexDigit(char c) noexcept {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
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
apsio::Result<std::map<std::string, std::string>>
readPinnedKeys(Log log, std::string const& fileName) {
	auto file = std::ifstream{fileName};
	if (!file) {
		return refuse(log, "list of keys", fileName);
	}

	std::map<std::string, std::string> keys;
	std::string line;
	while (std::getline(file, line)) {
		auto words = std::istringstream{line.substr(0, line.find('#'))};
		std::string digest;
		std::string user;
		std::string rest;
		if (!(words >> digest)) {
			continue;
		}

		digest = toLower(mv(digest));
		auto const isDigest = digest.size() == 2 * SHA256_DIGEST_LENGTH && std::ranges::all_of(digest, isHexDigit);
		if (!isDigest || !(words >> user) || (words >> rest)) {
			return refuse(log, "list of keys", fileName);
		}
		if (!keys.try_emplace(mv(digest), mv(user)).second) {  // Whose key is it?
			return refuse(log, "list of keys, as a key is repeated,", fileName);
		}
	}
	if (!file.eof()) {
		return refuse(log, "list of keys", fileName);
	}

	return apsio::Result<std::map<std::string, std::string>>{types::okTag, mv(keys)};
}


/// SHA-256 of the public key of a certificate, in hexadecimal digits. Empty on failure.
std::string
keyDigest(X509* certificate) {
	unsigned char* der = nullptr;
	auto const size = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(certificate), &der);
	if (size <= 0) {
		return {};
	}

	unsigned char digest[SHA256_DIGEST_LENGTH];
	auto const isOk = EVP_Digest(der, static_cast<size_t>(size), digest, nullptr, EVP_sha256(), nullptr) == 1;
	OPENSSL_free(der);
	if (!isOk) {
		return {};
	}

	constexpr char Digits[] = "0123456789abcdef";
	std::string text;
	text.reserve(2 * SHA256_DIGEST_LENGTH);
	for (auto const value : digest) {
		text += Digits[value >> 4];
		text += Digits[value & 0xf];
	}
	return text;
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

	context->_usesKernel = config.usesKernel;
#if defined(SSL_OP_ENABLE_KTLS)
	if (config.usesKernel) {  // Without support for it, OpenSSL encrypts
		SSL_CTX_set_options(ssl, SSL_OP_ENABLE_KTLS);
	}
#endif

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


std::string
TlsContext::verify(X509* certificate, X509_STORE_CTX* verification, Log log) const {
	// A key that is listed belongs to its user, whoever signed the certificate and until when: the list is what counts
	if (!_pinnedKeys.empty()) {
		auto const pinned = _pinnedKeys.find(keyDigest(certificate));
		if (pinned != _pinnedKeys.end()) {
			return pinned->second;
		}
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
	}
	return user;
}


int
TlsContext::verifyPeer(X509_STORE_CTX* verification, void* self) {
	try {
		auto* const certificate = X509_STORE_CTX_get0_cert(verification);
		auto* const ssl = static_cast<SSL*>(
				X509_STORE_CTX_get_ex_data(verification, SSL_get_ex_data_X509_STORE_CTX_idx()));
		auto* const handshake = TlsHandshake::of(ssl);
		// For a gateway OpenSSL uses the socket itself, on Linux. Elsewhere there is no name
		auto const peer = handshake ? handshake->client()
						: ssl		? PeerName{static_cast<asio::detail::socket_type>(SSL_get_rfd(ssl))}
									: PeerName{};
		auto const& context = *static_cast<TlsContext const*>(self);
		auto user = context.verify(certificate, verification, context._log.of(peer.view()));
		if (!user.empty()) {
			if (handshake) {
				handshake->user(mv(user));
			} else if (ssl) {
				auto const idx = verifiedUserIndex();
				if (idx >= 0) {
					auto cached = std::make_unique<std::string>(mv(user));
					delete static_cast<std::string*>(SSL_get_ex_data(ssl, idx));
					if (SSL_set_ex_data(ssl, idx, cached.get()) == 1) {
						cached.release();
					}
				}
			}
			X509_STORE_CTX_set_error(verification, X509_V_OK);
			return 1;
		}
	} catch (std::exception const&) {  // Out of memory. OpenSSL is C: an exception must not pass through it.
	}

	if (X509_STORE_CTX_get_error(verification) == X509_V_OK) {
		X509_STORE_CTX_set_error(verification, X509_V_ERR_APPLICATION_VERIFICATION);
	}
	return 0;
}


std::string
TlsContext::userOf(X509* certificate, STACK_OF(X509)* chain, Log log) const {
	auto const verification = StoreContextPtr{X509_STORE_CTX_new()};
	auto* const store = SSL_CTX_get_cert_store(const_cast<asio::ssl::context&>(_context).native_handle());
	if (!verification || X509_STORE_CTX_init(verification.get(), store, certificate, chain) != 1 ||
		X509_STORE_CTX_set_default(verification.get(), "ssl_client") != 1) {
		return {};
	}

	return verify(certificate, verification.get(), log);
}


std::string
TlsContext::userOf(std::string_view certificates, Log log) const {
	auto const others = CertificatesPtr{sk_X509_new_null()};
	auto first = CertificatePtr{};
	auto const* position = reinterpret_cast<unsigned char const*>(certificates.data());
	auto const* const end = position + certificates.size();
	while (position != end) {
		auto const size = static_cast<long>(end - position);  // NOLINT(runtime/int): as OpenSSL has it
		auto certificate = CertificatePtr{d2i_X509(nullptr, &position, size)};
		if (!others || !certificate) {
			ERR_clear_error();
			return {};
		}
		if (!first) {
			first = mv(certificate);
		} else if (sk_X509_push(others.get(), certificate.get()) > 0) {
			static_cast<void>(certificate.release());  // The others have it
		} else {
			return {};
		}
	}

	return first ? userOf(first.get(), others.get(), log) : std::string{};
}


void
ForwardedTlsSocket::identifyPeer() {
	auto* const ssl = native_handle();
	auto const idx = verifiedUserIndex();
	if (idx >= 0) {
		if (auto* const cached = static_cast<std::string*>(SSL_get_ex_data(ssl, idx))) {
			_user = mv(*cached);
			SSL_set_ex_data(ssl, idx, nullptr);
			delete cached;
		}
	}
	if (_user.empty()) {
		_user = userIn(*_tls);
	}
	auto const peer = PeerName{next_layer().native_handle()};
	_tls->log().of(peer.view()).info("TLS: connection of '{}': the {} encrypts, and the {} decrypts", _user,
									 sendsInKernel() ? "kernel" : "library", receivesInKernel() ? "kernel" : "library");
}


std::string
ForwardedTlsSocket::userIn(TlsContext const& context) const {
	auto* const ssl = const_cast<ForwardedTlsSocket*>(this)->native_handle();
	auto* const certificate = SSL_get0_peer_certificate(ssl);

	auto const peer = PeerName{const_cast<ForwardedTlsSocket*>(this)->next_layer().native_handle()};

	return certificate
			? context.userOf(certificate, SSL_get_peer_cert_chain(ssl), context.log().of(peer.view()))
			: std::string{};
}
