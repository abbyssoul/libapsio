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
#include "tlsHandshake.hpp"

#include "handlerStorage.hpp"  // runsOutOfMemory

#include <solace/posixErrorDomain.hpp>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/x509.h>

#include <new>
#include <string_view>


using namespace Solace;
using namespace apsio::impl;


namespace {

/// Index of the TlsHandshake in a connection of OpenSSL.
int
handshakeIndex() noexcept {
	static int const index = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
	return index;
}


/// Value of a hexadecimal digit, or -1.
int
valueOf(char digit) noexcept {
	return digit >= '0' && digit <= '9' ? digit - '0'
		 : digit >= 'a' && digit <= 'f' ? digit - 'a' + 10
		 : digit >= 'A' && digit <= 'F' ? digit - 'A' + 10
										: -1;
}


/// @return False if the cipher is not one that TlsRecordReader knows.
bool
findCipher(SSL const* ssl, TlsCipher& dest) noexcept {
	auto const* const cipher = SSL_get_current_cipher(ssl);
	switch (cipher ? SSL_CIPHER_get_protocol_id(cipher) : 0) {
	case 0x1301: dest = TlsCipher::Aes128Gcm; return true;
	case 0x1302: dest = TlsCipher::Aes256Gcm; return true;
	case 0x1303: dest = TlsCipher::ChaCha20Poly1305; return true;
	default: return false;
	}
}


/// Append a certificate in DER. @return False if OpenSSL can not do that.
bool
append(X509* certificate, std::string& dest) {
	auto const size = certificate ? i2d_X509(certificate, nullptr) : 0;
	if (size <= 0) {
		return false;
	}

	auto const offset = dest.size();
	dest.resize(offset + static_cast<size_t>(size));
	auto* position = reinterpret_cast<unsigned char*>(dest.data() + offset);
	return i2d_X509(certificate, &position) == size;
}

}  // anonymous namespace


apsio::Result<std::unique_ptr<TlsHandshake>>
TlsHandshake::make(SSL_CTX* context, PeerName const& client) noexcept {
	auto const fail = []() {
		ERR_clear_error();
		return makeError(GenericError::NOMEM, "TLS handshake");
	};
	auto handshake = std::unique_ptr<TlsHandshake>{new (std::nothrow) TlsHandshake{}};
	if (!handshake) {
		return fail();
	}

	handshake->_client = client;
	handshake->_ssl.reset(SSL_new(context));
	auto* const arrived = BIO_new(BIO_s_mem());
	auto* const unsent	= BIO_new(BIO_s_mem());
	if (!handshake->_ssl || !arrived || !unsent) {
		BIO_free(arrived);
		BIO_free(unsent);
		return fail();
	}

	auto* const ssl = handshake->_ssl.get();
	BIO_set_mem_eof_return(arrived, -1);  // There may be more later
	SSL_set_bio(ssl, arrived, unsent);
	handshake->_arrived = arrived;
	handshake->_unsent	= unsent;
	SSL_set_accept_state(ssl);
	if (handshakeIndex() < 0 || SSL_set_ex_data(ssl, handshakeIndex(), handshake.get()) != 1) {
		return fail();
	}

	return apsio::Result<std::unique_ptr<TlsHandshake>>{types::okTag, mv(handshake)};
}


TlsHandshake::~TlsHandshake() {
	OPENSSL_cleanse(_clientSecret.bytes, sizeof(_clientSecret.bytes));
	OPENSSL_cleanse(_serverSecret.bytes, sizeof(_serverSecret.bytes));
}


TlsHandshake*
TlsHandshake::of(SSL const* ssl) noexcept {
	return ssl && handshakeIndex() >= 0 ? static_cast<TlsHandshake*>(SSL_get_ex_data(ssl, handshakeIndex())) : nullptr;
}


void
TlsHandshake::onSecret(SSL const* ssl, char const* line) noexcept {
	auto* const self = of(ssl);
	auto const	text = std::string_view{line};
	auto const	isClient = text.starts_with("CLIENT_TRAFFIC_SECRET_0 ");
	if (!self || (!isClient && !text.starts_with("SERVER_TRAFFIC_SECRET_0 "))) {
		return;
	}

	auto const	digits = text.substr(text.rfind(' ') + 1);
	auto&		secret = isClient ? self->_clientSecret : self->_serverSecret;
	secret.size = 0;
	if (digits.size() % 2 != 0 || digits.size() / 2 > sizeof(secret.bytes)) {
		return;  // Without a secret it fails later on
	}
	for (size_t i = 0; i < digits.size(); i += 2) {
		auto const high = valueOf(digits[i]);
		auto const low	= valueOf(digits[i + 1]);
		if (high < 0 || low < 0) {
			return;
		}
		secret.bytes[i / 2] = static_cast<byte>(high * 16 + low);
	}
	secret.size = digits.size() / 2;
}


TlsHandshake::State
TlsHandshake::advance(MemoryView arrived) noexcept {
	ERR_clear_error();
	auto const size = static_cast<int>(arrived.size());
	if (size > 0 && BIO_write(_arrived, arrived.begin(), size) != size) {
		_error = ERR_get_error();
		ERR_clear_error();
		return State::Failed;
	}

	auto const result = SSL_do_handshake(_ssl.get());
	if (result == 1) {
		return State::Done;
	}
	if (SSL_get_error(_ssl.get(), result) == SSL_ERROR_WANT_READ) {
		return State::Going;
	}

	_error = ERR_get_error();
	ERR_clear_error();
	return State::Failed;
}


MemoryView
TlsHandshake::unsent() const noexcept {
	char*	   data = nullptr;
	auto const size = BIO_get_mem_data(_unsent, &data);
	return size > 0 ? wrapMemory(data, static_cast<MemoryView::size_type>(size)) : MutableMemoryView{};
}


void
TlsHandshake::onSent(size_t size) noexcept {
	byte ignored[512];
	while (size > 0) {
		auto const read = BIO_read(_unsent, ignored, static_cast<int>(std::min(size, sizeof(ignored))));
		if (read <= 0) {
			return;
		}
		size -= static_cast<size_t>(read);
	}
}


size_t
TlsHandshake::leftSize() const noexcept {
	return BIO_ctrl_pending(_arrived);
}


void
TlsHandshake::takeLeft(MutableMemoryView dest) noexcept {
	if (leftSize() > 0) {
		BIO_read(_arrived, dest.begin(), static_cast<int>(dest.size()));
	}
}


apsio::Result<TlsEstablished>
TlsHandshake::finish() noexcept {
	auto* const ssl = _ssl.get();
	auto cipher = TlsCipher::Aes128Gcm;
	if (SSL_version(ssl) != TLS1_3_VERSION || !findCipher(ssl, cipher) || SSL_has_pending(ssl) != 0) {
		return makeError(GenericError::IO, "TLS handshake");
	}

	auto maybeReceived = TlsTrafficKeys::make(cipher, wrapMemory(_clientSecret.bytes).slice(0, _clientSecret.size));
	if (!maybeReceived) {
		return maybeReceived.moveError();
	}
	auto maybeSent = TlsTrafficKeys::make(cipher, wrapMemory(_serverSecret.bytes).slice(0, _serverSecret.size));
	if (!maybeSent) {
		return maybeSent.moveError();
	}

	std::string certificates;
	auto isComplete = false;
	auto const hasNoMemory = runsOutOfMemory([&]() {
		isComplete = append(SSL_get0_peer_certificate(ssl), certificates);
		auto* const chain = SSL_get_peer_cert_chain(ssl);
		for (int i = 0; isComplete && i < sk_X509_num(chain); ++i) {
			isComplete = append(sk_X509_value(chain, i), certificates);
		}
		certificates.shrink_to_fit();
	});
	if (hasNoMemory || !isComplete) {
		ERR_clear_error();
		return makeError(GenericError::NOMEM, "TLS certificates");
	}

	return apsio::Result<TlsEstablished>{types::okTag, TlsEstablished{.received		= maybeReceived.moveResult(),
																	  .sent			= maybeSent.moveResult(),
																	  .user			= mv(_user),
																	  .certificates = mv(certificates)}};
}
