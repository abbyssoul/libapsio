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
#pragma once
#ifndef APSIO_TEST_TESTPKI_HPP
#define APSIO_TEST_TESTPKI_HPP

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <cstdio>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>


/// Certificates for tests. They are made anew each time: there is no key in the repository, and none expires.
namespace pki {

template <auto Free>
struct Deleter {
	template <typename T>
	void operator() (T* value) const noexcept { Free(value); }
};

using Key = std::unique_ptr<EVP_PKEY, Deleter<EVP_PKEY_free>>;
using Certificate = std::unique_ptr<X509, Deleter<X509_free>>;
using File = std::unique_ptr<BIO, Deleter<BIO_free>>;
using RevocationList = std::unique_ptr<X509_CRL, Deleter<X509_CRL_free>>;

inline void require(bool isOk, char const* what) {
	if (!isOk) {
		throw std::runtime_error(what);
	}
}

/// Open a file, or throw. OpenSSL opens it: on Windows it may not be able to use a FILE of the program.
inline File
openFile(std::string const& name, char const* mode) {
	auto file = File{BIO_new_file(name.c_str(), mode)};
	require(file != nullptr, name.c_str());
	return file;
}

constexpr int Day = 24 * 60 * 60;


/// What a certificate says.
struct Spec {
	std::string					commonName{"test"};
	std::vector<std::string>	emails{};
	char const*					usage{"clientAuth"};
	int							validFrom{-Day};  //!< Seconds from now
	int							validUntil{Day};
	bool						isAuthority{false};
};


/// A key and its certificate.
struct Identity {
	Key			key{EVP_EC_gen("P-256")};
	Certificate	certificate{X509_new()};

	void
	writeTo(std::string const& certificateFile, std::string const& keyFile, char const* passphrase = nullptr) const {
		require(PEM_write_bio_X509(openFile(certificateFile, "w").get(), certificate.get()) == 1, "write certificate");
		require(PEM_write_bio_PrivateKey(openFile(keyFile, "w").get(), key.get(),
										 passphrase ? EVP_aes_256_cbc() : nullptr, nullptr, 0, nullptr,
										 const_cast<char*>(passphrase)) == 1, "write key");
	}

	/// SHA-256 of the public key, as a list of keys has it.
	std::string
	keyDigest() const {
		unsigned char* der = nullptr;
		auto const size = i2d_PUBKEY(key.get(), &der);
		require(size > 0, "public key");
		unsigned char digest[32];
		EVP_Digest(der, static_cast<size_t>(size), digest, nullptr, EVP_sha256(), nullptr);
		OPENSSL_free(der);

		std::string text;
		for (auto const value : digest) {
			char digits[3];
			std::snprintf(digits, sizeof(digits), "%02X", value);  // Upper case has to work too
			text += digits;
		}
		return text;
	}
};


inline void
addExtension(X509* certificate, X509* issuer, int nid, std::string const& value) {
	X509V3_CTX context;
	X509V3_set_ctx(&context, issuer, certificate, nullptr, nullptr, 0);
	auto* extension = X509V3_EXT_conf_nid(nullptr, &context, nid, value.c_str());
	require(extension && X509_add_ext(certificate, extension, -1) == 1, "extension");
	X509_EXTENSION_free(extension);
}


/// Make a certificate, signed by the issuer, or by itself if there is none.
inline Identity
issue(Spec const& spec, Identity const* issuer = nullptr) {
	static int lastSerial = 0;

	Identity subject;
	auto* const x509 = subject.certificate.get();
	auto* const issuerX509 = issuer ? issuer->certificate.get() : x509;

	X509_set_version(x509, X509_VERSION_3);
	ASN1_INTEGER_set(X509_get_serialNumber(x509), ++lastSerial);
	X509_gmtime_adj(X509_getm_notBefore(x509), spec.validFrom);
	X509_gmtime_adj(X509_getm_notAfter(x509), spec.validUntil);
	X509_set_pubkey(x509, subject.key.get());

	auto* name = X509_NAME_new();
	X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8,
							   reinterpret_cast<unsigned char const*>(spec.commonName.c_str()), -1, -1, 0);
	X509_set_subject_name(x509, name);
	X509_NAME_free(name);
	X509_set_issuer_name(x509, X509_get_subject_name(issuerX509));

	if (spec.isAuthority) {
		addExtension(x509, issuerX509, NID_basic_constraints, "critical,CA:TRUE");
		addExtension(x509, issuerX509, NID_key_usage, "critical,keyCertSign,cRLSign");
	} else {
		addExtension(x509, issuerX509, NID_basic_constraints, "critical,CA:FALSE");
		addExtension(x509, issuerX509, NID_ext_key_usage, spec.usage);
	}
	if (!spec.emails.empty()) {
		auto* names = GENERAL_NAMES_new();
		for (auto const& email : spec.emails) {  // Not from text: an address can have any character
			auto* address = ASN1_IA5STRING_new();
			ASN1_STRING_set(address, email.data(), static_cast<int>(email.size()));
			auto* subjectName = GENERAL_NAME_new();
			GENERAL_NAME_set0_value(subjectName, GEN_EMAIL, address);
			sk_GENERAL_NAME_push(names, subjectName);
		}
		require(X509_add1_ext_i2d(x509, NID_subject_alt_name, names, 0, X509V3_ADD_DEFAULT) == 1, "names");
		GENERAL_NAMES_free(names);
	}

	require(X509_sign(x509, issuer ? issuer->key.get() : subject.key.get(), EVP_sha256()) > 0, "sign");

	return subject;
}


/// Append a list of the certificates that an authority has revoked to a file.
inline void
writeRevoked(std::string const& fileName, Identity const& authority, std::vector<X509 const*> const& revoked,
			 int validUntil = Day) {
	auto const list = RevocationList{X509_CRL_new()};
	X509_CRL_set_version(list.get(), X509_CRL_VERSION_2);
	X509_CRL_set_issuer_name(list.get(), X509_get_subject_name(authority.certificate.get()));

	auto* time = X509_gmtime_adj(nullptr, -2 * Day);
	X509_CRL_set1_lastUpdate(list.get(), time);
	for (auto const* certificate : revoked) {
		auto* entry = X509_REVOKED_new();
		X509_REVOKED_set_serialNumber(entry, const_cast<ASN1_INTEGER*>(X509_get0_serialNumber(certificate)));
		X509_REVOKED_set_revocationDate(entry, time);
		X509_CRL_add0_revoked(list.get(), entry);
	}
	X509_gmtime_adj(time, validUntil);
	X509_CRL_set1_nextUpdate(list.get(), time);
	ASN1_TIME_free(time);
	require(X509_CRL_sign(list.get(), authority.key.get(), EVP_sha256()) > 0, "sign list");

	require(PEM_write_bio_X509_CRL(openFile(fileName, "a").get(), list.get()) == 1, "write list");
}

}  // namespace pki

#endif  // APSIO_TEST_TESTPKI_HPP
