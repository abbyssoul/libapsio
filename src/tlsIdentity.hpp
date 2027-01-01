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
 * libapsio: what a session keeps of the certificate of its client
 *	@file		src/tlsIdentity.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_TLSIDENTITY_HPP
#define APSIO_SRC_TLSIDENTITY_HPP

#include <solace/types.hpp>

#include <array>
#include <memory>
#include <string>


namespace apsio {
namespace impl {

struct TlsAuthority;

/// A SHA-256.
using TlsDigest = std::array<Solace::byte, 32>;

/**
 * Who a client is, and what is needed to decide again if it is accepted, once the settings have changed. The signature on
 * its certificate was verified when it connected, and does not change, so there is no need to keep the certificate.
 */
struct TlsIdentity {
	std::string								user{};	 //!< Name of the account. Empty if the client was not verified
	TlsDigest								keyDigest{};  //!< Of the public key
	std::array<Solace::byte, 20>			serial{};  //!< Number of the certificate. No authority may use longer ones
	Solace::byte							serialSize{0};  //!< 0 if it has none that is valid
	/// In seconds since 1970: when the first certificate expires, its own or one of the authorities above it.
	Solace::int64							validUntil{0};
	bool									isListed{false};  //!< Its key is. Then it does not matter when it expires
	std::shared_ptr<TlsAuthority const>		authority{};  //!< Who issued it, unless its key is listed
};

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_TLSIDENTITY_HPP
