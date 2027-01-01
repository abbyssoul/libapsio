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
 * libapsio: both directions of a TLS connection after its handshake. It knows the socket only by its number.
 *	@file		src/tlsLink.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_TLSLINK_HPP
#define APSIO_SRC_TLSLINK_HPP

#include "buffers.hpp"
#include "socket.hpp"
#include "tlsRecords.hpp"

#include <solace/memoryResource.hpp>

#include <asio/error_code.hpp>

#include <atomic>
#include <memory>
#include <variant>


namespace apsio::impl {

/// What the kernel can do with the keys of TLS.
enum class KernelTls : Solace::byte {
	None,  //!< Nothing. Its module may not be loaded
	/// Encrypt, but never with other keys: Linux before 6.14. A client that wants new ones would have to be closed
	FixedKeys,
	Full
};

/// Find out, by a connection of this process with itself. That does not wait for anything else.
KernelTls
probeKernelTls() noexcept;


/**
 * What all connections of a listener use, one after another: nothing stays here when a function returns. It belongs to
 * the thread of the server.
 */
struct TlsWorkspace {
	/// Bytes that are received at once. More take fewer calls, but no longer stay in the caches of the processor.
	static constexpr Solace::uint32 Size = 256 * 1024;

	/// Text that is encrypted at once: all of it may have to be kept if the client does not take it.
	static constexpr Solace::uint32 MaxSealedText = 4 * TlsRecord::MaxTextSize;

	/// Room for that, with the news that the keys change.
	static constexpr Solace::uint32 SealedSize = MaxSealedText + 5 * (TlsRecord::Overhead + 16);

	/// @return An error if there is no memory.
	[[nodiscard]]
	static Result<std::shared_ptr<TlsWorkspace>> make(BufferPool& buffers) noexcept;

	TlsCiphers					ciphers;
	Solace::MemoryResource		memory;  //!< For what has arrived
	Solace::MemoryResource		sealed;  //!< For what is to be sent
	std::weak_ptr<BufferPool>	buffers;  //!< For what has to be kept
};


/**
 * What a thread needs to encrypt a large answer, besides the server's own: two threads can not share it. It is lent for
 * one answer at a time.
 */
struct TlsSealer {
	/// @return An error if there is no memory.
	[[nodiscard]]
	static Result<std::unique_ptr<TlsSealer>> make(BufferPool& buffers) noexcept;

	TlsCiphers					ciphers;
	Solace::MemoryResource		sealed;
	Solace::MemoryView			left{};  //!< Of that, what the socket did not take. It has to go before anything else
};


/**
 * All that another process on this host needs to go on with a connection, besides its socket and what has arrived.
 * Whoever has this can read and change everything that is sent. It is zeroed when it is destroyed.
 */
struct TlsSecrets {
	struct Direction {
		Solace::uint64	number{0};  //!< Of the next record
		Solace::byte	secret[TlsTrafficKeys::MaxSecretSize]{};
	};

	TlsSecrets() noexcept = default;
	~TlsSecrets();

	TlsSecrets(TlsSecrets const&) = delete;
	TlsSecrets& operator= (TlsSecrets const&) = delete;

	Direction		received{};
	Direction		sent{};
	Solace::uint32	arrivedSize{0};	 //!< Bytes that have arrived, and were not decrypted
	TlsCipher		cipher{TlsCipher::Aes128Gcm};
	Solace::byte	usesKernel{0};  //!< Whether the kernel is to encrypt, if it can
	Solace::byte	reserved[2]{};
};


/**
 * The keys of a connection, and what they are used for. What arrives is decrypted here. What is sent is encrypted by the
 * kernel, if it is asked to and can do that. Then files can be sent without copying them, by any thread. Otherwise that
 * is done here too.
 *
 * One thread can send while another one receives. It needs ciphers of its own.
 */
class TlsLink {
public:
	TlsLink(TlsTrafficKeys&& received, TlsTrafficKeys&& sent) noexcept
		: _reader{Solace::mv(received)}
		, _writer{std::in_place_type<TlsRecordWriter>, Solace::mv(sent)}
	{}

	TlsLink(TlsLink&&) noexcept = default;

	/// Go on with what another process had. @return An error if this can not be.
	[[nodiscard]]
	static Result<TlsLink> make(TlsSecrets const& secrets) noexcept;

	/**
	 * Let the kernel encrypt what is sent from now on, if it can. All that was encrypted here must have been given to the
	 * socket already: the kernel would encrypt it once more. What the client has not received yet does not matter.
	 */
	void useKernel(NativeSocket socket) noexcept;

	/// Whether the next thing to send is that the keys change. Only what is encrypted here does that on all systems.
	bool owesNewKeys() const noexcept { return _owesNewKeys.isSet.load(); }

	/// Whether the kernel encrypts what is sent to the socket.
	bool sendsInKernel() const noexcept { return std::holds_alternative<TlsTrafficKeys>(_writer); }

	/// Whether somebody else can go on with it: nothing was decrypted or encrypted yet.
	bool canBeHandedOver() const noexcept;

	/// What somebody else needs for that. If they have begun, this must not be used any more.
	void describe(TlsSecrets& dest) const noexcept;

	/**
	 * Decrypt all whole records that there is room for.
	 * @param arrived What is left of it afterwards.
	 * @param rest Text that did not fit. It is where the records were.
	 * @param isEnd Set if the peer sends no more.
	 * @return Number of bytes written, or an error.
	 */
	[[nodiscard]]
	Result<size_t> open(TlsCiphers& ciphers, Solace::MutableMemoryView& arrived, Solace::MutableMemoryView dest,
						Solace::MemoryView& rest, bool& isEnd) noexcept;

	/**
	 * Encrypt a text, unless the kernel does that. All of the result has to be sent, before anything else.
	 * @param text At most TlsWorkspace::MaxSealedText bytes.
	 * @return The records, at the beginning of dest.
	 */
	[[nodiscard]]
	Result<Solace::MemoryView> seal(TlsCiphers& ciphers, Solace::MemoryView text, Solace::MutableMemoryView dest) noexcept;

	/// Before anything is sent through the kernel: tell the peer that what follows has new keys, if it wants that.
	asio::error_code renewKernelKeys(NativeSocket socket) noexcept;

private:
	/// A flag of two threads that can be moved as long as there is one.
	struct SharedFlag {
		SharedFlag() noexcept = default;
		SharedFlag(SharedFlag&& rhs) noexcept
			: isSet{rhs.isSet.load()} {}

		std::atomic<bool> isSet{false};
	};

	TlsRecordReader									_reader;
	/// What encrypts, or the keys that the kernel has, to get the next ones. Used by whoever sends
	std::variant<TlsRecordWriter, TlsTrafficKeys>	_writer;
	SharedFlag										_owesNewKeys{};  //!< The peer wants what is sent next to have new keys
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_TLSLINK_HPP
