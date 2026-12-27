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
 * libapsio: a connection that is protected by TLS, after the handshake
 *	@file		src/tlsConnection.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_TLSCONNECTION_HPP
#define APSIO_SRC_TLSCONNECTION_HPP

#include "buffers.hpp"
#include "log.hpp"
#include "pipes.hpp"  // PipedMessage, NoSigPipe
#include "socketPeer.hpp"
#include "tlsRecords.hpp"
#include "whenReady.hpp"

#include <solace/memoryResource.hpp>

#include <asio/generic/stream_protocol.hpp>
#include <asio/ssl/error.hpp>

#include <atomic>
#include <memory>
#include <optional>
#include <type_traits>


namespace apsio {
namespace impl {

/**
 * What all connections of a listener use, one after another: nothing stays here when a function returns. It belongs to
 * the thread of the server.
 */
struct TlsWorkspace {
	/// Bytes that are received at once. More take fewer calls, but no longer stay in the caches of the processor.
	static constexpr Solace::uint32 Size = 256 * 1024;

	/// @return An error if there is no memory.
	[[nodiscard]]
	static Result<std::shared_ptr<TlsWorkspace>> make(BufferPool& buffers) noexcept;

	TlsCiphers					ciphers;
	Solace::MemoryResource		memory;
	std::weak_ptr<BufferPool>	buffers;  //!< For what has to be kept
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
 * A connection protected by TLS, with the part of the interface of a socket that sessions use. Everything that arrives
 * is decrypted here. What is sent is encrypted by the kernel, if it is asked to and can do that. Then files can be sent
 * without copying them, by any thread. Otherwise that is done here too.
 *
 * Besides this object, it only has memory for a record that has arrived or could be sent in part. That is taken from the
 * buffers of the server, which count it, and without memory the connection ends. For the time of a handshake OpenSSL
 * takes about 70 KiB, which is not counted.
 *
 * It has to stay where it is, and open or closed but not destroyed, until the handlers of its operations were called.
 */
struct TlsConnection {
	using next_layer_type	= asio::generic::stream_protocol::socket;
	using lowest_layer_type = next_layer_type::lowest_layer_type;
	using executor_type		= next_layer_type::executor_type;

	TlsConnection(next_layer_type&& connection, std::shared_ptr<TlsWorkspace> workspace, Log const& log) noexcept
		: _socket{Solace::mv(connection)}
		, _workspace{Solace::mv(workspace)}
		, _log{log}
	{}

	executor_type get_executor() noexcept { return _socket.get_executor(); }

	next_layer_type&		next_layer() noexcept { return _socket; }
	next_layer_type const&	next_layer() const noexcept { return _socket; }
	lowest_layer_type&		lowest_layer() noexcept { return _socket.lowest_layer(); }

	/**
	 * Go on with what a handshake has agreed on.
	 * @param arrived Records that have arrived already, at most TlsRecord::MaxSize bytes.
	 */
	asio::error_code begin(TlsTrafficKeys&& received, TlsTrafficKeys&& sent, Solace::MemoryView arrived) noexcept;

	/// As above, with what another process had.
	asio::error_code begin(TlsSecrets const& secrets, Solace::MemoryView arrived) noexcept;

	/// Let the kernel encrypt what is sent from now on, if it can. Nothing may have been sent before.
	void useKernel() noexcept;

	/// Whether somebody else can go on with it: nothing was decrypted or encrypted yet.
	bool canBeHandedOver() const noexcept {
		return _reader && _writer && _reader->keys().number() == 0 && _writer->keys().number() == 0;
	}

	/// What somebody else needs for that. If they have begun, this must not be used any more: close it.
	void describe(TlsSecrets& dest) const noexcept;

	/// Records that have arrived already. They are part of what is handed over.
	Solace::MemoryView arrived() const noexcept;

	/// Whether the kernel encrypts what is sent to the socket.
	bool sendsInKernel() const noexcept { return _kernelKeys.has_value(); }

	/// Whether another thread may send while this one receives.
	bool canSendFromThread() const noexcept { return sendsInKernel(); }

	/**
	 * Send as much of a message as possible without waiting. Only if the kernel encrypts.
	 * @param socket That of this connection: Asio's object is not to be used by other threads.
	 * @return As PipedMessage::sendTo
	 */
	asio::error_code sendFromThread(PipedMessage& message, int socket) noexcept;

	template <typename Buffers, typename Handler>
	void
	async_read_some(Buffers const& buffers, Handler&& handler) {
		auto const buffer = firstOf<asio::mutable_buffer>(buffers);
		auto operation = [this, buffer](size_t& size, asio::error_code& ec) noexcept { return read(buffer, size, ec); };
		beginWhenReady(_socket, operation, Solace::fwd<Handler>(handler));
	}

	template <typename Buffers, typename Handler>
	void
	async_write_some(Buffers const& buffers, Handler&& handler) {
		auto const buffer = firstOf<asio::const_buffer>(buffers);
		auto operation = [this, buffer](size_t& size, asio::error_code& ec) noexcept { return write(buffer, size, ec); };
		beginWhenReady(_socket, operation, Solace::fwd<Handler>(handler));
	}

	/// Close the connection at once. The peer is not told: every 9P message has its size, so it notices a missing part.
	void close(asio::error_code& ec) {
		auto const guard = NoSigPipe{};  // The kernel sends what it has encrypted already, and the peer may be gone
		_socket.close(ec);
	}

	/// Whether an error only means that the client closed the connection without the goodbye of TLS, as the kernel does.
	static bool isEndOfStream(asio::error_code const& ec) noexcept { return ec == asio::ssl::error::stream_truncated; }

protected:
	Log const& log() const noexcept { return _log; }

	/// Log why a connection can not go on.
	asio::error_code refuse(Solace::Error const& reason) const noexcept;

	TlsWorkspace& workspace() noexcept { return *_workspace; }

	PeerName peerName() const noexcept;

private:
	/// A flag of two threads that can be moved as long as there is one.
	struct SharedFlag {
		SharedFlag() noexcept = default;
		SharedFlag(SharedFlag&& rhs) noexcept
			: isSet{rhs.isSet.load()} {}

		std::atomic<bool> isSet{false};
	};

	/// Bytes that have to wait until the client sends or takes more.
	struct Kept {
		Solace::MemoryResource	memory{};
		Solace::uint32			begin{0};
		Solace::uint32			textEnd{0};  //!< Up to here it is decrypted already
		Solace::uint32			end{0};

		bool empty() const noexcept { return begin == end; }
	};

	/// These do what is possible without waiting. If that is not all, they have to be called again in the same way.
	Next read(asio::mutable_buffer buffer, size_t& size, asio::error_code& ec) noexcept;
	Next write(asio::const_buffer buffer, size_t& size, asio::error_code& ec) noexcept;

	/// Take text that was kept. @return Its size
	size_t takeText(Solace::MutableMemoryView dest) noexcept;

	/// Keep what did not fit, and what is no whole record yet. @return False without memory
	bool keep(Solace::MemoryView text, Solace::MemoryView records) noexcept;

	/**
	 * Decrypt all whole records that there is room for.
	 * @param arrived What is left of it afterwards.
	 * @param rest Text that did not fit.
	 * @return Number of bytes written, or an error.
	 */
	Result<size_t> openRecords(Solace::MutableMemoryView& arrived, Solace::MutableMemoryView dest,
							   Solace::MemoryView& rest) noexcept;

	/// Tell the client that what follows has new keys, if it wants that. Only if the kernel encrypts.
	asio::error_code renewKernelKeys(int socket) noexcept;

	next_layer_type					_socket;
	std::shared_ptr<TlsWorkspace>	_workspace;
	Log								_log;
	std::optional<TlsRecordReader>	_reader{};
	Kept							_received{};
	asio::error_code				_end{};  //!< Why nothing more can be received, if so
	SharedFlag						_owesNewKeys{};  //!< The client wants what is sent next to have new keys

	// Used by whoever sends
	std::optional<TlsRecordWriter>	_writer{};
	std::optional<TlsTrafficKeys>	_kernelKeys{};  //!< Those that the kernel has, to get the next ones
	Solace::MemoryResource			_unsent{};
	Solace::MemoryView				_unsentPart{};
	size_t							_unsentText{0};  //!< Size of the text in there
};

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_TLSCONNECTION_HPP
