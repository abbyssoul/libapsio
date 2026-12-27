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
 * libapsio: a connection of a session that is protected by TLS
 *	@file		src/tlsSocket.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_TLSSOCKET_HPP
#define APSIO_SRC_TLSSOCKET_HPP

#include "buffers.hpp"
#include "log.hpp"
#include "pipes.hpp"  // PipedMessage, NoSigPipe
#include "socketPeer.hpp"
#include "tls.hpp"
#include "tlsHandshake.hpp"
#include "tlsRecords.hpp"
#include "whenReady.hpp"

#include <solace/memoryResource.hpp>

#include <asio/ip/tcp.hpp>
#include <asio/ssl/error.hpp>

#include <atomic>
#include <memory>
#include <optional>
#include <string>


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
 * A connection protected by TLS, with the part of the interface of a socket that sessions use. OpenSSL only does the
 * handshake, and is gone after it. Then everything that arrives is decrypted here, and what is sent is encrypted by the
 * kernel, if the context allows that and the kernel can. Then files can be sent without copying them, by any thread.
 * Otherwise that is done here too.
 *
 * It has to stay where it is, and open or closed but not destroyed, until the handlers of its operations were called.
 */
struct TlsSocket {
	/// Memory besides this object, in bytes: a record that has arrived in part, the certificates and the name. For the
	/// time of the handshake OpenSSL takes about 70 KiB, which is not counted.
	static constexpr size_t OwnMemory = TlsRecord::MaxSize + 2 * 1024;

	using next_layer_type	= asio::ip::tcp::socket;
	using lowest_layer_type = next_layer_type::lowest_layer_type;
	using executor_type		= next_layer_type::executor_type;

	TlsSocket(next_layer_type&& connection, std::shared_ptr<TlsContext> context,
			  std::shared_ptr<TlsWorkspace> workspace) noexcept
		: _socket{Solace::mv(connection)}
		, _context{Solace::mv(context)}
		, _workspace{Solace::mv(workspace)}
		, _log{_context->log()}
	{}

	executor_type get_executor() noexcept { return _socket.get_executor(); }

	next_layer_type&		next_layer() noexcept { return _socket; }
	next_layer_type const&	next_layer() const noexcept { return _socket; }
	lowest_layer_type&		lowest_layer() noexcept { return _socket.lowest_layer(); }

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

	/// Prove who this server is, and verify the client.
	template <typename Handler>
	void
	asyncAccept(Handler&& handler) {
		auto operation = [this](size_t&, asio::error_code& ec) noexcept { return handshake(ec); };
		auto const allocator = asio::get_associated_allocator(handler);
		auto withoutSize = [handler = Solace::fwd<Handler>(handler)](asio::error_code const& ec, size_t) mutable {
			handler(ec);
		};
		beginWhenReady(_socket, operation, asio::bind_allocator(allocator, Solace::mv(withoutSize)));
	}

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

	/// Log who the client is, once the handshake is complete.
	void identifyPeer() noexcept;

	/// Name of the account that the client's certificate was issued to. Empty before the handshake.
	std::string const& user() const noexcept { return _user; }

	/// Whether the client would still be the same user with other settings. False before the handshake.
	bool isAcceptedBy(TlsContext const& context) const;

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
		std::unique_ptr<Solace::byte[]>	memory{};
		Solace::uint32					begin{0};
		Solace::uint32					textEnd{0};  //!< Up to here it is decrypted already
		Solace::uint32					end{0};

		bool empty() const noexcept { return begin == end; }
	};

	/// These do what is possible without waiting. If that is not all, they have to be called again in the same way.
	Next handshake(asio::error_code& ec) noexcept;
	Next read(asio::mutable_buffer buffer, size_t& size, asio::error_code& ec) noexcept;
	Next write(asio::const_buffer buffer, size_t& size, asio::error_code& ec) noexcept;

	/// Go on without OpenSSL.
	asio::error_code establish() noexcept;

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

	/// Let the kernel encrypt what is sent, if it can.
	void useKernel(TlsTrafficKeys&& keys) noexcept;

	/// Tell the client that what follows has new keys, if it wants that. Only if the kernel encrypts.
	asio::error_code renewKernelKeys(int socket) noexcept;

	/// Log why a connection can not go on.
	asio::error_code refuse(Solace::Error const& reason) const noexcept;

	PeerName peerName() const noexcept;

	next_layer_type					_socket;
	std::shared_ptr<TlsContext>		_context;  //!< Until the handshake is done
	std::shared_ptr<TlsWorkspace>	_workspace;
	Log								_log;
	std::unique_ptr<TlsHandshake>	_handshake{};
	TlsHandshake::State				_handshakeState{TlsHandshake::State::Going};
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

	std::string						_user{};
	std::string						_certificates{};  //!< In DER, to verify them again
};


/// Stands for TLS over TCP where a protocol of Asio is expected.
struct TlsProtocol {
	using acceptor = asio::ip::tcp::acceptor;
	using socket = TlsSocket;
};

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_TLSSOCKET_HPP
