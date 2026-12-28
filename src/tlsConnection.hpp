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
#include "tlsLink.hpp"
#include "whenReady.hpp"

#include <solace/memoryResource.hpp>

#include <asio/generic/stream_protocol.hpp>
#include <asio/ssl/error.hpp>

#include <memory>
#include <optional>
#include <type_traits>


namespace apsio {
namespace impl {

/**
 * A connection protected by TLS, with the part of the interface of a socket that a gateway uses.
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

	/// Let the kernel encrypt what is sent from now on, if it can. Nothing may have been sent before.
	void useKernel() noexcept { _link->useKernel(_socket.native_handle()); }

	/// Whether somebody else can go on with it: nothing was decrypted or encrypted yet.
	bool canBeHandedOver() const noexcept { return _link && _link->canBeHandedOver(); }

	/// What somebody else needs for that. If they have begun, this must not be used any more: close it.
	void describe(TlsSecrets& dest) const noexcept;

	/// Records that have arrived already. They are part of what is handed over.
	Solace::MemoryView arrived() const noexcept;

	/// Whether the kernel encrypts what is sent to the socket.
	bool sendsInKernel() const noexcept { return _link && _link->sendsInKernel(); }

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

	next_layer_type					_socket;
	std::shared_ptr<TlsWorkspace>	_workspace;
	Log								_log;
	std::optional<TlsLink>			_link{};  //!< After the handshake
	Kept							_received{};
	asio::error_code				_end{};  //!< Why nothing more can be received, if so
	Solace::MemoryResource			_unsent{};
	Solace::MemoryView				_unsentPart{};
	size_t							_unsentText{0};  //!< Size of the text in there
};

}  // namespace impl
}  // namespace apsio
#endif  // APSIO_SRC_TLSCONNECTION_HPP
