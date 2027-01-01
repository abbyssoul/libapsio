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
 * libapsio: the connection of a client: bytes of a socket on one side, and text on the other, whether there is TLS or not
 *	@file		src/connection.hpp
 ******************************************************************************/
#pragma once
#ifndef APSIO_SRC_CONNECTION_HPP
#define APSIO_SRC_CONNECTION_HPP

#include "handshakeGate.hpp"
#include "log.hpp"
#include "next.hpp"
#include "pipes.hpp"
#include "socket.hpp"
#if defined(APSIO_WITH_TLS)
#include "tlsAcceptance.hpp"
#include "tlsLink.hpp"
#endif

#include <solace/memoryView.hpp>
#include <solace/mutableMemoryView.hpp>

#include <asio/error_code.hpp>

#include <memory>
#include <optional>


namespace apsio::impl {

/// What came of receiving once.
struct Received {
	size_t						size{0};  //!< Of the text that was written to where it was wanted
	Solace::MemoryView			rest{};  //!< Text that did not fit there. Valid until the next call for any connection
	Solace::MutableMemoryView	records{};  //!< What is no whole record yet. It has to be kept, and is as short-lived
	asio::error_code			end{};  //!< Why nothing more can be received, if so
};


/// What came of sending once.
struct Sent {
	size_t				size{0};  //!< Of the text that needs no further attention
	Solace::MemoryView	left{};  //!< What has to go before anything else, @see Connection::sendLeft. Encrypted already
	asio::error_code	error{};
};


/**
 * Sends and receives without waiting. It never allocates, except for a handshake, and for its keys after that.
 * What has to wait is the matter of the session.
 */
class Connection {
public:
	/// Most that is received at once, unless it goes straight to a large message.
	static constexpr size_t ReceiveSize = 32 * 1024;

	/// Most text that is sent at once by send.
	static constexpr size_t SendSize = 64 * 1024;

	/// @param isRemote Whether the client is at the other end of a network, and not a process on this host.
	Connection(Socket&& socket, bool isRemote) noexcept
		: _socket{Solace::mv(socket)}
		, _isRemote{isRemote}
	{}

#if defined(APSIO_WITH_TLS)
	/// A connection that begins with a handshake.
	Connection(Socket&&						  socket,
			   std::unique_ptr<TlsAcceptance> acceptance,
			   std::shared_ptr<TlsWorkspace>  workspace) noexcept
		: _socket{Solace::mv(socket)}
		, _isRemote{true}
		, _acceptance{Solace::mv(acceptance)}
		, _workspace{Solace::mv(workspace)}
	{}

	/// A Unix socket of a gateway, which can hand another connection over.
	Connection(Socket&& socket, std::shared_ptr<TlsWorkspace> workspace) noexcept
		: _socket{Solace::mv(socket)}
		, _isRemote{false}
		, _isOfGateway{true}
		, _workspace{Solace::mv(workspace)}
	{}
#endif

	NativeSocket native() const noexcept { return _socket.native(); }
	Socket& socket() noexcept { return _socket; }

	/// The Unix socket of the gateway that has handed the connection over. Not open for others.
	Socket& gateway() noexcept { return _gateway; }

	bool isRemote() const noexcept { return _isRemote; }

	/// Whether establish has to be called until it is done, before anything else.
	bool isBeginning() const noexcept {
#if defined(APSIO_WITH_TLS)
		return _acceptance || _isOfGateway;
#else
		return false;
#endif
	}

	/// Whether that is a handshake, which takes long.
	bool isInHandshake() const noexcept {
#if defined(APSIO_WITH_TLS)
		return static_cast<bool>(_acceptance);
#else
		return false;
#endif
	}

	/**
	 * Whether the handshake can go on now, if it is one. Ask this before establish, or shakeHands.
	 * @param member Whose connection it is. It is marked as ready when the answer changes.
	 */
	HandshakeGate::Answer askForPlace([[maybe_unused]] HandshakeGate& gate, [[maybe_unused]] ShardMember& member,
									  [[maybe_unused]] Clock::TimePoint now) noexcept {
#if defined(APSIO_WITH_TLS)
		if (_acceptance) {
			return gate.ask(_acceptance->place(), member, native(), now);
		}
#endif
		return HandshakeGate::Answer::Go;
	}

	/// Whether the handshake waits until others are done.
	bool isWaitingForPlace() const noexcept {
#if defined(APSIO_WITH_TLS)
		return _acceptance && _acceptance->place().isWaiting();
#else
		return false;
#endif
	}

	/// Whether nobody has asked for a place yet.
	bool isUntouched() const noexcept {
#if defined(APSIO_WITH_TLS)
		return _acceptance && _acceptance->place().isNew();
#else
		return false;
#endif
	}

	/// The session has ended. What a handshake takes is freed, and somebody else can have its place.
	void endHandshake() noexcept {
#if defined(APSIO_WITH_TLS)
		_acceptance.reset();
#endif
	}

	/**
	 * Agree with the client on keys, or find out what the gateway wants. The gateway can replace the socket: then this
	 * also returns Done.
	 * @param records Set to what has arrived after that, still encrypted. It is short-lived, as in Received.
	 */
	Next establish(Log const& log, Solace::MutableMemoryView& records, asio::error_code& ec);

	/// Name of the account that the client's certificate was issued to. Empty without TLS, and before the handshake.
	std::string const& user() const noexcept;

#if defined(APSIO_WITH_TLS)
	/// Whether the client would still be the same user with other settings. False before the handshake.
	bool isAcceptedBy(TlsContext& context);

	/// How long the client's certificate is still valid, or nothing if that does not matter. By the computer's time, which
	/// can be changed at any moment.
	std::optional<std::chrono::seconds> certificateTimeLeft() const noexcept;

	// For a gateway, instead of establish:

	/// Only agree with the client on keys. Somebody else can still go on with the connection. @see establish
	Next shakeHands(Log const& log, Solace::MutableMemoryView& records, asio::error_code& ec);

	/// Whether that is possible: nothing was decrypted or encrypted yet.
	bool canBeHandedOver() const noexcept { return _link && _link->canBeHandedOver(); }

	/// What somebody else needs for that, besides the socket and what has arrived.
	void describe(TlsSecrets& dest) const noexcept;

	/// Somebody else goes on. The socket stays open here, but only to end the connection.
	void forgetKeys() noexcept { _link.reset(); }

	/**
	 * Encrypt a large text and send it, from any thread. Nobody else may send meanwhile.
	 * @param sentSize What needs no further attention. The next call goes on there.
	 * @param sealer What the socket did not take is left in it.
	 * @return Nothing if all was sent, would_block if there is more to do, or an error.
	 */
	asio::error_code sealAndSend(Solace::MemoryView text, size_t& sentSize, TlsSealer& sealer) noexcept;
#endif

	/**
	 * There is a large answer to send. Have the kernel encrypt from now on, if that is wanted, and it can. It takes more time
	 * for small ones, and memory, so clients that never read a large file do without it. All that was sent before must have
	 * been given to the socket.
	 * @return Whether the connection is direct now.
	 */
	bool prepareForLarge(Log const& log) noexcept;

	/// Whether text can be given to the socket as it is: pipes can be sent, and other threads can send.
	bool isDirect() const noexcept {
#if defined(APSIO_WITH_TLS)
		return !_link || _link->sendsInKernel();
#else
		return true;
#endif
	}

	/// Whether text goes from the socket straight to where it is wanted.
	bool isPlain() const noexcept {
#if defined(APSIO_WITH_TLS)
		return !_link;
#else
		return true;
#endif
	}

	/**
	 * Receive once.
	 * @param records What was kept of a record that has arrived in part.
	 * @param dest Where the text goes. Room for ReceiveSize bytes and a record, or else all that is missing of a message.
	 */
	Received receive(Solace::MemoryView records, Solace::MutableMemoryView dest, Log const& log) noexcept;

	/// Go on with records that were left because there was no room.
	Received open(Solace::MutableMemoryView records, Solace::MutableMemoryView dest, Log const& log) noexcept;

	/// Send text, at most SendSize bytes.
	Sent send(Solace::MemoryView text, Log const& log) noexcept;

	/// Send what was left. @return Number of bytes that were sent.
	size_t sendLeft(Solace::MemoryView data, asio::error_code& ec) noexcept;

	/// Send as much as possible of a message, if the connection is direct. Another thread can do that. @see PipedMessage
	asio::error_code sendMessage(PipedMessage& message) noexcept;

	/// Whether an error only means that the client has left.
	static bool isUsualEnd(asio::error_code const& ec) noexcept;

private:
	asio::error_code refuse(Log const& log, Solace::Error const& reason) const noexcept;

	/// Before anything is given to the socket as it is.
	asio::error_code prepareDirect() noexcept {
#if defined(APSIO_WITH_TLS)
		return _link ? _link->renewKernelKeys(_socket.native()) : asio::error_code{};
#else
		return {};
#endif
	}

	Socket								_socket;
	Socket								_gateway{};
	bool								_isRemote;
#if defined(APSIO_WITH_TLS)
	bool								_isOfGateway{false};
	bool								_wantsKernel{false};  //!< To encrypt large answers. Until it was asked to
	std::unique_ptr<TlsAcceptance>		_acceptance{};  //!< Until the handshake is done
	/// After that. What stays is part of this object: on the heap, it would lie between what OpenSSL gives back, and keep
	/// whole pages of that in use.
	std::optional<TlsLink>				_link{};
	std::shared_ptr<TlsWorkspace>		_workspace{};
	TlsIdentity							_identity{};
#endif
};

}  // namespace apsio::impl
#endif  // APSIO_SRC_CONNECTION_HPP
