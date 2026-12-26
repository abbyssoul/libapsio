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
#include "tlsStream.hpp"

#if defined(__linux__)
#include "pipes.hpp"  // NoSigPipe

#include <openssl/bio.h>
#include <openssl/err.h>

#include <linux/tls.h>  // TLS_RX_EXPECT_NO_PAD
#include <sys/socket.h>
#include <sys/utsname.h>

#include <cerrno>
#include <cstdint>  // std::intptr_t
#include <cstdio>  // std::sscanf
#include <new>  // std::bad_alloc


using namespace Solace;
using namespace apsio::impl;


namespace {

/// Whether the running kernel is at least of this version. False if it does not tell.
[[maybe_unused]] bool
isKernelSince(int major, int minor) noexcept {
	utsname system{};
	int found[2] = {0, 0};
	return uname(&system) == 0 && std::sscanf(system.release, "%d.%d", &found[0], &found[1]) == 2 &&
			(found[0] > major || (found[0] == major && found[1] >= minor));
}

/**
 * Let the kernel decrypt straight into the buffer of the reader. With TLS 1.3 it only does that if it is told that
 * records have no padding, as it can not know before. This is a hint: if there is padding, it decrypts once more.
 *
 * Before Linux 7.2 it then puts the data in the wrong place of the buffer, which any client can bring about: see commit
 * 1c8629651cb5 of Linux. Other kernels may have got the correction too, but there is no way to know. They copy instead.
 * With TLS 1.2 there is no need for this, so it does not matter if it fails.
 */
void
expectNoPadding([[maybe_unused]] int socket) noexcept {
#if defined(TLS_RX_EXPECT_NO_PAD)
	static bool const isSupported = isKernelSince(7, 2);
	if (isSupported) {
		constexpr int TlsLevel = 282;  // SOL_TLS, which not every C library has
		int const isExpected = 1;
		setsockopt(socket, TlsLevel, TLS_RX_EXPECT_NO_PAD, &isExpected, sizeof(isExpected));
	}
#endif
}

/**
 * Receives from a socket like the BIO of OpenSSL for that, but the kernel can not be told to decrypt: OpenSSL asks the
 * BIO for it, and this one knows nothing of the kind.
 */
struct PlainReceiver {
	static int read(BIO* bio, char* dest, int size) {
		int socket = -1;
		BIO_get_fd(bio, &socket);
		BIO_clear_retry_flags(bio);
		errno = 0;
		auto const received = ::recv(socket, dest, static_cast<size_t>(size), MSG_DONTWAIT);
		if (received < 0 && (errno == EAGAIN || errno == EINTR)) {
			BIO_set_retry_read(bio);
		} else if (received == 0) {
			BIO_set_flags(bio, BIO_FLAGS_IN_EOF);
		}
		return static_cast<int>(received);
	}

	static long control(BIO* bio, int command, long number, void* pointer) {  // NOLINT(runtime/int): as OpenSSL has it
		switch (command) {
		case BIO_C_SET_FD:
			BIO_set_data(bio, reinterpret_cast<void*>(static_cast<std::intptr_t>(*static_cast<int*>(pointer))));
			BIO_set_init(bio, 1);
			return 1;
		case BIO_C_GET_FD: {
			auto const socket = static_cast<int>(reinterpret_cast<std::intptr_t>(BIO_get_data(bio)));
			if (pointer) {
				*static_cast<int*>(pointer) = socket;
			}
			return socket;
		}
		case BIO_CTRL_EOF:
			return BIO_test_flags(bio, BIO_FLAGS_IN_EOF) != 0;
		case BIO_CTRL_GET_CLOSE:
			return BIO_get_shutdown(bio);
		case BIO_CTRL_SET_CLOSE:
			BIO_set_shutdown(bio, static_cast<int>(number));
			return 1;
		default:
			return 0;
		}
	}

	/// @return nullptr if there is no memory for it.
	static BIO* make(int socket) noexcept {
		static BIO_METHOD const* const method = []() {
			auto* const made = BIO_meth_new(BIO_TYPE_SOURCE_SINK | BIO_TYPE_DESCRIPTOR | BIO_get_new_index(), "socket");
			if (made) {
				BIO_meth_set_read(made, read);
				BIO_meth_set_ctrl(made, control);
			}
			return made;
		}();
		auto* const bio = method ? BIO_new(method) : nullptr;
		if (bio) {
			BIO_set_fd(bio, socket, BIO_NOCLOSE);
		}
		return bio;
	}
};

}  // anonymous namespace


TlsStream::TlsStream(next_layer_type&& connection, asio::ssl::context& context, Decrypts who)
	: _socket{mv(connection)}
	, _ssl{SSL_new(context.native_handle())}
{
	if (!_ssl || SSL_set_fd(_ssl.get(), _socket.native_handle()) != 1) {
		ERR_clear_error();
		throw std::bad_alloc{};
	}

	SSL_set_mode(_ssl.get(), SSL_MODE_RELEASE_BUFFERS);

	if (who == Decrypts::Library) {
		auto* const receiver = PlainReceiver::make(_socket.native_handle());
		if (!receiver) {
			ERR_clear_error();
			throw std::bad_alloc{};
		}
		SSL_set0_rbio(_ssl.get(), receiver);
	}
}


TlsStream::Next
TlsStream::resultOf(int result, asio::error_code& ec) noexcept {
	auto const error = errno;
	switch (SSL_get_error(_ssl.get(), result)) {
	case SSL_ERROR_NONE:
		return Next::Done;
	case SSL_ERROR_WANT_READ:
		return Next::Readable;
	case SSL_ERROR_WANT_WRITE:
		return Next::Writable;
	case SSL_ERROR_ZERO_RETURN:
		ec = asio::error::eof;
		return Next::Done;
	case SSL_ERROR_SYSCALL:
		ec = (error != 0)
				? asio::error_code{error, asio::error::get_system_category()}
				: asio::error_code{asio::ssl::error::stream_truncated};
		break;
	default: {
		auto const code = ERR_get_error();
		ec = (ERR_GET_REASON(code) == SSL_R_UNEXPECTED_EOF_WHILE_READING)
				? asio::error_code{asio::ssl::error::stream_truncated}
				: asio::error_code{static_cast<int>(code), asio::error::get_ssl_category()};
	} break;
	}

	ERR_clear_error();
	return Next::Done;
}


TlsStream::Next
TlsStream::handshake(asio::ssl::stream_base::handshake_type type, asio::error_code& ec) noexcept {
	if (!_socket.native_non_blocking()) {
		_socket.native_non_blocking(true, ec);
		if (ec) {
			return Next::Done;
		}
	}

	auto const guard = NoSigPipe{};
	ERR_clear_error();
	errno = 0;
	auto const next = resultOf(type == asio::ssl::stream_base::server ? SSL_accept(_ssl.get()) : SSL_connect(_ssl.get()),
							   ec);
	if (next == Next::Done && !ec) {
		_sendsInKernel = BIO_get_ktls_send(SSL_get_wbio(_ssl.get())) != 0;
		_receivesInKernel = BIO_get_ktls_recv(SSL_get_rbio(_ssl.get())) != 0;
		if (_receivesInKernel) {
			expectNoPadding(_socket.native_handle());
		} else {
			SSL_set_read_ahead(_ssl.get(), 1);  // Otherwise each record takes two reads: its size, and the rest
			// With new keys OpenSSL would try the kernel again, and lose what it had read ahead when that fails. What is
			// sent stays with the kernel
			SSL_clear_options(_ssl.get(), SSL_OP_ENABLE_KTLS);
		}
	}
	return next;
}


TlsStream::Next
TlsStream::read(asio::mutable_buffer buffer, size_t& size, asio::error_code& ec) noexcept {
	if (buffer.size() == 0) {
		return Next::Done;
	}

	if (_receivesInKernel && SSL_has_pending(_ssl.get()) == 0) {
		// OpenSSL would copy the data once more, and take no more than one record at a time
		while (true) {
			auto const received = ::recv(_socket.native_handle(), buffer.data(), buffer.size(), MSG_DONTWAIT);
			if (received > 0) {
				size = static_cast<size_t>(received);
				return Next::Done;
			}
			if (received == 0) {
				ec = asio::ssl::error::stream_truncated;
				return Next::Done;
			}
			if (errno == EAGAIN) {
				return Next::Readable;
			}
			if (errno == EIO) {  // This is a message, but no data: it is left there for OpenSSL
				break;
			}
			if (errno != EINTR) {
				ec = {errno, asio::error::get_system_category()};
				return Next::Done;
			}
		}
	}

	// The client can ask for new keys. Nothing may be sent with the old ones after it was told of the new ones
	auto const lock = canSendFromThread() ? std::unique_lock{*_sending} : std::unique_lock<std::mutex>{};
	auto const guard = NoSigPipe{};  // It can have to answer
	ERR_clear_error();
	errno = 0;
	return resultOf(SSL_read_ex(_ssl.get(), buffer.data(), buffer.size(), &size), ec);
}


asio::error_code
TlsStream::sendFromThread(PipedMessage& message, int socket) noexcept {
	auto const lock = std::lock_guard{*_sending};
	return message.sendTo(socket);
}


TlsStream::Next
TlsStream::write(asio::const_buffer buffer, size_t& size, asio::error_code& ec) noexcept {
	if (buffer.size() == 0) {
		return Next::Done;
	}

	if (_sendsInKernel) {
		while (true) {
			auto const sent = ::send(_socket.native_handle(), buffer.data(), buffer.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
			if (sent >= 0) {
				size = static_cast<size_t>(sent);
				return Next::Done;
			}
			if (errno == EAGAIN) {
				return Next::Writable;
			}
			if (errno != EINTR) {
				ec = {errno, asio::error::get_system_category()};
				return Next::Done;
			}
		}
	}

	auto const guard = NoSigPipe{};
	ERR_clear_error();
	errno = 0;
	return resultOf(SSL_write_ex(_ssl.get(), buffer.data(), buffer.size(), &size), ec);
}

#endif  // __linux__
