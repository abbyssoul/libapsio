/*
*  Copyright (C) 2020 Ivan Ryabov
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
#ifndef APSIO_SERVER_HPP
#define APSIO_SERVER_HPP

#include "types.hpp"
#include "auth.hpp"
#include "metrics.hpp"
#include "workers.hpp"

#include <kasofs/kasofs.hpp>
#include <solace/dialstring.hpp>
#include <solace/optional.hpp>
#include <solace/posixErrorDomain.hpp>

#include <chrono>
#include <memory>
#include <string>


namespace apsio {

/// Protocol of endpoints that serve TLS over TCP, such as "tls:[::]:5640".
inline constexpr Solace::AtomValue kProtocolTLS = Solace::atom("tls");


/**
 * Settings of a TLS endpoint. All files are in PEM format, unless noted. TLS 1.3 is the only version served, and every
 * client needs a certificate. It is accepted if its key is listed, or if one of the authorities has issued it.
 */
struct TlsConfig {
	/// Certificate of the server, followed by those of intermediate authorities.
	std::string certificateChainFile{};

	/// Private key of the server, without a passphrase.
	std::string privateKeyFile{};

	/// Authorities that may issue certificates to users. Trust them with every account, except for root.
	std::string userAuthoritiesFile{};

	/**
	 * Domain of the users. The certificate of 'alice' must have the email address alice@<domain> as a subject
	 * alternative name, and no other address.
	 */
	std::string userDomain{};

	/**
	 * Certificates that the authorities have revoked. Every authority needs a list that has not expired: without one its
	 * certificates are refused, as they could have been revoked. Without this file, no certificate is revoked.
	 */
	std::string revocationListFile{};

	/**
	 * Keys of users who need no authority. Each line has the SHA-256 of the DER encoded public key, as hexadecimal
	 * digits, and the name of the account. It does not matter who signed the certificate, nor when it expires.
	 */
	std::string pinnedKeysFile{};

	/**
	 * Let the kernel encrypt large answers if it can, so that the content of files on a disk is sent without copying it.
	 * It begins with the first answer to a client of 128 KiB or more. This needs Linux 6.14 or newer, as older ones can
	 * not change keys when a client asks for that, and its module "tls", which a process without privileges can not load.
	 * Otherwise the library encrypts, as it does without this and before that. That is decided when the credentials are
	 * read, and the log tells it. The library always decrypts.
	 */
	bool usesKernel{true};
};

namespace impl {
class Shard;
}  // namespace impl


/**
 * Serves files to clients that connect to its endpoints.
 *
 * Threads: it does its work on the one thread that calls run, and so does whatever it calls: its VFS, authentication, and
 * the sinks for the log and metrics. They share state without synchronization. All functions are for that thread too,
 * unless they say otherwise, or for another one before it has begun and after it has ended. Others use post. The library
 * starts no threads. It can use some of the application for what would hold up that one, @see Workers.
 *
 * Lifetime: whatever it was made with has to outlive it.
 */
class Server {
public:

	/// Kind of a node: the filesystem driver that serves it and the driver's node type.
	struct NodeKind {
		kasofs::VfsId		fsId;
		kasofs::VfsNodeType	nodeType;
	};

	struct BaseConfig {
		/// Smallest message size that can be configured or negotiated: every response of fixed size fits into it.
		static constexpr Solace::uint32 MinMessageSize = 256;

		/// Largest message size that can be configured.
		static constexpr Solace::uint32 MaxMessageSize = 16 * 1024 * 1024;

		/// Largest message that is accepted before a client has negotiated a size: a version request is much smaller.
		static constexpr Solace::uint32 InitialMessageSize = 8192;

		/**
		 * Kind of node that a 9P `create` makes for a regular file. A VFS can hold files of several drivers, so the
		 * server can not choose one: without it, clients can create directories but not files.
		 */
		Solace::Optional<NodeKind>	newFileKind{};

		/**
		 * Maximum number of concurrent connections to this endpoint. A connection over the limit is closed at once.
		 * Each takes a file descriptor of the process at least, so its limit has to allow for them. With TLS, a
		 * connection counts from the time when the certificate of its client was accepted. Otherwise anybody could take
		 * all places without one. The number of unfinished handshakes is limited by the memory of the server.
		 */
		Solace::uint32		maxConnections{32};

		/**
		 * Maximum number of these that one user can have, by the name in the certificate. So it only has an effect for
		 * a "tls" endpoint, where one user could lock out all others otherwise. Zero means no limit but that for all.
		 */
		Solace::uint32 maxConnectionsPerUser{0};

		/**
		 * Connections that the system keeps until they are accepted. More are not refused: their clients try again after
		 * a second or more, so this has to be enough for all clients that return at once when a server restarts. The
		 * system can have a lower limit, such as net.core.somaxconn on Linux.
		 */
		Solace::uint16		backlog{4096};

		/**
		 * Max size in bytes of a message, its header included. Clients may negotiate a smaller one. Large messages matter
		 * for speed: a client that waits for each response gets at most this much per round trip. A session has
		 * buffers of up to InitialMessageSize only while it works on a request. For a larger message, it
		 * borrows one from the server until that is dealt with. The server's memory manager limits them all together:
		 * a session waits until there is one, and ends if there can not be.
		 * Solace::getSystemHeapMemoryManager allows 16 MiB, which is enough for about 13 large messages at once.
		 */
		Solace::uint32		maxMessageSize{1024 * 1024};

		/**
		 * Number of requests of a session that can be worked on at once. While a request waits for a file, others are
		 * handled. At the limit, the session reads no more requests until one is answered. At least one.
		 */
		Solace::uint16		maxRequests{8};

		/**
		 * Maximum number of fids a session may have in use, and so of files it may have open. Each fid of a file on a
		 * disk takes a file descriptor of the process, and another one while it is open. Those who only read the same
		 * file share both.
		 */
		Solace::uint32		maxFids{4096};

		/// Maximum number of byte-range locks a session may hold.
		Solace::uint32		maxLocks{256};

		/**
		 * How long the answer to a client that waits for a lock is held back until the lock is free. After that, the
		 * client hears that the lock is still taken. Linux only asks again 30 seconds later then, so this is what lets
		 * it have a lock in time. But a program on Linux can not be interrupted by most signals meanwhile, such as the
		 * one that ends `flock --timeout`. Zero means that nothing is held back.
		 */
		std::chrono::milliseconds lockWait{5000};

		/// Maximum number of authentication exchanges a session may have, complete ones included, until it clunks them.
		Solace::uint16		maxExchanges{8};

		/// Maximum number of bytes of an authentication exchange, in both directions together.
		Solace::uint32		maxExchangeSize{16 * 1024};

		/**
		 * Number of failed attempts to authenticate after which a connection is closed when it tries again. A client can
		 * connect again, so this slows guessing down but does not stop it. Zero means no limit.
		 */
		Solace::uint16		maxAuthFailures{3};

		/**
		 * Time a client has to attach after it connected, or after it ended the session it was attached to. It is also
		 * the time to complete an authentication exchange once begun. Zero means no limit.
		 */
		std::chrono::milliseconds	authTimeout{60000};

		/**
		 * Time a peer has to send each request until it is attached, and to receive a response.
		 * The connection is closed when it is exceeded. Zero means no limit.
		 */
		std::chrono::milliseconds	requestTimeout{30000};

		/// Bytes in a second that a request has to arrive with, on average. @see stallTimeout
		static constexpr Solace::uint32 MinRequestRate = 1024;

		/**
		 * Longest pause while a request of an attached session arrives. On a full network, packets of a client can be
		 * lost again and again. TCP then waits for twice as long each time, so nothing arrives for 102 s after 9 losses
		 * in a row, although nobody has failed. For a client not to keep memory for ever, a request that takes longer
		 * than this in total has to arrive with MinRequestRate at least.
		 * The connection is closed when it is exceeded. Zero means no limit.
		 */
		std::chrono::milliseconds	stallTimeout{120000};

		/// Time an attached session may go without a request before its connection is closed. Zero means no limit.
		std::chrono::milliseconds	idleTimeout{0};

		/**
		 * A Unix socket that listens already, to be used by a "unix" endpoint instead of making one, such as a socket
		 * that systemd passes to a service. The listener uses a duplicate of the descriptor. It does not remove the
		 * file, and other holders of the socket can go on accepting after the server has ended.
		 * Not supported on Windows: listening fails.
		 */
		Solace::Optional<int>	inheritedSocket{};

		/**
		 * The user that a gateway runs as, for a "unix" endpoint in the directory of its Config::forwardTo. If set, the
		 * gateway can hand the TLS connection of a client over: then this server uses it directly, and nothing is copied
		 * between the two. The peer of such a session still is the gateway. The session ends when the gateway does.
		 * It needs Linux with kernel TLS at both. Otherwise the gateway copies all messages, which always works.
		 */
		Solace::Optional<Solace::uint32>	gatewayUid{};

		/// Write the type, size and tag of every message to the log, @see LogLevel::Debug.
		/// This is for debugging: it takes time.
		bool				logsMessages{false};
	};

	/// Sever listen configuration
	struct Config : public BaseConfig {
		/// List of authentication rules
		Auth::Policy		authPolicy{};

		/// Required for a "tls" endpoint, and an error for any other.
		Solace::Optional<TlsConfig>	tls{};

		/**
		 * Directory of Unix sockets, or empty. If set, a "tls" endpoint does not serve clients itself. It verifies the
		 * certificate of a client, connects to the socket that has the name of its user, and copies everything
		 * between them, or hands the connection over if the other server takes it, @see BaseConfig::gatewayUid.
		 * A server that runs as that user can listen there, so that a single port serves many users without a process
		 * that has the rights of all of them.
		 *
		 * Neither the VFS nor the authentication policy is used then. The other server sees the user that this
		 * process runs as on its socket: it has to trust that one to have verified the client. Only the administrator
		 * may be able to change the directory: whoever puts a socket there receives the connections of its user.
		 */
		std::string			forwardTo{};
	};


	/**
	 * Make a server. It does nothing until it is told to listen, and then to run.
	 * @param vfs Filesystem to be served.
	 * @param memManager Its limit is that of the memory of all sessions together.
	 * @param workers Threads of the application to use. By default the one that calls run does everything.
	 * @param log Where to log to, or nullptr to log nothing.
	 * @param metrics Who wants numbers about requests and clients, or nullptr to measure nothing.
	 * @return An error if the system has no descriptors or memory for it.
	 */
	[[nodiscard]]
	static Result<std::unique_ptr<Server>>
	make(kasofs::Vfs& vfs, Solace::MemoryManager& memManager, Workers workers = {}, LogSink* log = nullptr,
		 MetricsSink* metrics = nullptr);

	/// Ends all sessions as stop does, if that was not done.
	~Server();

	Server(Server const&) = delete;
	Server& operator= (Server const&) = delete;

	/**
	 * Begin to listen for connections. Clients are served once the server runs. If accepting one fails later on, that is
	 * logged, and tried again.
	 * @param endpoint "tcp:<numeric address>:<port>", "tls:<numeric address>:<port>" or "unix:<path>".
	 * The path of a Unix socket must not exist. It is removed when the server ends.
	 * @return An error if the endpoint or the configuration is not valid.
	 */
	Result<void> listen(Solace::DialString endpoint, Config&& config);

	/// Serve clients until stop is called. Then all sessions have ended, their files are closed, and no thread of the
	/// application works for them any more. It can not be run again.
	void run();

	/**
	 * The same for an application whose thread has other things to do: serve those who want something now, and return.
	 * @param limit Longest time to wait for somebody. Less than 0 stands for no limit.
	 * @return False if the server was stopped, and has ended.
	 */
	bool turn(std::chrono::milliseconds limit);

	/// Have run return soon. Any thread can do that, also from a handler of a signal.
	void stop() noexcept;

	/**
	 * Have the thread of the server run a task soon, between its own work, so that has to be short. Any thread can do that.
	 * Tasks run in the order in which they were posted. One that is posted when the server has ended is never run.
	 */
	void post(Task& task) noexcept;

	/**
	 * Read the files of all TLS endpoints again, such as after certificates were renewed or revoked. Sessions whose
	 * client would not be accepted any more, or is still in the handshake, are ended.
	 * @return An error if the files of an endpoint can not be used. Then nothing changes for that one.
	 */
	Result<void> reloadCredentials();

	/**
	 * End sessions at once, the newest ones first, to get the memory of the system back that they use. Those who came
	 * first can go on. Their connections are reset: what is on its way in either direction is lost.
	 * @param count Most sessions to end. It takes time for each, in which others are not served.
	 * @return Number of sessions that were ended.
	 */
	size_t shedClients(size_t count) noexcept;

	/**
	 * Close new connections at once, or accept them again. This is for an application that notices that the system is
	 * short of memory. It holds for all endpoints.
	 */
	void refuseClients(bool isRefusing) noexcept;

	/**
	 * How busy this server is now. It costs next to nothing, also without a MetricsSink. The peaks are those since the last
	 * call, so there can only be one who asks.
	 */
	ServerStats takeStats() noexcept;

	/// Connections now, also those that have not attached yet. This does not begin the peaks of takeStats anew.
	size_t clientCount() const noexcept;

	/// What it is made of, for the tests of the library.
	impl::Shard& shard() noexcept { return *_shard; }

private:
	explicit Server(std::unique_ptr<impl::Shard>&& shard) noexcept;

	std::unique_ptr<impl::Shard>	_shard;
};

}  // end of namespace apsio
#endif  // APSIO_SERVER_HPP
