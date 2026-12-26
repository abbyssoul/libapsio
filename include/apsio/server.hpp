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

#include <kasofs/kasofs.hpp>
#include <solace/dialstring.hpp>
#include <solace/optional.hpp>
#include <solace/posixErrorDomain.hpp>

#include <asio/any_io_executor.hpp>
#include <asio/io_context.hpp>

#include <chrono>
#include <memory>
#include <string>


namespace apsio {

struct Server;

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
	 * Let the kernel encrypt connections if it can, so that the content of files on a disk is sent without copying it.
	 * This needs Linux with the module "tls", which a process without privileges can not load, and an OpenSSL that was
	 * built with support for it. Otherwise OpenSSL encrypts, as it does without this: the log tells for each connection.
	 */
	bool usesKernel{true};
};

namespace impl {
struct BufferPool;
struct ChangeHub;
struct Levels;
struct LockTable;
struct OwnerNames;
struct PipePool;
struct SendGate;
}  // namespace impl

/**
 * Threads of the application that a server may use, such as those of an asio::thread_pool. The library starts none: the
 * application decides how many there are, and what else they do. Each of these is optional, and both can be the same.
 * It is better if they are not: slow disks can keep all threads for files waiting, and then nothing large is sent.
 *
 * Lifetime: the threads can work for sessions that have ended, or whose server is gone. Join them, or destroy their
 * pool, while the IO context and the memory manager of the server still exist. Declare the pool after those.
 */
struct Workers {
	/**
	 * Wait for the content of files, if their driver supports it, @see kasofs::Filesystem::share, and to open, create,
	 * rename and remove them, @see kasofs::TreeFilesystem::prepare. Without these, a slow disk delays every session.
	 */
	asio::any_io_executor	files{};

	/**
	 * Send large responses, and encrypt them if the kernel does the TLS of the connection. They never wait for a client,
	 * so there is no use for more of them than processors. Without these, the thread of the server sends everything,
	 * and small requests of others wait meanwhile. Only used on Linux. If OpenSSL encrypts, the server's thread does it.
	 */
	asio::any_io_executor	sends{};
};


/**
 * Active session established and managed by the server.
 */
struct Session {
	virtual ~Session();

	Session(Server& server, std::shared_ptr<Auth::Policy> authPolicy, struct Observer& observer) noexcept
		: _server{server}
		, _authPolicy{Solace::mv(authPolicy)}
		, _observer{observer}
	{
	}

	Server&	server() noexcept { return _server; }

	Observer& observer() noexcept { return _observer; }

	std::shared_ptr<Auth::Policy> authPolicy() noexcept { return _authPolicy; }

	virtual Result<void> terminate() = 0;

protected:
	Server&							_server;
	/// Authentication policy to be user for this session
	std::shared_ptr<Auth::Policy>	_authPolicy;
	/// Observer of sessions
	struct Observer&				_observer;
};


/**
 * Session stream observer interface.
 * Lifetime note: It is users responsibility to make sure that instance of the observer
 * passed to server lives at least as long as the server
 */
struct Observer {
	virtual ~Observer();

	/**
	 * Event handler: A new session has been created by a listener. It starts after this call, unless it is terminated.
	 * A session keeps itself alive until it is terminated. An observer that stores sessions can terminate them.
	 * @param listenerInterface Dialstring passed to the listener to identify listener interface. Its text is only
	 * valid during the call.
	 * @param newSession An newly created session.
	 */
	virtual void onSessionAccepted(Solace::DialString listenerInterface, std::shared_ptr<Session> newSession) = 0;

	/**
	 * Event handler: An error occurred when attempting to accept a new session. The listener goes on accepting.
	 * @param listenerInterface Dialstring passed to the listener to identify listener interface. Its text is only
	 * valid during the call.
	 * @param error Error details.
	 */
	virtual void onError(Solace::DialString listenerInterface, Error error) = 0;

	/**
	 * Terminate has been called on a session object and no read operations will be scheduler for it.
	 * @param session Session object being terminated. If observer saved a reference to the session -
	 * this is a good opportunity to drop this reference.
	 */
	virtual void onSessionTerminated(std::shared_ptr<Session> session) = 0;

};


/**
 * Server is IPC handler that receive request and spawns a session with appropriate protocol
 * to handle communications.
 *
 * Threads: a server, its VFS, listeners, sessions and observer share state without synchronization. Run the IO context
 * on one thread, and use all of them only from that thread. The server starts no threads. It can use some of the
 * application for what would hold up that one, @see Workers.
 *
 * Lifetime: listeners and sessions refer to the server, the VFS and the observer until they are terminated. Terminate
 * them before any of those is destroyed, @see SimpleServer::terminate. The memory manager must outlive the IO context,
 * as a cancelled operation keeps its session's buffers until its handler runs or is destroyed. The IO context must
 * outlive the server, and the threads that work for it, @see Workers.
 */
struct Server {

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

		/// Maximum number of concurrent connections allowed. A connection over the limit is closed at once.
		Solace::uint16		maxConnections{32};

		/**
		 * Connections that the system keeps until they are accepted. More are not refused: their clients try again after
		 * a second or more, so this has to be enough for all clients that return at once when a server restarts. The
		 * system can have a lower limit, such as net.core.somaxconn on Linux.
		 */
		Solace::uint16		backlog{4096};

		/**
		 * From this many sessions of the server on, OpenSSL decrypts what new TLS clients send, not the kernel. That
		 * takes more time of the server's thread, and what is sent to them can not use Workers::sends. But the
		 * kernel keeps each record until it is whole, and several times its size with some network cards, which no
		 * limit of this library covers: when 100,000 clients wrote at once, that was most of a computer's memory.
		 * With a fast network and enough memory, a larger number can be better.
		 */
		Solace::uint32		crowdSize{4096};

		/**
		 * Max size in bytes of a message, its header included. Clients may negotiate a smaller one. Large messages matter
		 * for speed: a client that waits for each response gets at most this much per round trip. A session has two
		 * buffers of up to InitialMessageSize for each request it works on, @see maxRequests. For a larger message, it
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
		 * disk takes a file descriptor of the process, and another one while it is open.
		 */
		Solace::uint32		maxFids{4096};

		/// Maximum number of byte-range locks a session may hold.
		Solace::uint32		maxLocks{256};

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
		 * file, and other holders of the socket can go on accepting after the listener is terminated.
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
	 * Network connection listener.
	 * Spawns new session on successful connection.
	 */
	struct ConnectionListener {
		virtual ~ConnectionListener();

		ConnectionListener(Server& server, std::shared_ptr<Auth::Policy> authPolicy, Observer& observer) noexcept
			: _server{server}
			, _authPolicy{Solace::mv(authPolicy)}
			, _observer{observer}
		{
		}

		Server&	server() noexcept { return _server; }

		Observer& observer() noexcept { return _observer; }

		std::shared_ptr<Auth::Policy> authPolicy() noexcept { return _authPolicy; }

		virtual Result<void> terminate() = 0;

		/**
		 * Read the files of a TLS endpoint again, such as after certificates were renewed or revoked. Sessions whose
		 * client would not be accepted any more, or is still in the handshake, are ended.
		 * @return An error if the files can not be used. Then nothing changes. Without TLS there is nothing to do.
		 */
		virtual Result<void> reloadCredentials();

		/**
		 * End sessions at once, the newest ones first, to get the memory of the system back that they use. Those who
		 * came first can go on. Their connections are reset: what is on its way in either direction is lost.
		 * @param count Most sessions to end. It takes time for each, in which others are not served.
		 * @return Number of sessions that were ended.
		 */
		virtual size_t shedClients(size_t count) noexcept;

	protected:
		Server&							_server;
		/// Auth handlers protecting different 'realms'
		std::shared_ptr<Auth::Policy>	_authPolicy;

		/// Observer of sessions
		Observer&						_observer;
	};



public:

	/**
	 * Construct a new instance of a server.
	 * @param iocontext IO context used for communications.
	 * @param vfs Filesystem to be served by the server instance.
	 * @param memManager Memory manager used for memory allocation.
	 * @param workers Threads of the application to use. By default the one that runs the IO context does everything.
	 * @param log Where to log to, or nullptr to log nothing. It has to outlive the IO context and the server.
	 * @param metrics Who wants numbers about requests and clients, or nullptr to measure nothing. It has to live as long
	 * as the log.
	 */
	Server(asio::io_context& iocontext, kasofs::Vfs& vfs, Solace::MemoryManager& memManager,
		   Workers workers = {}, LogSink* log = nullptr, MetricsSink* metrics = nullptr);

	asio::io_context& iocontext() noexcept { return _iocontext; }
	asio::io_context const& iocontext() const noexcept { return _iocontext; }

	Solace::MemoryManager& memoryManager() noexcept { return _memManager; }
	Solace::MemoryManager const& memoryManager() const noexcept { return _memManager; }

	kasofs::Vfs& vfs() noexcept { return _vfs; }
	kasofs::Vfs const& vfs() const noexcept { return _vfs; }

	/// Byte-range locks that clients hold on the files served.
	impl::LockTable& locks() noexcept { return *_locks; }

	/// Threads of the application that this server may use.
	Workers const& workers() const noexcept { return _workers; }

	/// The log of the application, or nullptr.
	LogSink* log() const noexcept { return _log; }

	/// Who wants numbers, or nullptr.
	MetricsSink* metrics() const noexcept { return _metrics; }

	/**
	 * How busy this server is now. As with everything else, only its own thread can ask. It costs next to nothing, also
	 * without a MetricsSink. The peaks are those since the last call, so there can only be one who asks.
	 */
	ServerStats takeStats() noexcept;

	/**
	 * Close new connections at once, or accept them again. This is for an application that notices that the system is
	 * short of memory. It holds for all listeners.
	 */
	void refuseClients(bool isRefusing) noexcept { _refusesClients = isRefusing; }

	bool refusesClients() const noexcept { return _refusesClients; }

	/// What the sessions of this server are busy with.
	std::shared_ptr<impl::Levels> const& levels() const noexcept { return _levels; }

	/// Buffers for large messages.
	impl::BufferPool& buffers() noexcept { return *_buffers; }

	/// Limits how many large responses are on their way to the network.
	std::shared_ptr<impl::SendGate> const& sendGate() const noexcept { return _sendGate; }

	/// Pipes that carry the content of files to clients without copying it.
	impl::PipePool& pipes() noexcept { return *_pipes; }

	/// What sessions need to tell their clients of changes that others make.
	std::shared_ptr<impl::ChangeHub> const& changes() const noexcept { return _changes; }

	/// Cached uid/gid names shared by all sessions on the server's thread.
	impl::OwnerNames& ownerNames() noexcept { return *_ownerNames; }

	/**
	 * Begin listening for incoming connections using given configuration
	 * @param endpoint Endpoint to listen on for connections: "tcp:<numeric address>:<port>",
	 * "tls:<numeric address>:<port>" or "unix:<path>".
	 * The path of a Unix socket must not exist. It is removed when the listener is terminated.
	 * @param config Options for listening
	 * @return A listener, or an error if the endpoint or the configuration is not valid.
	 */
	Result<std::shared_ptr<ConnectionListener>>
	listen(Solace::DialString endpoint, Config&& config, Observer& sessionObserver);


private:

	/// IO context used for async operations
	asio::io_context&			_iocontext;
	/// Memory manager used for memory allocation.
	Solace::MemoryManager&		_memManager;
	/// Resource served by the server instance.
	kasofs::Vfs&				_vfs;
	/// Shared pointer, as it can own a type that is private to the library.
	std::shared_ptr<impl::LockTable>	_locks;
	std::shared_ptr<impl::ChangeHub>	_changes;
	std::shared_ptr<impl::PipePool>		_pipes;
	std::shared_ptr<impl::BufferPool>	_buffers;
	std::shared_ptr<impl::SendGate>		_sendGate;
	std::shared_ptr<impl::OwnerNames>	_ownerNames;
	Workers								_workers;
	LogSink*							_log;
	MetricsSink*						_metrics;
	std::shared_ptr<impl::Levels>		_levels;
	bool								_refusesClients{false};
};

}  // end of namespace apsio
#endif  // APSIO_SERVER_HPP
