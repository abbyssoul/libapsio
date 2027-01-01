# Working on libapsio

libapsio is the reference 9P file server: libstyxe for the protocol, libkasofs for the file tree, epoll or Asio for I/O.

Read [the C++ coding conventions](docs/coding_convention.md) before writing or reviewing C++ in this repository.
They are [libsolace](https://github.com/abbyssoul/libsolace)'s conventions with this project's specifics.
Apply them to library code, examples and tests. Keep changes local and require C++23 or newer.

- Follow the [library design principles](docs/coding_convention.md#library-design-principles). Prefer fixed-size
  storage for known counts. The application owns threads, process lifetime and logging destinations.
- Never allocate implicitly. Resource-owning types are move-only and are created by `make*` factories that take a
  `MemoryManager&` and return `Result<T, Error>`. Containers have a fixed capacity and never grow.
- Return expected failures as `Result` (`Ok`, `makeError`), and absence as `Optional` (`none`). Exceptions are
  only for contract violations, raised through the `assert*` helpers.
- Return outputs by value. Use an output parameter only for caller-owned storage, as a writable view or `T& dest`,
  and never as a pointer. New constants are `PascalCase`.
- Use east const and default to `auto const` for initialised locals. Use `mv`/`fwd` rather than
  `std::move`/`std::forward`. Use libsolace views and containers rather than STL ones. Views are trivially
  copyable: pass them by value.
- Format with `.clang-format`: tabs, 120 columns, and the return type on its own line in top-level definitions.
- Dependencies that are not released yet (libsolace, libstyxe and libkasofs) must be exported to the Conan cache first:
  `bash ci/export-deps.sh` (or `DEPS_SOURCE=.. bash ci/export-deps.sh` to use sibling checkouts).
- After changing a sibling dependency, export it again (`conan export .` in its checkout).
  Make refreshes the Conan graph on each build so changes to dependencies and `CPPSTD` take effect.
- 9P behaviour is tested end to end in `test/test_session.cpp`, over a Unix socket. Add new protocol tests there.
  An ill-formed request (another dialect's message, or one the session state does not accept, such as a walk
  before attach) closes the connection without a reply. This is the maintainer's security decision: do not turn
  it into `Rerror` replies.
- Nothing on the server's thread may let `std::bad_alloc` leave a handler: that ends the server for all clients. Run
  what is done for a session in `Shard::guarded`, and anything else in `runsOutOfMemory`, see `src/outOfMemory.hpp`.
  `noexcept` functions must not allocate, not even for the text of a log message. `test_serverAllocation` checks it:
  extend it with new operations.
- Memory that a session keeps must be counted: take it from `buffers()`, or add it to what `ClientSession` reserves
  through `BufferPool::reserve`. Only messages were counted once, and 100,000 clients got the server killed far below its
  limit. Memory for a rare case is taken when it is needed: counting it for each client refuses clients for nothing.
- A session keeps nothing that it only needs while it works: that belongs to the `Shard`. What happens only marks it as
  ready, and `ClientSession::advance` does the rest. Before it receives, there must be memory to keep what may come, or it
  waits: `hasRoomFor`. A test with too little memory found sessions that were closed instead.
- The public headers do not include Asio, and `Server` only passes calls to its `Shard`. Only `stop` and `post` may be called
  by other threads: they, and jobs that return, use nothing but `TaskList` and `Reactor::wake`. A server ends only when no
  thread works for it, so a test that holds up a thread has to end the server on another one: `terminateMeanwhile`.
- Whatever works on the server's thread is a `ShardMember`. What `epoll` reports whether it is wanted or not, a hang-up,
  has to end in something: remove the socket from the Reactor if nothing is to be done, or the thread never rests.
- How many TLS handshakes overlap decides how much memory all clients take afterwards: OpenSSL's 70 KiB for each are not
  given back. `HandshakeGate` limits them. Before you change it, measure both a storm (100,000 honest clients at once, how
  many handshakes that begin are finished) and an attack (5,000 that stay silent half way, and honest ones beside them):
  each time limit that was good for one was bad for the other. Count what begins, as nothing in the log tells it.
- The kernel gets the keys of a connection once, with its first large answer, and only when nothing sealed is left to be
  sent: `Connection::prepareForLarge`. A thread that seals borrows a `TlsSealer`, and never uses `TlsWorkspace`.
- Test changes of the session with both Reactors: `-DAPSIO_ASIO_REACTOR=ON` is what macOS and Windows use.
- That does not replace CI on macOS and Windows: look at it after each push. On Windows, Asio's `wait_read` on a stream
  socket is a receive of no bytes: it fails for a socket that listens, and one that is watched can not be added again.
  Unix sockets on macOS hold 8 KiB, so a test on one thread must not send more than that without its own buffer size.
- Nothing done for one session may take longer the more sessions there are. A search through all of them when one
  connected took half of the thread's time at 100,000.
- Before work on speed, count the requests of the operation and multiply by the round trip: that explained the whole gap
  to NFS, and no change in the server could have closed it. See `docs/proposals/fewer-round-trips.md`.
- A session ends when a certificate of its client expires, see `SessionBase::hasExpiredCertificate`. That is by the computer's
  time, which can be changed, and the `Clock` is steady. So it is looked at again after a minute at most. Every kind of
  session has to ask in `setClock` and `onClock`.
- OpenSSL only does the TLS handshake, in memory. `TlsConnection` then decrypts, and the kernel only ever encrypts. Never
  let it decrypt: it keeps parts of records that nobody counts, and it was slower. Do not add small receive windows: they
  were built and measured, and made no difference.
- Clients can ask for new keys at any time, and `mount.9ps` does. Linux before 6.14 can not do that, which nobody sees on
  a computer with a newer one: run tests of TLS with `LD_PRELOAD=build/Debug/lib/liboldKernel.so` too. `ctest` does.
- The number of a TLS record must never be used twice with a key. So there is one owner of `TlsTrafficKeys`, a sealed
  record that was not sent whole is kept, and a gateway only goes on itself if the other server has not taken the keys.
- `TlsWorkspace` is shared by all connections of a listener. Nothing may stay in it when a function returns, and only
  the thread of the server may use it.
- A time limit for receiving is one for the longest pause, and long: on a full network, TCP doubles its wait after each
  lost packet, so nothing arrives from a healthy client for more than 30 s. With 30 s, 1,281 of 10,000 writers were
  closed. Starting the 30 s again with each part did not help. See `stallTimeout`.
- Log with `impl::Log`, see `src/log.hpp`, and never write to stderr or `std::clog`: when nobody read it, the server
  stopped for all clients. Limit the length of what a client chose, such as `{:.100}` for its name.
- Locks are kept for a client that lost its connection, see `docs/kept-locks.md`. *Success* to a reclaim promises that
  nobody else had the lock in between. When in doubt answer *failed*: the program then opens its file again, while a wrong
  *success* damages files. Clients count on the 30 seconds, so never make them shorter.
- What a client has made is known by the id of its node, never by its inode number, see `CreationLog`: ext4 uses the
  number of a removed file at once, and a wrong "you have made it" gives two programs the same lock file. Each request that
  makes something must call `nextCreation` before anything can fail, as the client counts them too.
- A connection can end while threads still work for it. The client repeats its requests on a new one only after that work:
  see `CreationLog::isOver`. Without that, a late removal took away lock files that the new connection had just made.
- A `Tlock` that waits is held for `lockWait` at most, and that must stay short: Linux can not interrupt a program while a
  request has no answer. Whoever releases or downgrades a lock in `LockTable` has to call `tellWaiters`.
- Linux asks for attributes with the fid of the name, even for a program that has the file open with another one, and copies
  open fids of files with several names. So use `requiresFile` for attributes, and let `Twalk` without names copy open fids.
- Measure with `RequestTiming`, see `src/levels.hpp`, and only if there is a `MetricsSink`. Every way in which a request
  can end has to report it and to give back what it counted, or a queue seems to grow for ever.
- Keep requests in their order of arrival, except reads, writes and `fsync`. `fsync`, `setattr` and `wstat` come after
  the writes before them. This is promised to clients in `docs/ordered-requests.md`. An unknown fid is an error reply, not ill-formed: a client that
  sends `walk` and what follows together can not know that the walk fails.
- Follow [CONTRIBUTING.md](CONTRIBUTING.md) for tests and checks: register new test files in `test/CMakeLists.txt`
  and run `make test` and `make codecheck`.
