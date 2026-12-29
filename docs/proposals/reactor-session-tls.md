# Plan: Reactor, session and TLS anew

**Status:** proposed on 27 December 2026. All [six steps](#steps) are built.

This is the detailed plan for step 1 of apsiod's proposal for
[a million clients](https://github.com/abbyssoul/apsiod/blob/main/docs/proposals/million-clients.md), which has the
reasons and the measurements of the trial. This document says what the code will look like, which behaviour has to stay,
and in which order to build it so that each step can be merged, measured and, if it disappoints, stopped.

## In short

- **About 2,000 of the session's 4,400 lines stay.** The code that handles 9P requests uses only six functions of the
  session. It is separated first, and not rewritten.
- **A session becomes a passive record.** One function, `advance`, takes it as far as it can go. Everything else that
  happens (bytes, a finished job, a free buffer) only marks it as ready. No handler refers to a session any more.
- **TLS is our own from the end of the handshake on.** OpenSSL works in memory only, gives us the secrets, and is freed.
  The code that reads and writes records does no I/O, so it can be fuzzed and reviewed alone.
- **TLS comes before the Reactor.** It works under Asio too, and saves about half of the memory by itself.
- **Six steps.** The tests of 9P run unchanged until the last one, which changes the public interface. Of the tests of
  TLS, only those about who decrypts change earlier.

## What was checked for this plan

Small programs, thrown away afterwards, on Linux 6.17 with OpenSSL 3.5.3 (Conan builds 3.6.5):

| Question | Result |
| --- | --- |
| Can Asio wait for the `epoll` of a Reactor? Then both can run on one thread while we change over | Yes. 2,000,000 events on 500 sockets while events were left over on purpose: no wake-up was lost |
| Can OpenSSL do the handshake without a socket, and is what follows left for us? | Yes. Two records that came in the same bytes as the end of the handshake were left whole, also when all arrived byte by byte. OpenSSL had nothing more to send |
| What does a handshake take? | About 72 KiB at its peak, of which 29 KiB were freed with the connection |
| Can the kernel get the keys later on? | Yes. After 512 records of our own, with 2.5 MB of them given to the socket and unread, the kernel took over and all 2.66 MB arrived right |
| What do keys in the kernel take? | 1.6 KiB for each connection, for sending only |
| What do request handlers use of the session? | `isPending`, `awaitNews`, `newsWait`, `prepareNews`, `takePipe`, `ownerNames` |

A TLS session has 7,504 bytes of its own today, 4,096 of them for bytes received ahead, and one request slot with two
buffers of 8 KiB. An entry for a fid has 136 bytes. The rest of the 61 KiB is mostly OpenSSL.

## Layers

```
  shard        one thread: Reactor, sessions, clock, memory, finished work, turns to send
    │
    ├─ connection    a socket, and maybe TLS: bytes in, text out, and the other way around
    │     └─ records       seal and open TLS records. No I/O, no state but keys and numbers
    │
    ├─ session       messages out of text, the order of requests, what it waits for, deadlines
    │
    └─ protocol      what a request means: fids, files, locks, attach. The code of today
```

Each layer knows only the one below it, and gives results by value. Two cuts matter for later:

- **Between shard and connection,** for io_uring: only the shard makes system calls to receive. Then the kernel can fill
  buffers of the shard, and the rest stays.
- **Between session and protocol,** for several shards: the protocol's state holds fids and refers to the VFS. When one
  thread serves files for all shards, that half moves there, and messages and answers are passed between them.

| New file | What | About, lines |
| --- | --- | --- |
| `reactor.{hpp,cpp}` | `epoll`, and the same with Asio for other systems | 350 |
| `shard.{hpp,cpp}` | The loop, table of sessions, finished work | 500 |
| `clock.{hpp,cpp}` | Deadlines | 150 |
| `tlsRecords.{hpp,cpp}` | Records and keys | 610, with comments |
| `tlsHandshake.{hpp,cpp}` | OpenSSL in memory, and the secrets | 250 |
| `connection.{hpp,cpp}` | Receive, send, pass keys to the kernel | 350 |
| `session.{hpp,cpp}` | Order and flow of requests | 800 |
| `protocol.{hpp,cpp}` | Moved out of `asyncServerSession` | 2,300, not new |
| `listener.{hpp,cpp}`, `gatewaySession.{hpp,cpp}` | As now, without Asio | 700 |

They replace `asyncServerSession`, `asyncConnectionListener`, `forwardedSession`, `tlsStream` and `waitQueue`. The numbers
of lines are guesses.

## The Reactor

```cpp
/// What an event is about. The kernel keeps only this number, never a pointer.
struct Handle {
	enum class Kind : uint8 { Listener, Session, Gateway, Wakeup, Descriptor };

	Kind	kind;
	uint32	generation;  //!< 24 bits. A slot that is used again has another one
	uint32	slot;
};

struct Reactor {
	static Result<Reactor> make() noexcept;

	Result<void> add(int descriptor, Handle handle, Interest interest) noexcept;
	Result<void> change(int descriptor, Handle handle, Interest interest) noexcept;
	void		 remove(int descriptor) noexcept;

	/// Events that were there, or came within the time. The view is valid until the next call.
	ArrayView<Event const> wait(std::chrono::milliseconds limit) noexcept;
};
```

- **Level-triggered.** An event is repeated as long as there is something to read. So one `recv` for each event is
  enough, and nothing is lost if we stop early. Edge-triggered events need a second `recv` each time, to see that there
  is nothing left. The price is a system call when a session stops or begins to listen, which is rare.
- **`remove` before a descriptor is passed on.** `epoll` watches the connection, not the number of the descriptor. A
  connection that another process also has would stay in the list after our `close`, and wake us for ever.
- **An event for an earlier generation is dropped.** This happens when a session ends another one that has an event in
  the same batch. After 16 million uses of a slot the generation repeats: that is harmless, as no event outlives a turn,
  and jobs are matched in [another way](#finished-work).
- **A hang-up is always reported,** wanted or not. A session that waits for something else then has to end, or the loop
  would spin.

**Other systems.** CI builds for macOS and Windows. There, the same interface is made with `async_wait` of Asio, which
was one of the loops of the trial. It is also useful as a second opinion: the same tests run with both on Linux.

### One turn of the shard

```
wait          until there are events, or the next deadline
take          finished jobs from other threads
receive       once for each session with data, and advance it
advance       the sessions that something else made ready
handshakes    a few steps at most: each can take a millisecond
accept        some new connections, if the budget allows
clock         deadlines that have passed
sleep?        tell the other threads that a wake-up is needed, look for finished jobs once more, then wait
```

There is one `recv` for each session in a turn, so nobody can keep the others waiting by sending without a pause. The
time is read once for each turn, and more often only when there is a `MetricsSink`.

### Within Asio, for now

*This was so in steps 3 to 5, and ended with step 6.* Until the last step, the `Server` still gets an `io_context`, and Asio waits for the Reactor's `epoll`. The shard then
does one turn. That costs two or three more system calls for each turn, not for each request. It is what keeps apsiod
and about 250 tests of 9P and TLS as they are, since their clients run on the same `io_context`. Asio must have
something to wait for only as long as there are listeners, sessions or jobs, so that `run` still returns at the end.

### The clock

Each session has at most three limits: to attach, to receive, and to send. It is in the clock once, with the earliest.

- **A later limit changes only the session.** When the old one passes, the clock looks again and moves the entry. This
  is what `Deadline` does now with Asio's timers. A busy session costs nothing there.
- **A wheel of lists,** linked by numbers of slots, in steps of 16 ms. To set, move and drop takes the same time for any
  number of sessions, and no memory. Today's tests use limits from 50 ms on.
- **An idle session without `idleTimeout` is not in it.** The keepalive of TCP finds clients that are gone. The shard says
  when it asks them, see `src/keepAlive.hpp`.
- Turns to send, a second try to accept, and work of the application need a finer clock. They are a few fixed entries of
  the shard.

### Finished work

Threads of the application put finished jobs into a list of the shard. Each job has its own link, so this takes no
memory and can not fail. The thread writes to an `eventfd` only if the shard says that it sleeps.

**A job owns all that it uses:** the reference to the file, its buffers, its pipe, its times. It has only the handle of
the session. This changes most for the end of a session:

| A session ends | Today | New |
| --- | --- | --- |
| while a file is read or written | Session and slot stay until the handler has run | The slot is freed at once. The result finds another generation, and is dropped. Other clients are still told of a write |
| while names are changed | The same | The same, and the change is finished and told, as now |
| while a thread sends | The socket is shut down, and closed when the thread is done | As today: the slot stays until then, as the thread has the descriptor |

The last case is the only one in which a slot outlives its session. As jobs can take long, they have the whole
number of the session, which counts up in 64 bits, and not only the 24 bits of its generation.

## The session

### One function

```cpp
/// Take a session as far as it can go: send what waits, handle whole messages, and find out what it waits for next.
/// The only function that handles requests, and only the shard calls it.
void Shard::advance(Session& session);
```

```
if something is unsent: send. If the socket does not take all, wait for that
while the session waits for nothing, and there is a whole message:
	handle it
	an answer goes to the shard's buffer for sending. A job goes to a thread
send the buffer, as one TLS record
keep what is left of the received text
say to the Reactor what the session wants
```

Everything else marks the session as ready, and returns. Today, `BufferPool`, `SendGate`, news and finished work each
call into the session, and each of them has to post a handler first, as the session may be in the middle of something.
That goes away, and so do the reserved storage and the guard of each handler. There is one guard, around `advance`: if
memory runs out there, that session ends.

### What it waits for

Today this is spread over `_receiving`, `_isNamesWorkPending`, `_deferred`, `_lastWrite`, `_isAwaitingRequest` and the
states of slots. In the new session one value says why the next request is not handled:

| `Waits` | The next request comes after | Now |
| --- | --- | --- |
| `Nothing` | It can be handled | |
| `Slot` | One of `maxRequests` is done | `findSlot` returns nothing |
| `Names` | Work on names is done: later requests have to find what it left | `_isNamesWorkPending` |
| `Writes` | Earlier writes are done, before `setattr` and `wstat` | `_deferred`, `_lastWrite` |
| `AllWork` | All work is done, before `version` | `_deferred` |
| `Memory` | There is a buffer for a large message | `borrowBuffer` |
| `Socket` | The client has taken earlier answers | Responses wait in a list |

The request that has to wait is **not taken out of the text**. When the reason is gone, it is parsed again from the
beginning. So there is no request that is half begun, and `_deferred` has no counterpart.

Unchanged: `fsync` waits in its own job for the writes before it, `flush` for the request it names, and a read of news
takes no place among the requests. Answers are sent as they become ready.

### Where requests and answers are

| | Where | Until |
| --- | --- | --- |
| Request that is handled at once | The shard's buffer, where it was decrypted | The next message |
| Request for a thread | A copy in the job, or the lent buffer of a large one | The job is done |
| Large request | Decrypted straight into a lent buffer | The job is done |
| Small answer | The shard's buffer for sending. Several go out together | The end of the turn |
| Large answer | A lent buffer, or a pipe, as now | It is sent |
| What the socket did not take | A block of the session, already encrypted | It is sent |
| An incomplete record or message | A block of the session | The rest has come |

An idle session has none of these.

### Memory can not run into a deadlock

Sessions wait for memory that others hold, so the order matters. Three rules:

1. **Receive only what can be kept.** Before each `recv` there has to be room for two whole records (of 16,645 bytes):
   one that arrives in parts, and one with answers that the socket does not take. The second matters as much, as what is
   sealed can not be thrown away. If there is no room, the session stays in the queue for memory and its data in the
   kernel. So a client is not closed because its record came in two parts at a bad moment, and the total stays below the
   limit.
2. **Count a whole record from its first byte on,** but allocate only what has come. A session that holds a part can
   then always complete it, and never waits for more.
3. **First the record, then the large buffer.** A large buffer is counted together with a record. Who holds one needs
   nothing more to receive the message.

Unsent answers wait for their client only. So those who wait for a record wait for clients and disks, or for large
buffers. Those who wait for large buffers wait for clients and disks only. Clients have `stallTimeout` and
`requestTimeout`. There is no circle.

With 1,000,000 clients that each leave half a record, this counts 16 GiB although only 8 are used. If that limits too
early, rule 2 can be relaxed, with a way to end the sessions that block each other.

### Size

| | Bytes, about | |
| --- | --- | --- |
| What each request needs | 192 | Socket, state, `Waits`, counters, limits, links |
| Keys for both directions | 240 | Zeroed when it ends |
| Who the client is | 220 | Address, user, facts of its certificate |
| 9P state | 350 | Only once attached |
| Each fid | 180 | Twice for a client with one file |
| **Together** | **about 1.4 KiB** | 7.5 KiB, 16 KiB of buffers and OpenSSL today |

The settings of the listener (104 bytes) are shared instead of copied. The kernel takes 5 to 7 KiB more. The table
of sessions is made at the start for `maxConnections`: for 1,000,000 that is address space, and becomes memory only as
slots are used. All of it is counted, fids too, which are not counted today.

## TLS

### Handshake

OpenSSL reads from memory and writes to memory (`BIO_s_mem`). The shard receives and sends. So the handshake is the same
on all systems and with io_uring, and could run on another thread one day.

1. **The first bytes arrive.** Only then is there an `SSL` object. A connection that sends nothing costs a slot.
2. **OpenSSL verifies the certificate** with the same callback as today, `TlsContext::verifyPeer`. Nothing changes about
   who is let in, also not the configuration files.
3. **The callback for logging keys** gives us `CLIENT_TRAFFIC_SECRET_0` and `SERVER_TRAFFIC_SECRET_0`. It is the only
   public way to get them in OpenSSL 3. All other lines are ignored, and nothing is ever written anywhere.
4. **When it is done,** we take the user, the facts of the certificate and the bytes that OpenSSL has not read, free the
   connection, and go on with those bytes. If a secret is missing, the session ends.

If it fails, what OpenSSL has to send still goes out, so that the client learns the reason.

Only handshakes that have begun count towards a limit, 256 for each shard, which is 18 MiB. If all places are taken, the
one that has waited longest for its client goes when it is older than 3 s. Otherwise 256 connections that stay silent
half way would lock everybody out for 30 s. The rest waits in the queue of the kernel.

### Records

```cpp
/// Keys of one direction. Whoever has them is the only one who can use them.
struct TlsTrafficKeys {
	TlsTrafficKeys(TlsTrafficKeys&&) noexcept;  // No copies
	~TlsTrafficKeys();  // Zeroes them
};

struct TlsRecordReader {
	/// Decrypt the first record, if it is whole.
	/// @param dest Where the text goes, as far as it fits. The rest stays where the record was.
	/// @return What it was, none if there is not enough, or an error, after which the connection must be closed.
	Result<Optional<TlsOpened>> open(TlsCiphers&, MutableMemoryView arrived, MutableMemoryView dest) noexcept;
};

struct TlsRecordWriter {
	/// Each call uses up a number: send the result, or never use these keys again.
	Result<MemoryView> seal(TlsCiphers&, TlsContent type, MemoryView text, MutableMemoryView dest) noexcept;

	/// The answer to a client that wants new keys. Later records have them.
	Result<MemoryView> sealKeyUpdate(TlsCiphers&, MutableMemoryView dest) noexcept;

	/// The kernel goes on from here. There is no way back.
	TlsTrafficKeys release() && noexcept;
};
```

The ciphers are those that OpenSSL offers by default for TLS 1.3: AES-128 and AES-256 with GCM, and ChaCha20-Poly1305.
OpenSSL does the encryption (`EVP`), with one context for each shard and cipher, in `TlsCiphers`. A context gets its
cipher once. To name it again for each record makes OpenSSL allocate memory each time: `test_tlsRecordAllocation`.

**The rules, each with a test:**

| | |
| --- | --- |
| The same number twice with the same key | Would break the encryption. `seal` is the only way to use a number. What was sealed is kept until it is sent, and never sealed again |
| Keys in two places | Not possible: they are moved to the kernel, to a sending thread, or to another process |
| Change to the kernel | Only when nothing sealed is left in our memory. What the socket has already taken does not matter |
| Record longer than 16,384 + 256 bytes | Closed as soon as its 5-byte header has arrived |
| Text longer than 16,384 bytes, only padding, wrong tag, unknown type | Closed |
| Empty records | Allowed, but not more than 32 in a row |
| `KeyUpdate` | Must be whole in one record, and the last thing in it. More than 32 without data in between: closed |
| Answer to a `KeyUpdate` | One, before the next data. If a thread is sending, when it comes back |
| Any other handshake message, `ChangeCipherSpec` | Closed. Both only belong to the handshake |
| `close_notify`, and a connection that just ends | The normal end, as today |

This is stricter than OpenSSL in one point: it would accept a `KeyUpdate` in several records.

**A limit that stays:** with AES-GCM, one key should encrypt no more than about 24 million full records, 360 GiB. The
server can not ask for new keys, as the kernel's 9P client understands no message but data. This is the same today. A
client that wants to be safe asks for new keys itself.

### Who encrypts

1. **We do, after the handshake.** For small answers this took 13% fewer cycles than the kernel, and it saves 1.6 KiB
   for each client that never reads a large file.
2. **The kernel does from the first answer of 128 KiB on,** if `usesKernel` is set and it can. Files then go out without
   copies, and on threads, as now.
3. **Without the kernel,** a thread can still seal and send a large answer, as the keys for sending are separate from
   those for receiving. With OpenSSL that was not possible.

We always decrypt. So `crowdSize` is not needed any more, nor is the acknowledgement that has to be asked for because
the kernel waits for whole records. The tests that found that delay stay.

### Certificates that are revoked

`reloadCredentials` has to decide again for each session whether its client is still accepted. Today it verifies the
certificate again. A session will only keep these facts, 80 bytes:

- the user, and the SHA-256 of the public key
- the serial number and the end of validity
- a reference to the authorities that issued it. All clients of one authority share these certificates

| Accepted by | Stays if, with the new files |
| --- | --- |
| A listed key | It is still listed for the same user |
| An authority | Its issuer, verified again with OpenSSL, is still trusted, all revocation lists needed are there and valid, its serial number is not on them, it has not expired, and the domain is the same |

The signature on the client's certificate was verified when it connected, and does not change. If something can not be
decided, the session ends, and the client connects again. Authorities are verified once, not for each client. The
sessions are then looked at some thousands at a time, so that others do not wait. Until that is done, a revoked client
can go on for a moment.

### Gateway

Today the kernel must have both keys before a connection can be handed over. In the new version the gateway sends the
socket, both keys with their numbers, and the bytes that have arrived already. So it also works without the kernel
module, and there is only one way to receive.

- The secrets only go to the server that gets the connection anyway, over the Unix socket on which the kernel has told
  us who is there. The gateway zeroes its own.
- A new first message, `TLS2`, so that an old server refuses and the gateway copies, as now.
- The Unix socket stays open, and its end is the end of the session, as now.
- The gateway removes the connection from its Reactor before it sends it.

This is also the first half of what is needed to pass sessions to a new version of the server.

## Public interface

Until step 5, only `crowdSize` goes, in step 2, when it has no effect any more. The last step changes much, as an object
for each client in the application is what a million of them can not afford:

```cpp
class Server {
public:
	static Result<std::unique_ptr<Server>> make(kasofs::Vfs& vfs, MemoryManager& memory, Workers workers = {},
												LogSink* log = nullptr, MetricsSink* metrics = nullptr);

	Result<void> listen(DialString endpoint, Config&& config);

	void run();								  //!< On a thread of the application, until stop
	bool turn(std::chrono::milliseconds wait);  //!< The same for one that has more to do: once, and return

	void post(Task& task) noexcept;			  //!< Any thread: do this on the thread of the server
	void stop() noexcept;					  //!< Any thread

	Result<void> reloadCredentials();
	size_t		 shedClients(size_t count) noexcept;
	void		 refuseClients(bool isRefusing) noexcept;
	ServerStats	 takeStats() noexcept;
};

struct Task {  //!< Has its own link, so nobody needs memory to pass it on, and that can not fail
	virtual void run() noexcept = 0;
};

struct Executor {  //!< Threads of the application
	virtual void execute(Task& task) noexcept = 0;
};
```

| | Until step 5 | New |
| --- | --- | --- |
| Loop | An `io_context` of the application, and Asio in all headers | Its own. Nothing of Asio in the interface |
| Sessions | `shared_ptr<Session>`, which apsiod keeps in a set | Unknown outside. The shard has the list, and ends all of them |
| Listeners | An object for each, which the application keeps | Belong to the server, until it ends. All functions apply to all of them |
| `Observer` | Told of each session, and of errors | Gone. Errors are logged, and clients are counted by `MetricsSink` and `takeStats` |
| `Workers` | Executors of Asio, which allocate for each job | `Executor`, which gets a `Task`. The library still starts no threads |
| `maxConnections` | 16 bits | 32 bits |
| `SimpleServer` | Keeps sessions and listeners | Gone, as the server does that |
| The end | Handlers and jobs can outlive the server | `run` ends all sessions, and waits for the threads that still work for them. After that nobody uses the VFS |

It is still called `Server`, and not `Shard` as proposed first: with several shards, an application still has one server,
and gives it more threads. Listeners have no number, as nobody would use it.

On Linux, the shard waits in `epoll_wait`, and other threads wake it with an `eventfd`, but only if it sleeps. Elsewhere,
the Reactor has an `io_context` of its own.

apsiod runs the server on its main thread, and has a second one for signals and `MemoryGuard`, which passes what it wants
of the server on with `post`. Telemetry has a thread of its own as before. None of them needs Asio. With several shards
that part does not change again.

## What must not change

The tests are the list of what clients rely on: 197 tests of 9P over a Unix socket, 49 of TLS and the gateway, and those
that let allocations fail. They work from the outside, with real sockets. Four files test parts that go away
(`test_buffers`, `test_bufferAllocation`, `test_sendGate`, `test_threadAllocation`) and get new versions.

Easy to lose, as the code for it is spread:

- An ill-formed request closes the connection without a reply. An unknown fid is an error reply.
- After `version`, nothing but its answer is sent, and work that has not begun is dropped.
- Other clients are told of a write before its writer gets the answer, even if the write failed, or its session has
  ended.
- News is sent later, never from within the change that causes it.
- A session that waits for memory or a turn has no deadline: it is not the client who is slow.
- A slow upload of an attached client has `stallTimeout` for each pause, and 1 KiB/s in total.
- Each request that was counted is given back, whichever way it ends.
- Closing a file never happens on the shard's thread.
- To shed clients is `noexcept`, takes the newest first, and resets their connections.

## Tests for the new parts

- **Records:** the vectors of RFC 8448. Each record we seal is opened by OpenSSL, and the other way around. All ways to
  cut a stream into pieces, each byte changed once, numbers around 2³², and all rows of the table above.
- **Fuzzer** for `RecordReader`, for the text to messages, and for the hand-over message, with the address and undefined
  behaviour sanitizers. In CI for a minute, and for a night before a release.
- **Other implementations:** OpenSSL, GnuTLS, Go, rustls, and the kernel's client through the VM tests of `mount.9ps`.
- **Model of the session:** random orders of messages, finished jobs, full sockets and missing memory, with a check of
  the rules after each step: no job is lost, all counters return to zero, and nobody waits without a reason. `advance`
  does no I/O of its own, so this needs neither sockets nor threads.
- **Failing allocations:** each allocation in turn, for all operations, as `test_serverAllocation` does now.
- **Load:** the runs of apsiod with 10,000 and 100,000 clients, and the storm.

**Before it is released, somebody other than its author has to review `tlsRecords` and `tlsHandshake`.** That is the
reason to keep them small, and in a step of their own.

## Steps

Each is merged on its own, with all tests, and measured against the version before it on the same computer. For speed we
compare cycles for a request, and medians of several rounds.

| | What | Must reach | Otherwise |
| --- | --- | --- | --- |
| 1 | **Separate the protocol.** Move the handlers into `protocol`, behind an interface with the six functions. No other change | No change of speed or memory | |
| 2 | **TLS.** Handshake in memory and own records, inside today's session with Asio. The gateway's `TLS2`. Facts instead of certificates | About 30 KiB for each client instead of 61. Large writes and reads not slower by more than 3% | Slower writes: let the kernel decrypt for clients that send much. Slower for small ones too: stop |
| 3 | **Shard, Reactor, clock and session,** within Asio. The old session is deleted in the same step | 10 KiB for each client, all included. At most 36,000 cycles for a `getattr`: 39,600 now, 29,800 in the trial | More than now: find out why before going on |
| 4 | **Gateway and listener** on the Reactor. Asio only for hosting | No change | |
| 5 | **Handshake limit, the kernel's keys later, threads that seal** | In a storm of 100,000 clients, 9 of 10 handshakes that begin are finished | |
| 6 | **Public interface,** and apsiod on it | A million clients can be configured. A turn no longer goes through Asio | |

**Step 1 is done** (27 December 2026). The handlers are in `src/protocol.cpp`, moved without a change, and the session
calls three functions: `handleMessage`, `finishWork` and `messageName`. With apsiod linked against the library before and
after, a `getattr` took the same number of instructions in the server's own code (−0.2%, medians of 4 rounds), and a
client the same memory. Reads and writes of 4 and 256 KiB differed by 1.5% at most, less than from one round to the next.

After step 2 the memory that is left is mostly the 24 KiB of the session itself. Step 3 removes that.

**Step 2 is done** (28 December 2026): `tlsRecords`, `tlsHandshake`, `tlsConnection` and `tlsSocket`. Before a release,
somebody else still has to review them. What it had to reach:

| | Before | After | |
| --- | --- | --- | --- |
| Memory of a TLS client, idle with an open file, all included | 60.7 KiB | **26.7 KiB** | 240,000 clients on an i7-14700. On a Raspberry Pi 5 about the same |
| Memory in the process, for one that has worked | 76 KiB | 41 KiB | 42 KiB are used. The rest is not counted |
| Cycles for a `getattr`, 1,024 clients | 36,600 | 31,600 | 14% less |
| Reading and writing 4 KiB, 1,024 clients | 80,800 and 81,700 | 74,100 and 73,900 | 8 and 10% less |
| Writing 64 KiB, 64 clients | 203,000 | 175,000 | 14% less |
| Writing 256 KiB, 16 clients | 642,000 | 521,000 | 19% less |
| Reading 256 KiB, 16 clients and one | 629,000 and 631,000 | 625,000 and 628,000 | 1% less, so no change |

The cycles are those of the whole process on one small core of an i7-1370P, with the kernel encrypting, over loopback:
medians of three rounds, which differed by 4% at most. No kind of request became slower. The
[load tests](https://github.com/abbyssoul/apsiod/blob/main/docs/proposals/million-clients.md#after-step-2) are of
apsiod.

Not tested: systems other than Linux, new keys while a kernel before 6.14 encrypts, and a gateway of an older version
together with a new server on real computers.

**How the records were chosen.** Our own decryption on large writes was the largest unknown of this plan, so it was
measured first, on 27 December, with the records put under the old session for a trial. The server had one core, and a
file system in memory:

| Processor time for a write, against the kernel decrypting | Loopback, i7-1370P | 1 Gb/s, i7-14700 |
| --- | --- | --- |
| 256 KiB, 16 clients | 24% less | 13% less |
| 256 KiB, one client | 21% less | 13% less |
| 64 KiB | 14% less | 11% less* |
| 4 KiB | 11% less | 18% less |

These are medians of three rounds each, in cycles. On loopback they were counted. On the servers, where that is not
allowed, they are the processor time multiplied by the clock rate, and less exact. The one with * was measured before
OpenSSL's allocation for each record was removed. Time alone fell by 14% for 256 KiB on the i7-14700, but only by 2% for
4 KiB, as the clock rate was lower then: do not rely on that line. An i7-9700T as the server, also before that, took 12 to 23% less.

- **Throughput was the same** over 1 Gb/s: 116 MB/s, with as many wake-ups. So small pieces from a network card, which
  loopback does not have, are no problem.
- **Reads of 256 KiB** changed by 1% over the network. The kernel still encrypted them.
- **OpenSSL as it is used for a crowd today** takes 12 to 31% more than the kernel, not less. So a crowd gains most.
- **Most of the gain** is less work around the decryption: in a profile, crypto and TLS were 38% of the kernel's way and
  36% of ours, of a smaller total, and the other work of the kernel fell from 38% to 25%.

So the way back that was planned, to let the kernel decrypt for clients that send much, is not needed on these computers.
**Not measured:** large writes on a processor of ARM such as the Raspberry Pi, more than 1 Gb/s between two computers, and
slow disks.

**Step 3 is done** (28 December 2026): `reactor`, `shard`, `session`, `job`, `clock`, `connection`, `tlsLink` and
`tlsAcceptance`. The old session is gone. What it had to reach:

| | Before | After | |
| --- | --- | --- | --- |
| Memory of a TLS client, idle with an open file, all included | 28.7 KiB | **6.5 KiB** | 8,000 clients on an i7-1370P, by control group. The goal was 10. With 500,000 on a Raspberry Pi 5, 5.3 KiB |
| Cycles for a `getattr`, 1,024 clients | 32,500 | 31,700 | 2% less, so no real change. The goal was at most 36,000 |
| Reading and writing 4 KiB, 1,024 clients | 74,100 and 75,700 | 69,000 and 64,100 | 7 and 15% less |

Medians of three rounds on one small core. On a large core, with two rounds each, a `getattr` took 10% less, and reading and
writing 256 KiB 5 and 8% less. A `getattr` takes one `recv`, one `fstat` and one `send`, so little is left to save outside
the kernel. The trial needed 29,800 cycles, but it could not do much of what a session has to.

What was built differently from what is written above:

- **A session is an object of its own on the heap,** with a `shared_ptr` in the shard's table, not a record in it.
  Observers hold on to sessions in the public interface, so this waits for step 6.
- **Threads wake the shard through Asio,** with storage that is there in advance, and not with an `eventfd`.
- **Rule 1 for memory** asks for a sixteenth of all memory to be free, instead of room for two records. A session that holds
  a part of a message goes on without asking, so nobody waits in a circle. **Rule 2** is not kept: only what has come is
  counted. If all the memory is used up all the same, the session that needs some ends.
- **The work of a session** beyond its first request is only begun while sessions use less than three quarters of the memory.
- **The memory of fids** is counted as 450 bytes for each client, however many it has.

The first version did not have rule 1. A test with 16 MiB for 900 busy clients showed why it is there: 150 of 600 clients
that had done nothing wrong were closed. Now none is. The old session had refused or closed 347 of them.

All tests pass with `epoll` and with Asio as the Reactor, with GCC and Clang, without TLS, and with the sanitizers for
addresses and threads, also under load with clients that vanish. They also pass on macOS and Windows in
CI, which found that a server on Windows accepted nobody, and that gateways off Linux waited for a hand-over that never
came. **Not tested:** load on macOS and Windows, and a gateway of an older version with a new server. The review by somebody else that step 2 needs is needed for `tlsLink` and
`tlsAcceptance` too.

**Step 4 is done** (28 December 2026): `listener` and `gatewaySession`. Both are members of the shard (`shardMember`), like a
session: they get events, the clock and memory in the same way. `tlsSocket`, `tlsConnection` and `whenReady` are gone, and
no socket belongs to Asio any more, except within `AsioReactor`.

| | Before | After | |
| --- | --- | --- | --- |
| Speed and memory of clients that are served directly | | the same | Six kinds of requests, at most 2% apart. 2.3 KiB on the heap for an idle client |
| Memory of the gateway for a client that it copies for | 18 KiB, 146 counted | **2 KiB** | Idle after it has worked, 2,000 clients |
| The same for one that was handed over | 5.4 KiB | **1.8 KiB** | |
| Cycles of a gateway that copies, `getattr` and writing 4 KiB | 44,600 and 55,600 | 34,700 and 44,500 | 20% less |
| The same, writing and reading 256 KiB | 540,000 and 814,000 | 521,000 and 793,000 | 3% less |
| 400 clients at work through a gateway with 16 MiB | 59 served | **all served** | Buffers were counted for each client, idle or not |

Medians of two or three rounds on one small core of an i7-1370P. The goal was only that nothing changes.

What was found on the way:

- **The kernel never encrypted a connection that was handed over.** The offer has a field for that, but since `TLS2` no
  gateway set it. So all users behind a gateway missed files that are sent without copying, and threads that send. A
  test looks at it now.
- **Accepting 16 clients in a turn doubled the memory** of all clients, as many more handshakes overlap. One in a turn, as
  before, is as fast: the handshakes take the time. The limit for those is step 5.
- **A Unix socket that another process has shut down** is reported by `epoll` for ever, although `accept` only says that
  nobody is there. The listener would have used all of the processor. It is an error now, tried again with pauses.
- **A server that has too many who wait** was taken for connected, and then the connection failed. It is tried again now.

Tested as step 3, and with 400 clients that work through a gateway of each kind for 25 s while 1,000 others are killed and
the gateway reads its certificates again five times: no request stays without an answer, and the sanitizers find nothing.
**Not tested:** a gateway of an older version with a new server, and load on macOS and Windows.

**Step 5 is done** (28 December 2026): `handshakeGate`, and `TlsSealer` in `tlsLink`. What it had to reach:

| Storm of 100,000 clients at once, who give up after 30 s | Handshakes that began | Finished |
| --- | --- | --- |
| 1 GiB of memory, 910 places, three rounds | 15,868, 16,186, 15,277 | **97%, 100%, 100%** |
| 256 MiB, 227 places, three rounds | 3,772, 4,263, 4,651 | **100%** each |

These were on a laptop that ran on battery beside another load test, so only the shares mean something. With full power
and 1 GiB, 38,000 of the 100,000 got in within 30 s and 26,600 before this step, with 102 MiB instead of 473 at most. The
others have to try again: one processor can not do more. If they wait for two minutes, 83,670 get in. The rest never got
past the queue of the kernel, which is full.

| | Before | After | |
| --- | --- | --- | --- |
| Memory of 5,000 clients that stop half way, with 16 MiB allowed | 362 MiB | **16 MiB** | None of it was counted |
| Cycles for a `getattr` with TLS | 31,400 | 27,400 | The library encrypts, until a client reads something large |
| The same, reading 4 and 64 KiB | 68,600 and 258,000 | 60,700 and 185,000 | |
| The same, reading and writing 256 KiB | 627,000 and the same | 628,000 and the same | |
| A gateway that copies, reading 256 KiB | 804,000 | 579,000 | It never uses the kernel now |
| `getattr` in a second, while 16 clients read 256 KiB, four threads, library | 34,200 | **87,200** | They read 2,240 MB/s instead of 1,200 |
| The same if the kernel encrypts | 46,000 | 49,100 | 1,292 MB/s instead of 1,235 |

What is different from the plan:

- **The limit depends on the memory,** a sixteenth of it, and is counted. 256 places were 18 MiB, more than a small server
  has in total, and few for a large one.
- **How long a client can keep its place depends on how many finish.** With 3 s for everybody, silent clients kept honest
  ones waiting for 15 s, and each shorter time that helped against them threw out honest ones in a storm.
- **The kernel is not worth it for large reads here.** On loopback, with files in memory, the library takes fewer cycles
  than the kernel on a small core (576,000 against 636,000 for 256 KiB) and as many on a large one. And with threads, it
  is much faster, as above. The default is still the kernel. That should be measured again on a real network and on
  a Pi before it is changed.

Tested as step 4, with threads that send and with little memory, the library and the kernel. **Not tested:** the storm on
a Pi or over a network, and load on macOS and Windows.

**Step 6 is done** (29 December 2026): `Server` with nothing of Asio in it, and apsiod on it. What it had to reach:

- **More than 65,535 clients:** 88,116 were connected to one endpoint at a time. `max-clients` can be 16,777,216, and a
  daemon that is not allowed to open as many files does not start. A million were not tried with it.
- **A turn does not go through Asio:** a `getattr` of a client that is alone took six system calls, and takes four:
  `epoll_wait`, `recvfrom`, `fstat` and `sendto`.

| Thousand cycles for a request with TLS | Step 5 | Step 6 |
| --- | --- | --- |
| `getattr`, 1,024 clients, small core | 26.7 | 26.6 |
| `getattr`, one client, large core | 16.0 | **14.9** |
| Writing 4 KiB, small core | 60.2 | **56.3** |
| Writing 256 KiB, small core | 458 | 453 |
| Reading 256 KiB, small core | 625 | 628 |
| Memory for an idle client, all included | 6.2 KiB | 6.3 KiB |

Medians of three rounds, in turns with step 5, on the same laptop. In a storm of 100,000 clients on one core, three times
in turns, 30,100 to 32,600 got in within 30 s, and 28,500 to 29,900 with step 5.

What is different from the plan:

- **The server runs on the main thread of apsiod,** and signals and `MemoryGuard` on a second one, not the other way round.
  All that was measured about giving memory back was with the server on the main thread.
- **`clientCount`** was added, as the `takeStats` of the memory guard would have reset the peaks for the metrics.

Tested with all tests in six variants (both compilers, with Asio, without TLS, and both sanitizers), and with the daemon
as in step 4, with both kinds of gateway, with 16 MiB, and with the library and the kernel. The sanitizers found nothing
in the library. One showed that apsiod has to ignore `SIGPIPE`, which it does now.

**Found on the way, and not caused by this step:**

- **Healthy clients that were idle could be taken for dead.** The kernel sent the probes of TCP (after 60 s, then up to
  six, 10 s apart) in bursts of thousands, as its timers are only exact to some seconds. Over loopback, whose queue holds
  1,000 packets, 1,012 of 30,000 idle clients were closed after two minutes. Nobody was closed on the Pi with 500,000, but
  a queue on the way can be too short there too. *Fixed since:* the shard spreads the probes, see
  [Listening](../design.md#listening). With 60,000 idle clients over loopback for 140 s, the server of step 6 closed
  1,222 of them: up to 8,689 probes went out within 0.1 s, and 190,848 packets were dropped. Now none is closed, and none
  dropped. The server takes 0.7 % of a core for that, before it was 0.1 %. 83,879 others were all still there after almost
  two hours, with 115 to 202 probes in each 0.1 s.
- **`MemoryGuard` is too slow for a small service with `MemoryMax`:** 40,000 clients that all write 64 KiB over
  loopback at once ended a daemon with 1 GiB, with step 5 as well. The test that apsiod asks for, 100,000 writers on a
  real network, was not repeated.
- **To read the certificates again ends connections in the middle of their handshake.** They have to try again.

**Not tested:** steps 4 to 6 on a Pi or over a network, and load on macOS and Windows.

What comes after this plan: several shards with one thread for files, for which nothing here has to be changed again,
and io_uring, which replaces `Reactor` and the `recv` of the shard.

**From the load tests of step 2:** file descriptors were the next limit after memory. A client that had a file open took
two, and one that worked on a file of its own four. Since then, libkasofs shares the descriptors of files that are only
read, so an idle client takes one, and a client that works about three. Locks are no obstacle, as they are in our own table
and not on descriptors. The `EIO` that we saw without any left was not the answer to creating a file, but to a clunk of a fid
that a walk had not made. It is `EBADF` now.

**Found on the way, and not part of this:** each change to a file calls every session that asked for news, on the thread
of the server (`Vfs::changed`), and to end such a session searches the list of all. With many such clients, that is what
will limit writes. News needs an index by file before there are a million of them. That belongs to the step with several
shards, as news has to be passed between them then anyway.

## Decisions

| | Proposed | Why, and what else |
| --- | --- | --- |
| Break the public interface | Yes, in step 6 | libapsio exists for apsiod. Two interfaces would keep the old session's objects alive |
| macOS and Windows | Kept in step 6 too | It costs about 100 lines with Asio, in one file, and the tests run there. apsiod itself only runs on Linux, so to drop them would be fair too |
| Give keys to the user's server when a connection is handed over | Yes | That server can read all of the connection already. Otherwise there have to be two ways to receive |
| Keep facts of a certificate, not the certificate | Yes | To keep it would take some 500 bytes more, and to verify a million again takes minutes |
| Who reviews the TLS code | Open | Not needed to begin, but needed before a release |

**Not chosen:**

- **To keep OpenSSL's connection** and let it free its buffers: that is what we do now, with 33 KiB.
- **To let the kernel decrypt:** whole records then wait in memory that we can neither count nor limit.
- **`SSL_set_quic_tls_cbs`** of OpenSSL 3.5, which also gives out secrets: we would have to read and write the records
  of the handshake too, so there would be more code of our own, not less.
- **Coroutines:** each session would have a frame on the heap that refers to buffers, which is what we want to get rid
  of.
