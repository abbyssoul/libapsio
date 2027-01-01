# Server design

libapsio connects three parts: libstyxe parses and writes 9P messages, libkasofs holds the file tree, and an event loop
does the I/O. This document follows a connection from the configuration of the server to its end.

## Execution model

A `Server` does its work on **one thread**, the one that calls `run`. The server, its VFS, listeners and sessions
share state without locks, so use them only from that thread. Drivers, account lookups and the sinks for the log and metrics run
on it too, except for the content and the names of files: a slow one delays every session.

- **Another thread** can call two functions at any time: `stop`, and `post`, which has the thread of the server run a
  `Task` soon. An application changes something with such a task, such as reading the certificates again. A task is an
  object of the application, so to post one can not fail. Tasks run in the order in which they came.
- **An application with a loop of its own** calls `turn` instead of `run`: it serves those who want something, waits for
  others no longer than it is told to, and returns.
- **No Asio in the interface.** Whoever uses the library needs neither its headers nor its version of it.

A session reads a request, handles it, sends the response and reads the next one. If a read, write or `fsync` has to wait
for a disk, a thread of the application does that, if it gave the server any, and the session reads the next request at
once:

- **What is handed over:** only `kasofs::SharedContent`, which does not refer to the VFS, and a buffer that nothing else
  uses meanwhile. A driver without `share`, such as `RamFS`, is used on the server's thread. So is data that the kernel
  has in memory already, as handing it over would take longer than to read it, unless it is 128 KiB or more: to copy that
  would delay all other clients.
- **Names too:** to open, create, link, rename or remove a file waits for the disk in the same way, for example when the
  journal of the file system is busy. A thread does that with a `kasofs::Vfs::Operation`, and the server's thread
  finishes it: it alone uses the tables of the VFS. The session reads no further request until then, as the next one is
  to find what this one leaves. Other sessions go on, and so do reads and writes that began earlier.
- **Without a copy:** a read of 128 KiB or more from a disk goes through a pipe to the socket, see
  [Sending files without copies](#sending-files-without-copies).
- **Order:** responses are sent as they become ready. A client that needs an order between reads and writes waits for
  a response first. `fsync` waits for the writes of the session that arrived before it. So do requests that change
  attributes, as a late write would change the time again, and until then nothing after them is read: one slow write
  can hold up the session this way, but only for clients that did not wait for it. Everything else takes effect in the
  order of arrival, so a client can send `walk`, `open`, `read` and `clunk` of a new fid together, in one round trip.
  A client can ask whether this holds, see [ordered requests](ordered-requests.md).
- **`flush`** cancels nothing: it is answered after the request it names, as 9P allows.
- **`version`** ends the session. Work that has not begun is dropped, the rest is waited for, and nothing but the
  `version` is answered. A disconnect drops work in the same way, so a late write can only be one that had begun. Work on
  names is not dropped: it was asked for in order. Other clients are told of it as usual.
- **A tag that is in use** makes a request ill-formed.
- **Limits:** a session works on `maxRequests` at once.

### Ownership of a request

Each request slot stores its file operation and the views of its buffers in place. The posted job keeps
the session and its slots alive. The worker drops its reference to the file before posting the result,
even if the client left or the driver threw. A large read keeps its pipe in the slot through the last
send. Only an empty, intact pipe returns to the pool.

Outstanding writes link to the previous unfinished write. An `fsync` remembers the latest write when
it arrives. As writes finish, the session updates those links until the `fsync` can run. This needs
one link per slot, regardless of how many writes are outstanding.

While a session waits for a large buffer, the pool holds a reference to that session. The session
keeps the header and the receiving slot. The change feed borrows its owning session for synchronous
notifications. The file operation and these callbacks need no separate heap storage. Neither
does a job: it is a `Task`, with the link for the list that it waits in. So to give it to a thread of the application, and
to tell that it is done, can not fail.

Sessions that wait for a buffer form a queue through links of their own, as each waits for one at a time. A buffer that is
given back wakes the shard, which serves the first of them. So neither to wait nor to be served can fail because the system has no memory left.
[Allocations](investigation.md) has the measurements.

### Threads of the application

The library starts no threads. The application decides how many there are, and passes them to `Server::make` as
`Workers`: two implementations of `Executor`, whose only function is to run a `Task` on another thread. The examples
have [a simple one](../examples/threadPool.hpp). Without them, the server does everything on
its own thread, which is enough for files in memory.

- **`files`** wait for disks, so there can be more of them than processors. apsiod has 16 unless it is told otherwise.
- **`sends`** send the responses of 128 KiB or more, on Linux. When the kernel encrypts, that is most of the work of a
  large read, and several processors can share it, while the server's thread goes on with small requests. They never
  wait for a client: when the socket is full, the server's thread waits for it, and then hands over the rest. When
  the library encrypts, they do that too: the thread borrows a `TlsSealer`, which has ciphers and 64 KiB for records.
- **Two of them**, because threads that wait for a slow disk would leave none to send. They can still be the same.
- **Order of a session:** one response is sent at a time, whichever thread sends it.
- **When a session ends** while a thread sends for it, the socket is shut down at once, but closed only when that thread
  is done. Its descriptor could otherwise be that of another client by then, who would get the data.
- **Changed keys:** with TLS 1.3 a client can ask for new keys at any time. The server's thread notices while it
  receives, but the answer waits until no thread sends, as only one can use the keys for sending.
- **Lifetime:** the threads have to work until the server has ended, which waits for what they do for it. So `run`
  returns, and a server is destroyed, only when no thread uses anything of it. Declare the pool before the server. When
  a disk does not answer, the server does not end either.

Everything else that touches a disk still runs on the server's thread: lookups, listings, and changes of attributes,
which include the size. So do `wstat`, the short requests of 9P2000.e, and the removal of a file that was opened with
`ORCLOSE`. These are short unless the disk is very slow or not reachable.

To close a file can take as long as to remove it: the disk frees a removed file only when nobody uses it any more. The
driver is not part of this library, so the application has to give `kasofs::HostFS::make` a function that closes files on
its threads. Without one, that is done on the server's thread.

### Files that are waited for

A file can have nothing to give for as long as it takes, such as the next event of a device. A thread for each `Tread` of it
would soon be all of them. So a driver can let requests wait without one, with `kasofs::Filesystem::wait`:

- **A `Tread`** waits if `readAtOnce` has nothing, and **a `Tfsync`** until the driver has done what it accepted before. If
  there are writes of the session that threads still work on, the sync begins to wait after them.
- **Such a request is a `ParkedRequest`** in its session. It uses no thread and no message buffer, and is none of the
  `maxRequests`. A session can have 64, and what is beyond that fails with `EBUSY`. Its memory is counted, with 256 bytes
  for what the driver keeps.
- **The driver has a descriptor** that is readable when waits are over. `DescriptorWatch` has the Reactor wait for it, as long
  as there are requests that wait for that driver. Everything else is done by the server's thread.
- **The answer to a `Tread`** has 8 KiB at most, whatever was asked for. Nothing is read before there is room to send it, as an
  event can not be read twice. If another reader was faster, the request waits again.
- **They end early** with `EINTR` by a `Tflush`, which is answered after them, and with `ECANCELED` by another `Tattach`. A
  `Tclunk` or `Tremove` of its fid does that to a `Tread` only: a client can send write, sync and clunk together. When the
  session ends, they are dropped at once, and do not hold up the end of the server.
- **There is no time limit,** and a session that waits is not idle. `ServerStats::parked` has their number.

On Linux, a program can only be interrupted in such a request by a signal that ends it. Linux also gives a program nothing of a
short answer before it has asked for the rest, so a driver has to end its file once after each, see [what Linux
does](proposals/parked-requests.md#what-linux-does). `test/vm/run.sh` tests both. Windows can not wait for descriptors
of drivers, so there the driver is not asked, and threads are used. See the
[proposal](proposals/parked-requests.md) for the reasons.

## Configuration

`Server::Config` is given to `listen`, so each listener of a server has its own.

| Setting | Default | Effect |
| --- | --- | --- |
| `authPolicy` | denies everyone | Who can attach, see [Authentication](#authentication) |
| `newFileKind` | none | Driver and node type of the files clients create. Without it they can create only directories |
| `maxConnections` | 32 | A connection over the limit is closed at once. With TLS, it counts when its handshake is done |
| `maxConnectionsPerUser` | none | The same for each user, by the name in the certificate. So one user can not lock out others |
| `backlog` | 4096 | Connections the OS keeps waiting to be accepted: all clients come back at once after a restart. The OS can have a lower limit |
| `tls` | none | Certificates of a `tls:` endpoint and of its users, see [TLS](#tls). Only such an endpoint has it |
| `forwardTo` | none | Directory of Unix sockets to pass TLS connections to, see [Forwarding](#forwarding) |
| `gatewayUid` | none | The user that a forwarding process runs as, which can hand connections over |
| `maxMessageSize` | 1 MiB | Largest message, header included. From `MinMessageSize` (256) to `MaxMessageSize` (16 MiB) |
| `maxRequests` | 8 | Requests of a session that are worked on at once |
| `maxFids`, `maxLocks` | 4096, 256 | Per session. See [Files on a disk](#files-on-a-disk) for clients that cache |
| `maxExchanges` | 8 | Authentication exchanges per session, until they are clunked |
| `maxExchangeSize` | 16 KiB | Data of one exchange, both directions together |
| `maxAuthFailures` | 3 | Failed attempts per connection. When it tries again after that, it is closed |
| `authTimeout` | 60 s | Time to attach, however busy the client is until then, and to complete an exchange |
| `requestTimeout` | 30 s | Time to send each request until attached, and to take a response |
| `stallTimeout` | 120 s | Longest pause while a request of an attached session arrives. One that takes longer in total needs 1 KiB/s on average |
| `idleTimeout` | none | Time an attached session may go without a request |
| `logsMessages` | off | Write the type, size and tag of each message to the [log](#log), as `LogLevel::Debug`, for debugging |

## Log

The library writes to no terminal or file. The application implements `apsio::LogSink` and gives it to the server, which
passes on each line with its level. Without one, nothing is logged.

- **A sink must not wait.** It is called by the thread that serves all clients, and they wait as long as it takes. With
  `std::clog` as the sink and nobody to read it, a server stopped answering everybody. `ConsoleLog` in the examples does that, so it
  is only good for examples. [apsiod](https://github.com/abbyssoul/apsiod) queues the lines for a thread of its own.
- **Logging never fails.** A line is formatted into 1 KiB on the stack, and is cut if it is longer. If memory runs out,
  which the text of some errors needs, the line has only its fixed part.
- **Lines about a client on a network begin with its address and port**, such as `192.0.2.1:40123: Attach allowed: ...`.
  So all lines of a connection can be found, and lines that are equal otherwise are not taken for one: Loki drops a line
  if it has another one with the same text and time. The address is first, so a client can not fake it. Clients on the
  same host have none.
- **Clients choose some of the text**, such as the name they attach with. Its length is limited, and control characters
  are replaced, so that nobody can forge a line.

## Metrics

The application can also implement `apsio::MetricsSink`, in [metrics.hpp](../include/apsio/metrics.hpp). It is told of
each request once its answer is sent, with its type and how long each part took, of each TLS handshake, and of clients
who come, are refused or fail. Without one, nothing is measured, and the clock is not read.

- **The same rule as for the log:** it is called by the thread that serves all clients, so it must not wait.
- **A request begins when it has arrived whole.** While it waits for memory for a large message, that is counted apart,
  as `memoryWait`. It ends when the system took the last byte of its answer, so a client that receives slowly makes it
  longer. Look at the time on the thread for files to judge the disk, not at the total.
- **`receiving` is the time before that**, from when the beginning of a request was there, and memory for the rest. It is
  0 for a request that arrives at once, as small ones do. When a network is full, uploads take long here, and nowhere
  else.
- **Queues are counted, not reported.** `Server::takeStats` tells how many sessions there are, what waits for threads,
  memory or its turn, and the most since it was last asked. Call it on the thread of the server, and from one place
  only, as it begins the peaks anew.
- **Requests that have waited are left out:** reads of news about changes, locks, and files that are waited for. That can
  take days.
- **A connection that a gateway handed over is not a handshake** of the server that gets it. The gateway counts it.

## Listening

`Server::listen` validates the endpoint, binds it and starts to accept connections. A TCP port is a decimal number up
to 65535, and 0 lets the OS choose. The path of a Unix socket must not exist. The listener removes the socket when it
ends with the server, after checking that the path still names the socket it made.

A Unix endpoint can use a socket that exists already, such as one that systemd passes to a service, with
`inheritedSocket`. Then the listener leaves its file alone.

Clients can vanish without a word, such as in a power cut. So the OS asks silent TCP clients about once a minute whether
they are still there (keepalive), and ends the connection if there is no answer for another minute. A client that is only
quiet answers without noticing.

On Linux, the shard says when a client is asked. The kernel's own timers for a minute are only exact to 4 s, so clients
that connected together were all asked at the same moment. Thousands of these probes did not fit into a queue of 1,000
packets, and healthy clients were taken for dead. Now each slot of the shard has its turn at a fixed time within 65 s
(`ProbeSchedule`). Then `TCP_KEEPIDLE` is lowered to 10 s, and the kernel at once sends a probe if the client was silent
for longer. 5 s later it is set to 80 s again. So this takes two system calls for each client in 65 s, and no memory. The
kernel still repeats what is not answered every 10 s, and asks by itself if the shard is more than 14 s late. Other
systems use their own timers only.

A TCP port can be used again at once after a server has stopped (`SO_REUSEADDR`), but not while one listens on it.

An error to accept, such as running out of file descriptors, is logged as `LogLevel::Failure`. The listener
tries again after a delay that grows from 10 ms to 1 s. It stops only when the server does.

The listener is a member of the [shard](#processing-a-request), like a session, and accepts one connection in each turn.
It pauses while 256 clients [wait for their handshake](#how-many-handshakes-at-once): the others wait in the queue of the
system, where their time has not begun.

TCP connections have `TCP_NODELAY` set. A response is written at once, so delaying it can not save a packet. It only
makes the client wait.

## TLS

A `tls:` endpoint speaks TLS 1.3 and requires a certificate of the client. The handshake is part of the session: it
has `requestTimeout` and `authTimeout`, and no 9P is read before it succeeds. Only then the connection counts towards
`maxConnections`. Before, a few clients without a certificate could take all places, and nobody else got in. What
unfinished handshakes can take is limited in [another way](#how-many-handshakes-at-once).

A client is accepted in one of two ways:

- **Its key is listed** in `TlsConfig::pinnedKeysFile`, with the name of its user. Nothing else in the certificate
  matters.
- **An authority in `userAuthoritiesFile` issued its certificate** for the use by clients, it is valid now, and it is
  not revoked. Its subject alternative names have exactly one email address, `<user>@<userDomain>`. A second address,
  even in another domain, is refused as ambiguous.

The strategy `CertificateUsers` then compares that user with the name in the `attach`.

`Server::reloadCredentials` reads the files of all endpoints again and applies them to new connections. It also decides
again on the clients that are connected, and ends the sessions of those that would now be refused or belong to another
user. If a file can not be used, nothing changes. Expired certificates do not end a session by themselves.

A session does not keep the certificate for this, but a `TlsIdentity` of about 120 bytes: the user, the digest of the
key, the serial number, the end of validity, and a reference to the authority, which all of its clients share. The
signature was verified when the client connected, and does not change. So each authority is verified once, with OpenSSL
and the new files, and for each client there is only a serial number to look up. Whatever can not be decided ends the
session, and the client connects again: for example, when a key is not listed any more, but its certificate is good too.

There are no session tickets and no resumption: each connection verifies the certificate. It also lets the kernel's 9P
client take over a connection after the handshake, as it understands no TLS message but data.

### Handshake and records

OpenSSL only does the handshake, in memory, without the socket: `TlsHandshake`. It is created when the first bytes of a
client arrive, takes about 70 KiB, and is gone when it is done. It tells the secrets of the connection to the callback
that is meant for a log of keys, which is the only public way to get them. They are never written anywhere.

From then on, `TlsConnection` has the keys, and works with whole records: `TlsRecordReader` and `TlsRecordWriter`. These
know TLS 1.3 after a handshake and nothing else, and refuse whatever does not belong in a connection of 9P. OpenSSL only
provides the ciphers. All connections of a listener share its contexts and one buffer of 256 KiB, `TlsWorkspace`:
nothing stays in there when a function returns. What a connection has to keep is

- **a record that has arrived in part.** It is only allocated while there is one, but always counted: a healthy client must
  not be closed because the network has cut a record, and there is no memory;
- **a record that the socket did not take whole.** Its number is used up, so it has to be sent as it is.

A client can ask for new keys. The answer is sent before the next data, whoever sends that.

### How many handshakes at once

Anybody can begin a handshake, and each takes 72 KiB. Without a limit, 5,000 connections that stopped half way took 362
MiB of a server that was allowed 16. So each handshake needs a place (`HandshakeGate`), and its memory is counted. All of
them can take a sixteenth of the memory: 14 at once with 16 MiB, 227 with 256 MiB. Others wait in the order in which they
came, without any of that memory.

Clients that begin a handshake and then stay silent would keep others out. So while somebody waits, a client can lose
its place, if nothing from it has arrived:

- **After 3 s** at first.
- **Sooner if few finish.** Each client that loses its place takes 45 ms off that time, or more if there are few places,
  and each that finishes adds a third of that, between 250 ms (1 s with many places) and 3 s. So it is long when many
  honest clients come at once, and short when somebody attacks. An attacker can not finish without a certificate. No
  fixed time was good for both: with 250 ms, 17% of the clients of a storm lost their place, and with 500 ms and 64 MiB
  no honest client got in beside 5,000 silent ones.
- **After 10 s in any case,** as a client can send its handshake byte by byte.

At most 8 handshakes begin in one round, so that those who are connected do not wait long. Clients that have gone away
while they waited cost no handshake.

**The limits of this:** with 16 MiB and 14 places, 5,000 silent connections do keep honest clients out, and 300 delay them
by 6 s. Whoever expects that needs more memory, or a firewall that limits connections. And if clients need long to reply,
the places limit how many come in: 227 with a reply after a second are 227 clients in each second.

**Nobody but its author has reviewed this code yet. That has to be done before a release.**

### Encryption by the kernel

After the handshake, the library encrypts. On Linux, the kernel gets the keys for sending with the first answer of 128
KiB or more, if `TlsConfig::usesKernel` is set, as by default, and the module `tls` is loaded. A process without
privileges can not do that: `modprobe tls`, or let systemd do it. Otherwise the library goes on. The log tells both. The
keys are only given away when nothing is left to be sent, and there is no way back. It does not matter how OpenSSL was
built.

The gain is in reads without copies. For small messages, the kernel takes more time than the library: 13% for a
`getattr`. So clients that never read large files do not use it, and a gateway that copies does not either. When a client asks for new keys, the kernel gets them too.

**Linux before 6.14 takes keys only once,** and a client that asks for new ones would have to be disconnected. `mount.9ps`
asks after 64 GiB at most, so its mounts ended. Therefore the server looks when it reads its credentials, with a connection
to itself, whether the kernel can do it, see `probeKernelTls`. If not, the library encrypts everything. A gateway decides
that for the servers of its users, which may not be allowed to use the network. The ends of very long connections are in
the [proposal](proposals/tls-key-renewal.md).

The kernel never decrypts. It would keep each record until it is whole. With some network cards, a packet that waits
keeps 32 KiB in use, and nobody counts that: 100,000 clients that wrote at once took all memory of a computer with
15 GiB. It is also slower: see [the measurements](proposals/reactor-session-tls.md#steps).

### Forwarding

A server can only use the files of a disk as the user it runs as. With `Config::forwardTo`, one port can still serve
many users: the listener does the handshake, and then a `GatewaySession` connects to the Unix socket that has the name
of the certificate's user, in the given directory. The server of that user listens there. There are two ways to go on:

- **Handing over.** If that server has `gatewayUid`, it gets the TCP connection itself over the Unix socket, together
  with its keys and what has arrived already. Then the forwarding process has nothing to do until the end, and zeroes
  its own copy of the keys when it ends. The Unix socket stays open: either side ends the connection by closing it. No
  support of the kernel is needed, but the offer tells whether it may encrypt. The server of the user could see all of
  this data anyway, so it learns nothing new.
- **Copying.** Otherwise it copies bytes, and does not read the 9P, and the server of the user does everything else as
  if the client was local. What one side does not take at once is kept, and nothing more is received from the other side
  until that is gone. An idle client takes no buffer. This always works: a server that does not know the offer closes
  the socket, and is connected to once more. The offer has a version, `TLS2`. The first one needed the kernel to have the
  keys, so a gateway and a server of different versions copy.

In both cases:

- **Trust.** That server sees the forwarding process as its peer. It has to accept that account, for its own user only.
  Whoever controls the forwarding process can act as any user with a socket, so it should have no other rights.
- **Waiting.** If too many wait to be accepted by the server of the user, the connection is tried again every 50 ms,
  for `requestTimeout`.
- **Names.** A user whose name is not that of a single visible file, or who has no socket, gets no session.
- **Limits.** `requestTimeout` applies to the handshake, to connecting, and to a client that does not take its
  responses. Everything else, such as the time to attach, is limited by the server of the user.
- **Reload** ends connections of certificates that are not accepted any more, as for other TLS sessions.
- **Stopping** the forwarding process ends the connections, also those that it handed over.
- **Cost.** After the start, a client that was handed over costs the gateway 2 KiB. Copying also takes 2 KiB for a client
  that is idle, and about as much processor time again as the server.

## Session states

```
              version              attach
Unversioned ----------> Versioned ----------> Attached
     ^                      |                     |
     +---- version refused -+------- version -----+
```

- **Unversioned:** only `version` is accepted, in a message of at most 8 KiB. The size agreed on is the smaller of the
  client's and the server's, and bounds every message in both directions, header included. A refused proposal is
  answered "unknown".
- **Versioned:** `auth` and `attach` are accepted, in the dialect that was negotiated, and `read`, `write` and `clunk`
  of the `afid` that an `auth` made.
- **Attached:** the session has one user, one tree and its fids. A `version` ends all of that and negotiates anew.
  Another `attach` replaces the user and the tree, and clunks every fid but those of `auth`.

A request that the state or the dialect does not allow is ill-formed. The connection is closed without a response. This
is deliberate: do not replace it with an error message.

A fid names a node together with the directory and the *link* it was reached by. A directory can hold several links to
one node, and another session can rename them, so the name itself is looked up when it is needed. An open fid keeps its
file usable after the last link is removed.

## Authentication

`Auth::Policy` finds the first rule that matches the user name and the `aname`, both compared as the client wrote them.
The rule's `Strategy` turns the name into a `kasofs::User`, whose permissions the VFS then checks. Without a matching
rule, `DenyAll` refuses. Each decision is logged.

A client can be identified in two ways, and a strategy implements at least one:

- **Without messages.** An `attach` with `NOFID` for its `afid` calls `Strategy::authenticate` with a `Claim`: the
  names the client gave, and what is known about its connection.
- **With an exchange.** An `auth` calls `Strategy::begin`, which makes an `Exchange`. It gets what the client writes to
  the `afid` and produces what the client reads, until it can name the user. An `attach` with that `afid` succeeds only
  then, and only for the same user name, uid and `aname`. The `afid` stays valid for further attaches until it is
  clunked. A strategy without an exchange answers `auth` with an error, and the client is to attach with `NOFID`.

An error, too much data or a timeout ends an exchange for good. The client is always told the same, the cause is only
logged. Failures are counted per connection, and a new `version` does not start the count over. A client can connect
again, so this slows guessing down but does not stop it.

| Strategy | Accepts |
| --- | --- |
| `DenyAll` | Nobody |
| `PeerCredentials` | A client on this host, as the user its process runs as |
| `CertificateUsers` | A client of a `tls:` endpoint, as the user of its certificate. Root only if `Root::Allowed` |
| `TrustedLocalUsers` | Any name that has an account on this host, without a proof |

`PeerCredentials` relies on what the kernel reports for a Unix socket: the user that the process ran as when it
connected. Some consequences:

- The client must give its user name. Rules match names, so a uid alone is refused.
- A client in another user namespace, such as a container, may be reported as the overflow user, usually `nobody`.
- The Linux kernel's 9P client connects as the user who runs `mount`, which is root. Accepting it for other users takes
  `Root::Anyone`, which trusts every process that runs as root to name any account.
- A session has one user, so a mount that attaches once per user (`access=user`) does not work: each attach would
  replace the one before.

`CertificateUsers` needs an account of that name on the host, for its ids and groups. The last point applies to it too.

## Files on a disk

A `kasofs::HostFS`, or any driver that keeps a tree, is mounted in the VFS. What it does and refuses is described in
[libkasofs](https://github.com/abbyssoul/libkasofs/blob/master/docs/desing.md#mounted-trees). For the server it means:

- **Users.** A `HostFS` lets in the user that the server runs as, and nobody else. Others can attach if the policy says
  so, but every request for these files fails.
- **Qids** have the inode number, so a file keeps its qid when the server restarts, and all its names share it. The top
  bits are a mark and the driver's id, which leaves 56 bits. File systems with larger inode numbers could give two files
  one qid.
- **Listings** of 9P2000.L do not look at each file, which makes them several times faster. So the version in their
  qids is always 0: `walk` and `getattr` tell it. A reply has at most 64 KiB, as others wait while it is made.
- **Fids** hold their node and its directory, so the VFS does not forget them.
- **Descriptors.** Each file that a fid names takes one descriptor of the process, whoever names it. All who have a small
  file open for reading share a second one, and for a large file up to 16. Each fid that is open for writing takes one of
  its own. Raise the limit of open files (`RLIMIT_NOFILE`, usually 1024) to match `maxFids`, as the example does. When it is reached,
  requests fail with `EMFILE`.
- **New files** get the permissions the client asks for, less the server's umask. 9P2000 and 9P2000.u also limit them by
  the permissions of the directory. 9P2000.L does not, as Linux applies the umask of the client.

### Sending files without copies

A large read of a file on a disk does not need a buffer. On Linux, a thread for files moves the pages of the file into
a pipe with `splice`. Then a thread for sends, or the server's own if there is none, sends the first bytes of the
response, and then the pipe to the socket.

- **Why a pipe, and not `sendfile`:** the response begins with the size of the data, which is only certain when the data
  is there, as a file can become shorter at any time. It also keeps the disk away from the server's thread.
- **When:** the driver supports it, 128 KiB or more are there to be read, and nothing but the kernel has to encrypt.
  Smaller reads are quicker with a copy. What does not fit into the pipe is copied too.
- **Whole:** a response is sent for as long as the socket takes data. When the kernel encrypts, 1 MiB can take more than
  half a millisecond, and other clients wait, unless there are threads to send. Sending 256 KiB at a time shortened
  that, but made large reads slower: up to a half over TCP, where nothing is encrypted, and 10-20% with TLS.
- **Pipes** are shared by all sessions, at most 32 of 1 MiB, as Linux limits their size for each user. Without a free
  one, a thread for files copies the data into the buffer of the response. A pipe that still has data when its session
  ends is closed, never used again.
- **Changes:** the data is that of the file at the time of sending, not of reading. If somebody writes to the file
  meanwhile, a client can get some of the new data, as with NFS.
- **Writes** are copied. `splice` from the socket to a file saved 15% of the processor time without encryption, but
  took 29% more with it: Linux still copies the data into its memory for files, and hands over one TLS record at a time.
  `O_DIRECT` and writing to a mapped file did not take less either.

### News about changes

A client that asks for it is told what others change, so that it can remember names and attributes for longer, see [News
about changes](change-news.md). This works for files in memory, and on Linux for those on a disk.

### Caching by the Linux client

With `cache=none`, the client asks for each part of a path again, and every request takes a round trip. Unpacking an
archive took 65 requests per file. With `cache=loose` the same kinds of work took from half to a seventh of the time, but the client
does not notice what others change on the server: use it only for files that nobody else changes. It also keeps a fid,
and so a descriptor of the server, for every file it has seen. Set `maxFids` higher than that number: past it, the client
can not reach any other file.

## Processing a request

A server has one `Shard` (`src/shard.hpp`), which is all that `Server` owns. It has everything
that sessions only need while they work: the `Reactor` that waits for sockets, a buffer for what is received and one for
answers, jobs for file threads, the clock and the large buffers. In each round, the shard takes finished jobs, asks the
Reactor for events, and lets each session that has something to do go on as far as it can (`ClientSession::advance`).
Whatever else happens only marks a session as ready. So an idle session has no buffer and no handler, and takes about 2 KiB.

On Linux the Reactor uses `epoll`. Elsewhere it uses Asio (`APSIO_ASIO_REACTOR` does so on Linux too, for tests). The
thread waits in the Reactor only, and other threads can wake it there. Small answers to requests that arrived together go out together,
at the end of the session's turn. Threads never touch a session: they get a `Job`, and give it back through a `TaskList`.

The session (`src/session.hpp`) receives requests, keeps their order and sends the answers. What a request
means is in `src/protocol.cpp`: its handlers change the state of the session (fids, files, locks, the user) and write the
answer. They know nothing of the connection, and use only the few functions of `RequestContext` of the session. Keep it
that way: see the [plan](proposals/reactor-session-tls.md) for what it is needed for.

A request has exactly one response. Handlers write into a buffer limited to the negotiated size, and only a complete
frame is sent. If a handler fails after it began to write, the partial response is discarded and replaced by an error in
the format of the dialect.

Responses of more than 8 KiB to other computers take turns: 64 sessions send at a time, the others wait in line
(`SendGate`). If thousands began at once, their first packets would not fit into the transmit queue of the network card.
Linux drops a connection that loses all of them after a few seconds, and the client is never told. A turn ends when the
client has acknowledged nearly everything, or after half a second, so slow clients do not hold up others. The deadline to
take a response begins with the turn. Responses that wait are in the memory of the server, within its limit, and not in
that of the sockets.

The system delays the acknowledgement of what arrives by 40 ms or more, in case there is an answer to send it with. A
client that has paused can send about 14 KiB at first, and then waits for it. So 40 ms would be added to every large
write after a pause, and to handshakes. `prepareConnection` limits the delay to 2 ms, which needs Linux 6.15. On older
ones, the server asks for quick acknowledgements after each response when the kernel decrypts, which helps less: the
kernel does that for a few packets only. When the server is so busy that answers take longer than 2 ms, there are more
packets, which costs up to 8% of the smallest requests.

A handler either completes the response, enters a new session state, or fails in a way that has no response. The last
closes the connection.

So does running out of memory, whatever the session was doing. Other sessions and the listener go on: `Shard::guarded`
ends the session whose turn it is. To end it needs no memory, and what wakes the shard has its storage in advance. [Allocations](investigation.md#the-servers-own-thread) has the
reasons, and what it costs.

## Terminating a session

A session ends when the client disconnects, sends an ill-formed request or exceeds a deadline, or when the server
ends. All ways do the same: every fid is clunked, which closes its file, releases its locks and removes a file opened
with `ORCLOSE`, unless there is no memory to look up its name. Then the socket is closed. Locks of clients that ask for
it are [kept for 30 seconds](kept-locks.md), so that they can come back.

A thread may still work for it. Its job is then given back to the shard, which finds that nobody waits for it. While a
thread sends, it keeps the session's connection, and the socket is closed after that.

## Resource management

- **Order of destruction.** Whatever is given to `Server::make` has to outlive the server: the VFS, the memory manager,
  the threads, and the sinks. Declare them first. The server owns the rest, and ends it in `run` or when it is destroyed.
- **Message buffers** come from the server's `MemoryManager`. A session has some only while it works: a
  copy of the request and room for the answer if a file thread works on it, what the socket did not take, and what has
  arrived of an incomplete message or TLS record. For a larger message it borrows one from the server: for a write until the data is
  written, and for a read or a listing until the response is sent. So the memory depends on the work in progress, not on
  the number of clients. The server keeps up to 32 MiB of large buffers for the next messages, unless the memory is
  needed. Like pipes, they are shared by all sessions: a response only contains what was written for it.
- **Without memory** for a large message, sessions wait in line until others give some back. Each waits for one buffer
  at a time and reads no further request meanwhile, so requests stay in order, and a client that sends many does not
  keep others from their turn. A client that receives slowly keeps a buffer for `requestTimeout` at most. One that sends
  slowly can keep it for longer, as long as it sends 1 KiB/s and does not pause for `stallTimeout`. That is long: with
  30 s, healthy clients were closed when the network was full, as TCP waited longer after each lost packet. Only clients
  that have attached can borrow. If nobody has any and it still does not fit, the session ends. An eighth of the memory
  is not lent, for new sessions.
- **Small requests wait in the kernel** when less than a sixteenth of the memory is free: a session that holds nothing yet
  then does not receive, and has no deadline meanwhile. One that has received a part of a message goes on, as nobody else
  could free the memory of that part. Only if even that sixteenth is used up, a session ends.
- **A session counts its own size** too, about 1.9 KiB with a file open, and 72 KiB for OpenSSL during the
  [handshake](#how-many-handshakes-at-once). The manager does not allocate all of that, so `BufferPool::reserve` only
  keeps account. `TestTlsFiles.memoryOfSessionsIsCounted` compares it with what is really allocated. Sessions can take
  up to seven eighths of the limit. Then new ones are refused, and those that exist work on fewer requests at once, so
  that there is something left for large messages. Open files, and the data that waits in sockets, are not counted.
- **Before a client has attached**, its requests can not be larger than an authentication exchange needs: a larger one
  ends the connection. So strangers can not take the memory of others.
- **When the computer has too little memory,** the library does not notice, as only the application knows how much there
  should be. It can call `Server::refuseClients`, which closes new connections before anything is allocated for them, and
  `Server::shedClients`, which ends the newest sessions. Their connections are reset, so the system frees at
  once what it keeps for them. Neither allocates. Metrics count both, as `RefusedBusy` and `Shed`.
- **The limit:** `Solace::getSystemHeapMemoryManager()` allows 16 MiB together. Use a larger one to serve many clients
  that move large files at once. The C library may keep freed memory for the process, to use it again.
- **Standard containers** hold fids, open files and locks. They allocate as a client uses more of them, up to the
  configured limits. The size of the served files is limited by their driver, and the number of files and directories
  by the `maxNodes` of the VFS. The number of names is not limited: 9P2000.L clients can make many links to one file.
