# libapsio
[![CI][ci-shield]][ci-link]
[![License][license-shield]][license-link]

[ci-shield]: https://github.com/abbyssoul/libapsio/actions/workflows/ci.yml/badge.svg
[ci-link]: https://github.com/abbyssoul/libapsio/actions/workflows/ci.yml
[license-shield]: https://img.shields.io/badge/License-Apache%202.0-blue.svg
[license-link]: https://opensource.org/licenses/Apache-2.0

The reference [9P](http://9p.io/sys/man/5/intro) file server.

> **Experimental.** libapsio shows how the family works together and tests it. It can serve clients on a network over
> TLS and verify their certificates, but that is new and nobody else has reviewed it yet. Plain TCP protects nothing: do
> not use it on networks that you do not trust.

libapsio puts the family together: [libstyxe](https://github.com/abbyssoul/libstyxe) parses and writes 9P messages,
[libkasofs](https://github.com/abbyssoul/libkasofs) provides the file tree that is served, and
its own event loop does the network I/O, with epoll on Linux and
[Asio](https://think-async.com/Asio/) elsewhere. An application builds a `kasofs::Vfs`, makes an `apsio::Server` for it
and listens on a dial string such as `tcp:127.0.0.1:5640`. See [Quickstart](#quickstart) for
a complete program, and [docs/design.md](docs/design.md) for how the server works.
[apsiod](https://github.com/abbyssoul/apsiod) is a daemon built with it, to share files with other computers.

- **Protocols.** Each connection negotiates 9P2000 or one of its extensions; an unknown "9P2000.x" proposal falls
  back to 9P2000. Errors are reported the way the dialect expects: a message, an errno code, or both.
  - **9P2000.u:** stat records with numeric owner ids, errno codes in errors, attach with a numeric user id.
    Special files (symbolic links, devices, pipes, sockets) can not be created. Symbolic links on a disk are shown as
    files that can not be opened.
  - **9P2000.e:** short reads and writes of a file by path, without open and clunk. A short read returns files of
    up to 8 KiB, and a short write replaces the file's content. Sessions are not kept after their connection
    closes, so session resumption always fails and the client attaches anew, as the extension provides for.
  - **9P2000.L:** the Linux file operations: `lopen`, `lcreate`, `mkdir`, `getattr`, `setattr`, `readdir`,
    `statfs`, `fsync`, `unlinkat`, `renameat`, `rename`, `link`, `symlink` and `readlink`. `rename` replaces a file that
    has the new name, as rename(2) does. Moving to another directory works on a disk. In memory it is `EXDEV`, which
    Linux handles by copying, and so are symbolic links not supported there. `fsync` needs an open file, and succeeds
    only if the file's driver implements `sync`: others answer `EOPNOTSUPP`. So do device nodes and extended attributes.
  - **Promises:** a client of 9P2000.L can ask whether [requests are ordered](docs/ordered-requests.md), and to be [told
    what others change](docs/change-news.md). After a lost connection, it can get its [locks back](docs/kept-locks.md),
    and ask [what it has made](docs/lost-answers.md). All of this is experimental.
  - **Locks of 9P2000.L** are byte ranges, shared or exclusive, held by a process of a client. They conflict
    across the sessions of one server, and are released with their fid or connection. They are advisory: reads and
    writes do not check them. A request that would wait is answered "blocked", and the client is to retry.
- **Sessions.** `version`, `auth`, `attach`, `walk`, `open`, `create`, `read`, `write`, `stat`, `wstat`,
  `clunk`, `flush` and `remove` are served from the VFS.
- **Files on a disk.** On Linux, `kasofs::HostFS` serves a directory of the host for reading and writing, to one user:
  the one who runs the server. Symbolic links are never followed by the server, and nothing outside of the directory can
  be reached. See [Files on a disk](docs/design.md#files-on-a-disk) and the example [tls-9p](examples/tls-9p.cpp).
- **Several requests at once.** While a read, write or `fsync` waits for the disk, the server goes on with other clients,
  and with other requests of the same client. Looking up, listing, opening and changing the attributes of files do not
  have that yet.
- **Creating files.** Clients can always create directories, where permissions allow it. On a disk they can create files
  too. In memory, a VFS can hold files
  served by several drivers, so clients can create regular files only when `Server::Config::newFileKind` names the
  driver and node type for them.
- **Opening files.** `OTRUNC` empties a file first and needs write permission to it. `ORCLOSE` removes the
  file when its fid is clunked, or its connection ends, and needs write permission to its directory. An open file
  stays usable after its name is removed.
- **Changing files.** `wstat` renames a file within its directory and changes its length, permissions or
  modification time. Checks that can be made in advance are made before anything changes. The owner and group can
  not be changed.
- **Walking.** `..` walks to a directory's parent, but never above the tree the session attached to. A walk that
  fails part way is answered with the qids of the elements that exist, as 9P requires.
- **Trees.** `attach` selects the directory that `aname` names as a path from the root of the VFS, such as
  `/home/alice`; an empty `aname` selects the root.
- **Qids.** A qid's path is made of the node's id, or of the inode number of a file on a disk. It is unique across the
  files of every driver, and its version changes when the file's content does.
- **Authentication.** An `Auth::Policy` is a list of rules that map a user name and an `aname` to an
  authentication `Strategy`. The first rule that matches decides, and without a match access is denied.
  - `Auth::PeerCredentials` lets clients on the same host attach as the user their process runs as. The kernel tells
    who that is, for Unix sockets only.
  - `Auth::CertificateUsers` lets clients of a `tls:` endpoint attach as the user their certificate names.
  - `Auth::TrustedLocalUsers` accepts any name that has an account on the host, **without a proof**.
  - To verify clients in another way, implement `Auth::Strategy`: it can begin an exchange of messages on an `afid`.
    See [Authentication](docs/design.md#authentication).
  - A rule compares the `aname` as the client wrote it. It decides who can attach, and does not hide other parts
    of the tree: give each group of users its own VFS, or rely on file permissions.
  - **Windows** has no numeric user ids, so the library finds no accounts there: `PeerCredentials`,
    `CertificateUsers` and `TrustedLocalUsers` refuse everyone. Implement `Auth::Strategy` to let clients in. Owners
    are shown by number, and `inheritedSocket` is not supported.
- **Limits.** The size of `kasofs::RamFS` and the number of nodes of a `kasofs::Vfs` are set when they are made: a
  client that reaches them gets an error. `Server::Config` bounds connections, message size (256 bytes to 16 MiB, header
  included, 1 MiB by default), and the fids, locks, authentication exchanges and simultaneous requests of a session. A client has `authTimeout`
  to attach, and its connection is closed after `maxAuthFailures` failed attempts. A peer has `requestTimeout` to send
  each request until it is attached and to take a response. Once it is attached, a request that it began must not stop
  arriving for `stallTimeout`. `idleTimeout`, off by default, bounds the time between requests.
- **TLS.** A `tls:` endpoint speaks TLS 1.3 only, and only to clients with a certificate. The certificate is issued by
  an authority of yours, or its key is on a list, like `authorized_keys` of SSH. Certificates can be renewed and revoked
  while the server runs, which ends the sessions of users who lost access. See [Serving over TLS](docs/tls.md).
- **Endpoints** are `unix:<path>`, `tcp:<numeric address>:<port>` or `tls:<numeric address>:<port>`. The path of a Unix
  socket must not exist: the server never removes a file it did not create, so remove a socket left by a crash yourself.
  An IPv6 address is written in brackets, such as `tcp:[::1]:5640`. IPv6 is not covered by tests yet, see the roadmap.
- **Ill-formed requests close the connection.** Once a dialect is negotiated, a request it does not define, or one
  that the session's state does not allow (such as a walk before attach), is ill-formed. The server closes the
  connection without a response: a client that does not send well-formed messages can not be expected to
  understand an error, and a fuzzer or an attacker should not get server resources or feedback. A well-formed
  request that fails, such as a walk to a missing file, is answered with an error and the session goes on.

Not implemented yet: moving files between directories in memory, and session resumption for 9P2000.e. A server
with a configuration file, several users on one connection and full IPv6 support come next: see the
[roadmap](docs/roadmap.md). Linux mounts from a `tls:` endpoint with [`mount.9ps`](docs/tls.md#mount).

## Quickstart

This is [examples/quickstart.cpp](examples/quickstart.cpp), a server for one in-memory file:

```cpp
#include "consoleLog.hpp"
#include "signals.hpp"

#include <apsio/server.hpp>
#include <kasofs/extras/ramfsDriver.hpp>
#include <solace/output_utils.hpp>

#include <iostream>
#include <memory>
#include <thread>

#include <unistd.h>  // getuid


/// Serve one in-memory file on a Unix socket until interrupted.
apsio::Result<void>
serve(Solace::StringView address) {
	auto endpoint = Solace::tryParseDialString(address);
	if (!endpoint)
		return endpoint.moveError();

	// The tree to serve
	auto const owner = kasofs::User{getuid(), getgid()};
	auto vfs = kasofs::Vfs{owner, kasofs::FilePermissions{0755}};
	auto ramFs = vfs.registerFilesystem<kasofs::RamFS>(1024 * 1024);  // Keeps up to 1 MiB of data
	if (!ramFs)
		return ramFs.moveError();

	auto written = vfs.mknode(vfs.rootId(), "hello.txt", *ramFs, kasofs::RamFS::kNodeType, owner)
		.then([&](kasofs::INode::Id id) { return vfs.open(owner, id, kasofs::Permissions::WRITE); })
		.then([](kasofs::File&& file) { return file.write(Solace::StringView{"Hello, 9P\n"}.view()); });
	if (!written)
		return written.moveError();

	// Who can attach: nobody, unless a rule says so. This one lets anyone on this host attach as themselves. The kernel
	// tells who that is, so it does not work for TCP. What they can do then depends on the permissions of the files.
	auto rules = Solace::makeArrayOf<apsio::Auth::Policy::ACL>(
		apsio::Auth::Policy::ACL{{"*", "*"}, std::make_unique<apsio::Auth::PeerCredentials>()});
	if (!rules)
		return rules.moveError();

	apsio::Server::Config config{};
	config.authPolicy = apsio::Auth::Policy{rules.moveResult()};
	config.newFileKind = apsio::Server::NodeKind{*ramFs, kasofs::RamFS::kNodeType};  // Clients can create files

	// The server is declared after the VFS, so it is destroyed, and closes the files in use, before the VFS is
	auto log = ConsoleLog{};
	auto maybeServer = apsio::Server::make(vfs, Solace::getSystemHeapMemoryManager(), {}, &log);
	if (!maybeServer)
		return maybeServer.moveError();
	auto const server = maybeServer.moveResult();
	if (auto listening = server->listen(*endpoint, Solace::mv(config)); !listening)
		return listening;

	auto const signals = Signals{SIGINT, SIGTERM};
	auto stopper = std::thread{[&]() {
		signals.wait();
		server->stop();
	}};

	std::cout << "Serving " << address << std::endl;
	server->run();  // Returns when the server was stopped
	stopper.join();

	return Solace::Ok();
}


int main(int argc, char const* const* argv) {
	if (argc != 2) {
		std::cerr << "Usage: " << argv[0] << " unix:<path>\n";
		return EXIT_FAILURE;
	}

	auto const served = serve(argv[1]);
	if (!served) {
		std::cerr << "Error: " << served.getError() << '\n';
		return EXIT_FAILURE;
	}

	return EXIT_SUCCESS;
}
```

Run it in a directory that only you can enter:
```shell
make examples
dir=$(mktemp -d)
build/Release/bin/quickstart "unix:$dir/9p.sock"
```
Then use any 9P client, such as `9p` of [plan9port](https://9fans.github.io/plan9port/):
```shell
9p -a "unix!$dir/9p.sock" ls /
9p -a "unix!$dir/9p.sock" read hello.txt
```
Stop the server with Ctrl-C: it closes its sessions and removes the socket.

One thread serves all clients: the one that calls `run`. The server and its VFS are not synchronized, so use them only
from that thread. `stop` can be called by any, and `post` has the thread of the server run a task for another one. An
application whose thread has other things to do calls `turn` again and again instead of `run`.

The library starts no threads. A server of files on a disk should be given some, or a slow disk delays every client. The
application makes the pools, and decides how many threads there are. It implements `apsio::Executor` for them, which
is one function. The examples have [a simple pool](examples/threadPool.hpp):
```c++
auto fileThreads = ThreadPool{16};  // Wait for the disk
auto sendThreads = ThreadPool{4};   // Send large responses, and encrypt them
auto server = apsio::Server::make(vfs, memory, apsio::Workers{.files = &fileThreads, .sends = &sendThreads});
```
Both are optional, see [Execution model](docs/design.md#execution-model).

See [examples](examples/README.md) for servers that serve files named on their command line, or serve over TLS.

## Building

Use CMake 3.20 or newer and a C++23 compiler and standard library.
The build uses [Conan 2](https://docs.conan.io/2/installation.html). libsolace, libstyxe and libkasofs are not on
ConanCenter in their current form, so export their recipes into the Conan cache once before the first build:
```shell
bash ci/export-deps.sh                 # clones the dependencies into build/deps
DEPS_SOURCE=.. bash ci/export-deps.sh  # or uses sibling checkouts
```
TLS needs OpenSSL 3, which Conan provides. To build without it, use the Conan option `-o "&:with_tls=False"` or the
CMake option `-DAPSIO_WITH_TLS=OFF`. To listen on a `tls:` endpoint is then an error.

To build and test the Conan package itself: `conan create . --build=missing -s compiler.cppstd=23`.
```shell
./configure --enable-debug --enable-sanitizer
make test
```
