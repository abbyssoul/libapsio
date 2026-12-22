# libapsio
[![CI][ci-shield]][ci-link]
[![License][license-shield]][license-link]

[ci-shield]: https://github.com/abbyssoul/libapsio/actions/workflows/ci.yml/badge.svg
[ci-link]: https://github.com/abbyssoul/libapsio/actions/workflows/ci.yml
[license-shield]: https://img.shields.io/badge/License-Apache%202.0-blue.svg
[license-link]: https://opensource.org/licenses/Apache-2.0

The reference [9P](http://9p.io/sys/man/5/intro) file server.

libapsio puts the family together: [libstyxe](https://github.com/abbyssoul/libstyxe) parses and writes 9P
messages, [libkasofs](https://github.com/abbyssoul/libkasofs) provides the file tree that is served, and
[Asio](https://think-async.com/Asio/) does the asynchronous network I/O. An application builds a `kasofs::Vfs`,
hands it to an `apsio::SimpleServer` and listens on a dial string such as `tcp:127.0.0.1:5640`.

- **Protocols.** Each connection negotiates 9P2000 or one of its extensions; an unknown "9P2000.x" proposal falls
  back to 9P2000. Errors are reported the way the dialect expects: a message, an errno code, or both.
  - **9P2000.u:** stat records with numeric owner ids, errno codes in errors, attach with a numeric user id.
    Special files (symbolic links, devices, pipes, sockets) can not be created.
  - **9P2000.e:** short reads and writes of a file by path, without open and clunk. A short read returns files of
    up to 8 KiB, and a short write replaces the file's content. Sessions are not kept after their connection
    closes, so session resumption always fails and the client attaches anew, as the extension provides for.
  - **9P2000.L:** the Linux file operations: `lopen`, `lcreate`, `mkdir`, `getattr`, `setattr`, `readdir`,
    `statfs`, `fsync`, `unlinkat`, `renameat`, `rename` and `link`. `rename` replaces a file that has the new name,
    as rename(2) does, but only within a directory: moving between directories is `EXDEV`, which Linux handles by
    copying. Locks are granted without being enforced. Symbolic links, device nodes and extended attributes are
    not supported (`EOPNOTSUPP`).
- **Sessions.** `version`, `auth`, `attach`, `walk`, `open`, `create`, `read`, `write`, `stat`, `wstat`,
  `clunk`, `flush` and `remove` are served from the VFS.
- **Creating files.** `create` always makes directories. A VFS can hold files served by several drivers, so
  regular files are created only when `Server::Config::newFileKind` names the driver and node type for them.
- **Opening files.** `OTRUNC` empties a file first and needs write permission to it. `ORCLOSE` removes the
  file when its fid is clunked and needs write permission to its directory.
- **Changing files.** `wstat` renames a file within its directory and changes its length, permissions or
  modification time. Checks that can be made in advance are made before anything changes. The owner and group can
  not be changed.
- **Walking.** `..` walks to a directory's parent, but never above the tree the session attached to. A walk that
  fails part way is answered with the qids of the elements that exist, as 9P requires.
- **Trees.** `attach` selects the directory that `aname` names as a path from the root of the VFS, such as
  `/home/alice`; an empty `aname` selects the root.
- **Qids.** A qid's path is made of the node's id, so it is unique across the files of every driver, and its
  version changes when the file's content does.
- **Authentication.** An `Auth::Policy` maps users and trees to an authentication `Strategy`.

- **Ill-formed requests close the connection.** Once a dialect is negotiated, a request it does not define, or one
  that the session's state does not allow (such as a walk before attach), is ill-formed. The server closes the
  connection without a response: a client that does not send well-formed messages can not be expected to
  understand an error, and a fuzzer or an attacker should not get server resources or feedback. A well-formed
  request that fails, such as a walk to a missing file, is answered with an error and the session goes on.

Not implemented yet: moving files between directories, and session resumption for 9P2000.e.

```cpp
asio::io_context iocontext;
auto server = apsio::SimpleServer{iocontext, vfs};
apsio::Server::Config config;
config.newFileKind = apsio::Server::NodeKind{ramFsId, kasofs::RamFS::kNodeType};  // Optional
auto listener = server.listen(dialString, mv(config));
iocontext.run();
```

See [examples/mock-9p.cpp](examples/mock-9p.cpp) for a server that serves files named on its command line.

## Building

The build uses [Conan 2](https://docs.conan.io/2/installation.html). libsolace, libstyxe and libkasofs are not on ConanCenter in their
current form, so export their recipes into the Conan cache once before the first build:
```shell
bash ci/export-deps.sh                 # clones the dependencies into build/deps
DEPS_SOURCE=.. bash ci/export-deps.sh  # or uses sibling checkouts
```
To build and test the Conan package itself: `conan create . --build=missing`.
```shell
./configure --enable-debug --enable-sanitizer
make test
```
