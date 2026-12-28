# Examples

- [quickstart](quickstart.cpp): the program of the [README](../README.md). It serves one in-memory file on a Unix socket.
- [mock-9p](mock-9p.cpp): serves the regular files named on its command line, read-only, and a RAM file system where
  clients can create files.
- [tls-9p](tls-9p.cpp): serves a RAM file system, or on Linux a directory, over TLS, to users with a certificate. [Serving over TLS](../docs/tls.md)
  shows how to make the certificates and run it.

They share [threadPool.hpp](threadPool.hpp), threads for the disk and to send, [signals.hpp](signals.hpp), to wait for
Ctrl-C, and [consoleLog.hpp](consoleLog.hpp).

On a Unix socket, the first two let users of this host attach as themselves only. Over TCP, `mock-9p` believes any
client that names an account of this host: run it that way only where every client that can connect is trusted.

## Building

From the root directory of the project:
```shell
make examples
build/Release/bin/mock-9p tcp:127.0.0.1:5640 README.md
```
