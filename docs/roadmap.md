# Roadmap

The next items, in order. Both are needed before libapsio can serve remote clients that are not trusted.

## 1. Authentication of remote clients

Clients on the same host are verified by what the kernel reports, and clients of a `tls:` endpoint by their
certificates. See [Authentication](design.md#authentication) and [TLS](design.md#tls). Linux mounts from the latter with
`mount.9ps`, see [Mount](tls.md#mount). A server for several users has a process for each. What is missing is mounts
that several users share.

The [accepted proposal](proposals/remote-authentication.md) has the plan: TLS with client certificates as the main
mechanism, PAM to check accounts, and dp9ik as an option for Plan 9 networks. It also lists what is needed to be as fast
as SFTP and NFS.

### Work items

1. **`apsiod` and `mount.9ps`** are built: a [daemon](https://github.com/abbyssoul/apsiod) with a configuration file and a
   systemd service, and the program that mounts from it, in 9p-serial.
2. **Files of several users** are served by a process for each, behind one port, see
   [Forwarding](design.md#forwarding). If the kernel encrypts, that process gets the connection itself.
3. **Guessing across connections.** Failures are counted per connection only. Slow down or lock out an address or a user
   name that keeps failing, without letting an attacker lock out others.
4. **Several users on one connection.** An `attach` replaces the session's user and tree. 9P allows several at once, one
   per root fid, and the Linux kernel's client needs that for mounts that many users share (`access=user`). Keep the
   user and the tree with each fid instead of with the session.

### Done when

- A client that can not prove its identity can not attach over TCP either.
- CI mounts from a `tls:` endpoint with the Linux kernel's client. `tests/vm` in 9p-serial does it in a virtual machine.
- A person who knows TLS has reviewed the rules for certificates.

### Open questions

None: see the [decisions](proposals/remote-authentication.md#decisions) of the proposal.

## Speed

Files on disk are served since `kasofs::HostFS`, and several requests at once. What is left to be faster than NFS:

- **NFS was measured** in a virtual machine, see apsiod's
  [comparison](https://github.com/abbyssoul/apsiod/blob/master/docs/nfs-comparison.md). Several readers of large files
  are about as fast, and small files take 4 to 40 times as long. Between two real computers it was
  2 to 15 times.
- **Fewer requests for small files.** This matters most. The Linux client asks one thing at a time, 7 for the attributes
  of one file. An experimental client that does not wait is as fast as encrypted NFS or faster in most tests on a 1 Gb/s
  network, see the [results and next experiments](proposals/fewer-round-trips.md#results). For the kernel's client, see
  [caching](design.md#caching-by-the-linux-client) for what it can be told to keep.
- **Lookups and attributes off the server's thread**, so that a disk that hangs does not stop other clients. Reads and
  writes, `open`, `create`, `rename` and removing are.
- **Many clients and fast networks:** receive on threads and divide connections among threads, see
  the [proposal](proposals/ten-thousand-clients.md). For a million, the session, the event loop and TLS would be
  written anew, see the [plan](proposals/reactor-session-tls.md).

## 2. IPv6

Listening on a numeric address in brackets, such as `tcp:[::1]:5640`, works with the current libsolace, whose dial
strings accept brackets since commit `ac7e6c3`. It was tried by hand and is not yet supported for real:

### Work items

1. **Tests.** Serve a session over `[::1]`, and skip the test on hosts without IPv6. Cover malformed brackets.
2. **Dependency.** Require the first libsolace release that has the new parser: the current version range also accepts
   older ones, which split the address at every colon.
3. **Dual stack.** Whether `[::]` also accepts IPv4 depends on the host's settings. Set `IPV6_V6ONLY` explicitly, and
   document the choice. A policy or log must not treat `::ffff:127.0.0.1` as another host than `127.0.0.1`.
4. **Unambiguous text.** Logs print `::1:5640`, which can not be told from an address. Print brackets, here and in
   libsolace's output of a `DialString`.
5. **Scoped addresses.** Link-local addresses need a zone, such as `[fe80::1%eth0]`. Test and document them.

### Done when

- CI runs a session over IPv6 on Linux and macOS.
- The README documents the address syntax and what `[::]` listens on.

### Open question

- Should endpoints accept host names? They can resolve to several addresses, of both families.

## Later

- Limit the number of links and the length of names a client can create: they are the last part of a tree that can grow
  without a bound.
- A formal state machine for 9P sessions: the requests each state accepts, per dialect, in one table that both the code
  and the tests use.
- Moving files between directories in memory, extended attributes, and session resumption for 9P2000.e.
