# Proposal: authentication of remote clients and TLS

Status: **direction accepted** (2026-12-22), see [Decisions](#decisions). Nothing described here is implemented yet.

## Summary

Goal: people can mount files over a network with libapsio, safely, where they would use NFS today. An administrator
chooses the mechanisms in the server's configuration, and several can be enabled at once.

| Mechanism | Fits? | Proposed role |
| --- | --- | --- |
| **TLS 1.3 with client certificates (mTLS)** | Yes, very well | The main mechanism. Works for mounts with the Linux kernel client, through a helper |
| **PAM** | For accounts yes, for passwords only partly | Checks the account for every mechanism. Password login is a later step, for clients that can do an exchange |
| **dp9ik** | Yes, for Plan 9 | Optional, not built by default. Runs before 9P and provides the key for TLS, so it works for mounts too |

The reason for this ranking is one fact about clients: **the Linux kernel's 9P client never authenticates by 9P
messages**. It has no code to send `Tauth`, and always attaches with `NOFID`. A helper can not do it first either: the
kernel starts with a `Tversion`, which ends the session and every `afid` in it. So whatever is to protect a mount must
belong to the *connection*, not to the 9P session.

## What was checked

| Claim | How | Result |
| --- | --- | --- |
| The kernel client can not use an `afid` | Read `net/9p` and `fs/9p` of Linux master | Confirmed: both calls of `p9_client_attach` pass no `afid` |
| The kernel client has no TLS of its own | Same | Confirmed. `trans=fd` accepts a connection that a helper has set up |
| A default mount identifies users by uid only | Same | Confirmed: the default is one attach per user, with an **empty name** and a uid |
| mTLS fits libapsio | Prototype: the unmodified session over `asio::ssl::stream`, with the certificate's user as `Auth::Peer` | Works, and `PeerCredentials` works on it unchanged |
| Bad certificates are refused | Prototype, Python client | None, expired and wrong CA: no session. Another user's name: attach refused |
| The server can avoid TLS messages after the handshake | Prototype, traced | Confirmed with `SSL_CTX_set_num_tickets(ctx, 0)` |
| TLS is fast enough | 64 KiB reads from memory over loopback on a laptop | About 850 MB/s. Without TLS 800 to 2400 MB/s, as runs varied. **With TLS but without `TCP_NODELAY`: 2 MB/s** |
| PAM blocks its caller | `pam_authenticate` with a private configuration | 1.8 s for one refused login |

| A Linux mount works over mutual TLS | Prototype helper and server in a virtual machine, Linux 6.17 | Works, by relay and by kTLS: read, write, create, rename, remove |
| Only the certificate's user gets in | Same | `access=<uid>`: other users and root are refused. `uname=root` can not mount. The default mode refuses everyone, as it sends no names |
| A mount survives a lost connection | Same, restarting the server | **No**: I/O errors until it is mounted anew |

**Not checked:** a mount between two machines, long use of a mount, macOS, Windows, and dp9ik against 9front.
NFS was compared since, see [apsiod](https://github.com/abbyssoul/apsiod/blob/master/docs/nfs-comparison.md).

## Requirements

1. A server refuses to start with a configuration it can not enforce: an unknown or missing mechanism, no key, or a
   mechanism that needs encryption on an endpoint without it.
2. There is no fallback to something weaker. TLS is a property of the endpoint, never negotiated in plain text.
3. Unix sockets keep working as now, without TLS or OpenSSL.
4. Names given by a client are claims. Only a verified identity turns one into a `kasofs::User`.
5. No authentication work blocks the I/O thread.
6. Mechanisms are optional at build time. A library without them does not depend on OpenSSL or PAM.

## Design

### Three questions, kept apart

```
  connection           who is it?               may it be that user here?          is the account usable?
 tls / unix / tcp -->  Principal          -->   rule: Match + mapping        -->   account check         --> User
                       (certificate, kernel,    (name, aname, allowed users)       (none, or PAM)
                        dp9ik, afid exchange)
```

A mechanism only answers the first question. This keeps one place where access is decided and logged, whichever
mechanisms are enabled.

`Auth::Peer` grows from "a user, maybe" into the principal of a connection:

```cpp
struct Principal {
	enum class Kind { None, User, Host };

	Kind				kind{Kind::None};
	Solace::StringView	name;  //!< Account name for User, DNS name for Host
	Mechanism			mechanism;  //!< Unix, Certificate, Dp9ik, Pam: for rules and the log
};

struct Peer {
	Solace::Optional<kasofs::User>	user;  //!< As now
	Principal						principal;
	bool							isEncrypted{false};
};
```

- A **user** principal can attach as that user only. Root is refused here too, unless a rule names it.
- A **host** principal vouches for its users, as in NFS with `sec=sys`: whoever controls the host can be any user it is
  allowed to name. It needs a rule that lists the users or a range of uids. Uid 0 is refused, unless a rule names it.

### Configuration

The library gets typed settings. An endpoint has a transport, and a rule lists the strategies it accepts, so several
mechanisms can serve one tree. As a sketch:

```cpp
struct TlsConfig {
	std::string		certificateChainFile;
	std::string		privateKeyFile;
	std::string		userAuthoritiesFile;  //!< CAs that may issue certificates for users
	std::string		hostAuthoritiesFile;  //!< CAs that may issue certificates for hosts
	std::string		revocationListFile;
	bool			requiresClientCertificate{true};
};

Server::Config config;
config.tls = TlsConfig{...};
config.authPolicy = {
	{{"*", "/plan9"}, anyOf(CertificateUsers{"example.org"}, Dp9ikUsers{"example.org"})},
	{{"*", "*"},      CertificateUsers{"example.org"}},
};
server.listen("tls:[::]:5640", config);    // TLS 1.3 with certificates, and nothing else
server.listen("dp9ik:[::]:17020", config);  // dp9ik, then TLS with the key it gave
```

A server program reads the same settings from a file. libapsio has no such program today, only examples: customers need
one, with a name such as `apsiod`. libkvic can parse its file, for example (`apsiod.conf(5)` has what was built):

```
listen: tls:[::]:5640
listen: dp9ik:[::]:17020
tls-certificate: /etc/apsiod/server.pem
tls-key: /etc/apsiod/server.key
tls-user-ca: /etc/apsiod/users-ca.pem
auth: certificate, dp9ik
account: pam
```

`auth` has no default. An unknown key or a mechanism that was not built is an error, not a warning.

### mTLS

- TLS 1.3 only, server and client certificates both verified, no session tickets, no early data. [RFC 9289][rfc9289]
  makes the same choices for NFS, apart from tickets, which it leaves open.
- **OpenSSL**, through `asio::ssl`. It also supports kTLS and the cipher suite that dp9ik needs. Use the package
  manager's build, so that security fixes do not wait for us. No OpenSSL type appears in a public header.
- **User certificates** name the user in an email `subjectAltName`, `alice@example.org`. The domain must be the one
  configured. The common name is ignored. A certificate with several names is refused.
- **Host certificates** name the host in a DNS `subjectAltName`, and come from a separate set of CAs. A CA for hosts can
  then not make a user, and the reverse.
- **Pinned keys**, for sites without a CA: a file maps public key fingerprints to users, as `authorized_keys` does.
  Without this, the first step of a small site is to run a CA, which is where many would give up.
- **Revocation:** a list that is read again on request, and short-lived certificates. Reading it ends the sessions of
  revoked certificates. An optional maximum session age does the same for expired ones, but breaks mounts, see below.
- **Limits:** the handshake counts against `authTimeout` and `maxConnections`. A failed one is logged with its cause.
- Set `TCP_NODELAY` on every TCP connection. The server does not do this today.

[rfc9289]: https://www.rfc-editor.org/rfc/rfc9289.html

### Mounting from Linux

*Built since*, in the project 9p-serial, with both ways below. The relay is the default. With libapsio on the same
machine it was faster for large files (319 MB/s written and 366 read, against 229 and 266 with kTLS), and kTLS for small
requests (237 µs for a `stat`, against 436). These are single runs in a virtual machine.

A helper `mount.9ps` is needed: it connects, verifies the server, does the handshake, and gives the connection to the
kernel with `trans=fd`. [tlsclient][tlsclient] does something similar for 9front with `mount.9ptls`. Two ways:

| | Relay | kTLS |
| --- | --- | --- |
| How | The helper stays, and passes data between the kernel and TLS | The helper gives the encrypted socket to the kernel and exits |
| Needs | Nothing special | The `tls` module, Linux 6.0 and OpenSSL 3.2 or later, by [one report][ktls] |
| Risks | The mount ends if the helper does. Written-back data waits for a process that itself needs memory | The kernel client ends the connection if any TLS message other than data arrives |

Start with the relay. In the trial both worked, and kTLS was not reliably faster. It was much slower where the kernel
had not loaded its accelerated AES module. Two more things matter for kTLS:

- The server must never send a session ticket or a key update. The prototype confirms the former.
- A key can not be changed, so the connection must stay within the limits of its cipher. AES-GCM allows about 24 million
  records per key ([RFC 8446][rfc8446], 5.5), which is some 390 GB at 16 KiB each. ChaCha20-Poly1305 has no such
  practical limit: use it for mounts by default, or reconnect in time.

| Mount | Certificate | Works |
| --- | --- | --- |
| One user: `access=<uid>,uname=alice` | User | Yes, once built |
| Shared, default `access` mode | Host | Needs a user per fid, and names looked up from uids. Neither exists yet |

A shared mount also attaches once for the mount itself, as `nobody` unless `uname` says otherwise. The rule for the host
has to allow that account.

Rules match names, and the kernel sends an empty one with a uid. The server has to look the name up *before* it selects
a rule. Otherwise a rule that denies `alice` would not apply to her uid.

[tlsclient]: https://sr.ht/~moody/tlsclient/
[ktls]: https://delthas.fr/blog/2023/kernel-tls/
[rfc8446]: https://www.rfc-editor.org/rfc/rfc8446.html

### PAM

PAM does two separate things, and they fit differently.

**Account check: a good fit, for all mechanisms.** `pam_acct_mgmt` tells if an account is expired, locked out or not
allowed at this time or from this host. A certificate says who a user is, not that they still work here. sshd does the
same: with `UsePAM`, the account phase runs [for all authentication types][sshd].

**Password login: a partial fit.** PAM verifies a password, but brings no protocol to transport it and no client:

- The Linux kernel client can not use it, for the reason above.
- The server sees the password, so it is allowed on TLS only. SCRAM is not possible with PAM, which needs the password.
- I found no 9P client that has a mechanism for it. We would define one on the `afid`, and write its client.

If customers need passwords for mounts, a better way is to use them to *get a certificate*: the user logs in once, with
a second factor if PAM asks for it, and gets one that is valid for a day. The mount then uses mTLS. Existing CA products
offer this with single sign-on, so we should not build it before someone asks.

**It must run in another process.** PAM blocks: one refused login took 1.8 s, in which a server with one thread serves
nobody. Its modules load arbitrary code into the caller. Without root, the usual module for passwords only checks the
[caller's own account][pam_unix]. A file server should not run as root for this. So a small helper, `apsio-pam`, runs
with the privileges. It accepts requests on a Unix socket, from the server's uid only. If it does not answer, the answer
is no.

[sshd]: https://www.man7.org/linux/man-pages/man5/sshd_config.5.html
[pam_unix]: https://man.archlinux.org/man/pam_unix.8

### dp9ik

dp9ik is 9front's successor of `p9sk1`. It uses a password-authenticated key exchange, so recorded messages do not allow
to guess passwords offline, and ChaCha20-Poly1305 instead of DES. It is a three-party protocol: client and server each
share a key with an **authentication server**, which the administrator must run. See [authsrv(6)][authsrv].

There are two ways to use it:

- **Before 9P** (proposed). Client and server run `p9any` with dp9ik on the new connection, and use the resulting secret
  as the pre-shared key of TLS. 9P starts inside, without `Tauth`. This is what `tlssrv -a` does. The identity belongs
  to the connection, so it also works for Linux mounts through `mount.9ptls`.
- **On the `afid`.** This works with the `Auth::Exchange` we have. Without TLS it proves who opened the connection and
  then leaves it open to anyone on the path, so it is only allowed inside TLS.

Costs and risks:

- It needs arithmetic on the Ed448 curve that OpenSSL does not offer to applications. We would include someone's
  implementation: Plan 9's own (drawterm, MIT), or the [public domain one][mf-dp9ik], whose author says "I think it
  worked". Neither has an audit that I know of.
- Its TLS is version 1.2 with a pre-shared key, by [a client that works with 9front][infernode]. It needs an endpoint of
  its own, so that the TLS 1.3 one is not weakened.
- Test it with 9front's test vectors, and with a real 9front in CI.

So: off by default, both when building and in the configuration, and documented as being for Plan 9 networks.

[authsrv]: https://man2.aiju.de/6/authsrv
[mf-dp9ik]: https://github.com/michaelforney/dp9ik
[infernode]: https://github.com/infernode-os/infernode/pull/1262

### Several mechanisms at once

- On the connection, the endpoint decides: `tls:` for certificates, an endpoint of its own for dp9ik.
- On an `afid`, use `p9any`. It is made for this: the server lists its mechanisms, the client picks one, and unknown
  ones are ignored. Anyone on the path could shorten the list, so each entry must be good enough by itself.
- `anyOf` accepts the first strategy that verifies the client. It logs which one did.

### Changes to the library

| Change | Why |
| --- | --- |
| `TlsSocket` and a `tls:` endpoint | The session is a template over the socket: the prototype needed `close`, `peerOf` and `logConnection` for it |
| `Peer` gets a principal | Certificates of hosts, rules and the log |
| Answers of `Strategy` and `Exchange` can come later | PAM. A session handles one request at a time, so it just does not read the next one meanwhile. Must cope with the session ending first |
| User and tree per fid, not per session | Shared mounts, and 9P itself |
| Look up a name for a uid, before rules are matched | Default Linux mounts |
| Failures counted per address and user | Slows guessing across connections. Delay, do not lock out: a lockout is a tool for an attacker too |

Conan options: `with_tls` (default on, as it is a main feature), `with_pam` (off, not on Windows), `with_dp9ik` (off).

## Performance

TLS and authentication are necessary to replace NFS, not sufficient. NFS on Linux can use mutual TLS already
(`xprtsec=mtls`), so security alone is no advantage over it.

### Measured

Reading from memory over a wired 1 Gb/s network with a round trip of 0.6 ms, with a test client that keeps a number of
requests in flight. The network itself carries 116 MB/s, and SFTP reached 109 to 112 MB/s.

| Requests in flight | 64 KiB messages, as now | 64 KiB, TLS | 1 MiB messages, TLS |
| --- | --- | --- | --- |
| 1 | 35 MB/s | 36 MB/s | 100 MB/s |
| 2 | 41 MB/s | 55 MB/s | 105-115 MB/s |
| 4 | 98 MB/s | 96 MB/s | |
| 8 | 116 MB/s | 115 MB/s | |

So the server and TLS can fill this network today. What matters is how much is in flight, and the client decides that.
The Linux client was measured in a virtual machine, with a delay added to the loopback device. These are single runs, so
only large differences mean something:

| Linux mount without TLS, `cache=none` | 64 KiB messages, 1 reader / 8 readers | 1 MiB messages, 1 reader / 8 readers |
| --- | --- | --- |
| Round trip 1 ms | 44 / 200 MB/s | 236 / 493 MB/s |
| Round trip 10 ms | 6 / 26 MB/s | 32 / 205 MB/s |

One reader is as fast as a client that waits for each reply before it asks again, also with `cache=readahead`. Its speed
is then at most the message size divided by the round trip: 64 KiB in 10 ms is 6.5 MB/s.

### What to change

1. **Files on disk.** There was a RAM file system, and an example that serves files read-only. *Built since:*
   `kasofs::HostFS` serves a directory, for reading and writing and safe against symbolic links that lead out of it.
2. **Messages of 1 MiB.** The limit of 64 KiB is the type of one setting. The Linux client accepts 1 MiB. A session has
   two buffers of this size, so many idle connections need memory: allocate large ones on demand.
3. **`TCP_NODELAY`.** Without it, TLS drops to 2 MB/s.
4. **Several requests at a time.** The server finished one before it read the next. In memory that costs nothing. On a
   disk, one slow read held up everything else, and the disk never saw two requests to order. *Built since* for reads,
   writes and `fsync`, with a pool of threads, see [Execution model](../design.md#execution-model). Lookups and
   attributes still run on the I/O thread. `io_uring` could replace the threads, if measurements show a reason.
5. **More than one thread**, for many clients or networks faster than 10 Gb/s. Measure first.

### What the server can not change

- **One reader over a slow network.** Even with 1 MiB, 10 ms allow 30 to 60 MB/s. That takes read-ahead with several
  requests in flight, in the kernel's client or in one of our own.
- **No reconnect.** After a lost connection the mount fails for good, where an NFS client waits and goes on. The
  kernel's client would have to open its files anew. A helper that speaks 9P instead of only passing bytes could do it.

### Target

On 1 Gb/s with TLS, one reader and one writer on files that are on disk, through a Linux mount: at least as fast as SFTP
and as NFS with `xprtsec=mtls` on the same machines. CI can not measure that, so keep a script for it.

## Plan

Each step can be released by itself.

1. **Try it for real.** Done, see [What was checked](#what-was-checked).
2. **mTLS for users:** the `tls:` endpoint, user certificates, pinned keys, revocation, `TCP_NODELAY`, and messages of 1
   MiB. Built, see [Serving over TLS](../tls.md). Linux 6.17 can mount from it. A maximum
   age of sessions is not included. *Done when* tests cover: no, expired, revoked and foreign certificates, two names, a
   wrong user, plain text sent to a TLS port, a stalled handshake, and the `openssl` client as a second implementation.
3. **`mount.9ps`**, built, see [Mounting from Linux](#mounting-from-linux), **and `apsiod`** with its configuration file, [built](https://github.com/abbyssoul/apsiod), with a daemon for each user behind one port. *Done when* CI mounts and uses a tree as one user.
4. **A user per fid, uid lookup, host certificates.** *Done when* two users share a mount and can not use each other's
   files.
5. **Later answers and the PAM account check.** *Done when* a slow PAM module does not delay other clients.
6. **dp9ik before 9P.** *Done when* 9front and `mount.9ptls` can use the server.
7. **Password login by PAM**, only on demand.

The driver for files on disk was built next to step 2, along with several requests at a time: without it there is
nothing to mount.

## Alternatives considered

- **A TLS proxy in front of a Unix socket.** Works today for encryption. But the server sees the proxy's user, so it can
  not tell clients apart.
- **WireGuard or SSH.** Good for a few hosts that one person controls, and worth documenting. They verify hosts or need
  accounts for a shell, and do not reach the rules.
- **SCRAM.** Better than sending passwords, but no 9P client has it, a mount can not use it, and it can not use the
  accounts of the host.
- **Kerberos.** What NFS uses to verify users on shared mounts. The kernel client can not, so it would not help mounts.
  Possible later as an `Auth::Exchange`.
- **TLS in the kernel's 9P client**, as for NFS. The best result in the long run: no helper, and maybe reconnection. The
  kernel has a [general mechanism][handshake] for the handshake. Propose it upstream once the helper has users. First
  find out who maintains the daemon it relies on: the [repository of ktls-utils][ktls-utils] has been archived.

[ktls-utils]: https://github.com/oracle/ktls-utils
[handshake]: https://docs.kernel.org/networking/tls-handshake.html

## Review

The author's review of the first draft. It corrected the first four points below. It does not replace another one: a
person who knows TLS should look at the certificate rules before step 2 is released.

| Objection | Outcome |
| --- | --- |
| The draft said that only mTLS works for Linux mounts | Wrong: dp9ik before 9P does too, through a helper. Corrected |
| Its example accepted dp9ik on the TLS 1.3 endpoint | That needs TLS 1.2 there, and would weaken it. Now an endpoint of its own |
| A user certificate for `root` was not mentioned | A CA could make anyone root. Refused, unless a rule names it |
| A shared mount attaches as `nobody` first, which no rule allowed | Documented with the mounts |
| A server that enables both TLS and `tcp:` is as weak as `tcp:` | Accepted. A rule can require encryption. `apsiod` always refuses `tcp:` |
| A host certificate is one stolen file away from every user's data | True, as with NFS `sec=sys`. Hence separate CAs, listed users and no uid 0. Must be stated in the documentation |
| A rule for a name can be avoided by sending only a uid | Real: this is how Linux sends it. Names are looked up first. Until then such claims are refused, as now |
| PAM in a thread is simpler than a helper process | True, but needs a privileged file server and loads modules into it. Rejected |
| A PAM helper that hangs could block logins | Only those waiting for it: each has a deadline, their number is limited, and no answer means no |
| Is dp9ik worth it? | Only for Plan 9 users. It comes late and is easy to drop, as nothing depends on it |
| kTLS rests on details that a new OpenSSL could change | Agreed. The relay always works, and CI has to cover both |
| The mount of an expired or revoked user goes on | Revocation ends sessions. Expiry does if the administrator sets a maximum age |

## Decisions

Accepted by the maintainer on 2026-12-22:

1. **Order:** users with certificates first, shared mounts after that.
2. **Names in certificates:** an email address for users and a DNS name for hosts, as every CA can issue them. A
   standard for NFS is [being drafted][squash], and can be added.
3. **PAM:** account checks first, password login only on demand.
4. **dp9ik:** inside TLS or before it only, never on a plain connection. Plain 9front clients on the traditional ports
   can then not connect.
5. **`apsiod`:** in a repository of its own, so that the library stays a library.

[squash]: https://www.ietf.org/archive/id/draft-cel-nfsv4-rpc-tls-othername-04.html
