# New keys for long connections

Proposal, 1 January 2027. Steps 1 and 2 are built since. It is about libapsio, apsiod with `mount.9pfuse`, and `mount.9ps` of
9p-serial.

TLS 1.3 wants both sides to change their keys before they have encrypted too much with them. A mount can last for
months, so it gets there. The review of the security counted this as a thin margin that can wait. That was wrong:

> **A mount of `mount.9ps` ends today after 64 GiB at most, if the server's Linux is older than 6.14.** That is so on
> Debian 12 and 13, Raspberry Pi OS 12 and 13, and Ubuntu 22.04 and 24.04 with their first kernels. apsiod 0.1.0-rc1 has
> this fault. Until it is fixed, `tls-kernel: no` on the server avoids it, or `ktls` or `mount.9pfuse` on the client.

## The limit

One key of AES-GCM is good for 2^24.5 full records (RFC 8446, 5.5): 23.7 million, or 389 GB. (We wrote "388 GiB" before.
It is 362 GiB.) Each direction has a key and a limit of its own.

| One direction | Until the limit |
| --- | --- |
| 1 Gb/s, full | 52 minutes |
| 10 Gb/s, full | 5 minutes |
| 10,000 small requests per second, if each record counts as a full one | 40 minutes |

Beyond it, nothing breaks. The proof that an attacker learns nothing only gets weaker, slowly. ChaCha20-Poly1305 has no
limit that a connection can reach.

## Who does what today

| | Its own keys | If the other side wants new ones |
| --- | --- | --- |
| Server, library encrypts | Never changes them | Changes them. Tested |
| Server, kernel encrypts, Linux 6.14 or newer | Never | Changes them in the kernel. Tested |
| Server, kernel encrypts, older Linux | Never | **Closes the connection:** the kernel takes keys only once |
| `mount.9ps`, relay | After 2^22 records of both directions together, and demands the same of the server | Changes them |
| `mount.9ps`, `ktls` | Never, but it allows only ChaCha20 | The connection ends. Our server never asks |
| `mount.9pfuse` | Never | **Can hang**, see below |

The kernel encrypts from the first answer of 128 KiB on. So the relay's demand is harmless for a client that never reads
a large file, and deadly for one that did. Each small request counts as two records: with 5,000 per second, the mount
ends after seven minutes.

## What was tried

Small programs and changed copies, thrown away afterwards, on Linux 6.17. An "older kernel" is a library in front of
`setsockopt` that refuses a second key with `EBUSY`, as `net/tls/tls_main.c` of Linux 6.12 and 6.13 does, and that of
6.14 does not any more. It was not tried with a real one.

| Question | Result |
| --- | --- |
| Does a real mount survive the relay's demand? The relay had a limit of 2,000 records | Linux 6.17: 300 of 300 MiB were read. Older kernel: 15 MiB, then "Connection reset by peer" |
| And with `tls-kernel: no` on the older kernel? | 300 of 300 MiB |
| Can a program find out what the kernel can do? | Yes: give two keys to a connection with itself. The second one fails with `EBUSY` |
| What does a change take in the kernel? | 1.5 µs |
| Can `mount.9pfuse` change keys, and demand it of the server? | Yes, after two corrections. 35,000 changes in one run of its tests, up to one for every 7 records, also while connections were cut |
| What goes wrong without them? | It hangs, or OpenSSL refuses |
| What if the library encrypts instead of the kernel? | 1.4 instead of 1.8 GiB/s at best, and 15 to 50 % more processor time of the server. The laptop was noisy |

**The hang:** `mount.9pfuse` turns `SSL_MODE_AUTO_RETRY` off. If new keys and an answer arrive together, OpenSSL then
says that there is nothing to read, although it has the answer already. The client waits for the network, which has
nothing more. With the mode left on, it does not happen.

**The refusal:** `SSL_key_update` fails while a record is only sent in part. The client has to try again later.

One test of the client, `test_writes_keep_flowing`, failed with constant changes. It counts answers on the network, and
new keys look like one. This was confirmed since, and the test leaves them out.

## Proposal

**The client changes the keys of both directions, and the server only makes sure.** The client sees all records of both.
The relay does it like this already. So nothing new is needed between them, and servers and clients of different
versions go together.

### 1. The server stays away from kernels that can not change keys

When it starts, libapsio finds out with a connection to itself whether the kernel takes a second key. If not, the kernel
gets no keys at all, and the library encrypts. That is so for ChaCha20 too: it needs no new keys, but the relay demands
them with any cipher.

- Old clients work again at once, without an update.
- It costs processor time on older systems, see above. 860 MiB/s, the lowest that was measured, is still seven times
  what 1 Gb/s can carry. A Raspberry Pi has to be measured.
- The log says why the kernel is not used. `tls-kernel: yes` stays the default, and means "if it can do it well".

Not chosen:

| Instead | Why not |
| --- | --- |
| Ignore the demand | TLS forbids it. It would work with OpenSSL, and the key would go on beyond its limit |
| Close the connection shortly before the limit | `mount.9pfuse` connects again within milliseconds, but a kernel mount can not |
| Give the work back to the library | Linux has no way to take keys back from a socket |
| Prefer ChaCha20 on such kernels | The relay demands new keys with any cipher. And it is slower where processors have AES |

### 2. `mount.9pfuse` changes keys

- It leaves `SSL_MODE_AUTO_RETRY` on. This is a fault of its own, and comes first.
- It counts records of both directions, and after 2^22 calls `SSL_key_update` with `SSL_KEY_UPDATE_REQUESTED`, as the
  relay does. If a record is only sent in part, it waits for the next chance.
- It begins to count again with each connection.

### 3. The server makes sure

It counts the records that it has sent with a key: `TlsTrafficKeys::number` has that for the library, and for the kernel
it is the size of what it was given, in steps of 16 KiB. After 2^24 records of AES-GCM without new keys, it changes its
own, and does not demand it of the client. All of this exists, as an answer to a demand: only the reason is new.

- **Never with ChaCha20.** It needs none, and a kernel mount with `ktls` would end.
- **Only some time after step 2:** `mount.9pfuse` 0.1.0-rc1 can hang when new keys arrive that it did not ask for. It is
  not clear yet whether it recovers by itself after a while.
- What a client sends is the client's duty. The server could demand new keys there too. I would leave that out: who does
  not change keys by itself may not understand the demand.

### 4. `mount.9ps`

- The relay does not demand new keys with ChaCha20. It is useless there.
- The manual page says that `ktls` uses ChaCha20, and why.

## Order and size

| Step | Where | Lines, about | Release |
| --- | --- | --- | --- |
| 1 | libapsio: `tlsLink`, `tls`; a line in apsiod's manual and setup guide | 60, and 80 for tests | 0.1.0-rc2, soon: it repairs mounts |
| 2 | `mount.9pfuse` | 30, and 60 for tests | The same |
| 3 | libapsio: `tlsLink` | 30, and 60 for tests | One later |
| 4 | 9p-serial | 5 | With any |

## Tests

- **A kernel that takes keys once:** the library in front of `setsockopt` from above becomes a part of the tests. All
  tests of TLS run with it once more in CI. None of this can be seen on a developer's computer with a new kernel, and
  that is why nobody noticed.
- **A real mount with a low limit,** in the virtual machine: `RECORDS_PER_KEY` of the relay can be set when it is built.
- **Limits that tests can lower,** for `mount.9pfuse` by an option that the manual does not list, and for libapsio in
  `TlsConfig`. Then the whole suite of the client runs with new keys every few records.
- **Both threads at once:** one sends a file while the other one learns that new keys are wanted. There is a test, and
  it has to run with the limit of step 3 too.
- **An old kernel for real:** once by hand, on a Raspberry Pi or a virtual machine with Debian 12.

## Open questions

1. Is the cost of step 1 acceptable on a Raspberry Pi 5? If not: a setting for those who only have `mount.9pfuse`, which
   comes back by itself.
2. Should 0.1.0-rc1 get a note about the fault now, or is a quick rc2 enough?
