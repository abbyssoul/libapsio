# Ten thousand encrypted clients

A proposal of December 2026: what to build so that one server has room to spare with 10000 clients over TLS, on networks
of 10 Gb/s and more. It began with a question: should libapsio use io_uring directly, without Asio, to receive without
copies and to do TLS on several processors?

**In short:** several processors, yes, and first where they already work: with kernel TLS and threads of the
application. Receiving without copies, no: Linux does not combine it with kernel TLS, and there is no copy left to save.
Two other things come before a new network layer: the memory that a client keeps, and receiving on threads.

## Where it stands

Measured with [apsiod](https://github.com/abbyssoul/apsiod) and kernel TLS, clients on the same computer. A has an
i7-14700 and Linux 7.3, B an i7-9700T and Linux 7.0. The server had 8 processors on A and 4 on B. Medians of 5 rounds.

**Sending on threads** is built, see [Threads of the application](../design.md#threads-of-the-application):

| 1 MiB reads | | Server's thread sends | 2 threads | 4 threads |
| --- | --- | --- | --- | --- |
| 16 clients | A | 5.0 GB/s | 8.7 | 11.4 |
| | B | 1.8 GB/s | 3.6 | 5.5 |
| 128 clients | A | 3.9 GB/s | 7.6 | 11.3 |
| | B | 1.5 GB/s | 3.4 | 5.1 |
| Small request beside 64 readers, median | A | 5.0 ms | 0.08 ms | 0.10 ms |
| | B | 19 ms | 0.11 ms | 0.17 ms |

8 threads were no faster than 4, but then the clients had no processor time left either. Small requests are neither
faster nor slower.

**Many clients**, each asking for attributes once a second. One run each:

| | A, 7000 clients | B, 10000 clients |
| --- | --- | --- |
| The server's thread is busy | 7% | 22% |
| Memory of the server | 341 MiB | 486 MiB |
| 16 readers beside them, without and with 4 threads | 4.4 and 10.4 GB/s | 1.3 and 3.7 GB/s |

So the number of connections is not the problem. These are:

1. **Memory.** A client that only asks small things takes 49 KiB. One that has moved large data once takes 2 MiB, until
   it disconnects: 200 of them took 420 MiB. 10000 would take 20 GB. The limit (`memory-mib`) counts those 2 MiB even
   if they were never used, and can not be more than the computer has. With 2 GiB, the 1024th client was refused.
2. **Receiving.** The server's thread is 98% busy with 16 writers, at 4.3 GB/s on A and 1.4 GB/s on B. Threads that
   send do not help with that.
3. **Small requests.** One thread does 265000 a second on A, and 94000 on B.

## Receiving without copies

io_uring can put what a network card receives straight into the memory of a program ([zero copy
Rx](https://docs.kernel.org/networking/iou-zcrx.html)). It does not fit:

- **Not with kernel TLS.** `io_zcrx_recv` returns `EPROTONOSUPPORT` for every socket that does not receive as plain TCP
  does, and one with kernel TLS does not ([source](https://github.com/torvalds/linux/blob/master/io_uring/zcrx.c), Linux
  7.4 in development).
- **Little to gain.** To decrypt, the processor has to read every byte and write it. Since Linux 7.2, kernel TLS writes
  it straight into our buffer (`TLS_RX_EXPECT_NO_PAD`, which libapsio sets). That is the one pass that is needed anyway.
- **Rights.** It needs `CAP_NET_ADMIN`, because it can see data of other programs. apsiod has a process for each user,
  without rights, on purpose.
- **Hardware.** The card has to split headers from data and steer connections to queues of their own. The patches for
  Mellanox cards [ask for a ConnectX-7](https://lwn.net/Articles/1025247/). The administrator has to set up the queues.

It would work with TLS in our own process: receive encrypted data without a copy, and decrypt it on our threads. Then we
would have to write the part of TLS that handles records, keys and their changes. That is much code where a mistake is a
security hole, for as many passes over the data as kernel TLS makes now. The one thing it could do better is to
decrypt a single connection on several processors.

**What could change this:** cards that decrypt TLS 1.3 themselves. Linux does that only for TLS 1.2 so far. Patches for
TLS 1.3 were [posted until August 2026](https://ratatoskr.run/netdev/2026/08/17384732/t), and are not in the source we
looked at. As that works below kernel TLS, libapsio would need no change to use it. That is a reason to stay with
kernel TLS.

## io_uring without Asio

What an [experiment](https://github.com/abbyssoul/apsiod/blob/master/docs/io-uring.md) found:

- Fewer system calls, 1.1 for a small request instead of 3, made small requests about 10% faster on A, and 15 to 35% on
  B. About 80% of the time is spent on TCP, TLS and the firewall, which stays.
- The large gains came from encrypting on several processors, which needs no ring.
- Asio's own support for io_uring gained nothing.

A layer of our own has costs. Timers, signals, resolving, accepting and OpenSSL's handshake have to be written anew, and
applications now pass their `asio::io_context`, so all of them change. Some systems turn io_uring off, and other
platforms do not have it: Asio has to stay beside it. For 10 to 35% this is not the first thing to do.

## Proposal

Each stage is of use alone, and has a measurement that decides whether it stays. As everywhere, the application owns all
threads.

### 1. Give buffers back (built)

See [Resource management](../design.md#resource-management) for how it works.

A session keeps small buffers. It takes large ones from the memory manager for a large message, and gives them back
when the response is sent. The header of a message tells its size before the rest is received, so the server knows when
it needs one. The server keeps a few for the next message, as it does with pipes.

- **Expected:** 10000 clients that have all read and written take 0.5 GB instead of 20 GB, and `memory-mib` limits the
  work in progress instead of the number of clients.
- **To decide:** what happens when there is no buffer. Waiting for one is what a session does now if it has another
  request in progress. Some clients must not be able to keep all others waiting, so each needs a limit, and a client
  that sends slowly must not hold a buffer for long.
- **Decided:** sessions wait in line, for one buffer each. A client that is slow loses its connection after
  `requestTimeout`. Before it has attached, a client can not borrow more than authentication needs.

Measured with 4 threads that send, before and after:

| | Before | After |
| --- | --- | --- |
| 200 clients that write 1 MiB now and then, A and B | 422 MiB | 31 MiB |
| 10000 clients that read 1 MiB now and then, B | needs 20 GB for `memory-mib` | 795 MiB, with `memory-mib: 1024` |
| 128 that read 1 MiB all the time, `memory-mib: 64`, A | room for 31 | 11.2 GB/s, as with more memory |
| The same, B | room for 31 | 4.1 GB/s, 0.8 of the speed with more memory |
| 10000 that only ask small things, B | 487 MiB | 555 MiB |

The speed is the same: 0.96 to 1.02 in 20 comparisons, which is within the variation of single rounds. What there was
room for before is calculated, not measured. A client that only asks small things takes 56 KiB instead of 49, as its buffers are now in memory that was used before. When all clients have
left, the process keeps most of the memory, before as after, and uses it for the next ones.

### 2. Receive on threads

The same as for sends: when the header announces 128 KiB or more, a thread receives and decrypts the rest, as far as it
is there, and never waits for a client. The rules for ending a session and for changed keys are those of sending. The
large buffer of stage 1 is what it receives into.

- **Expected:** up to 1.9 times the speed on A and 2.6 times on B for 16 writers. The ring got that with threads of the kernel. If
  it is of the same kind as sending, epoll gets it too, but that was not measured.
- **Setting:** use the same threads as for sends, `Workers::sends` with a better name, unless a measurement
  speaks for two.

### 3. Several threads for connections

Then small requests are what is left. The VFS, the locks and the news about changes stay on one thread, without locks as
now. Connections are divided among several `io_context`s, each run by one thread of the application. Such a thread
receives, decrypts and checks the frame, passes the request to the thread of the VFS, and encrypts and sends the answer.

- **Expected:** if the 80% spent in the kernel can be divided, at most 5 times as many small requests. Passing requests
  between threads costs some of it, and makes a single request slower.
- **Needed first:** sessions are now used by one thread only, so this is the largest change here. A small experiment with
  `getattr` alone should show at least twice the speed before the rest is built.
- **Not needed** where the clients belong to many users: behind a gateway, each user has a process of their own.

### 4. A ring for each of these threads

After stage 3, a thread for connections does little but receive and send, so there is one small place where a ring can
replace Asio, on Linux only, and with Asio as the other choice. Timers, signals and accepting can stay with Asio on the
main thread.

- **Expected:** 10 to 35% more small requests, and buffers that the kernel picks when data arrives (`provided buffers`),
  so that idle clients need none at all.
- **Only if** stage 3 shows that these threads are still the limit.

### Not proposed

Receiving without copies, until Linux combines it with TLS. To look at again: once a year, or when customers have such
cards.

## What we can not measure here

The computers for tests are connected with 1 Gb/s, which 10 to 30% of one processor fills. Everything above is from
clients on the same computer, which compete with the server for memory bandwidth. Before we claim anything about 10 or
100 Gb/s, it has to be measured there: two computers with such cards, connected directly, are enough. The cards also
decide whether TLS can be left to them.

Not known either: many connections made at once. One thread did 2300 handshakes a second on A, and 1100 on B. So after
a restart, 10000 clients need 4 to 9 seconds to come back. Handshakes on threads would be a stage of their own.
