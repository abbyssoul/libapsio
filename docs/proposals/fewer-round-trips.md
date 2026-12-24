# Proposal: a client that does not wait

**Status:** accepted as an experiment, December 2026. Steps 1 and 2 of the plan are done, see [Results](#results).

## The problem

[Compared with NFS](https://github.com/abbyssoul/apsiod/blob/master/docs/nfs-comparison.md), mounts of apsiod are about
as fast for several large files, and 4 to 40 times slower for small ones. On a network with a round trip of 0.7 ms, a
`stat` takes 9 round trips, and opening, reading and closing a file about 20. The computers are mostly idle meanwhile.

The Linux kernel's 9P client causes this. It sends one request, waits, and sends the next, and it remembers either
nothing or, with `cache=loose`, everything for ever. Nothing in the server can change that: an infinitely fast one would
still be waited for 9 times.

## 9P is not the problem

The client chooses the numbers of its fids and tags. So it can send requests that depend on each other without waiting:

```text
Twalk fid=0 newfid=5 "f1" | Tgetattr 5 | Tlopen 5 | Tread 5 | Tclunk 5        one round trip
```

This is what NFS has `COMPOUND` for. If the walk fails, the others get errors, as there is no fid 5. The server as it is
handled this correctly in a trial with 9P2000, over a Unix socket with 5 ms of delay added in each direction:

| | One by one | Sent together |
| --- | --- | --- |
| Attributes of a file, 3 requests | 33 ms | 11 ms |
| Open, read and close a file, 5 requests | 57 ms | 12 ms |
| Attributes of 200 files, 600 requests | not run | 52 ms |
| A file that does not exist, 3 requests | not run | 11 ms, three errors, and the session goes on |

It was one run of a test client in Python. Mounts, 9P2000.L and TLS were not tried this way.

## Options

| | Round trips | Remembered attributes | Read-ahead | Needs | Verdict |
| --- | --- | --- | --- | --- | --- |
| A. Faster server (io_uring, threads, less copying) | as now | no | no | server | A few percent. Later |
| B. Relay that understands 9P | fewer | yes, but the kernel still asks the relay | partly | `mount.9ps` | Not enough, see below |
| **C. Own client with FUSE** | **1 for most** | **yes, in the kernel, with a time limit** | **yes** | new program | **Try first** |
| D. Improve the kernel's client | fewer | yes | yes | patches to Linux | Good for all, slow to reach users |
| E. 9P over QUIC or UDP | as now | no | no | both sides | Solves another problem |
| F. Speak NFS 4.2 as well | as NFS | as NFS | as NFS | large new server part | Then why 9P |

**A.** Reading 4 KiB is already faster than with encrypted NFS when the network has no limit. There is work to do for
large files: one reader gets 411 MB/s, and unencrypted NFS 1600.

**B.** This was the recommendation right after the comparison, and the same measurements speak against it. With almost
no network delay, a `stat` still takes 0.5 to 0.8 ms, as the kernel asks 7 to 9 times and each question wakes other
processes. NFS answers a repeated one from memory in 0.005 ms. The relay would make slow networks bearable, but could
not win. It remains the way to help those who have to use the kernel's client.

**C.** FUSE lets the kernel remember names and attributes for a time that the client sets, and has read-ahead, collected
writes, listings with attributes, and a way to tell the kernel to forget something. Requests can overlap. The client can
connect again and open its files anew, which the kernel's cannot. No root is needed to mount. Against it: each
operation that is not remembered costs a switch to a process, and large files are copied once more. Whether that is
affordable is the first thing to measure. gVisor is a precedent for the reasoning, not for FUSE: it replaced 9P with
[its own protocol](https://github.com/google/gvisor/blob/master/pkg/lisafs/README.md), because 9P was "chatty".

**D.** Patches for v9fs that remember missing files with a time limit were
[posted in 2026](https://ratatoskr.run/linux-fsdevel/2026/05/17013546/t), with a gain of about 37% for a build by their
author. So changes are possible. Not waiting for `Tclunk`, and a time limit for attributes, would be natural next ones.

**E.** The draft for 9P over QUIC datagrams in libstyxe is about one lost packet that holds up unrelated requests. The
number of requests and what waits for what stay the same. It is worth a trial on networks that lose packets, once a
client exists that sends several requests at once. Without one there is nothing to gain.

## Staying correct

Remembering attributes is a promise that has to be stated. The proposal is what NFS users know, *close to open*: opening
a file asks the server, closing writes everything back, and between these a client may be some seconds behind. Later, the
server could tell clients what changed, and they could remember for longer. 9P has no messages from the server, but a
`Tread` on a special file that is answered when something happens does the same without a new protocol.

For the server, two promises would become part of its interface, with tests:

- Requests on one connection take effect in the order in which they arrive, except for reads, writes and `fsync`, which
  can overlap each other. A `Tclunk` does not break a read before it. *The trial relied on this.*
- A request for a fid that does not exist gets an error and does not end the session, as the client could not know. This
  differs from ill-formed requests, which still close the connection.

A third was added after the trial: `fsync`, and the requests that change attributes, wait for the writes that arrived
before them on the same connection, so a client can send them right behind. 9P does not ask for this, so a client has to
[ask](../ordered-requests.md) before it relies on it.

`maxRequests` is 8 for each session. The trial worked with 600 waiting in the socket, but a client needs to know how
much it may send. Until then it has to keep reading replies while it writes.

## Results

The [client](https://github.com/abbyssoul/apsiod/blob/master/experiments/fuse/README.md) exists, and writes too. It speaks
9P2000.L as it is. The [figures](https://github.com/abbyssoul/apsiod/blob/master/docs/nfs-comparison.md#a-client-that-does-not-wait)
are from one virtual machine, with files in memory, and from
[two real computers](https://github.com/abbyssoul/apsiod/blob/master/docs/nfs-comparison.md#two-real-computers).

- **The limit of step 2 is met.** With 0.7 ms, opening and reading a small file takes 0.5 times as long as with encrypted
  NFS, listing a tree 0.5 times, and one reader gets 104%.
- **The wire format was not the problem.** Sending together was enough, with the server as it was.
- **What a server promises matters next.** With the promise about writes, a new file that is on the disk when it is
  closed costs the same as with NFS, one round trip less than before. The same goes for unpacking with `tar`, which sets
  the time of each file before it closes it: 38 ms for each file instead of 48, and 39 with NFS, with a round trip of
  10 ms. Without a sync for each file it is 25 ms.
- **The promises are announced**, as [`9P2000.L+ordered`](../ordered-requests.md). The client asks for them, and without
  them sends one request at a time, which takes about twice as long as NFS or more for small files.

- **Real computers confirm it**, with a round trip of 0.55 ms and an NVMe disk. With each file on the disk when it is
  closed, `tar` takes about 30% less time than with encrypted NFS, creating 15% less, removing 45% less, and listing 75%
  less. Large files are as fast as the network, but writing one is 3 to 4% slower than with NFS.
- **NFS was faster for one reader of small blocks**: 0.6 ms for 4 KiB, against 0.8 ms. The time went into
  [waking up processors](https://github.com/abbyssoul/apsiod/blob/master/docs/nfs-comparison.md#where-the-time-of-a-small-read-went),
  not into messages. The client now watches for an answer for a moment before it sleeps.
- **With that, all work with small files is faster than with NFS**, [measured side by
  side](https://github.com/abbyssoul/apsiod/blob/master/docs/nfs-comparison.md#the-changed-client-beside-nfs):
  `tar` takes 45% less time than with encrypted NFS, creating 30%, opening 55%, and a small read 30%. NFS is
  still faster at writing one large file (5%), and with 16 programs that read small blocks (9%).

### Next experiments, the most promising first

1. **Hear about changes.** A `Tread` on a special file that is answered when something changes lets a client remember
   for longer than 3 seconds, and be more correct than NFS at the same time.
   There is a [proposal](change-notifications.md).
2. **Less work for each operation** on fast networks: FUSE over io_uring, several connections.
3. **QUIC**, now that a client sends several requests at once. For networks that lose packets.

## Plan

Each step can end the plan, and costs less than what follows.

1. **Fix the promises** (done). Tests in `test_session.cpp` for requests sent together, with 9P2000.L: success, a walk that
   fails halfway, a read followed by `Tclunk`, more requests than `maxRequests`.
2. **A trial of FUSE** (done), thrown away afterwards: read-only, `lookup`, `getattr`, `readdirplus`, `open` and `read`, over TLS.
   Measure with `apsiod/test/speed` beside NFS. *Go on if*, on the 0.7 ms network, opening and reading a small file and
   listing a tree take at most 1.5 times as long as with encrypted NFS, and one reader gets at least 90%. *Otherwise*
   stop, and choose between B and D.
3. **Decide what it is:** its name, its repository, C++ on libstyxe, which has the messages already, or C beside
   `mount.9ps`. Write down the rules for remembering before the code.
4. **Writing**, with collected writes, `fsync`, locks and errors on close.
5. **Connecting again** after a lost connection.
6. **Real computers** (done): two machines, and a disk. "Faster than encrypted NFS" holds for creating, unpacking,
   listing, reading and removing small files on a 1 Gb/s network, and not for all work.

## Decisions

By the maintainer, December 2026:

1. An own client is acceptable. Prove with FUSE that the protocol, and changes to it, work. Offer it to the kernel after.
2. The rules of NFS, close to open with a few seconds of delay, are the default.
3. NFS is the baseline to report against, as everybody knows it, not a limit to stop at. A complete 9P2000 server was the
   main goal and exists. Experiments may leave strict 9P2000 where that makes it faster.
