# Proposal: tell clients what has changed

**Status:** accepted and done, December 2026: all steps of the [plan](#plan), also between two real computers.
libapsio tells clients that ask for it, see [News about changes](../change-news.md) for the protocol as it was built,
and the FUSE client of apsiod asks. See the [results](#results).

It is the first of the next experiments in [a client that does not
wait](fewer-round-trips.md#next-experiments-the-most-promising-first).

## In short

The client forgets names and attributes after 3 seconds, as it can not know what others did. If the server tells it, it
can remember for up to a minute, and still see a change by others after milliseconds instead of seconds.

- **Gain:** work that is repeated after a pause. In a trial, `git status` took 0.13 s instead of 2.5 s with a round trip
  of 10 ms. The first time stays as it is.
- **How:** a `Tread` that the server answers when something has changed. There is no new message.
- **Where the server gets it from:** `fanotify` of Linux, which works without privileges for the files that clients use.
- **If anything is in doubt,** the client forgets, and is as fast and as correct as today.

## What there is to gain

The trial was a changed copy of the FUSE client that trusted what it remembered without being told anything. It shows
the most that can be gained, not a result. Client and server were on one computer, with a delay added. Each figure is
the average of two runs, in milliseconds, more than 3 seconds after the last one:

| Again after a pause | Now, 0.6 ms | Trusting, 0.6 ms | Now, 10 ms | Trusting, 10 ms | Local files |
| --- | --- | --- | --- | --- | --- |
| Attributes of 200 files in 20 directories | 153 | 38 | 538 | 128 | 5 |
| Read 200 files of 4 KiB | 758 | 352 | 2824 | 1308 | 12 |
| `git status`, this repository | 694 | 44 | 2524 | 132 | 10 |
| 100 names that do not exist | 285 | 19 | 1176 | 18 | 16 |
| `make` with nothing to do, 100 files | 40 | 21 | 80 | 26 | 16 |

- **A longer time limit alone gains little:** with an hour instead of 3 seconds, `git status` took 2176 ms, and the
  others the same as now. The client asks for each listing and each missing name again whatever the limit is. It has to
  remember these too, and that is only right if it is told of changes.
- The trial also did not wait when a file was opened, see [decision 1](#decisions). How much of the gain is due to that
  was not measured apart. For reading 200 files it must be most of it, as each `open` takes a round trip today.

### Compared with NFS

Measured in December 2026 in a virtual machine, with `apsiod/test/speed` and a pause of 35 seconds, so that NFS has
forgotten the attributes too. NFS used mTLS. Microseconds for each file or name, one round, so small differences mean
nothing. *Trusting* is the trial client. It was measured twice: with an `open` that asks the server, as decided, and one
that does not.

| Round trip 0.7 ms | NFS | Now | Trusting, `open` asks | Trusting, `open` does not ask |
| --- | --- | --- | --- | --- |
| Attributes | 980 | 297 | 96 | 95 |
| Read small files | 1748 | 964 | 1486 | 928 |
| `git status` | 1168 | 1347 | 208 | 186 |
| Names that do not exist | 25 | 688 | 5 | 6 |
| `make` with nothing to do | 1722 | 1457 | 83 | 52 |

| Round trip 10 ms | NFS | Now | Trusting, `open` asks | Trusting, `open` does not ask |
| --- | --- | --- | --- | --- |
| Attributes | 14410 | 3042 | 1213 | 1212 |
| Read small files | 23498 | 12091 | 21372 | 10948 |
| `git status` | 16219 | 19400 | 2319 | 1583 |
| Names that do not exist | 327 | 10626 | 6 | 8 |
| `make` with nothing to do | 23822 | 21822 | 323 | 172 |

- **Today's client loses to NFS** at names that do not exist, by far, and at `git status`. A client that is told of
  changes would win both, `git status` by about 5 to 7 times.
- **That `open` asks costs little** for `git status` and `make`.
- **It must not cost a second round trip for reading.** The trial took two for each file, and was slower than today's
  client. The real client takes one: it opens and reads together, and answers the kernel's question about the attributes
  after that from memory.

## Results

The client of step 4, measured like the table above: microseconds for each file or name, 35 seconds after the first
time. With 0.7 ms, the average of two rounds. With 10 ms, one round without news and two with them, while other work ran
on the computer. The figures of NFS with 10 ms are those from above.

| Round trip 0.7 ms | NFS | Without news | With news |
| --- | --- | --- | --- |
| Attributes | 932 | 154 | 10 |
| Read small files | 1711 | 924 | 821 |
| `git status` | 1017 | 1115 | 78 |
| Names that do not exist | 15 | 766 | 18 |
| `make` with nothing to do | 1702 | 1506 | 62 |

| Round trip 10 ms | NFS | Without news | With news |
| --- | --- | --- | --- |
| Attributes | 14410 | 5728 | 20 |
| Read small files | 23498 | 12837 | 10681 |
| `git status` | 16219 | 27513 | 1982 |
| Names that do not exist | 327 | 10618 | 40 |
| `make` with nothing to do | 23822 | 22286 | 399 |

- **Work that is repeated became 14 to 290 times as fast with 10 ms**, except reading. `git status` is 8 times as fast
  as with NFS, and `make` 60 times. NFS stays equal at names that do not exist with 0.7 ms.
- **Between two real computers** with 1 Gb/s, `git status` and `make` took 6 to 9% of the time without news, and 4 to 6%
  of the time of NFS, in both directions. See the [comparison with
  NFS](https://github.com/abbyssoul/apsiod/blob/main/docs/nfs-comparison.md#between-two-servers-again).
- **Reading small files gained only 10 to 20%**, as each `open` asks the server, which is [decided](#decisions). One
  round trip for each file is the least that is possible with that.
- **Work done for the first time sends the same messages as before.** The processor time grows, as the server has to
  watch each file, and is told by the kernel of its own changes too. For each file, that is at most 7 µs to create, read
  or list it, 13 µs to remove it, and 19 µs to unpack it. That is 1 to 3% of the time that these take with 0.7 ms, and up
  to 19% if there is no network in between.
- **No old data was found** in an hour of random changes by two mounts and a program on the server, with ten different
  seeds. In half of the rounds, both mounts were read during the changes.

## The rules

What a client may rely on, for each file or directory that the server has agreed to watch:

1. **Watched first, then read.** The server begins to watch before it reads the attributes that it answers with. So
   there is no gap: a change is in the answer, or is told.
2. **Told before it is confirmed.** If a change is made over one connection, it is queued for the others before the
   answer to it is sent. Changes by other programs of the server are told as soon as the kernel reports them.
3. **An answer flushes.** All changes that the server knew of when it answered a `Tgetattr` are sent before that answer,
   if a `Tread` for them waits. So if that `Tread` is still not answered, the client has missed nothing until then.
4. **Not told: its own changes.** It has the answers to those. Otherwise a client that unpacks an archive would throw
   away what it has just written.
5. **"Forget everything"** is always allowed: when there are too many changes, or the kernel lost some.

And what the client does:

- **It remembers for 60 seconds at most** by default, as NFS does, even without news. This limits the harm of what is
  [not seen](#what-is-not-seen).
- **It forgets everything after 10 seconds of silence** by default. A broken network looks like one where nothing
  changes. So it asks for the attributes of the root every 5 seconds while it remembers something. An unused mount sends
  nothing, as all has expired after a minute.
- **An answer that crosses with news about the same file is used, but not remembered,** as it can be older.
- **Opening a file still asks the server** by default, see [decision 1](#decisions).

## The protocol

A promise like [`ordered`](../ordered-requests.md), asked for in the version: `9P2000.L+ordered+changes`. Without it in
the answer, nothing below is used. Other clients, such as the Linux kernel's, see no difference.

| Part | Proposal | Why |
| --- | --- | --- |
| Ask to watch a file | A new bit in the `request_mask` of `Tgetattr` | No extra message. The client asks for attributes anyway |
| The server agrees | The same bit in `valid` of `Rgetattr` | It can refuse for each file, and there is no doubt which are watched |
| Get the news | `Tread` on a fid from `Twalk` to the name `/changes` | No file can have a name with `/`, so none is hidden |
| Stop watching a file | `Tclunk` of the fid that was asked with | The client has one for each file it knows, and clunks it when it forgets the file |

The answer to the `Tread` is a list of changes: `kind[1] qid[13] name[s]`.

| Kind | Meaning | The client forgets |
| --- | --- | --- |
| Attributes | Permissions, times or links | Attributes |
| Content | It was written or truncated, or a writer closed it | Attributes and content |
| Name | In this directory, `name` was created, removed or replaced | The name, the listing, and attributes of the directory |
| Everything | Some changes were lost | All it remembers |

Changes that wait are kept once for each file and kind, and each name. So a file that is written all the time costs one
message for each round trip, not one for each write.

### Alternatives

| | Verdict |
| --- | --- |
| Ask often whether anything changed | A round trip each time, or a delay. That is today's design |
| A new pair of messages | Cleaner to read, but `flush`, the size limit and `clunk` would have to be defined again |
| Messages from the server without a request | Not 9P: no client library expects them |
| Leases, where a change waits until all clients have agreed | The only strict way, as with NFS. A client that hangs holds up others, and programs on the server do not take part. Possible later, on top of this |

## Where the server learns of changes

Tried on Linux 6.17 with ext4 and tmpfs, as a normal user, with the `O_PATH` descriptors that `HostFS` has:

| | `inotify` | `fanotify` |
| --- | --- | --- |
| Others write, change permissions, create, remove, rename | Yes | Yes |
| A write through another name of the file (hard link) | Only if the file itself is watched, not its directory | The same |
| **Tells own changes from those of others** | No | **Yes**, by process |
| Watches for each user, on this computer | 65 536 | 527 872 |
| To add one | 1.9 µs | 2.2 µs |
| Whole file systems | No | Only with `CAP_SYS_ADMIN` |

**`fanotify` is the choice**, because of rule 4. There are two sources, and each change is seen by exactly one:

- **Changes by the server itself**, which come from clients: the session that makes one knows it, and tells the others.
  This works for files in memory too, and on every system.
- **Changes by anyone else**, from `fanotify`. Events of the own process are ignored. This includes the servers of other
  users behind the gateway, NFS, and local programs.

Each file is watched by itself, not only its directory, because of hard links. Only files that a client asks about are.

### What is not seen

- **Writes through `mmap`** by programs on the server: nothing is reported until the file is unmapped. Then it is.
- **File systems that do not support it,** other systems than Linux, files that the user may not read, and more files
  than the limit: the server does not agree to watch, and the client remembers for 3 seconds as today.
- **Not tried:** older kernels than Linux 6.17. `fanotify` without privileges needs Linux 5.13.

Changes by an NFS server on the same computer are seen: writes, also through another hard link, permissions, and names
that are created, renamed, removed and linked.

### The service has to allow it

The units of apsiod allow the system calls of `@system-service`, and `fanotify_init` and `fanotify_mark` are not among
them. This was confirmed: they fail with `EPERM` there. The units of the daemons that serve files need
`SystemCallFilter=fanotify_init fanotify_mark` in addition. No capability is needed. If it is missing, everything works
as today, and the log says so.

## The work

**libkasofs** (done). `Vfs::watch` begins to watch a node until the returned object is destroyed, so the session keeps
it with the fid. Observers get the changes: those of the VFS at once, and those of others when `Vfs::takeChanges` is
called. The VFS does not know which client made a change. The session does, as it handles one request at a time. After a
write on an I/O thread, it has to call `Vfs::changed`. See [News about
changes](https://github.com/abbyssoul/libkasofs/blob/master/docs/desing.md#news-about-changes).

**libapsio** (done), as described in [News about changes](../change-news.md).

- A `Tread` for changes that has to wait takes none of the 8 `maxRequests` and no buffer. One for each session: a second
  one is an error.
- It is answered with no data when its fid is clunked, before that, and before the `Rflush` that names it. `version` and
  a disconnect drop it.
- It does not count for `idleTimeout`, and does not keep a session alive.
- The list of waiting changes has a limit (1024). Past it, it becomes "everything".

**The client** (done), in `apsiod/experiments/fuse`. It differs from the plan: **the client remembers, and not the
kernel**, which may use an answer for one second only.

- The plan was to have the kernel remember, and to tell it to forget with `fuse_lowlevel_notify_inval_inode` and
  `_inval_entry`. These calls can wait for an operation that itself waits for an answer, and then the mount hangs. Now
  they are not needed.
- The price is that a change by others can be seen up to a second later, except by opening the file. This time is a
  setting. With 0.1 seconds, repeated work was as fast with 0.7 ms, and `make` slower with 10 ms, 679 µs. With 60
  seconds, it gained almost nothing.
- The `Tread` that waits does not count as work in progress, or the client would stop
  [watching for answers](fewer-round-trips.md#results), or watch for ever.

**Security.** A client is told only about files it has a fid for, and could have asked for at any time. The names in a
directory are told only if it may list it. Watches are limited by `maxFids`.

## Tests

- **Session tests:** each rule and each kind, own changes are not told, `flush`, `clunk`, `version`, a disconnect, too
  many changes, a server that can not watch, and 8 other requests while the `Tread` waits.
- **With a mount:** two mounts and a local program change the same tree at random, and after each step both mounts have
  to show the state of the server within a second. With the added delay, and with the news held back.
- **A network that goes silent:** after 10 seconds nothing old is shown.
- **Mistakes that hang** a mount: many changes from outside while many files are looked up and created.

## Plan

Each step can end the plan.

1. **Measure NFS with repeated work** (done, [both conditions are met](#compared-with-nfs)): the table above in
   `apsiod/test/speed`, beside NFS, in the virtual machine. *Go on if* the client loses to NFS somewhere, or a client
   that trusts takes at most half the time of NFS for `git status`.
2. **libkasofs** (done): watch files, with tests. The tests pass on ext4, tmpfs, XFS
   and btrfs, also in a subvolume.
3. **libapsio** (done): the promise, the bit and the `Tread`, with the session tests. *Stop if* watching makes looking
   up files more than 5% slower. It takes the server 4.5 µs more for each file. That is about 1.5% of the 297 µs that a
   file takes with a round trip of 0.7 ms. This is calculated: only the client of step 4 can show it.
4. **The client** (done): forgetting first, then remembering listings and missing names, then 60 seconds. *Go on if* the
   test with two mounts finds nothing in an hour. It found nothing.
5. **Measure** in the virtual machine and between two real computers (done), the first run of all work too. *Keep
   it if* repeated work takes at most a third of today's time with 10 ms, and nothing else is more than 5% slower. The
   first is met, except for reading small files. The second is met with a network of 0.7 ms or more, by calculation from
   exact figures without a network: the virtual machine's own figures vary by more than that. It is not met without a
   network. Between the real computers, creating files was 6% slower in one direction, for a reason that is not known,
   and not slower in the other.

## Decisions

By the maintainer, December 2026:

1. **Opening a file still asks the server.** What one computer has closed, another sees when it opens it. Not to ask is
   an option to measure later. With it, a change can be missed if the file is opened while the news is under way, or the
   network fails.
2. **The services use `fanotify`.** The units allow two more system calls. `inotify` could not tell whose change it was,
   and clients would forget what they have just written.
3. **How long to remember is a setting of the client,** with a default of 60 seconds. So is how long to trust a server
   that is silent, with a default of 10 seconds.
4. **Step 1 comes first:** NFS with repeated work.
