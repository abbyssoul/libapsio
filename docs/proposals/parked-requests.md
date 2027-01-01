# Proposal: requests that wait without a thread

**Status:** accepted, January 2027, see the [decisions](#decisions). Steps 1 to 5 of the [plan](#plan) are done,
see [Files that are waited for](../design.md#files-that-are-waited-for), and [what Linux does](#what-linux-does). The measurement
with 1,000 sessions and that of `HostFS` are still to be made, see [done when](#done-when).

## In short

A file can have nothing to give yet: the next event of a device, or the end of work that a GPU does. Today a `Tread` or
`Tfsync` of such a file holds a thread of the application until then, and nobody can end it.

- **What changes:** the driver says that a request has to wait, and later that it is ready. Meanwhile the request is a small
  entry in its session, as those that wait for a [lock](../kept-locks.md#waiting-for-a-lock) are already.
- **Gain:** waiting takes no thread, no message buffer, and none of the `maxRequests`. `Tflush` and the end of the session end
  it at once.
- **For whom:** drivers of devices. The first is `9p-gpu`, a server for GPUs that is being designed.
- **Cost for others:** none of today's drivers changes. `HostFS` gets one more virtual call for each `Tfsync`, and for each
  `Tread` that goes to a thread.
- **No change of the protocol.** The Linux kernel's client gains from it without knowing.

## The problem

A driver has two ways to do a `Tread` now. `readAtOnce` must not wait, and `SharedContent::read` runs on one of
`Workers::files`, where it may. The second is made for disks, which answer after milliseconds. For a device that answers after
seconds, hours, or never:

| | What happens |
| --- | --- |
| **Threads** | Each request that waits holds one. With 8 threads, one client with 8 open files stops all reads, writes, and `open` of everybody |
| **The session** | Each takes one of its `maxRequests`, 8 by default. At the limit, the session reads no more requests, not even a `Tflush` |
| **`Tflush`** | Work with a thread is not cancelled: the `Rflush` comes after its answer. So a program on Linux that was killed stays until then |
| **The end of a session** | Its fids are closed at once, but the thread goes on |
| **The end of the server** | `Server::run` only returns when no thread works for it any more, so one `Tread` can hold up the shutdown |

Without `Workers::files` it is worse: the server's own thread would wait.

What waits without a thread today is the news about changes, `NewsWait`, and locks, `LockWait`. Both are about what libapsio
knows itself. Drivers have no way to take part.

## Options

| | Threads | `Tflush` | Needs | Verdict |
| --- | --- | --- | --- | --- |
| A. More threads | one for each wait | no | nothing | Moves the limit, and one client can still reach it |
| B. A flag in `SharedContent` that ends its wait | one for each wait | yes | both libraries | Solves the smaller half |
| C. The driver gives up after some seconds with `EAGAIN` | one for each wait | late | nothing | What 9p-gpu does until there is something better. Programs have to ask again, and many do not |
| D. Only [change notifications](../change-news.md) | none | yes | nothing | Good for clients that know them. The Linux kernel's client does not |
| E. A descriptor for each file that waits, for `epoll` | none | yes | both libraries | Two system calls to register and remove each, and one descriptor each |
| F. The driver calls back from any thread | none | yes | both libraries | The session can end while the call is made: each wait needs a lock between both threads |
| **G. One descriptor for each driver, and the server's thread asks who is ready** | **none** | **yes** | **both libraries** | **Proposed.** It works like the descriptor for changes |

With G, everything of a wait happens on the server's thread: it begins, is found to be over, and is given up there. Only the
driver knows that other threads exist, and only the descriptor connects them.

## Proposal

### For drivers, in libkasofs

As built, see `include/kasofs/fs.hpp` of libkasofs for the whole contract:

```cpp
enum class WaitKind : Solace::byte { Data, Sync };

/// For the thread of the VFS. Destroying it gives up. It does not depend on the open file.
struct FileWait {
	struct Listener {
		virtual void onReady() noexcept = 0;
	};

	virtual ~FileWait();
	virtual void start(Listener& listener) noexcept = 0;
	virtual auto take() -> Result<void> = 0;  //!< The outcome, once it is over
};

struct Filesystem {
	// ...
	virtual auto wait(OpenFID fid, WaitKind kind) -> Result<std::unique_ptr<FileWait>>;  //!< By default, a null pointer
	virtual void takeReady() noexcept;  //!< Call the listeners of waits that are over
	virtual int readyDescriptor() const noexcept;  //!< Readable when there is something for takeReady. By default, -1
};
```

A server uses `File::wait`, which checks that a file that is waited for to have data is open for reading, and
`File::readyDescriptor`. When that is readable, it calls `Vfs::takeReady`, which asks all drivers, like `Vfs::takeChanges`.

**Rules for drivers:**

1. **No wait may be missed.** `start` looks at the state and adds the wait to the driver's list under one lock. Whoever
   completes something takes that lock too. Then it does not matter what happens between `readAtOnce` and `start`.
2. **After a wait for `Data`, `readAtOnce` must not need a thread.** It can have nothing again, if another reader was faster.
   Then the request waits again.
3. **`Sync` has a fixed end.** It is for what was accepted before `start`. Otherwise, a client that goes on to write could
   keep the `Tfsync` of another one waiting for ever.
4. **To say that something is ready takes no memory and does not wait:** move the waits to a list of those that are over, as
   they are linked into lists themselves, and write to an `eventfd`.
5. **`takeReady` looks only at waits that are over,** not at all there are.
6. **When something ends for good,** such as a device that was removed, its waits are over, with an error or the end of the
   file.
7. `readyDescriptor` is not the one of `changesDescriptor`: libapsio registers each by itself.
8. **After a short answer, end the file once,** if programs on Linux are to read it: see [what Linux does](#what-linux-does).

### In the session

`ClientSession` gets a list of `FileWait`s beside `_lockWaits`, built in the same way: the tag, the fid, the size that was
asked for, the driver's wait, and the memory that is reserved for it.

- **A `Tread`** calls `readAtOnce` as now. If that returns none, it asks for a wait, *before* it asks for shared content. If
  there is one, it starts, and the handler returns with `isHeld`, as for a lock.
- **A `Tfsync`** asks for a wait first. If all `Twrite`s before it are done, the wait starts. If not, it has to be held until
  then, as today: see [below](#fsync-after-writes).
- **When it is over,** `onReady` only marks the session as ready. `ClientSession::advance` does the rest, in an `answerWaits`
  like `answerLocks`. It calls `readAtOnce` only if the answer can be sent: data that was taken from an event queue can not be
  put back.
- **The answer** is at most `SmallMessageSize`, 8 KiB, whatever was asked for. So it needs no large buffer, and a short read is
  allowed. The next `Tread` gets the rest.
- **It is not a `Job`,** so it does not count against `maxRequests`. Its tag is in use, so `isPending` has to know it.
- **Its limits:** 64 for a session, as for locks. Its memory is taken from `reserveForWork`, with a fixed size that a driver's
  wait must not exceed. Without room, the answer is `EBUSY`. It must not go to a thread instead: that would bring the problem
  back just when there are many.
- **The server's thread learns of it** through a `ShardMember` for each driver, like `NewsReader`. It is registered with the
  first wait, and removed after the last.
- **Without `Workers::files`** this works too. On Windows there are no such descriptors yet, so `wait` is not asked there, and
  requests are done as now.

### `fsync` after writes

`Tfsync` promises to cover the `Twrite`s that arrived before it, and they can still be with threads. Today it is a `Job` in
the state `Held` then. That stays, as the list of jobs has the order. But instead of shared content, this job has the
driver's wait, which was made when the request arrived, and so while its fid was still open.

When `startHeldWork` comes to it, it starts the wait, moves it to the list, and drops the job. So such a `Tfsync` takes one of
the `maxRequests` only while there are writes before it.

This is what lets a client send its work and the wait for it together: `Twrite`, `Tfsync`, one round trip.

### How a wait ends early

| | `Tread` that waits | `Tfsync` that waits |
| --- | --- | --- |
| `Tflush` of it | `EINTR`, then the `Rflush` | `EINTR`, then the `Rflush` |
| `Tclunk` of its fid | `ECANCELED`, then the `Rclunk` | It goes on, and is answered when it is over |
| Another `Tattach` | `ECANCELED` | `ECANCELED` |
| `Tversion`, a disconnect, the end of the server | It is dropped | It is dropped |

- **Errors, and not 0 bytes or success.** If the answer comes before the `Rflush`, the Linux kernel takes it as that of the
  request. So 0 bytes would be the end of the file to a program, and a success of `fsync` would be a lie.
- **Nothing is read once it was given up,** so no event is lost to an answer that nobody wants.
- **`Tclunk` and a `Tfsync`:** a client may send write, `fsync` and clunk together, and has to hear whether the data is safe. The
  wait does not need the fid for that.
- **`Tclunk` and a `Tread`:** to go on, it would need the fid. This is an exception to [what `ordered`
  promises](../ordered-requests.md#what-ordered-promises), that a `Tclunk` does not break a read before it. The news has the
  same exception. No data is lost, as there was none. The promise has to say so.
- A `Tflush` for a `Tfsync` that is still held for writes is noted, and has its effect when they are done.

### Order

Nothing else changes. `Tread` and `Tfsync` can already overlap what follows them. A request that waits holds up no other one,
and `Tsetattr` only waits for writes.

### Time limits

**There is none in libapsio.** Only the driver knows whether an hour is long. It can end a wait with an error at any time.

`lockWait` has its limit of 5 seconds because of Linux: a program can not be interrupted while its request has no answer. That
is so here too, and needs care in the documentation of drivers: **only a signal that ends the program ends the wait.** One
that it handles, as Python does with Ctrl-C, has to wait for the answer. But there is no better answer after 5 seconds: for a
lock, *blocked* makes Linux ask again by itself, and here the program would get an error that it does not expect.

A session with such a request is not idle, as with a lock. A client that is gone is found by keepalive.

### Metrics

The time that a request waits is not that of the server, so these are not measured, as with locks. A level `parked` in
`ServerStats` has their number, as otherwise nobody could see what the sessions wait for.

## What it does not do

- **`Twrite` that waits**, as for space in a pipe. It would have to keep its data. A driver can accept the write, and have
  `Tfsync` wait.
- **`Topen` that waits.** It stays a `TreeTask` on a thread, so a driver has to limit its time.
- **Disks.** They have no descriptor that tells when a read is ready. Threads stay right for them.
- **`poll` on a mount.** 9P has no message for it.

## Plan

Each step ends with tests and can be used by itself.

1. **libkasofs, done:** the interface, `File::wait`, and a driver for tests, whose files get data when the test says so. Tests: no
   missed wait when data comes before, during, and after `start`, from another thread and under ThreadSanitizer. Waits that
   are destroyed in any order with the file. No allocation when something becomes ready.
2. **`Tread` in libapsio, done,** with limits, `Tflush`, `Tclunk`, and the end of sessions and the server.
3. **`Tfsync`, done,** also after writes that are not done.
4. **Documents, done:** the exception in `ordered-requests.md`, and the rules for drivers in the design of both libraries.
5. **Linux, done:** a mount in the virtual machine of 9p-serial, and programs that are killed while they wait in `read` and in
   `fsync`, see [what Linux does](#what-linux-does).
6. **9p-gpu** uses it for `events` and `submit`, and drops its limit of 5 seconds. This is Phase 2 of its roadmap.

Tests for steps 2 and 3, in `test/test_session.cpp`, with both Reactors:

- More requests wait than there are threads and `maxRequests`, and others are still served
- Without any threads for files
- A `Tflush` of a wait, and of a `Tflush` of it, and one that comes together with the data
- Data that another reader has taken: the request waits again
- A client that does not read its answers loses no event
- The 65th wait, and one without memory: `EBUSY`, and the session goes on
- `Twrite`, `Tfsync` and `Tclunk` sent together
- `Server::stop` while many wait: `run` returns at once
- `test_serverAllocation`, extended by beginning, ending and giving up

### Done when

- 1,000 sessions with 8 requests each wait, no thread is used for it, and the time of other requests is the same as without
  them. The memory for each is written into the design.
- A program on a Linux mount that is killed while it waits is gone within a second. **Done:** it takes less than 10 ms.
- The speed of `HostFS` has not changed beyond what two runs of the same version differ.

## What Linux does

Measured with `test/vm/run.sh`, January 2027: Linux 6.17, its own 9P client on a Unix socket, `cache=none`. The same kernel
was also tried with a driver that waits on threads, as before.

| | Waits without a thread | On a thread |
| --- | --- | --- |
| `SIGKILL` in `read` or `fsync` | One `Tflush`, gone after 3 to 8 ms | One `Tflush`, still there after 2 s, until the answer |
| `SIGINT` or `SIGTERM` that the program does not handle | The same, 1 to 8 ms | Not tried |
| A signal that it handles | No `Tflush`. It waits for the answer, and its handler runs then. `SIGKILL` still ends it | Not tried |
| 20 programs that wait, on one mount | Another file is read in less than 10 ms. All 20 are killed in less than 10 ms | Not tried |
| The server ends | Server and program are gone after 0.15 s, the program with `ECONNRESET` | Not tried |

So what is said above about `Tflush` and signals is right. What an answer does that crosses a `Tflush` was not seen: a program
that is being killed can not tell.

**A short answer is not enough for Linux.** This was not expected. If a program asks for 64 bytes and the answer has 6, the
kernel sends another `Tread` for the other 58, at the offset after them. The program gets nothing until that is answered. So it
does not see an event before the next one, and if it is killed, the first is lost. That is so for all sizes that were tried,
and with `O_NONBLOCK` and `O_DIRECT`.

A driver can avoid it: if an answer had fewer bytes than there was room for, the next read of the same open file at exactly the
offset where it ended gets 0 bytes, once. Linux then gives the program what there is. The next `read` of the program begins at
the same offset, and waits. After an answer that fills the request Linux does not ask again, and the driver must not end the
file then: a program would take that as the end.

- It belongs into the driver, as only that knows whether its file is a stream.
- A parked answer has 8 KiB at most, and the driver can not tell whether more was asked for. So its records should not fill
  8 KiB exactly.
- A client that speaks 9P itself can get that end of the file too. It does not if it always reads at offset 0.

`RecordFs` in `test/vm/device-9p.cpp` does this.

## Risks

- **A driver that misses a wait** leaves a client waiting for ever. Rule 1 is easy to get wrong, hence the test driver, and the
  level in the metrics that would show it.
- **A busy device wakes the server for each event.** The `eventfd` collects what happens while the server works, and the
  driver of a very busy one can collect more. Measure this in step 6.
- **Three lists of waits in a session** do nearly the same. If step 2 shows that locks and files can share one without special
  cases, do that. The news stays apart, as there is one at most.

## Decisions

By the maintainer, January 2027:

1. **Each driver has one descriptor** that tells when waits are over (G). A call from any thread (F) would save a system call
   for each time the server wakes up, and cost a lock for each wait.
2. **`Tclunk` ends a `Tread` that waits,** and `ordered` gets an exception for that. The session does not keep the file open.
3. **There is no time limit,** and no setting for one.
4. **A session can have 64 waits.** Beyond that, the answer is `EBUSY`. The number is no setting.
5. **The interface is in `Filesystem`,** beside `share` and `readAtOnce`, so that simple drivers can use it too.
