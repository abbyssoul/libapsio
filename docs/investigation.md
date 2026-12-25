# Allocations while serving

Where does libapsio still allocate while it serves requests, and is that a problem? Measured in December 2026, first at
commit `8b03bbf`, then again with the changes described here. GCC 15.2, Asio 1.38.2, Release build.

**In short:** sessions that waited for a large buffer could crash the server when the system had no memory left. That is
fixed: neither to wait nor to be served allocates any more. Passing work to another thread takes one or two small
allocations for each request. Nothing shows yet that this matters, so it stays as it is.

## How it was measured

[allocation-probe](allocation-probe/) has the program and its results before
([results-8b03bbf.txt](allocation-probe/results-8b03bbf.txt)) and after
([results-own-queue.txt](allocation-probe/results-own-queue.txt)). To run it, make a Release build with its tests, then:

```shell
python3 docs/allocation-probe/build.py
docs/allocation-probe/probe
```

It counts calls of `operator new` and `aligned_alloc`, which Asio uses for its handlers, in the program and the
libraries linked into it. Bytes are the sum of all requests, not the memory in use at one time. It does not see other
uses of `malloc`, such as the buffers themselves, nor shared libraries, and it measures no speed. Three runs gave the same
counts. Only the peak use of the experimental allocator below varies.

## Waiting for a buffer

One 64 KiB buffer is in use, and others wait for it. Each gives it back as soon as it gets it.

| Sessions that wait | To wait, before | To be served, before | Both, now |
| ---: | --- | --- | --- |
| 1 | 2 calls, 568 bytes | 1 call | none |
| 1024 | 53 calls, 25832 bytes | 1 to 1024 calls | none |
| 10000 | 485 calls, 260680 bytes | 1 to 10000 calls | none |

To be served took one `aligned_alloc` for each session, or a single one for all if everything happened in one call of
`io_context::run`, as Asio then uses the memory of the last handler again. In both versions, the first buffer that is
given back also takes one `operator new`, for the list of buffers that are kept. If that fails, the buffer is freed.

### The crash

Memory was not the problem: 26 bytes for each session that waits is little beside the 56 KiB that a client takes. The
problem was what happened when an allocation failed:

- **While serving:** the session was moved out of the queue before `asio::post` had succeeded. If that threw, an empty
  entry stayed at the front, and the next delivery called a null pointer. Making this one allocation fail was enough to
  end the process with a segmentation fault.
- **While giving back:** if the list of kept buffers could not grow, nobody was served until the next buffer came back.
  If this was the last one, all who waited did so forever.
- **While starting to wait:** the session ended, although it only had to wait.

### What was built

- Each session has a link to the next one that waits, and the size it needs. This works because a session waits for one
  buffer at a time, which `BufferPool::take` now checks. It takes 32 bytes for each session, also for those that do not
  wait. So this is about not failing, not about saving memory.
- One handler at a time delivers. It has its storage in advance, serves the first session, and posts itself again if
  more wait. The buffer is only taken when the handler runs, so there is nothing to undo.
- Who asks between the return of a buffer and its delivery now waits behind the others. Before, it could overtake them.
- When the pool is destroyed, it releases the sessions one by one. If each released the next, a long queue would exhaust
  the stack.

`test/test_bufferAllocation.cpp` lets every allocation fail while 1000 sessions wait and are served, and destroys a
queue of a million. On other systems than Linux, it only covers `operator new`.

## Passing work to other threads

A synthetic test: one `thread_pool` thread and one thread for the `io_context` pass handlers to each other that capture
about as much as those of a session. 4096 round trips, after 128 to warm up, with 1, 8 or 32 at once. The numbers are
calls of `aligned_alloc` in both directions together. There were none of `operator new`.

| Executor | Allocator given to Asio | 1 at once | 8 at once | 32 at once |
| --- | --- | ---: | ---: | ---: |
| `any_io_executor` | none (as libapsio does) | 4096 | 10240 | 11776 |
| `any_io_executor` | for both directions | 8192 | 8192 | 8192 |
| `any_io_executor` | for the way back | 8192 | 8192 | 8192 |
| that of the `thread_pool` | none | 0 | 6144 | 7680 |
| that of the `thread_pool` | for both directions | 0 | 0 | 0 |

- `any_io_executor` ignores the allocator of a handler. On the way back, which goes to the `io_context` itself, it is
  used.
- To give an allocator for the way back alone makes it worse for one request at a time: Asio then can not use the memory
  of the last handler again.
- The experimental allocator has 64 cells of 256 bytes for each direction, and ends the process if there are no more.
  Handlers took at most 80 and 96 bytes.

### Not built

To avoid these allocations, libapsio would have to know the type of the application's executor. That is a change of the
public interface: `Workers` in `apsio/server.hpp` has `any_io_executor`, so that an application can pass any executor.

For one request at a time, the gain is a single allocation of 64 bytes for each request, which also passes two threads
and reads a file. **Measure first:** profile a server that is busy with small reads of files. Only if allocation shows
up there is it worth trying, and then:

- Try the executor of the `thread_pool` without an allocator first. It is the smaller change.
- With storage of our own, reserve space for the way back before a request is accepted, and keep the storage until all
  handlers are destroyed.
- Compare speed and memory with real files, also when a request is cancelled and when the server ends.

If one of these allocations fails on a thread of the application, while it passes a result back, the exception leaves
the handler there. This was found by reading the code and is not tested.

## Not covered

Sockets, timers, TLS, and executors other than these. How Asio uses allocators is described in
[its documentation](https://think-async.com/Asio/asio-1.38.2/doc/asio/overview/core/allocation.html).
