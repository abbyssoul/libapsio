# Ordered requests: `9P2000.L+ordered`

An extension of 9P2000.L, December 2026, experimental. It has no new messages. It lets a client find out whether it can
send requests that depend on each other without waiting for each answer, which is what makes a mount fast: see the
[proposal](proposals/fewer-round-trips.md).

9P leaves open in what order a server works on requests that are sent together. Some servers use a thread for each. A
client that relies on an order there gets errors, wrong file times, or an `fsync` that misses data, and has no way to
notice. So it has to ask first.

## Asking

The client appends the names of the promises it wants to the version, each after a `+`:

```text
Tversion msize "9P2000.L+ordered"
Rversion msize "9P2000.L+ordered"      the server keeps the promise
Rversion msize "9P2000.L"              it knows promises, but not this one
Rversion msize "9P2000" or "unknown"   it does not know promises: send Tversion "9P2000.L", and do not rely on any
```

- A server answers only with promises that were asked for, that it keeps, and that it knows, each once. The dialect is
  9P2000.L in every other respect. The other promises are [`changes`](change-news.md) and [`creations`](lost-answers.md), which come after
  `ordered`, in this order.
- A client that proposes `9P2000.L` gets exactly that. Existing clients see no difference.
- Only the exact answer counts. The client pays one more round trip when it mounts from a server without promises.

## What `ordered` promises

For the requests of one connection:

1. Requests take effect in the order in which they arrive, except for `Tread`, `Twrite` and `Tfsync`, which can overlap
   each other and what follows them, and a `Tlock` that [waits](kept-locks.md#waiting-for-a-lock). A `Tclunk` does not break a read or write before it,
   except for a `Tread` that waits for a device to have data: that is answered with `ECANCELED`.
2. `Tfsync` and `Tsetattr` take effect after all `Twrite`s that arrived before them, of any fid.
3. A request for a fid that does not exist is answered with an error, and the session goes on. This is what happens to
   the requests after a `Twalk` that failed. Requests that are ill-formed can still end the session.

What it does not promise:

- **The order of answers.** They are matched by their tags.
- **Anything about other requests after a write.** A `Tread`, `Tgetattr` or a truncating `Tlopen` right after a `Twrite`
  may come before it. The client waits for the write.
- **That a write succeeded** because the `Tfsync` after it did. Each write has its own answer, and the client has to look
  at all of them.
- **That any number of requests can be sent at once.** The server stops reading when it has enough to do. The client
  has to keep reading answers while it sends.
- **Anything across connections.**

## In libapsio

`selectProtocol` in `src/protocolConvert.cpp` has the names. Tests are in `test/test_session.cpp`:
`announcesPromisesThatAreAskedFor`, `requestsSentTogetherTakeEffectInOrder`, `requestsThatFollowAFailedWalkAreErrors`,
`clunkDoesNotBreakAnEarlierRead`, `syncCoversWritesThatArrivedBefore`, `attributesChangeAfterWritesThatArrivedBefore` and
`requestsAfterThemFindWhatTheyLeave`. The last one is about files that another thread creates, renames and removes: the
server reads the next request when that is done.
libapsio keeps this order for every client, also for those that do not ask, and for `Twstat` too.
