# Locks after a lost connection

An extension of `Tlock` in 9P2000.L, December 2026, experimental. It has no new messages, only flags. Servers that do not
know them ignore them, and clients that do not set them see no difference.

9P releases the locks of a client when its connection ends. A client that connects again can take them again, but
somebody else may have had them meanwhile and changed the file. The client can not find that out, so its program goes on
with what it knew before, and overwrites the work of the other one. With this extension, the server keeps the locks for a
moment, gives them back to the same client only, and says so if it could not.

## Flags

| Flag | Name | Meaning |
| --- | --- | --- |
| 1 | block | Of 9P2000.L. libapsio never waits, and ignores it |
| 2 | reclaim | Of 9P2000.L, "reserved for future use". The client had this lock on an earlier connection |
| 4 | keep | Keep the lock if the connection ends |
| 8 | recent | With *reclaim*: the client certainly had the lock less than 30 seconds ago |

## Rules for the client

1. It sets *keep* in every `Tlock`, and a `client_id` that nobody else has: a random one for each mount. The owner of a
   lock is the `client_id` together with the `proc_id` and the user, on whatever connection.
2. On a new connection, it opens its files again and sends `Tlock` with *keep* and *reclaim* for each lock, before any
   other request for these files.
3. It sets *recent* only if it certainly had the lock less than 30 seconds before that: if it has sent a request since then
   that was answered on the earlier connection. When the answer came does not count, as it can be on its way for long. If
   the connection is lost once more before the server has given the lock back, the time still counts from the first loss.
   The clock has to go on while the computer sleeps. A client that has locks but nothing to do should ask for something
   now and then: otherwise a restart of the server costs it the locks.
4. The answer is *success* (0), and nobody else had a conflicting lock in between. Or it is *failed* (2): somebody else
   had one, or can have had one. Then the program must not go on to write.

A request without *reclaim* also counts for locks of an earlier connection, as the owner is the same: a `Tlock` or an
unlock that got no answer can just be sent again.

## What the server does

- **When a connection ends**, locks with *keep* stay for 30 seconds. To others they look like all locks. A `Tclunk` releases
  them at once, so programs that close their files do not keep others waiting.
- **When the client is back** before the server has noticed the end of the old connection, it gets the locks as well. After
  a failure of the network, that can take the server two minutes.
- **After a restart** the server knows nothing about earlier locks. But for 30 seconds it remembers what is locked. A
  *recent* client gets its lock if nobody has had a conflicting one since the start: the server before kept it until it
  ended. Nobody has to wait for such clients. Without *recent*, the answer is *failed*, as the server before could have
  given the lock to others.
- **Limits.** It keeps up to 4096 locks for clients that are away, and releases those beyond that. Each file takes a
  descriptor meanwhile. A file that is removed frees its space on the disk only afterwards. If the server can not
  remember all that is locked after its start, the answer is *failed*.

If a client never comes back, others wait for its locks for 30 seconds longer than before.

## In libapsio

`LockTable::keep`, `reclaim` and `noteTaken`. Tests are `TestKeptLocks` in `test/test_lockTable.cpp`, and
`locksAreKeptForAClientThatReturns` in `test/test_session.cpp`. The client is
[mount.9pfuse](https://github.com/abbyssoul/apsiod/tree/main/client).
