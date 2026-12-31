# Lost answers: `9P2000.L+creations`

An extension of 9P2000.L, December 2026, experimental. It has no new messages. With it, a client that has lost its
connection finds out whether the server has made a file, although the answer never arrived. And nothing that it has sent
on the old connection happens after what it sends on the new one.

When the connection ends, a client does not know whether the server has done what was not answered. So it sends that
again on a new connection. For most requests that is right. But to make a file, a directory or a symbolic link again
fails with `EEXIST`, and that has two meanings: this client has made it, or somebody else has. Programs use such files as
locks, so a wrong guess is bad in both directions: one keeps everybody waiting for a lock that nobody has, and the other
lets two programs write at once. Nothing that the client can see tells the two apart.

## Asking

The client asks for the promise with the version, like for [ordered requests](ordered-requests.md#asking). All three
together are `9P2000.L+ordered+changes+creations`, and the answer has those that are kept, in this order. Without
`+creations` in it, nothing below works.

| Request | Meaning |
| --- | --- |
| `Twalk fid fid "/connection/<name>"` | Give this connection a name: 32 random lower case hexadecimal digits. The fid stays what it is. Once for each session, after `Tattach` |
| `Twalk fid fid "/connection/<name>/<earlier>"` | The same, and end the earlier connection with that name |
| `Twalk fid newfid "/made/<name>/<number>/<file>"` | On a later connection: walk to `file` in the directory `fid`, but only if that request has made the file that has this name now |

- **The number** says which request it was: the server and the client both count each `Tlcreate`, `Tmkdir` and `Tsymlink`
  that is sent on the connection after it got its name, from 1. Those that fail count too. Hard links do not: whether a
  name leads to the file that was to be linked can be seen.
- **Success** is certain: the request has made this very file, and nobody has replaced it since. The answer is that of
  a usual walk, and `newfid` names the file. It is not open.
- **`ENOENT`** means that it was not this request, or that the server does not know. The client has to tell its program
  `EEXIST` then.
- **The earlier connection** may still be there: the server has not noticed yet that the client has gone, or a thread
  still does what it was asked for. Then the answer is `EBUSY`, and the client asks again a few milliseconds later.
  After success, nothing of the earlier connection can happen any more. What the server has received of it, but not
  begun, is dropped. A name that is not known is fine too.
- Only the same user gets an answer. A name that another connection has is refused with `EEXIST`.

## Rules for the client

1. On a new connection, it names the one before, and waits until that is over, before it repeats anything. Otherwise a late
   removal can take away a file that was made on the new connection, and a late creation can not be known yet.
2. It repeats the request first, and asks only if that fails with `EEXIST`. If it was sent on several connections, it
   asks for each of them.
3. It never takes the name of a connection for another one.
4. A file that was made is not open, and its mode may not allow to open it again: `open` with `O_CREAT` and mode 0444
   lets the one who makes the file write to it. As its owner, the client can change the mode for a moment.

## What the server does

- It knows **the last 64** files that a connection has made. Only those without an answer matter, so that is enough
  unless more programs than that make files at the same moment.
- It knows them **until 30 seconds** after the connection has ended. It holds
  the files meanwhile, which takes a descriptor each, for up to 4096 files. So the number of an inode is not used
  again for another file, and a file that is removed frees its space only afterwards.
- **After a restart** it knows nothing. Then the answer is `ENOENT`.

## In libapsio

`CreationLog` in `src/creationLog.hpp`. Tests are `TestLostAnswers` in `test/test_session.cpp`. The client is
[mount.9pfuse](https://github.com/abbyssoul/apsiod/tree/main/client), see `askWhoMade` there.
