# News about changes: `9P2000.L+changes`

An extension of 9P2000.L, December 2026, experimental. A server that keeps this promise tells the client what others
have changed, so that the client can remember names and attributes for longer without showing old ones. There is no new
message. The [proposal](proposals/change-notifications.md) has the reasons and what there is to gain.

The client asks for it with the version, like for [ordered requests](ordered-requests.md#asking), and can ask for both:
`9P2000.L+ordered+changes`. The answer has the promises that are kept, in this order. Without `+changes` in it, nothing
below works.

## Asking to be told

| Request | Answer |
| --- | --- |
| `Tgetattr fid request_mask`, with bit 63 in the mask | The attributes. If bit 63 is in `valid`, the file is watched. If not, its changes are not told |
| `Twalk fid newfid "/changes"`, only this name | One qid. `newfid` stands for the news. A session can have one |
| `Tread` of this fid | Waits until there is news, then answers with it. The offset is ignored. Another one meanwhile is an error, `EBUSY` |

- A file is watched **until the fid of the `Tgetattr` is clunked** or moved by a walk. Several fids can watch one file.
- The server decides for each file. It says no if it would not notice what other programs change.
- The fid of the news is no file: only `Tread` and `Tclunk` work with it. It needs no `Tlopen`.

## The news

The data of the answer is a list of changes: `kind[1] qid[13] name[s]`. The path of the qid tells which file it is. Its
version and type can be old.

| `kind` | Meaning | What to forget |
| --- | --- | --- |
| 0 | Permissions, times or links have changed | The attributes |
| 1 | The file was written or truncated, or a program that could write has closed it | Attributes and content |
| 2 | In this directory, `name` was created or removed, or leads to another file | The name, the listing, and the attributes of the directory |
| 3 | Some changes are not known | Everything. The qid means nothing |

- For kind 2, **an empty name** stands for all names. The server sends it if the user may not list the directory, or if
  the name does not fit into `count`, which must be 16 or more.
- Changes are kept until the client reads them, each once. If there are more than 1024, they become a single one of
  kind 3.
- What does not fit into an answer comes with the next one.

## What the client can rely on

1. **Nothing is missed in between.** The file is watched before its attributes are read. So each change is in the
   attributes, or is told.
2. **Other clients' changes** are in the news before their requests are answered. Those of programs on the server are
   told when the kernel reports them.
3. **A `Tgetattr` flushes.** If a `Tread` of the news waits when the server handles any `Tgetattr`, and the server knows
   of changes, it answers the `Tread` first. So if a client gets the answer to a `Tgetattr`, and the `Tread` that it had
   sent before is still not answered, it has missed nothing until then.
4. **Its own changes are not told.** It has the answers to those requests.

What it can not rely on:

- **News when the connection is broken.** It looks as if nothing changes. A client has to ask for attributes from time
  to time while it remembers something, and forget all when no answer comes.
- **Order against other answers,** except for rule 3. An answer that was under way together with news about the same
  file can be older than the news.
- **Writes of other programs through `mmap`.** They are told when the file is unmapped.
- **A file that is served under two names of the VFS,** by trees that overlap. They have different qids, and a client
  that changes one is not told that the other has changed too.

## How a waiting read ends

- `Tflush` of it, and `Tclunk` of its fid: the `Tread` is answered with no data, then the request.
- Another `Tattach`: the same, in any order.
- `Tversion` and a disconnect: it is dropped.

It does not count as one of the requests that the server works on at once (`maxRequests`), and it takes no buffer. It
does not keep an idle session alive: `idleTimeout` counts from the last request.

## In libapsio

`ChangeFeed` in `src/changeFeed.hpp` has the changes of a session, and `ChangeHub` what sessions share. Changes come
from the VFS, see [News about
changes](https://github.com/abbyssoul/libkasofs/blob/master/docs/desing.md#news-about-changes) of libkasofs. The session
marks what it does itself, so that its feed leaves it out. Writes on I/O threads are reported when they are done, also
if their session has ended meanwhile.

News is not sent at once, but by a handler of its own: the VFS is in the middle of an operation when it reports a
change, and several changes then share one answer.

Tests are in `test/test_session.cpp`: `TestNews`, `writesAreToldWhenTheyAreDone`, and for a disk
`tellsWhatProgramsChange`, `clientsTellEachOther`, `filesThatCanNotBeWatched` and
`nothingWaitsForChangesAfterTheSession`.

**Cost:** to look up a file takes the server about 10 µs, and 14.5 µs if it is watched too, without a network. A client
that does not ask for the promise gets no feed.
