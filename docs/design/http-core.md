# Design: the shared HTTP core

Status: accepted 2026-12-23, with httplib as transport. Numbers come from two spikes on Linux on a busy machine.

## Why

Eleven DataZoo code bases call HTTP APIs, with at least seven implementations of the same concerns. They differ where they
should not: some reconnect per call, some cannot be cancelled while they wait, two carry a hand-written TLS client. The rules
that took longest to get right (what may be resent, when a pooled connection is stale, how a throttled site is treated)
exist once, inside duckdb-servicenow. This library makes them available to all.

## Layers

    product extension   auth scheme, error texts, page format, settings names
          |
    datazoo_oauth2      logins, token state, loopback listener          (needs datazoo_http)
    datazoo_http_duckdb settings, sandbox, interrupt, HTTP log, scans   (needs datazoo_http, DuckDB)
          |
    datazoo_http        requests, exchange policy, pool, governor, redaction, transport    (no DuckDB)

A layer never includes a header of a layer above it; a CI check greps for it, like the existing vendor-name check.

## datazoo_http

| Type | Responsibility | Not its job |
|---|---|---|
| `Origin` | scheme, host, port: parsed once, compared exactly | paths |
| `Request` | method, origin, byte-exact target, headers, body source, `Repeat`, response limits | credentials |
| `Response` | status, headers, body or sink result, timings | judging the status |
| `Transport` | one attempt on one connection; reports how far it got | retries, waiting |
| `ConnectionPool` | idle connections per `ConnectionKey`; age and count limits; fork-safe | who may send |
| `Governor`, `Governors` | how many requests a login gets on a site at once; pauses after 429/503 | why a request is made |
| `Exchange` | the loop: permit, connection, attempt, classify, wait, repeat | HTTP status meaning for a product |
| `Redactor` | removes live secrets from any text, raw, URL-encoded, JSON-escaped, base64 | deciding what is logged |
| `Canceller` | "stop now?" plus a deadline | what to do afterwards |

Clock, sleeper and transport are constructor arguments of `Exchange`. Its whole behaviour is therefore unit-tested with a
scripted transport and a fake clock: no sockets, no sleeping.

### Repeat: said by the caller, never guessed

    enum class Repeat { SAFE, IDEMPOTENT, NOT_PROCESSED_ONLY, NEVER };

- `SAFE`: reads. Repeated after a dropped connection, 429, 502, 503, 504.
- `IDEMPOTENT`: writes with the same result if they are done twice, such as a PUT. Repeated and pooled like a read, because a wrong guess
  costs a repeat only. Once it is out, its answer is awaited: a stopped query should not leave a write whose end nobody knows.
  `leave_when_stopped` is for requests whose answer nobody needs then, such as a question to a paid model.
- `NOT_PROCESSED_ONLY` (default for every method except GET and HEAD): repeated only when the server cannot have acted: the
  connection failed before the request went out, or 429. 503 does not count: a gateway may send it after the write.
- `NEVER`: authorization codes, refresh tokens, JWT ids. Always a fresh connection, returned to the caller on any failure.

**What an answer means** is `Policy::judge`'s decision. Without one the status decides as above (`JudgeByStatus`). A product replaces it if its
API says more, for example with a code in the body:

| Verdict | Repeated |
|---|---|
| `FINAL` | never |
| `FAILED`: the site may have acted | only if `Repeat` allows a second time |
| `REFUSED`: it has not acted | for all but `NEVER` |

**A failed TLS handshake** (an alert, or no answer in time) is repeated twice at most, for all but `NEVER`: nothing went out. A refused
certificate is final at once. Both are `Failure::TLS`; `Attempt::distrusted` tells them apart for a caller with a loop of its own.

After a 401 the login is asked once for a better token: for `SAFE` and `IDEMPOTENT`, and for `NOT_PROCESSED_ONLY` if the judge calls the 401
`REFUSED`. Without a better token a 401 is never repeated.

`throttled` is a separate answer: whether all requests to the site slow down and pause. A 429 that concerns one object only is `REFUSED` and not
`throttled`: that request waits, the others go on.

An outcome carries `sent: NO | MAYBE | YES`, so a product can report a lost write as "unknown" instead of failed.

**Pauses** double from `first_delay`. `Retry-After` replaces them, up to `longest_retry_after`; `retry_after_only_lengthens` is for a site that
sends 0 while it is still busy. `jitter` spreads the own delays, for many processes that come back together.

### Pool

- Key: origin, login identity, TLS settings (CA, client certificate, verification, pinned certificate), proxy. Stored as a hash,
  because the pool outlives secrets.
- `NOT_PROCESSED_ONLY` and `NEVER` requests take a fresh connection: on a reused one, "closed while idle" and "closed after
  it acted" look the same.
- A repeatable request that fails at once on a reused connection is retried on a fresh one without counting as an attempt.
- `Policy::most_lost` is for requests that cost money each time: how many may go out and get no answer. The retry on a fresh connection
  counts, too.
- Never one connection per thread: DuckDB 2.0's async pool may have 256 threads.
- Closing never waits for the peer.
- A body of 128 KiB or more whose length is announced is allocated by the caller's thread. glibc keeps freed memory for the thread
  that allocated it, and each request has a thread of its own.
- On Linux the head and small pieces of an answer are acknowledged at once. Otherwise a site that sends head and body separately and leaves
  Nagle's algorithm on is held up for 40 ms per answer, but only on reused connections. Nothing is done
  about it on macOS and Windows, and it was not measured there.

### Governor

A window of requests in flight per login and site (additive increase, multiplicative decrease), with `Retry-After`, epochs and slow answers:

- **Cut.** A throttled answer halves the most requests that were in flight in the last 10 to 20 s. The number at that moment says little:
  the answer may find the one request that is left, or the first of many. One burst of refusals counts once.
- **Way back.** After the first cut every success adds a stream, so the window doubles with every round of answers. Every further cut makes
  that four times slower: 1, 4, 16, 64, 256, 1024 successes for one stream more. A minute without a cut, not counting the pause, undoes one
  step. A site that keeps refusing is therefore asked too much about once or twice a minute, and a single 429 costs little more than its pause.
- **By time** the window grows by one a minute, for a site whose answers do not come. A pause does not count.
- **Slow answers** halve the streams without a pause and start at the fourth step: such a site is at its limit.

In a simulation (16 streams wanted, answers after 100 ms, ten minutes once settled), against the rule before it (half of the number at that
moment, 50 successes a stream):

| The site allows | Answers, before | after | Refusals, before | after |
|---|---|---|---|---|
| 8 at once | 28533 | 30179 | 109 | 9 |
| 50 a second | 19181 | 21070 | 178 | 17 |

- **A pause without `Retry-After`** doubles with every throttle in a row, from 0.5 s to 30 s. The row ends with a success, or if nobody
  asked for 10 s after the pause was over: a query must not wait for what another one ran into long ago. In a simulation of an hour
  without `Retry-After` (8 at once, 50 or 5 a second, 300 in a quarter of an hour, all refused; 16 streams and 1) that changed no number, because a scan
  asks again at once.
- **Who does not wait.** `Policy::longest_wait` ends a request whose pause or turn takes longer than its caller allows. `Policy::at_once` is
  for the few requests that clean up: they take no permit.

New: `TryAcquire` is called before
a task is put on a thread, and a pause is a due time at which the request is submitted, never a sleep inside a task: with two
pool threads, sleeping tasks delayed an unrelated scan from 0.1 s to 5.9 s. Limits are per login, site and extension in a process: each
extension has its own copy of this library.

### Credentials stay on their origin

`Request` has no Authorization field a caller can fill for a foreign URL. The product passes an `Authenticator`, bound to an
`Origin`, and `Exchange` asks it only for requests to that origin. Redirects are never followed automatically; following one
is a new `Request`, which has no credentials if the origin differs. The same check covers page links (`nextLink`) and upload
sessions. Signed URLs are sent byte for byte.

### Limits

- Every request has a maximum body size, checked while receiving and again after decompression (a small gzip body can expand
  a thousandfold).
- Bodies can go to a sink or come from a source, so files are not held in memory. `on_head` tells a sink first what is coming: a download
  that goes on where it stopped has to know whether it gets the rest (206) or the whole file (200).
- Header names, values and targets with CR, LF, NUL or other control characters are refused before anything is sent.
- TLS 1.2 or newer, verification on. Turning it off needs an explicitly named setting of the product.
- `TransportConfig::pinned_cert_pem` accepts a site only with exactly that certificate, instead of checking authority and name. The whole
  certificate is compared, not its key, after every handshake; sessions are never resumed, and the certificate is part of the pool's key. It is
  for a peer that is known in advance, such as a server in the same process, whose certificate often does not name the address it is
  reached at.
  - An expired one is accepted: the dates say how long an authority vouches for it, and none is asked.
  - It wins over `verify_server = false` and `ca_pem`, and http:// is refused. The other TLS rules stay.
  - A text that is empty, unreadable or holds several certificates is an error when the transport is made. A chain file is therefore refused: the
    caller picks the site's own certificate.

## datazoo_http_duckdb

- `QueryCanceller`: `ClientContext::BlockingInterruptCheck` (`IsInterrupted` alone misses `max_execution_time`), plus the stop
  flag of a scan. Every wait asks it at least every 10 ms.
- `OwningQuery` for file handles. The file of an attached database is read by every connection, on its own threads. A `ClientContext`
  taken from the opener would let the connection that attached it stop the queries of others, and its logger is freed after each
  statement: reading it from another connection crashed DuckDB. DuckDB marks such files with `FILE_FLAGS_MULTI_CLIENT_ACCESS`.
- `RequireExternalAccess` before any request; credential files are read through DuckDB's file system.
- Requests appear in DuckDB's HTTP log with redacted URLs and without header values.
- `RequireExternalAccess` and `LogAttempt` also take a `DatabaseInstance`, for threads of a host program that have no query: the same rule and
  the same entry, which has the context id of the database. Such a thread must not create or keep a `ClientContext`; its requests end by their
  deadline. The host stops its threads before the database closes.
- `PagedScan`: products implement `PageSource` and get cancellation, read-ahead, memory bounds and both DuckDB lines.

      struct PageSource {                       // one per range; used by one thread at a time
          virtual Request Next() = 0;           // the request for the next page
          virtual PageStep Accept(Response &) = 0; // MORE, DONE or SMALLER_PAGE
          virtual PageStep Failed(const Outcome &); // no answer; throws, or SMALLER_PAGE for a page that was too heavy
          virtual void Decode(DataChunk &) = 0; // the next rows of the page; none: used up
      };

  The next request goes out after `Accept`, so `Accept` should find only what `Next` needs (the token) and leave the rows to
  `Decode`: work done in `Accept` is not overlapped with the next request. All four run on scan threads.

### How a scan runs

`PagedScan` has three parts: the source above, a `Page` (done flag, error, waiter) and a `Fetcher` that completes pages. The scan
code sees only pages, so the fetcher can be replaced without touching a product.

- **DuckDB 2.0:** as in Quack's `QuackFetcher`. Requests go to DuckDB's `ManagedAsyncTaskQueue`, which runs them on the async pool. If the next page is not there, the scan stores its `interrupt_state` in the page and returns BLOCKED without
  tasks; the request wakes it when it is done. (The spike used a bare `TaskExecutor`, which the queue wraps.)
- **Not one `AsyncResult` task per page**, the obvious way: it was no faster than waiting synchronously, and dropping a result
  hung for the rest of the request (4.7 s against 3 ms).
- **DuckDB 1.5.6:** no async pool, and nothing that wakes a parked scan before its tasks end. Requests run on threads of the scan,
  at most one for each stream and one for the listing, started when they are needed. A scan thread without a page waits.
  - Not on the regular workers, as at first. A waiting scan holds a worker and so had to help run requests, any that was queued. With
    `LIMIT` it often got one that was only read ahead, and the rows that were already there waited for it (6 s in the first product).
  - Helping only with the page the scan waits for ends that too, but a listing of ids on 2 threads with one scan task then took
    4.9 s instead of 2.8 s.
- **No parking** (`interrupt_state` missing, synchronous mode): the scan thread waits for the page.
- **`async_threads=0`:** the scan thread sends the request itself. It gives its thread back once before each page, because DuckDB
  notices a dropped result only then (4.3 s against 30 ms in the test), and for each pause.

A range belongs to one thread from its first page to its last, and its index is the batch index. `streams` ranges are open at a time:
those being read plus the next ones, whose first page is fetched ahead.

**Ranges that are not known at the start.** For an API whose best split is a listing of ids that are then fetched in batches, a
product gives a `RangeListing` instead of a number of ranges. Its pages are fetched like any other, one at a time beside the
`streams` ranges, and `Accept` appends `PageSource`s. The next listing page goes out while fewer than `streams` ranges are left to
open, so the listing neither starves the readers nor runs far ahead of them. A range's number is its place in the hand-out order. A
scan thread that finds no range waits for the listing page like for a page of its own; a page therefore has several waiters. The
scan ends when the listing is done and all its ranges are read. An error of the listing is raised after the ranges before it have been
opened.

**Pauses.** `Exchange::Advance` says when to go on. `DueTimer`, one per scan, puts the request back into the queue then, or wakes the
scan with `async_threads=0`. Its thread starts with the first pause, so most scans never have one, and ends with the scan: no
process-wide thread to stop on unload or to lose in a fork. While something waits it asks every 10 ms whether the query has been
stopped, which DuckDB does not signal.

**Memory.** The queue counts the bytes of a task until the task is done. That fits writes; the size of a page is known only when
the task is done, and it matters from then until the page is read. So requests are registered with size 0 and `PagedScan` counts
itself: a request counts as much as the largest page so far (before the first: `expected_page_bytes`), then its real size, until the
page is used up. A request ahead needs room in a reservation of DuckDB's `TemporaryMemoryManager`, at most 64 MiB for each stream
and an eighth of `memory_limit`. The page a scan needs now is always fetched. Apart from that, a range has at most one page read and
one ahead. The bodies are not allocated through DuckDB, so `memory_limit` steers them but does not enforce them.

What it gained in the spike, with simulated waits: 2.0 s to 1.07 s when a page is fetched while the previous one is decoded, 0.5 s
with seven independent pages ahead. A CPU query beside the scan kept nearly all of its speed (508 to 575 ms against 475 to 499 ms
alone; 987 to 1021 ms beside a synchronous scan).

Read-ahead depends on the API: with page tokens only the next page of a range can be fetched ahead, so more needs more ranges.
Under memory pressure a scan falls back to one page at a time.

Lifetime, each rule from a failure seen in the spike or in DuckDB's source:

- Global state owns the queue and the stop flag; its destructor sets the flag, then closes the queue, which waits for the tasks
  that are left. They see the flag and return at once. Local state holds only
  shared pages: it can be destroyed on the request's own thread, where the queue would wait for itself.
- The thread that wakes a scan can hold the last reference to it, if the query ends during the callback. The scan is then destroyed
  on a thread its own queue waits for. `~PagedScan` detects that and closes on a thread of its own, which keeps the context alive.
- "Done?" and "store the waiter" happen under one lock; the waiter is called after the lock is released.
- Tasks never touch local state or the output chunk.

Limits to know:

- The pool adds threads but does not isolate waits: idle regular threads take async tasks too.
- A `LIMIT` satisfied elsewhere in the plan still waits for the request in flight. DuckDB gives no signal for it. Behind a filter each
  thread of the scan has a `LIMIT` of its own on both lines, so each waits for its first page. DuckDB's Parquet reader does the same.
- A range moves on only while a scan thread reads it, so at most `threads` ranges with several pages advance at a time, however many
  `streams` there are (8 ranges of 5 pages on 2 threads: 892 ms instead of the possible 275). Ranges of one page do not have this
  limit. Where an API allows it, make ranges small enough for one page.
- On 1.5 a scan thread that waits for its page still occupies a regular worker. The threads for requests belong to one scan: 40
  scans in one `UNION ALL`, 4 streams each, had 168 threads at the most, nearly all of them waiting.
- `ManagedAsyncTaskQueue` and BLOCKED without tasks are internal DuckDB API. They are used in one file, with a test per DuckDB line.

Rejected for now on 2.0: an I/O thread of our own as fetcher. It isolates waits completely (476 to 501 ms above), but is more code with
a lifetime of its own. On 1.5, which has no async pool, `TaskRunner` has such threads.

## datazoo_oauth2

Namespace `datazoo::oauth2`, without DuckDB. The older classes (`erpl_web`) stay beside it until the products have moved.

| Type | Responsibility | Not its job |
|---|---|---|
| `Provider`, `Client` | endpoints, client authentication, PKCE, form or JSON, extra parameters: data | code per provider |
| `TokenStore` | tokens per login identity, one fetch at a time, spent refresh tokens | how a token is fetched, where it is stored for good |
| `RefreshGrant`, `ClientCredentialsGrant`, `ExchangeCode` | the token requests, what may be sent again, what an answer means | the wording for the user |
| `TokenLogin` | the `Authenticator` on top, bound to its `Origin` | |
| `LoopbackListener` | the redirect at the end of a browser login | opening the browser |

A login that fails is a `LoginError` with a `LoginProblem`; the product turns that into its own text and advice. Identities are a SHA-256
over provider, site, client, scope, login and certificate. The write-back of secrets after a statement stays in the DuckDB-coupled part:
it gets each new refresh token through `Grant::Rotated`, in order.

**What a refresh may do.** A site that rotates refresh tokens can take a second use for a theft and end the login. So:

| Event | What happens |
|---|---|
| before the request | the token is marked as spent (as a hash); a fork or a thread that dies cannot lead to a second use |
| not sent, or 429 | sent again |
| other 3xx or 4xx | the site did not act: the token is good again, the call fails |
| `invalid_grant` | the product's storage is read once more, for a token that another process has renewed; else a new login |
| no answer, half an answer, or 5xx | perhaps used, and the new token lost: a new login |
| the query is stopped | before sending: at once. After: the answer is awaited, up to `TokenAccess::timeout` |

`Provider::refresh_tokens_rotate = false`, for a site that is known to keep its refresh tokens, makes a refresh repeatable like a read,
and an outage then never costs the login. A token that was refused is sent again by the next call, as the reason may be gone (consent
that an administrator has given since). Before every refresh the product's storage is asked: a token in it that this process never sent
comes from another process and is newer than the own one.

`Provider::errors_keep_refresh_token = true`, for a site that rotates but answers 5xx (or a maintenance page) before it has acted: such an
answer then does not cost the login, and the next call sends the same token again. A lost or cut answer still does.

**Waiting** threads poll every 10 ms instead of using a condition variable: they can be cancelled, and a forked child inherits no waiters.
They share a failure of the fetch they waited for, but one of them takes over if the fetching query was only stopped.

**Texts.** Only registered error codes are repeated. A description loses everything that shares 8 characters in a row with a secret of
the request, because a site may echo a part of a token.

**The listener** has no thread and no HTTP library: `Wait` serves all connections with non-blocking sockets, so a silent one holds up
nobody. It checks the `Host` header, the exact path and method, and answers with fixed pages. `localhost` means both 127.0.0.1 and [::1],
where the computer has it; otherwise another program could listen on the second address and receive the code.

Left to the products for now: the device code grant, JWT bearer and token exchange. They fit behind `Grant`.

## Compatibility

- `erpl_web::HttpClient` and all existing include paths keep working, first unchanged, then as an adapter over `Exchange`.
  They are removed when erpl-odata no longer uses them.
- New code lives in `datazoo::http` and `datazoo::oauth2`. Symbols are hidden in the loadable extension, so two extensions
  with different versions of this library can be loaded into one process.

## Transport

DuckDB's bundled httplib with OpenSSL, driven directly. Stock extensions do the same: DuckLake's REST client, and Quack's client for
pinned certificates.

Not chosen:

- **DuckDB's `HTTPUtil`** (Quack's other client): no PATCH, needs httpfs loaded, and nothing found to cancel a wait for a connection.
- **libcurl:** equally fast (CPU, memory, throughput). It cancels and closes better without help, but is one more dependency that
  the stock extensions do not need for this. It would fit behind `Transport` if the fixes below do not hold.

httplib needs five fixes, each with a test on real sockets (`test/transport`) that fails without it:

1. **Same httplib on both lines.** 0.27 in DuckDB 1.5.6 sorts and re-encodes query strings, which breaks signed URLs. On 2.0.1 the
   bundled 0.53.1 is used, on 1.5.6 our copy of that file, both with `set_path_encode(false)`. On both lines it is compiled into a
   namespace of its own: it needs other httplib options than DuckDB's own users, and the same inline functions in two versions
   would be undefined behaviour.
2. **Cancel by `shutdown` of the socket**, not `Client::stop()`, which waits for a lock held during connect and TLS (4.7 s). The
   attempt holds a duplicate of the descriptor, so the number cannot come to mean another connection.
3. **SIGPIPE** is held back in the thread that sends. That thread is ours and blocks all signals, so nothing of the host's changes.
4. **Closing** is quiet: no TLS end is written and none is waited for (up to 60 s before).
5. **Name lookups** run in at most 16 threads that may be left behind; the address is passed to httplib (19.7 s otherwise). An
   address that does not connect is followed by the next one.

Found while building:

- httplib sends a request a second time if the connection closes right after it, also a POST. The second send is refused.
- It takes a gzip stream that ends too early for a complete one, so the transport unpacks gzip itself.
- It drops the body of an answer that came before the request was sent to the end, so "413, at most 4 MB" was lost. The transport reads it
  itself. Over TLS that needs a callback on the connection: once a write has failed, OpenSSL reads nothing any more. An answer that is
  cut off counts as none.
- Of the answers in between it skips only 100. The transport also skips the others, such as 103; the connection is not used again then.
- Each request runs on a thread of its own, about 0.1 ms with the round trip on loopback. The caller asks `Canceller` every 10 ms. If a
  stopped request does not end within 20 ms, the caller leaves; the thread touches the caller's request, sink and source only while
  the caller is there. Cancelling therefore does not depend on `shutdown` waking up a wait, which systems do differently.

Rules: our own search for the system CA file on Linux; the pool carries the process id, so connections are never used after a fork;
the parsed trust store is shared by all connections of a transport. Still to do: a CI check that no `SSL_*` or httplib symbol is exported.

The interface is `src/include/datazoo/http/transport.hpp`; the configuration (`TransportConfig`) takes certificates as PEM text, so that
DuckDB's file system reads the files.

## What each user needs

| User | Beyond plain JSON requests |
|---|---|
| ServiceNow | mTLS, page too heavy (time-out, size), parallel ranges |
| Jira | token pages, per-issue write limits, `RateLimit-Reason` |
| SharePoint | signed URLs byte for byte, resumable uploads, ranged reads, two hosts |
| gdrive | resumable uploads without copying, ranged reads, "had an ambiguous attempt", call counters |
| erpl-odata | own retry classification (ODP, 202 polling), charsets, response cache, Delta Share's signed URLs |
| anofox-decide | parallel POSTs that may be repeated, signed redirects |
| erpl-edi | a deadline per file, POSTs with large bodies |
| an extension that asks an LLM | POST to an LLM endpoint, plain HTTP on loopback |
| quack-oauth | small requests with short time-outs, called from a server's login path without a query to cancel |
| anofox-tabular | downloads to a file, `file://` stays its own business |
| an extension with a single request | one GET; `datazoo_http` only |

## Left out on purpose

A token bucket, a generic REST-to-table mapper, WebSockets, a general response cache. No user needs them now.

## To prove while building

- Windows and macOS: loading, async scan, SIGPIPE, mTLS, proxy, trust store (CI smoke test before any migration).
- Cancelling within 50 ms in DNS, connect, TLS, headers and body with real sockets, not simulated waits.
- Scans under ASan, UBSan and TSan, with random interrupts and dropped results.
- Memory of a scan stays bounded when pages arrive faster than they are used.
- The same product source gives the same rows on 1.5.6 (so far only compiled there) and 2.0.1.
