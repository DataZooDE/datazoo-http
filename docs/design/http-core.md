# Design: the shared HTTP core

Status: for review. Nothing is built on it yet. Numbers come from two spikes on Linux on a busy machine.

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
| `Governor` | how many requests a site gets at once; pauses after 429/503 | why a request is made |
| `Exchange` | the loop: permit, connection, attempt, classify, wait, repeat | HTTP status meaning for a product |
| `Redactor` | removes live secrets from any text, raw, URL-encoded, JSON-escaped, base64 | deciding what is logged |
| `Canceller` | "stop now?" plus a deadline | what to do afterwards |

Clock, sleeper and transport are constructor arguments of `Exchange`. Its whole behaviour is therefore unit-tested with a
scripted transport and a fake clock: no sockets, no sleeping.

### Repeat: said by the caller, never guessed

    enum class Repeat { SAFE, NOT_PROCESSED_ONLY, NEVER };

- `SAFE`: reads and idempotent requests. Repeated after a dropped connection, 429, 502, 503, 504.
- `NOT_PROCESSED_ONLY` (default for every method except GET and HEAD): repeated only when the server cannot have acted: the
  connection failed before the request went out, or 429. 503 does not count: a gateway may send it after the write.
- `NEVER`: authorization codes, refresh tokens, JWT ids. Always a fresh connection, returned to the caller on any failure.

An outcome carries `sent: NO | MAYBE | YES`, so a product can report a lost write as "unknown" instead of failed.

### Pool

- Key: origin, login identity, TLS settings (CA, client certificate fingerprint, verification), proxy. Stored as a hash,
  because the pool outlives secrets.
- `NOT_PROCESSED_ONLY` and `NEVER` requests take a fresh connection: on a reused one, "closed while idle" and "closed after
  it acted" look the same.
- A repeatable request that fails at once on a reused connection is retried on a fresh one without counting as an attempt.
- Never one connection per thread: DuckDB 2.0's async pool may have 256 threads.
- Closing never waits for the peer.

### Governor

ServiceNow's state machine, unchanged (AIMD window, `Retry-After`, epochs, slow answers). New: `TryAcquire` is called before
a task is put on a thread, and a pause is a due time at which the request is submitted, never a sleep inside a task: with two
pool threads, sleeping tasks delayed an unrelated scan from 0.1 s to 5.9 s. Limits are per site and per extension in a process: each
extension has its own copy of this library.

### Credentials stay on their origin

`Request` has no Authorization field a caller can fill for a foreign URL. The product passes an `Authenticator`, bound to an
`Origin`, and `Exchange` asks it only for requests to that origin. Redirects are never followed automatically; following one
is a new `Request`, which has no credentials if the origin differs. The same check covers page links (`nextLink`) and upload
sessions. Signed URLs are sent byte for byte.

### Limits

- Every request has a maximum body size, checked while receiving and again after decompression (a small gzip body can expand
  a thousandfold).
- Bodies can go to a sink or come from a source, so files are not held in memory.
- Header names, values and targets with CR, LF, NUL or other control characters are refused before anything is sent.
- TLS 1.2 or newer, verification on. Turning it off needs an explicitly named setting of the product.

## datazoo_http_duckdb

- `QueryCanceller`: `ClientContext::BlockingInterruptCheck` (`IsInterrupted` alone misses `max_execution_time`), plus the stop
  flag of a scan. Every wait asks it at least every 10 ms.
- `RequireExternalAccess` before any request; credential files are read through DuckDB's file system.
- Requests appear in DuckDB's HTTP log with redacted URLs and without header values.
- `PagedScan`: products implement `PageSource` and get cancellation, read-ahead, memory bounds and both DuckDB lines.

      struct PageSource {                       // one per range; used by one thread at a time
          virtual Request Next() = 0;           // the request for the next page
          virtual PageStep Accept(Response &) = 0; // parse; MORE, DONE or SMALLER_PAGE
          virtual void Decode(DataChunk &) = 0; // rows of the current page
      };

### How a scan runs

`PagedScan` has three parts: the source above, a `Page` (done flag, error, waiter) and a `Fetcher` that completes pages. The scan
code sees only pages, so the fetcher can be replaced without touching a product.

- **DuckDB 2.0:** the fetcher is a `TaskExecutor(context, ASYNC)` of our own. If the next page is not there, the scan stores its
  `interrupt_state` in the page and returns BLOCKED without tasks; the request wakes it when it is done.
- **Not one `AsyncResult` task per page**, the obvious way: it was no faster than waiting synchronously, and dropping a result
  hung for the rest of the request (4.7 s against 3 ms).
- **DuckDB 1.5.6:** no async pool and no way to park. The same source is read ahead on the regular workers, and the scan thread
  helps to run requests while it waits.
- **No parking** (`interrupt_state` missing, synchronous mode, `async_threads=0`): the request runs inline.

What it gained in the spike, with simulated waits: 2.0 s to 1.07 s when a page is fetched while the previous one is decoded, 0.5 s
with seven independent pages ahead. A CPU query beside the scan kept nearly all of its speed (508 to 575 ms against 475 to 499 ms
alone; 987 to 1021 ms beside a synchronous scan).

Read-ahead depends on the API: with page tokens only the next page of a range can be fetched ahead, so more needs more ranges.
Pages ahead count against `memory_limit`; under pressure a scan falls back to one page at a time.

Lifetime, each rule from a failure seen in the spike or in DuckDB's source:

- Global state owns the executor and the stop flag; its destructor sets the flag, then cancels and drains. Local state holds only
  shared pages: it can be destroyed on the request's own thread, where an executor would wait for itself.
- "Done?" and "store the waiter" happen under one lock; the waiter is called after the lock is released.
- Tasks never touch local state or the output chunk.

Limits to know:

- The pool adds threads but does not isolate waits: idle regular threads take async tasks too.
- A `LIMIT` satisfied elsewhere in the plan still waits for the request in flight. DuckDB gives no signal for it.
- `TaskExecutor` and BLOCKED without tasks are internal DuckDB API. They are used in one file, with a test per DuckDB line.

Rejected for now: a curl_multi thread of our own as fetcher. It isolates waits completely (476 to 501 ms above), but is more code with
a lifetime of its own. It fits behind `Fetcher` if measurements on real scans ask for it.

## datazoo_oauth2

- `TokenStore`: tokens per login identity (a hash over provider, site, client, login, certificate); one refresh at a time,
  others wait; bounded.
- `RefreshGrant`: rotation, spent tokens, lost answers ("needs a new login"), from ServiceNow's client.
- Products describe their provider as data: endpoints, whether PKCE is used, extra parameters, form or JSON token requests.
- One strict loopback listener replaces the two existing ones.
- The secret write-back after a statement stays in the DuckDB-coupled part.

## Compatibility

- `erpl_web::HttpClient` and all existing include paths keep working, first unchanged, then as an adapter over `Exchange`.
  They are removed when erpl-odata no longer uses them.
- New code lives in `datazoo::http` and `datazoo::oauth2`. Symbols are hidden in the loadable extension, so two extensions
  with different versions of this library can be loaded into one process.

## Transport

Proposed: libcurl over HTTP/1.1, driven by its multi interface on the calling thread. Measured in the transport spike (Linux,
busy machine):

- Speed is not a reason. CPU per MB, throughput and memory are the same as httplib's; HTTP/2 costs 1.4 to 1.9 times the CPU
  without a gain at API latencies, so it stays off.
- Cancelling is. httplib as used today needs a thread per request, waits out the connect time-out (4.7 s) and the resolver
  (19.7 s), and can raise SIGPIPE, which ends a host process that does not ignore it. curl stops within 10 ms without a thread.
- Closing a pooled connection whose path is gone took httplib up to its read time-out (60 s in the test), curl 0 ms.
- Cost: about 410 KiB per extension, one more library to keep patched.

Conditions before anything is migrated: build, mTLS, proxy and trust store pass on macOS and Windows in CI. Otherwise httplib
0.53.1 is shipped with the library, with the five fixes the spike lists.

Rules either way: one parsed CA store shared by all connections (7 of about 9 ms CPU of a new connection is parsing it); our own
search for the system CA file on Linux; pooled connections carry the process id and are never used after a fork; a CI check
that no `curl_*` or `SSL_*` symbol is exported.

    struct Transport {
        virtual std::unique_ptr<Connection> Open(const Endpoint &, const TlsConfig &, const ProxyConfig &) = 0;
    };
    struct Connection {
        virtual Attempt Send(const Request &, Canceller &) = 0; // status or failure phase, and `sent`
    };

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

- Windows and macOS: loading, async scan, curl build, mTLS, proxy, trust store (CI smoke test before any migration).
- Cancelling within 50 ms in DNS, connect, TLS, headers and body with real sockets, not simulated waits.
- Scans under ASan, UBSan and TSan, with random interrupts and dropped results.
- Memory of a scan stays bounded when pages arrive faster than they are used.
- The same product source gives the same rows on 1.5.6 (so far only compiled there) and 2.0.1.
