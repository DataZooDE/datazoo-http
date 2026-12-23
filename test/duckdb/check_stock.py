"""The test extension in a stock DuckDB of its version: loads, same rows for every setting; `time`: measurements.

uv run --no-project --with duckdb==2.0.1 python test/duckdb/check_stock.py <build dir>/scan_test.duckdb_extension [time]
"""
import hashlib
import statistics
import sys
import threading
import time

import duckdb

extension = sys.argv[1]
v2 = not duckdb.__version__.startswith("1.")


def connect(threads=2, async_threads=None):
    con = duckdb.connect(config={"allow_unsigned_extensions": "true"})
    con.execute(f"LOAD '{extension}'")
    con.execute(f"SET threads={threads}")
    if v2 and async_threads is not None:
        con.execute(f"SET async_threads={async_threads}")
    return con


def rows():
    """One checksum over rows and order; compare the printed line between versions."""
    seen = set()
    for threads in (1, 2, 8):
        for async_threads in (0, 1, 8) if v2 else (None,):
            for streams in (1, 3, 16):
                con = connect(threads, async_threads)
                scan = f"pages('rows', ranges=11, rows=5000, page_rows=700, latency=1, streams={streams}, throttle=5, pause=0)"
                direct = con.execute(f"FROM {scan}").fetchall()
                con.execute(f"CREATE TABLE t AS FROM {scan}")
                for result in (direct, con.execute("FROM t").fetchall()):
                    seen.add((len(result), hashlib.sha256(repr(result).encode()).hexdigest()[:16]))
    assert len(seen) == 1, seen
    print("rows and order", *seen)


def stops():
    con = connect(2, 4)
    timer = threading.Timer(0.3, con.interrupt)
    timer.start()
    start = time.perf_counter()
    try:
        con.execute("FROM pages('stop', latency=20000)").fetchall()
        raise AssertionError("not interrupted")
    except duckdb.InterruptException:
        print(f"interrupt after 300 ms: ended after {(time.perf_counter() - start) * 1000:.0f} ms")
    try:
        con.execute("FROM pages('stop', fail=300)").fetchall()
        raise AssertionError("no error")
    except duckdb.IOException as e:
        assert str(e) == "IO Error: Site: 500 for the page at 300", e


def spread(values):
    return f"median {statistics.median(values):5.0f}  min {min(values):5.0f}  max {max(values):5.0f} ms"


def beside(repeat=5):
    """A computation while a scan of 4 ranges waits for a slow site; two threads."""
    cpu = "SELECT sum(sqrt(a.i * b.i)) FROM numbers a, factors b"
    for name, scan, settings in [("alone", None, {}), ("beside a scan", "latency=50, ranges=4, rows=1000000", {})] + (
        [("beside a scan, async_threads=0", "latency=50, ranges=4, rows=1000000", {"async_threads": 0})] if v2 else []
    ):
        took, requests = [], []
        for _ in range(repeat):
            con = connect(2, **settings)
            con.execute("CREATE TABLE numbers AS SELECT i::DOUBLE i FROM range(3000000) t(i)")
            con.execute("CREATE TABLE factors AS SELECT i::DOUBLE i FROM range(120) t(i)")
            other = con.cursor()
            thread = None
            if scan:
                def read(other=other, scan=scan):
                    try:
                        other.execute(f"SELECT count(*) FROM pages('beside', {scan})").fetchall()
                    except duckdb.InterruptException:
                        pass
                thread = threading.Thread(target=read)
                thread.start()
                time.sleep(0.2)
            sent = con.execute("SELECT requests FROM site_stats('beside')").fetchone()[0]
            start = time.perf_counter()
            con.execute(cpu).fetchall()
            took.append((time.perf_counter() - start) * 1000)
            sent = con.execute("SELECT requests FROM site_stats('beside')").fetchone()[0] - sent
            requests.append(round(sent * 1000 / took[-1]))
            if thread:
                other.interrupt()
                thread.join()
        print(f"computation {name:32} {spread(took)}, {statistics.median(requests)} requests/s")


def throughput(repeat=5):
    for name, options in [
        ("1 range, 20 x (50 wait + 50 decode)", "ranges=1, rows=2000, latency=50, decode_ms=50"),
        ("8 ranges, 5 x (50 + 5), 8 streams", "ranges=8, rows=500, latency=50, decode_ms=5, streams=8"),
    ]:
        for async_threads in (0, 8) if v2 else (None,):
            took = []
            for _ in range(repeat):
                con = connect(2, async_threads)
                start = time.perf_counter()
                con.execute(f"SELECT count(*) FROM pages('through', {options})").fetchall()
                took.append((time.perf_counter() - start) * 1000)
            print(f"{name}, async_threads={async_threads}: {spread(took)}")


print("DuckDB", duckdb.__version__)
if sys.argv[2:] == ["time"]:
    beside()
    throughput()
else:
    rows()
    stops()
