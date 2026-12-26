"""Offline Windows dashboard row cost. Run from a checkout with python -I -B."""
import hashlib
import json
from pathlib import Path
import statistics
import sys
import time
import tracemalloc
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "windows")]
from megalodon_windows import engine, service
from megalodon_windows.native import Endpoint, Snapshot


def measure(distinct, repeats=15):
    peers = [f"2001:db8::{n + 1:x}" for n in range(distinct)]
    snap = Snapshot([Endpoint("TCPv6", "2001:db8:1::1", 10000 + n, peers[n % distinct],
                              22, "SYN sent", 1) for n in range(service.MAX_ROWS)], {1: "example.exe"}, [])

    def render():
        return service.endpoint_rows(snap, lambda _: None)

    rendered = render()
    assert len(rendered["connections"]) == service.MAX_ROWS
    digest = hashlib.sha256(json.dumps(rendered, sort_keys=True).encode()).hexdigest()
    with mock.patch.object(engine.ipaddress, "ip_address", wraps=engine.ipaddress.ip_address) as parse:
        render()
        parses = parse.call_count
    del rendered, parse
    tracemalloc.start()
    render()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    times = []
    start_cpu = time.process_time()
    for _ in range(repeats):
        start = time.perf_counter_ns()
        render()
        times.append((time.perf_counter_ns() - start) / 1e6)
    cpu_ms = (time.process_time() - start_cpu) * 1000 / repeats
    return dict(rows=service.MAX_ROWS, distinct=distinct, repeats=repeats, parses_per_render=parses,
                median_ms=round(statistics.median(times), 3), mean_cpu_ms=round(cpu_ms, 3),
                peak_python_bytes=peak, synthetic_rows_sha256=digest)


if __name__ == "__main__":
    for cardinality in (32, service.MAX_ROWS):
        print(json.dumps(measure(cardinality)))
