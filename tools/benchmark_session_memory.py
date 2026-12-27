"""Measure the report writer only, using a synthetic 24-hour clock in a temporary folder."""
from contextlib import redirect_stdout
import csv
import gc
import hashlib
import os
import json
import platform
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def trial(trace):
    from tools import resource_session as rs
    clock = [0]

    def wait(delay):
        clock[0] += delay

    def read():
        t = clock[0]
        return rs.meter.Sample(7, t/8, 10000000 + t, 5000000, t*7, t*9)

    with tempfile.TemporaryDirectory() as folder:
        gc.collect()
        if trace:
            tracemalloc.start()
        start = time.process_time()
        try:
            with open(os.devnull, "w") as quiet, redirect_stdout(quiet):
                output = rs.record(read, 1440, "synthetic", Path(folder),
                                   now=lambda: clock[0], wait=wait)
            cpu = time.process_time()-start
            peak = tracemalloc.get_traced_memory()[1] if trace else None
        finally:
            if trace:
                tracemalloc.stop()
        digest = hashlib.sha256()
        with (output/"samples.csv").open(newline="") as stream:
            for _count, row in enumerate(csv.DictReader(stream), 1):
                values = [row[k] for k in ("elapsed_s", "cpu_s", "resident_bytes",
                                           "private_bytes", "read_bytes", "write_bytes")]
                digest.update((",".join(values)+"\n").encode())
        assert _count == 17281
        return dict(peak_python_bytes=peak, cpu_seconds=round(cpu, 5),
                    samples=_count, numeric_columns_sha256=digest.hexdigest())


if __name__ == "__main__":
    print(json.dumps(dict(python=platform.python_version(), platform=sys.platform,
                          memory=trial(True), cpu=trial(False))))
