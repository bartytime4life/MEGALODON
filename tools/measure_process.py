"""Sample one operator-selected MEGALODON process. No enumeration, recording or launch."""
from __future__ import annotations

from dataclasses import dataclass
import math
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import time


@dataclass(frozen=True)
class Sample:
    generation: int | str
    cpu_seconds: float
    resident: int
    private: int | None = None
    read_bytes: int | None = None
    write_bytes: int | None = None
    threads: int | None = None
    descriptors: int | None = None
    handles: int | None = None


def _linux_stat(data: bytes) -> tuple[int, int, int]:
    # The parenthesized comm field can contain a newline, spaces or a closing parenthesis.
    _, sep, tail = data.rpartition(b") ")
    fields = tail.split()
    if not sep or len(fields) < 22 or fields[0] in (b"X", b"Z"):
        raise ValueError
    # Tail begins with field 3. Do not include CPU time of waited-for children.
    return int(fields[19]), int(fields[11]) + int(fields[12]), int(fields[21])


def _descriptor_count(directory):
    """Count entries only. Never follow descriptors or retain names."""
    try:
        with os.scandir(directory) as entries:
            count = 0
            for count, _ in enumerate(entries, 1):
                if count > 4096:
                    return None
            return count
    except OSError:
        return None


def _linux(pid):
    directory = Path("/proc") / str(pid)
    if directory.stat().st_uid != os.geteuid():
        raise ValueError
    stat = directory / "stat"
    start, _, _ = _linux_stat(stat.read_bytes())
    io = {}
    try:
        for row in (directory / "io").read_bytes().splitlines():
            key, _, value = row.partition(b":")
            if key in (b"read_bytes", b"write_bytes"):
                io[key] = int(value)
    except OSError:
        pass  # Restricted kernels can omit process I/O counters.
    descriptors = _descriptor_count(directory/"fd")
    raw = stat.read_bytes()
    generation, ticks, pages = _linux_stat(raw)
    threads = int(raw.rpartition(b") ")[2].split()[17])  # /proc stat field 20
    if generation != start:
        raise ValueError
    return Sample(start, ticks / os.sysconf("SC_CLK_TCK"), pages * os.sysconf("SC_PAGE_SIZE"),
                  read_bytes=io.get(b"read_bytes"), write_bytes=io.get(b"write_bytes"),
                  threads=threads if threads > 0 else None, descriptors=descriptors)


def _mac_row(data, uid):
    # Fixed C locale. lstart has five fields. time is [[hh:]mm:]ss.cc.
    fields = data.split()
    if len(fields) != 9 or int(fields[0]) != uid or fields[-1].startswith("Z"):
        raise ValueError
    cpu, rss = fields[6:8]
    if not re.fullmatch(r"(?:[0-9]+:){1,2}[0-5][0-9](?:\.[0-9]+)?", cpu):
        raise ValueError
    parts = [float(v) for v in cpu.split(":")]
    seconds = sum(v * 60**i for i, v in enumerate(reversed(parts)))
    return Sample(" ".join(fields[1:6]), seconds, int(rss) * 1024)


def _mac(pid):
    result = subprocess.run(
        ["/bin/ps", "-p", str(pid), "-o", "uid=,lstart=,time=,rss=,state="],
        env={"LC_ALL": "C", "TZ": "UTC"}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, timeout=3, check=True,
    )
    return _mac_row(result.stdout.decode("ascii"), os.geteuid())


def _windows(pid):
    import ctypes as c

    # Requires the bundled Windows reader. Use the same units and ABI as the desktop.
    from megalodon_windows.resources import process_counters

    kernel = c.WinDLL("kernel32.dll", winmode=0x800)
    kernel.OpenProcess.restype = c.c_void_p
    handle = kernel.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        raise OSError
    try:
        cpu, resident, private = process_counters(handle)
        created, exited, system, user = (c.c_uint64() for _ in range(4))
        if not kernel.GetProcessTimes(c.c_void_p(handle), c.byref(created), c.byref(exited),
                                      c.byref(system), c.byref(user)):
            raise OSError
        if exited.value or cpu is None or resident is None:
            raise OSError
        handles = c.c_uint32()
        count = getattr(kernel, "GetProcessHandleCount", None)
        available = count and count(c.c_void_p(handle), c.byref(handles))
        return Sample(created.value, cpu, resident, private,
                      handles=handles.value if available else None)
    finally:
        kernel.CloseHandle(c.c_void_p(handle))


def _number(text, upper):
    if not re.fullmatch(r"[1-9][0-9]{0,9}", text) or int(text) > upper:
        raise ValueError
    return int(text)


def observations(read, seconds, *, now=time.monotonic, wait=time.sleep):
    """Yield bounded deltas for up to one day, excluding process identity."""
    if type(seconds) is not int or not 5 <= seconds <= 86400 or seconds % 5:
        raise ValueError
    known_io = {"read_bytes": True, "write_bytes": True}
    start = previous = 0.0
    for step in range(seconds // 5 + 1):
        if step:
            wait(max(0, start + step * 5 - now()))
        sample = read()
        tick = now()
        if not math.isfinite(sample.cpu_seconds) or sample.cpu_seconds < 0 or sample.resident < 0:
            raise ValueError
        if not step:
            start = tick
            first = last = sample
        else:
            interval = tick - previous
            cpu = sample.cpu_seconds - last.cpu_seconds
            if sample.generation != first.generation or cpu < 0 or not 0 < interval <= 10:
                raise ValueError

        previous = tick

        io = []
        for field in known_io:
            value = getattr(sample, field)
            if value is None or value < 0 or value < (getattr(last, field) or 0):
                known_io[field] = False
            io.append(value - getattr(first, field) if known_io[field] else None)
        last = sample
        yield dict(elapsed_s=tick-start, cpu_s=sample.cpu_seconds-first.cpu_seconds,
                   resident_bytes=sample.resident, private_bytes=sample.private,
                   read_bytes=io[0], write_bytes=io[1], threads=sample.threads,
                   descriptors=sample.descriptors, handles=sample.handles)


def measure(read, seconds, *, now=time.monotonic, wait=time.sleep):
    """Keep the terminal-only sampler limited to one hour."""
    if type(seconds) is not int or not 5 <= seconds <= 3600 or seconds % 5:
        raise ValueError
    rates = []
    peak = 0
    previous = None
    print("elapsed_s  CPU_s_since_start  resident_bytes  private_bytes  read_bytes  write_bytes")
    for row in observations(read, seconds, now=now, wait=wait):
        elapsed, cpu = row["elapsed_s"], row["cpu_s"]
        if previous is None:
            initial = row["resident_bytes"]
        else:
            rates.append(100 * (cpu-previous["cpu_s"]) / (elapsed-previous["elapsed_s"]))
        previous = row
        peak = max(peak, row["resident_bytes"])
        counters = ("resident_bytes", "private_bytes", "read_bytes", "write_bytes")
        print(f"{elapsed:.2f}  {cpu:.4f}  " + "  ".join(
            str(row[k]) if row[k] is not None else "unknown" for k in counters), flush=True)
    growth = row["resident_bytes"] - initial
    average = 100 * cpu / elapsed
    print(f"COMPLETE  {len(rates)} intervals over {elapsed:.2f} s. CPU as % of one core: "
          f"mean {average:.2f}, median {statistics.median(rates):.2f}, "
          f"p95 {sorted(rates)[math.ceil(.95 * len(rates))-1]:.2f}, peak {max(rates):.2f}.")
    print(f"Sampled resident peak {peak} bytes. Change {growth:+d} bytes.")


def main(args):
    try:
        if len(args) > 2 or (os.name == "posix" and os.geteuid() == 0):
            raise ValueError
        pid = _number(args[0] if args else input("PID of your verified MEGALODON process: "), 2**31 - 1)
        seconds = _number(args[1], 3600) if len(args) == 2 else 30
        reader = {"linux": _linux, "darwin": _mac, "win32": _windows}.get(sys.platform)
        if reader is None:
            raise ValueError
        measure(lambda: reader(pid), seconds)
        return 0
    except KeyboardInterrupt:
        print("CANCELLED. Treat any rows above as partial.", file=sys.stderr)
        return 130
    except (OSError, ValueError, EOFError, ImportError, subprocess.SubprocessError):
        print("INCOMPLETE. Check the selected PID, ordinary account access, counter continuity "
              "and duration (5-3600 seconds in multiples of 5). Do not elevate.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        sys.exit("Use python -IB tools/measure_process.py")
    if sys.platform == "win32":
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "windows"))
    sys.exit(main(sys.argv[1:]))
