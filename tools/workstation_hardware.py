"""Read-only baseline. No dependency launches, device serials or private paths."""

import os
from pathlib import Path
import re
import shutil
import sqlite3
import sys
import time

_COMMANDS = ("ollama", "docker", "tshark", "wireshark", "nvidia-smi", "nvcc", "sqlite3")


def _present(name):
    # Only inspect an explicit, bounded set of absolute PATH entries. Avoid
    # Windows' implicit cwd search and extension expansion via PATHEXT.
    path = os.environ.get("PATH", "")
    if len(path) > 32768 or "\0" in path or path.count(os.pathsep) >= 128:
        raise ValueError
    filename = name + (".exe" if os.name == "nt" else "")
    for entry in path.split(os.pathsep):
        if not os.path.isabs(entry) or entry.startswith(("//", "\\\\")):
            continue
        candidate = Path(entry) / filename
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return True
    return False


def _read(path):
    with Path(path).open("rb") as stream:
        return stream.read(4096).decode("ascii")


def _ticks():
    label, *fields = _read("/proc/stat").splitlines()[0].split()
    # Guest time is already included in user and nice.
    if label != "cpu" or len(fields) < 8 or not all(v.isdecimal() for v in fields[:8]):
        raise ValueError
    return tuple(map(int, fields[:8]))


def _cpu():
    before = _ticks()
    time.sleep(0.25)
    delta = [b - a for a, b in zip(before, _ticks(), strict=True)]
    total = sum(delta)
    if min(delta) < 0 or not total:
        raise ValueError
    return {"busy_pct": round(100 * (total - delta[3] - delta[4]) / total, 2)}


def _memory():
    info = dict(re.findall(r"^(MemTotal|MemAvailable|SwapTotal|SwapFree): +([0-9]+) kB$",
                           _read("/proc/meminfo"), re.MULTILINE))
    total, available, swap, free = (int(info[k]) for k in
                                    ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"))
    if not total or available > total or free > swap:
        raise ValueError
    return {"ram_total_kib": total, "ram_available_kib": available, "swap_used_kib": swap - free}


def _cpu_model():
    # Only a recognized processor label, never a raw cpuinfo record or serial.
    match = re.search(r"^model name[ \t]*:[ \t]*([^\r\n]{1,128})\n", _read("/proc/cpuinfo"), re.MULTILINE)
    if not match:
        raise ValueError
    label = " ".join(match[1].split())
    if not re.fullmatch(r"AMD Ryzen [3579] [0-9]{4}[A-Z0-9]{0,5}(?: [0-9]{1,3}-Core Processor)?"
                        r"|Intel\(R\) Core\(TM\) i[3579]-[0-9]{4,5}[A-Z]{0,3}(?: CPU)?(?: @ [0-9]\.[0-9]{2}GHz)?",
                        label):
        raise ValueError
    return f"First reported CPU model: {label}.", {}


def _nvidia_label(base):
    # Match the same PCI device. Never include its bus address, UUID or serial.
    try:
        slot = base.resolve(strict=True).name
        if not re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]", slot):
            return ""
        with (Path("/proc/driver/nvidia/gpus") / slot / "information").open("rb") as stream:
            line = stream.readline(160).decode("ascii")
    except (OSError, RuntimeError, ValueError):
        return ""
    model = re.fullmatch(r"Model:[ \t]+NVIDIA GeForce (RTX [0-9]{4}(?: Ti)?(?: SUPER)?(?: Laptop GPU)?)\n", line)
    return f" GeForce {model[1]}" if model else ""


def _gpu():
    cards = []
    metrics = {}
    for n in range(16):
        base = Path(f"/sys/class/drm/card{n}/device")
        try:
            vendor, device = (_read(base / key).strip() for key in ("vendor", "device"))
        except FileNotFoundError:
            continue
        if not all(re.fullmatch("0x[0-9a-f]{4}", v) for v in (vendor, device)):
            raise ValueError
        brand = {"0x10de": "NVIDIA", "0x1002": "AMD", "0x8086": "Intel"}.get(vendor, vendor)
        if vendor == "0x10de":
            brand += _nvidia_label(base)
        cards.append(f"card{n} {brand} {device}")
        for key in ("mem_info_vram_total", "mem_info_vram_used", "gpu_busy_percent"):
            try:
                raw = _read(base / key).strip()
            except OSError:
                continue
            if raw.isdecimal() and len(raw) <= 20 and (key != "gpu_busy_percent" or int(raw) <= 100):
                metrics[f"card{n}_{key}"] = int(raw)
    if not cards:
        raise ValueError
    return ", ".join(cards) + ". Optional VRAM counters in bytes. Compute support untested.", metrics


def run(directory: Path):
    checks = []

    def record(label, probe):
        try:
            detail, metrics = probe()
        except (OSError, ValueError, IndexError, KeyError):
            checks.append(dict(check=label, state="SKIP", detail="Measurement unavailable or invalid."))
        else:
            checks.append(dict(check=label, state="PASS", detail=detail, metrics=metrics))

    def disk():
        usage = shutil.disk_usage(directory)
        return "Output filesystem capacity only. Media type unknown.", {
            "capacity_bytes": usage.total, "free_bytes": usage.free}

    def inventory():
        found = [name for name in _COMMANDS if _present(name)]
        missing = [name for name in _COMMANDS if name not in found]
        return (f"On absolute PATH entries: {', '.join(found) or 'none'}. "
                f"Unresolved: {', '.join(missing) or 'none'}. No launch or version verification.",
                {"resolved_commands": len(found)})

    record("Output storage", disk)
    record("Optional command inventory", inventory)
    record("Python SQLite", lambda: (f"Linked SQLite {sqlite3.sqlite_version}.", {}))
    count = os.cpu_count()
    if count:
        record("CPU inventory", lambda: ("Reported logical CPUs, without quota adjustment.",
                                         {"logical_cpus": count}))
    else:
        checks.append(dict(check="CPU inventory", state="SKIP", detail="CPU count unavailable."))
    if sys.platform.startswith("linux"):
        record("CPU model", _cpu_model)
        record("System CPU", lambda: ("Quarter-second system sample excluding idle and I/O wait.", _cpu()))
        record("System memory", lambda: ("Kernel snapshot, not a process or container budget.", _memory()))
        record("Graphics inventory", _gpu)
    else:
        checks.append(dict(check="Linux system counters", state="SKIP",
                           detail="Linux CPU, RAM and graphics probes unavailable on this OS."))
    return checks
