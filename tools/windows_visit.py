"""Offline review of the Windows PowerShell visit format. Never extract or render attachments."""
from dataclasses import dataclass
from datetime import datetime, timedelta
import csv
import hashlib
import io
import json
import re
import zipfile
import zlib

LIMITS = {"index.html": 262144, "report.json": 262144, "samples.csv": 8388608, "SHA256SUMS.txt": 512}
SLOTS = dict(quick=6, idle=60, normal=180, active=360, endurance=720, overnight=5760,
             visible=60, minimized=60, desktop=60, boot=60, **{"ai-off": 60, "ai-on": 60})
LABELS = ("Desktop", "Dashboard", "Boot", "Expiry", "Rule update", "Suricata", "osquery", "Ollama", "Capture tools")
HEADER = "sample component processes seconds rss private threads handles cpu reads writes".split()


def _files(path, bounded):
    if not path.is_absolute() or str(path).startswith(("//", "\\\\")) or path.is_symlink():
        raise ValueError
    if path.is_dir():
        return {name: bounded(path/name, size) for name, size in LIMITS.items()}
    if path.suffix.lower() != ".zip":
        raise ValueError
    raw = bounded(path, 9 * 1024 * 1024)
    # Bound central directory work before ZipFile creates an object per entry.
    if raw.count(b"PK\x01\x02") > 8:
        raise ValueError
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            if sorted(archive.namelist()) != sorted(LIMITS):
                raise ValueError
            result = {}
            for entry in archive.infolist():
                limit = LIMITS[entry.filename]
                if (entry.orig_filename != entry.filename or entry.file_size > limit or entry.flag_bits & 1
                        or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
                    raise ValueError
                with archive.open(entry) as stream:
                    data = stream.read(limit+1)
                if len(data) != entry.file_size:
                    raise ValueError
                result[entry.filename] = data
            return result
    except (zipfile.BadZipFile, EOFError, RuntimeError, zlib.error) as exc:
        raise ValueError from exc


def _unique(pairs):
    result = dict(pairs)
    if len(pairs) != len(result):
        raise ValueError
    return result


def _count(value, maximum):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError
    return value


NUMBER = re.compile(r"[0-9]{1,20}(?:[.,][0-9]{1,12})?(?:[eE][+-]?[0-9]{1,2})?")


def _number(text):
    if len(text) <= 15 and text.isascii() and text.isdecimal():
        return int(text)
    if not NUMBER.fullmatch(text):
        raise ValueError
    value = float(text.replace(",", "."))
    if value > 2**64:
        raise ValueError
    return value


@dataclass
class Reading:
    last: int = 0
    samples: int = 0
    comparable: int = 0
    total: float = 0
    peak: float | None = None

    def add(self, slot, seconds, row):
        if slot <= self.last or not 1 <= _number(row[2]) <= 512 or not row[2].isdigit():
            raise ValueError
        self.last = slot
        self.samples += 1
        rss, _, _, _, cpu, _, _ = [_number(value) if value else None for value in row[4:]]
        if rss is not None:
            self.peak = max(self.peak or 0, rss/1048576)
        if cpu is not None:
            if not 0 < seconds <= 10 or cpu > 100:
                raise ValueError
            self.total += cpu
            self.comparable += 1

    @property
    def mean(self):
        return self.total/self.comparable if self.comparable else None


def _replay(raw, slots, skipped):
    rows = csv.reader(io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8-sig", newline=""), strict=True)
    if next(rows, None) != HEADER:
        raise ValueError
    groups = {}
    last = observed = 0
    duration = None
    for row in rows:
        if len(row) != len(HEADER) or row[1] not in LABELS or not re.fullmatch("[0-9]{1,4}", row[0]):
            raise ValueError
        slot, seconds = int(row[0]), _number(row[3])
        if not 1 <= slot <= slots or slot < last or (slot == last and seconds != duration):
            raise ValueError
        if slot != last:
            observed += 1
            last, duration = slot, seconds
        if row[1] not in groups:
            groups[row[1]] = Reading()
        groups[row[1]].add(slot, seconds, row)
    if observed + skipped > slots:
        raise ValueError
    return groups, observed


def _agree(reported, measured, tolerance):
    if measured is None:
        return reported is None
    return type(reported) in (float, int) and reported >= 0 and abs(reported-measured) <= tolerance


def _check_summary(summaries, groups):
    if not isinstance(summaries, list) or len(summaries) != len(groups):
        raise ValueError
    seen = set()
    for row in summaries:
        name = row["component"]
        if name in seen or name not in groups:
            raise ValueError
        seen.add(name)
        data = groups[name]
        if (_count(row["samples"], 5760) != data.samples or _count(row["comparable"], 5760) != data.comparable
                or not _agree(row["meanCPU"], data.mean, 0.000050001)
                or not _agree(row["peakMiB"], data.peak, 0.00500001)):
            raise ValueError


def _installation(report):
    inventory = report.get("inventory")
    if inventory is None:
        return "Installation inventory unavailable."
    copies = inventory["copies"]
    if not isinstance(copies, list) or len(copies) > 128:
        raise ValueError
    backups = _count(inventory["backups"], 128)
    unresolved = _count(inventory["unresolved"], 258)
    targets = repeated = unknown = 0
    for copy in copies:
        targets += int(_count(copy["startLinks"], 2) > 0)
        if type(copy["duplicate"]) is not bool:
            raise ValueError
        repeated += int(copy["duplicate"])
        unknown += int(copy.get("entryPoints") != "Present")
    lines = [f"Reported copies {len(copies)} | backup folders {backups} | unresolved references {unresolved}",
             f"Copies with repeated revision labels {repeated} | entry points unconfirmed {unknown}"]
    if report["mode"] == "Synthetic example only":
        lines.append("Simulated installation. No repair or cleanup decision can be made.")
    elif targets != 1 or unresolved or unknown:
        lines.append("Review Start selection, entry points and backup links. Preserve all copies.")
    if targets > 1 and report["mode"] == "Local observation":
        lines.append("Start shortcuts point to different installations. Check both before updating.")
    return "\n".join(lines)


def _status(report):
    # Show only fixed labels and statuses. Task arguments and report prose stay private.
    names = ("Selected build", "Running build", "Running build (operator supplied)", "Start target files",
             "MEGALODON Boot Monitor", "MEGALODON Firewall Expiry", "MEGALODON Daily Rule Updates",
             "Monitor samples", "Kernel drops", "Monitor continuity")
    checks = report["checks"]
    if not isinstance(checks, list) or len(checks) > 128:
        raise ValueError
    results = {}
    for check in checks:
        name = check["name"]
        if name in names:
            if name in results or check["status"] not in ("Pass", "Fail", "Blocked", "Review", "Not run"):
                raise ValueError
            results[name] = check["status"]
    if not results:
        return ["No task or build checks reported."]
    return ["Reported check results. Blocked means evidence unavailable."] + [
        f"  {name} | {results[name]}" for name in names if name in results
    ]


def _review(files):
    manifest = "".join(f"{hashlib.sha256(files[key]).hexdigest()}  {key}\n"
                       for key in LIMITS if key != "SHA256SUMS.txt")
    if files["SHA256SUMS.txt"].decode("ascii").replace("\r\n", "\n") != manifest:
        raise ValueError
    report = json.loads(files["report.json"].decode("utf-8-sig"), object_pairs_hook=_unique)
    profile = report["profile"]
    slots = SLOTS[profile]
    if report["schema"] != "megalodon-visit-v1" or _count(report["intervals"], 5760) != slots:
        raise ValueError
    skipped = _count(report.get("skippedSlots", 0), slots)
    if report["mode"] == "Synthetic example only" and report["utc"] == "Simulated clock" and profile == "quick":
        source = "SYNTHETIC example only"
    elif report["mode"] == "Local observation":
        start = datetime.fromisoformat(report["utc"])
        if start.utcoffset() != timedelta(0) or not re.fullmatch(r"[0-9T:.+-]+Z?", report["utc"]):
            raise ValueError
        source = f"Reported local observation at {start.isoformat()}"
    else:
        raise ValueError
    groups, observed = _replay(files["samples.csv"], slots, skipped)
    _check_summary(report["components"], groups)
    lines = [f"{source} | {profile} | {observed}/{slots} intervals with rows",
             "Checksums, component counts, mean CPU and peak resident memory agree.",
             "Device identity, origin, installation and protection remain unverified."]
    lines.append(_installation(report))
    lines.extend(_status(report))
    if observed < slots or not groups or any(item.comparable != slots for item in groups.values()):
        lines.append("Partial coverage. Missing rates are unknown. Repeat before comparing workloads.")
    for label in sorted(groups, key=lambda k: groups[k].mean if groups[k].mean is not None else -1, reverse=True):
        item = groups[label]
        cpu = "unknown" if item.mean is None else f"{item.mean:.4f}%"
        peak = "unknown" if item.peak is None else f"{item.peak:.2f} MiB"
        lines.append(f"{label} | mean CPU {cpu} ({item.comparable}/{slots}) | peak resident {peak}")
    lines.append("Absent components have unknown cost. Shared processes may serve other apps.")
    return "\n".join(lines)


def review(path, bounded):
    """Never echo arbitrary report strings or partial results from rejected input."""
    try:
        return _review(_files(path, bounded))
    except (ValueError, TypeError, KeyError, OSError, OverflowError, RecursionError, csv.Error):
        raise ValueError("Visit incomplete or inconsistent") from None
