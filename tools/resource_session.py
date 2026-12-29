"""Local resource report for one operator-identified process. Python 3.11+."""
import argparse
from array import array
import csv
from datetime import datetime, timezone
import hashlib
from html import escape
import sqlite3
import json
import math
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile

if __name__ == "__main__":
    if not sys.flags.isolated or not sys.dont_write_bytecode or sys.version_info < (3, 11):
        sys.exit("Use Python 3.11 or newer with -IB.")
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    if sys.platform == "win32":
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "windows"))
    import measure_process as meter
else:
    from tools import measure_process as meter

MINUTES = (5, 15, 30, 60, 240, 480, 1440)
MODES = ("idle", "visible", "minimized", "background", "boot", "history", "ai-off",
         "ai-on", "synthetic", "normal", "active", "endurance", "overnight", "desktop")
PROFILES = {"2": ("idle", 5), "3": ("normal", 15), "4": ("active", 30),
            "5": ("endurance", 60), "6": ("overnight", 480)}
PAIRS = {"7": ("ai-off", "ai-on"), "8": ("visible", "minimized"), "9": ("desktop", "boot")}
SCHEMA = "megalodon-resource-session-v1"
MIB = 1048576


class Session:
    """Keep only the two numeric series needed for charts and exact percentiles."""
    def __init__(self):
        self.rates = array("d")
        self.memory = array("Q")
        self.previous = None
        self.coverage = {key: dict(samples=0, first=None, last=None, peak=None)
                         for key in ("threads", "descriptors", "handles", "private_bytes")}

    def add(self, row):
        prev = self.previous
        if prev is not None:
            rate = 100*(row["cpu_s"]-prev["cpu_s"])/(row["elapsed_s"]-prev["elapsed_s"])
            if not math.isfinite(rate):
                raise ValueError
            self.rates.append(rate)
        self.memory.append(row["resident_bytes"])
        for key, stats in self.coverage.items():
            v = row[key]
            if v is not None:
                if not stats["samples"]:
                    stats["first"] = v
                stats["samples"] += 1
                stats["last"] = v
                stats["peak"] = max(v, stats["peak"] or 0)
        self.previous = row

    def summary(self):
        last = self.previous
        ordered = sorted(self.rates)
        mid = len(ordered)//2
        median = ordered[mid] if len(ordered)%2 else (ordered[mid-1]+ordered[mid])/2
        return dict(cpu_mean=100*last["cpu_s"]/last["elapsed_s"],
                    cpu_p95=ordered[math.ceil(.95*len(ordered))-1],
                    cpu_median=median, cpu_peak=ordered[-1],
                    rss_peak=max(self.memory), rss_change=self.memory[-1]-self.memory[0],
                    read_bytes=last["read_bytes"], write_bytes=last["write_bytes"])


FIELDS = ("elapsed_s", "cpu_s", "resident_bytes", "private_bytes", "read_bytes",
          "write_bytes", "threads", "descriptors", "handles")
MANIFEST = "SHA256SUMS.txt"
COMPLETE = ("report.json", "samples.csv", "index.html")


def local_file(path):
    # Only regular files selected from the user's own session folder.
    if path.is_symlink() or not path.is_file():
        raise ValueError
    if os.name == "posix" and path.stat().st_uid != os.geteuid():
        raise ValueError
    return path.open("rb")


def bounded(path, limit):
    with local_file(path) as source:
        data = source.read(limit+1)
    if len(data) > limit:
        raise ValueError
    return data


def digest(path):
    value = hashlib.sha256()
    with local_file(path) as source:
        for _ in range(129):
            block = source.read(65536)
            if not block:
                return value.hexdigest()
            value.update(block)
    raise ValueError


def manifest(output, files, *, pending_samples=False):
    def source(name):
        return output / ("partial.csv" if pending_samples and name == "samples.csv" else name)

    lines = "".join(f"{digest(source(name))}  {name}\n" for name in files)
    with (output/MANIFEST).open("xb") as stream:
        stream.write(lines.encode("ascii"))


DECIMAL = re.compile(rb"[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")


def replay(path):
    """Read the original numeric format only. Limit both rows and line sizes."""
    session = Session()
    value = hashlib.sha256()
    with local_file(path) as source:
        header = source.readline(320)
        if header not in ((",".join(FIELDS)+end).encode() for end in ("\n", "\r\n")):
            raise ValueError
        value.update(header)
        while line := source.readline(320):
            i = len(session.memory)
            if i > 17280 or not line.endswith(b"\n"):
                raise ValueError
            value.update(line)
            columns = line.removesuffix(b"\n").removesuffix(b"\r").split(b",")
            row = {}
            for key, raw in zip(FIELDS, columns, strict=True):
                if key in ("elapsed_s", "cpu_s"):
                    if not DECIMAL.fullmatch(raw):
                        raise ValueError
                    item = float(raw)
                elif not raw and key != "resident_bytes":
                    item = None
                else:
                    if not raw.isdigit():
                        raise ValueError
                    item = int(raw)
                if item is not None and not 0 <= item <= 2**64-1:
                    raise ValueError
                row[key] = item
            prev = session.previous
            if prev is None:
                if row["elapsed_s"] or row["cpu_s"] or row["read_bytes"] or row["write_bytes"]:
                    raise ValueError
            else:
                interval = row["elapsed_s"]-prev["elapsed_s"]
                if not 0 < interval <= 10:
                    raise ValueError
                for key in ("cpu_s", "read_bytes", "write_bytes"):
                    if row[key] is not None and (prev[key] is None or row[key] < prev[key]):
                        raise ValueError
            session.add(row)
    if not session.rates:
        raise ValueError
    return session, value.hexdigest()


def resident(session):
    return dict(last_bytes=session.memory[-1], mean_bytes=sum(session.memory)/len(session.memory))


def verified(path):
    return inspect_session(path)[0]


def inspect_session(path):
    """Check fixed output names and recompute metrics. No file names from the manifest."""
    if path.name != "report.json":
        raise ValueError
    folder = path.parent
    raw = bounded(path, 16384)
    session, csv_hash = replay(folder/"samples.csv")
    hashes = (hashlib.sha256(raw).hexdigest(), csv_hash, digest(folder/"index.html"))
    expected = "".join(f"{h}  {name}\n" for name, h in zip(COMPLETE, hashes, strict=True))
    if bounded(folder/MANIFEST, 512) != expected.encode("ascii"):
        raise ValueError
    old = json.loads(raw)
    summary = session.summary()
    if (not isinstance(old, dict) or old.get("schema") != SCHEMA
            or old.get("status") != "complete" or old.get("workload") not in (*MODES, "demo")
            or old.get("platform") not in ("linux", "win32", "darwin")
            or type(old.get("minutes")) is not int or old["minutes"] not in MINUTES
            or type(old.get("samples")) is not int or old.get("samples") != len(session.memory) or old["samples"] != old["minutes"]*12+1
            or abs(session.previous["elapsed_s"] - old["minutes"]*60) > 5
            or old.get("counters") != session.coverage or old.get("summary") != summary):
        raise ValueError
    # Use recomputed numbers, never display strings supplied in the input.
    old["summary"] = summary
    if "resident" in old and old["resident"] != resident(session):
        raise ValueError
    return old, session, hashlib.sha256(expected.encode("ascii")).hexdigest()


def comparison(path, report):
    if not path:
        return "No earlier report selected."
    old = verified(path)
    if any(old[k] != report[k] for k in ("platform", "workload", "minutes", "samples")):
        raise ValueError
    return metric_table(old["summary"], report["summary"], "Earlier", "Current")


def metric_table(stats, new, first, second):
    rows = []
    for label, key, divisor in (
            ("Mean CPU (%)", "cpu_mean", 1), ("p95 CPU (%)", "cpu_p95", 1),
            ("RAM change (MiB)", "rss_change", MIB), ("Peak RAM (MiB)", "rss_peak", MIB), ("Read (MiB)", "read_bytes", MIB),
            ("Written (MiB)", "write_bytes", MIB)):
        a, b = stats[key], new[key]
        left = "Unknown" if a is None else f"{a/divisor:,.2f}"
        right = "Unknown" if b is None else f"{b/divisor:,.2f}"
        delta = "Unknown" if a is None or b is None else f"{(b-a)/divisor:+,.2f}"
        rows.append(f"<tr><th>{label}</th><td>{left}</td><td>{right}</td><td>{delta}</td></tr>")
    return (f"<h2>CPU {new['cpu_mean']-stats['cpu_mean']:+.2f} percentage points</h2>"
            f"<table><thead><tr><th>Measure</th><th>{first}</th><th>{second}</th><th>Change</th>"
            "</tr></thead><tbody>"+"".join(rows)+"</tbody></table>"
            "Checksums and sampled metrics agree. Confirm device, process roles, "
            "build and workload before interpreting changes. Check sensor coverage separately.")


def report_parent(parent):
    folder = Path(parent).resolve(strict=True)
    if folder.is_relative_to(Path(__file__).resolve().parents[1]):
        raise ValueError
    return folder


def recover(path, parent):
    """Summarize an interrupted capture separately. Never resume or certify it."""
    if path.name != "partial.csv":
        raise ValueError
    session, csv_hash = replay(path)
    output = Path(tempfile.mkdtemp(prefix="MEGALODON-partial-", dir=report_parent(parent)))
    report = dict(schema=SCHEMA, status="partial", samples=len(session.memory),
                  elapsed_s=session.previous["elapsed_s"], source_csv_sha256=csv_hash,
                  summary=session.summary(), counters=session.coverage)
    (output/"partial.json").write_text(json.dumps(report, allow_nan=False, indent=2)+"\n", encoding="utf-8")
    (output/"index.html").write_text(page(report, session, "Partial only. Start a fresh session for comparison."),
                                    encoding="utf-8")
    manifest(output, ("partial.json", "index.html"))
    return output


def chart(values, unit, divisor=1):
    # Preserve short spikes even for a full day of five-second intervals.
    step = math.ceil(len(values)/300)
    peaks = [max(values[i:i+step])/divisor for i in range(0, len(values), step)]
    top = max(max(peaks), .01)
    points = " ".join(f"{i*600/max(1,len(peaks)-1):.2f},{116-110*v/top:.2f}"
                      for i, v in enumerate(peaks))
    return f"""<svg viewBox="0 0 600 120" role="img" aria-label="{unit} peaks over time">
    <path d="M0 6H600M0 61H600M0 116H600" stroke="#385160"/>
    <polyline fill="none" stroke="currentColor" stroke-width="3" points="{points}"/></svg>
    <small>Start → finish · 0 to {top:.2f} {unit} · peak per {step*5} seconds</small>"""


def page(report, session, compare):
    complete = report["status"] == "complete"
    title = f"One process over {report['minutes']} minutes" if complete else "Partial session"
    scope = (f"{report['workload']} · operator label &nbsp; / &nbsp; {report['platform']} · "
             f"{report['started_utc']}<br>Complete" if complete else "Interrupted · identity and workload unknown")
    if report.get("workload") == "demo":
        title = "Synthetic check · no device sampled"
        scope = "Simulated five-minute example"
    if report.get("comparison"):
        title = "Compare two sessions"
        scope = (f"{report['comparison']} · {report['minutes']} minutes each · {report['platform']}<br>"
                 "Charts and counter coverage show the second session")
    def coverage(key, label):
        counters = session.coverage[key]
        n = counters["samples"]
        detail = "Unknown"
        if n:
            peak = counters["peak"]
            detail = f"Peak {peak:,}"
            if n == report["samples"]:
                detail += f" · change {counters['last']-counters['first']:+,}"
        return f"<tr><th>{label}</th><td>{detail}</td><td>{n}/{report['samples']}</td></tr>"
    s = report["summary"]
    def volume(key):
        return "Unknown" if s[key] is None else f"{s[key]/MIB:,.2f} MiB"
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'">
<title>MEGALODON · Process report</title>
<style>
*{{box-sizing:border-box}}body{{background:#071622;color:#edf6fc;max-width:1020px;margin:auto;
padding:clamp(16px,4vw,48px);font:16px/1.55 system-ui}}header{{border-top:4px solid #56e4cb;padding-top:18px}}
h1{{font-size:clamp(30px,5vw,48px);line-height:1.12;margin:16px 0}}
b,svg{{color:#62e9d6}}small,p{{color:#c4d7e2}}main{{display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(min(100%,340px),1fr))}}
section{{background:#102838;border:1px solid #284958;border-radius:16px;padding:20px;overflow-wrap:anywhere}}
strong{{display:block;font-size:32px}}section+section svg{{color:#ffca83}}svg{{width:100%;margin:22px 0 0}}
aside{{margin:18px 0;padding:12px 16px;border-left:3px solid #ffca83;background:#142835}}
table{{width:100%;text-align:left;border-collapse:collapse;margin:16px 0 26px}}
th,td{{border-bottom:1px solid #375264;padding:10px 6px;overflow-wrap:anywhere}}
@media(max-width:510px){{table{{font-size:13px;table-layout:fixed}}}}
h2{{font-size:18px;margin:0}}footer{{border-top:1px solid #355160;margin-top:24px;padding-top:16px}}
</style><header><b>MEGALODON &nbsp; / &nbsp; LOCAL MEASUREMENTS</b>
<h1>{title}</h1>
<p>{scope} · {report['samples']} observations · {session.previous['elapsed_s']:.1f} seconds</p></header>
<main><section><h2>Average CPU · one core</h2><strong>{s['cpu_mean']:.2f}%</strong>
<small>Median {s['cpu_median']:.2f}% · p95 {s['cpu_p95']:.2f}% · peak {s['cpu_peak']:.2f}%</small>
{chart(session.rates,'%')}</section><section><h2>Peak resident memory</h2><strong>{s['rss_peak']/MIB:,.2f} MiB</strong>
<small>Last {session.memory[-1]/MIB:,.2f} · mean {resident(session)['mean_bytes']/MIB:,.2f} MiB<br>
Change since start {s['rss_change']/MIB:+,.2f} MiB</small>
{chart(session.memory,'MiB',MIB)}</section></main>
<aside>{compare}</aside><h2>Counter coverage</h2>
<table><thead><tr><th>Counter</th><th>Observed values</th><th>Samples</th></tr></thead><tbody>
{coverage('threads','Threads')}{coverage('descriptors','File descriptors')}
{coverage('handles','Windows handles')}{coverage('private_bytes','Private bytes')}</tbody></table>
<p>Change requires complete coverage. A rising count needs repeat measurements.
Unknown means unsupported, inaccessible or outside the counter limit.</p><h2>Process storage counters</h2>
<p>Read {volume('read_bytes')} · Written {volume('write_bytes')}. Missing or reset counters stay unknown.
The CSV includes private committed bytes when available.</p>
<details><summary>What remains unknown?</summary>
GPU, VRAM, database growth, duplicate services, model readiness and dropped observations
require separate evidence. Compare the same workload and check sensor freshness before tuning.</details>
<footer>CPU can exceed 100% with multiple threads. Samples exclude child processes.
This run cannot establish sensor coverage, detection quality, disk wear or host safety.</footer></html>"""


def record(read, minutes, mode, parent, previous=None, *, now=None, wait=None):
    if minutes not in MINUTES or (mode not in MODES and not (mode == "demo" and now is not None)):
        raise ValueError
    output = Path(tempfile.mkdtemp(prefix="MEGALODON-session-", dir=report_parent(parent)))
    print(f"Local report folder: {output}", flush=True)
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    session = Session()
    timing = {} if now is None else dict(now=now, wait=wait)
    partial = output/"partial.csv"
    with partial.open("x", newline="", encoding="utf-8") as stream:
        for i, row in enumerate(meter.observations(read, minutes*60, **timing)):
            if i == 0:
                writer = csv.DictWriter(stream, fieldnames=list(row))
                writer.writeheader()
            writer.writerow(row)
            stream.flush()
            session.add(row)
            if i % 6 == 0:
                print(f"{i*5:>5} / {minutes*60} seconds · {row['resident_bytes']/MIB:.1f} MiB", flush=True)
    if len(session.memory) != minutes*12+1 or abs(session.previous["elapsed_s"]-minutes*60) > 5:
        raise ValueError
    summary = session.summary()
    report = dict(schema=SCHEMA, platform=sys.platform, status="complete", workload=mode,
                  started_utc=None if mode == "demo" else started, resident=resident(session),
                  minutes=minutes, samples=len(session.memory), summary=summary, counters=session.coverage)
    try:
        compare = comparison(previous, report)
    except (OSError, ValueError, RecursionError, OverflowError):
        compare = "Comparison skipped. Check the earlier folder, checksums, platform, workload and duration."
    html = page(report, session, compare)
    (output/"index.html").write_text(html, encoding="utf-8")
    (output/"report.json").write_text(json.dumps(report, allow_nan=False, indent=2)+"\n", encoding="utf-8")
    # Keep option 12 usable through every fallible report and checksum write.
    # Verification requires samples.csv, so publish that name last.
    manifest(output, COMPLETE, pending_samples=True)
    partial.rename(output/"samples.csv")
    return output


def demo(parent):
    clock = [0]

    def wait(seconds):
        clock[0] += seconds

    def read():
        t = clock[0]
        return meter.Sample(1, t/64 + t//60, (48 + t//30 + (t//5)%4)*MIB, threads=2)

    output = record(read, 5, "demo", parent, now=lambda: clock[0], wait=wait)
    verified(output/"report.json")
    return output


def compare_saved(first, second, parent, kind):
    # Only the second session is charted. Drop the first series before replaying the next.
    a, earlier, first_hash = inspect_session(first/"report.json")
    first_memory = resident(earlier)
    del earlier
    b, current, second_hash = inspect_session(second/"report.json")
    labels = a["workload"], b["workload"]
    if (any(a[k] != b[k] for k in ("platform", "minutes", "samples"))
            or (labels[0] != labels[1] if kind == "10" else PAIRS.get(kind) != labels)):
        raise ValueError
    history = kind == "10"
    if first_hash == second_hash:
        raise ValueError
    table = metric_table(a["summary"], b["summary"], *(("Earlier", "Current") if history else labels))
    # Rebuild from checked numbers and closed labels. Never import prior HTML or timestamps.
    report = {k: b[k] for k in ("minutes", "samples", "platform", "status", "workload", "summary")}
    report["started_utc"] = ""
    report["comparison"] = ("Synthetic examples only" if labels[0] == "demo" else
                            f"{labels[0]} → {labels[1]} · operator labels")
    html = page(report, current, table)
    receipt = dict(schema="megalodon-resource-comparison-v1", minutes=b["minutes"],
                   platform=b["platform"], samples=b["samples"], sessions=[
                       dict(workload=r["workload"], manifest_sha256=h, summary=r["summary"],
                            resident=memory) for r, memory, h in (
                                (a, first_memory, first_hash), (b, resident(current), second_hash))])
    output = Path(tempfile.mkdtemp(prefix="MEGALODON-comparison-", dir=report_parent(parent)))
    (output/"comparison.json").write_text(json.dumps(receipt, allow_nan=False, indent=2)+"\n", encoding="utf-8")
    (output/"index.html").write_text(html, encoding="utf-8")
    manifest(output, ("comparison.json", "index.html"))
    return output


def select_folder(prompt="Existing private local output folder outside the checkout: "):
    value = input(prompt).strip()
    if not value:
        raise ValueError
    return Path(value)


def snapshot(parent, *, hardware=False):
    """Separate short checks from timed process reports and their comparison schema."""
    folder = report_parent(parent)
    if hardware:
        if __name__ == "__main__":
            import workstation_hardware as inventory
        else:
            from tools import workstation_hardware as inventory
        checks = inventory.run(folder)
        title = "Local hardware snapshot"
        scope = ("System totals cover the entire machine. A command on PATH does not verify a "
                 "running service, installed model, completed inference or protection. "
                 "Confirm the exact hardware separately. Missing GPU counters remain unknown.")
    else:
        if __name__ == "__main__":
            import workstation_soak as soak
        else:
            from tools import workstation_soak as soak
        checks = soak.sqlite_control(folder)
        title = "Synthetic SQLite check"
        scope = ("Only a temporary 100-row fixture was exercised. The database and write-ahead log "
                 "have different measurement times. Neither measures your installed service.")
    output = Path(tempfile.mkdtemp(prefix="MEGALODON-check-", dir=folder))
    report = dict(schema="megalodon-local-check-v1", platform=sys.platform,
                  kind="hardware" if hardware else "sqlite-control",
                  started_by="operator", checks=checks)
    cards = []
    for row in checks:
        print(row["state"], row["check"], row["detail"])
        metrics = "".join(f"<li>{escape(k.replace('_', ' '))} <b>{v:,}</b></li>"
                          for k, v in row.get("metrics", {}).items())
        cards.append(f"<section><h2>{escape(row['check'])} · {escape(row['state'])}</h2>"
                     f"<p>{escape(row['detail'])}</p><ul>{metrics}</ul></section>")
    html = f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'">
<title>MEGALODON · {title}</title>
<style>body{{background:#071622;color:#edf6fc;font:16px/1.55 system-ui;max-width:900px;
margin:auto;padding:20px;overflow-wrap:anywhere}}h2{{font-size:19px;color:#62e9d6}}
section{{border:1px solid #375264;border-radius:14px;background:#102838;padding:0 18px;margin:12px 0}}
b{{color:#ffca83}}</style><main><h1>{title}</h1><p>{scope}</p>
<p>PASS covers that check only. SKIP or BLOCKED leaves the result unknown.</p>
{''.join(cards)}</main></html>"""
    (output/"index.html").write_text(html, encoding="utf-8")
    (output/"check.json").write_text(json.dumps(report, allow_nan=False, indent=2)+"\n", encoding="utf-8")
    manifest(output, ("check.json", "index.html"))
    print(f"Open {output/'index.html'}")
    return 0 if checks and all(row["state"] in ("PASS", "SKIP") for row in checks) else 2


def center():
    print("""MEGALODON · local diagnostics
 1  Quick synthetic check (default, no device sampling)
 2  Idle 5 min      3  Normal 15 min     4  Active 30 min
 5  Endurance 60 min                     6  Overnight 8 hours
 7  AI off / on     8  Visible / minimized     9  Desktop / boot
10  Compare history     11  Verify report     12  Recover partial
13  Synthetic SQLite recovery check     14  Local hardware snapshot (permission required)
15  Review a Windows visit ZIP or folder (offline)
Workload labels describe your setup. This tool never starts or stops services.""")
    choice = input("Choice [1]: ").strip() or "1"
    if choice == "1":
        print("Simulated readings only. Checking reporting and replay.")
        output = demo(select_folder())
    elif choice in ("13", "14"):
        if choice == "14":
            print("Check CPU, disk capacity, command availability and supported Linux RAM/GPU counters.")
            if input("Type MEASURE to authorize a system snapshot: ").strip() != "MEASURE":
                print("Cancelled without sampling.")
                return 2
        return snapshot(select_folder(), hardware=choice == "14")
    elif choice == "15":
        if __name__ == "__main__":
            import windows_visit
        else:
            from tools import windows_visit
        try:
            print(windows_visit.review(select_folder("Absolute path to your local visit ZIP or folder: "), bounded))
        except ValueError:
            print("Cannot verify this Windows visit. Keep the original four files together. "
                  "For a single-process session choose 11.")
            return 2
        return 0
    elif choice == "11":
        verified(select_folder("Session folder: ")/"report.json")
        print("Checksums and sampled metrics agree. Device identity remains unverified.")
        return 0
    elif choice == "12":
        output = recover(select_folder("Interrupted session folder: ")/"partial.csv", select_folder())
        print("Partial only. Excluded from comparisons.")
    else:
        if choice in PAIRS or choice == "10":
            a, b = PAIRS.get(choice, ("earlier", "current"))
            side = "" if choice == "10" else input(
                f"Record A ({a}) or B ({b}) for 5 min, or press Enter to compare saved folders: "
            ).strip().upper()
            if not side:
                output = compare_saved(select_folder(f"{a} folder: "), select_folder(f"{b} folder: "),
                                       select_folder(), choice)
                print(f"Comparison saved. Open {output/'index.html'}")
                return 0
            if side not in ("A", "B"):
                raise ValueError
            mode, minutes = (a if side == "A" else b), 5
        elif choice in PROFILES:
            mode, minutes = PROFILES[choice]
        else:
            raise ValueError
        print(f"Sample one running process every five seconds for {minutes} minutes ({mode}).")
        if input("Type MEASURE to authorize local process counters: ").strip() != "MEASURE":
            print("Cancelled without sampling.")
            return 2
        reader = {"linux": meter._linux, "win32": meter._windows, "darwin": meter._mac}.get(sys.platform)
        pid = meter._number(input("Verified MEGALODON process ID: ").strip(), 2**31-1)
        if reader is None or not pid:
            raise ValueError
        output = record(lambda: reader(pid), minutes, mode, select_folder())
    print(f"Open {output/'index.html'}")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid")
    parser.add_argument("--minutes", choices=MINUTES, type=int)
    parser.add_argument("--workload", choices=MODES)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--previous", type=Path)
    offline = parser.add_mutually_exclusive_group()
    offline.add_argument("--recover", type=Path, help="summarize an interrupted partial.csv without resuming")
    offline.add_argument("--verify", type=Path, help="check the local folder containing report.json")
    args = parser.parse_args()
    if (args.recover or args.verify) and (args.pid or args.minutes or args.workload or args.previous):
        parser.error("Offline inspection cannot be combined with a live session.")
    if args.recover and not args.out:
        parser.error("Select an existing local folder with --out.")
    try:
        if os.name == "posix" and os.geteuid() == 0:
            sys.exit("Use an ordinary account.")
        if sys.platform == "win32":
            import ctypes
            if ctypes.WinDLL("shell32.dll", winmode=0x800).IsUserAnAdmin():
                sys.exit("Use an ordinary session without administrator rights.")
        if len(sys.argv) == 1:
            try:
                return center()
            except (sqlite3.Error, subprocess.SubprocessError, ImportError) as exc:
                print(f"Check incomplete ({type(exc).__name__}). Verify the extracted tools and local "
                      "SQLite support. Keep any existing evidence and do not elevate.")
                return 2
            except (ValueError, OSError, RecursionError, OverflowError):
                print("Check the selected profile, PID and folders. Comparisons require distinct complete "
                      "sessions, matching platform and duration, ordered labels and intact checksums. "
                      "A process restart or sampling gap interrupts capture. Do not elevate.")
                return 2
        if args.verify or args.recover:
            try:
                if args.verify:
                    verified(args.verify)
                    print("Local checksums and sampled metrics agree. Device identity remains unverified.")
                else:
                    folder = recover(args.recover, args.out)
                    print(f"Partial only. Open {folder/'index.html'}")
                return 0
            except (OSError, ValueError, RecursionError, OverflowError):
                print("Cannot confirm the selected local session. Check its format, files and counters.")
                return 2
        reader = {"linux": meter._linux, "win32": meter._windows, "darwin": meter._mac}.get(sys.platform)
        if reader is None:
            sys.exit("This platform has no reader.")
        print("MEGALODON · one running process · local files only. No monitoring settings will change.")
        pid = meter._number(args.pid or input("Verified MEGALODON process ID: ").strip(), 2**31-1)
        minutes = args.minutes or meter._number(input("Minutes 5, 15, 30, 60, 240, 480, 1440 [5]: ").strip() or "5", 1440)
        mode = args.workload or input("Workload " + ", ".join(MODES) + " [visible]: ").strip() or "visible"
        if mode not in MODES or not pid:
            raise ValueError
        parent = args.out
        if parent is None:
            selected = input("Existing private local folder outside the checkout: ").strip()
            if not selected:
                raise ValueError
            parent = Path(selected)
        output = record(lambda: reader(pid), minutes, mode, parent, args.previous)
        print(f"Complete. Open {output/'index.html'}")
        return 0
    except KeyboardInterrupt:
        print("Cancelled. Any partial CSV is incomplete.")
        return 130
    except (ValueError, OSError, ImportError, EOFError, subprocess.SubprocessError):
        print("Incomplete. Check duration, workload, writable local folder and PID. "
              "A restart, missing counter or sampling gap can end a run. Do not elevate.")
        return 2


if __name__ == "__main__":
    sys.exit(main())
