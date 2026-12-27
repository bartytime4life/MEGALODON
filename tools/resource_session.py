"""Local resource report for one operator-identified process. Python 3.11+."""
import argparse
from array import array
import csv
from datetime import datetime, timezone
import json
import math
import os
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

MINUTES = (5, 15, 60, 240, 480, 1440)
MODES = ("idle", "visible", "minimized", "background", "boot", "history", "ai-off",
         "ai-on", "synthetic")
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
            self.rates.append(100*(row["cpu_s"]-prev["cpu_s"])/(row["elapsed_s"]-prev["elapsed_s"]))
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


def comparison(path, report):
    if not path:
        return "No earlier report selected."
    if not path.is_file() or path.is_symlink():
        raise ValueError
    with path.open("rb") as source:
        data = source.read(16385)
    if len(data) > 16384:
        raise ValueError
    old = json.loads(data)
    if not isinstance(old, dict) or any(old.get(k) != report[k] for k in
                                       ("schema", "platform", "workload", "minutes", "samples", "status")):
        raise ValueError
    stats = old.get("summary")
    if not isinstance(stats, dict):
        raise ValueError
    for k in ("cpu_mean", "rss_peak"):
        v = stats.get(k)
        if type(v) not in (int, float) or not 0 <= v <= 2**63:
            raise ValueError
    new = report["summary"]
    return (f"Against the selected report · CPU {new['cpu_mean']-stats['cpu_mean']:+.2f} "
            f"percentage points · peak RAM {(new['rss_peak']-stats['rss_peak'])/MIB:+.2f} MiB. "
            "Confirm the same device, process role and workload before interpreting changes.")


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
<h1>One process over {report['minutes']} minutes</h1>
<p>{report['workload']} · operator label &nbsp; / &nbsp; {report['platform']} · {report['started_utc']}<br>
Complete · {report['samples']} observations · {session.previous['elapsed_s']:.1f} seconds</p></header>
<main><section><h2>Average CPU · one core</h2><strong>{s['cpu_mean']:.2f}%</strong>
<small>Median {s['cpu_median']:.2f}% · p95 {s['cpu_p95']:.2f}% · peak {s['cpu_peak']:.2f}%</small>
{chart(session.rates,'%')}</section><section><h2>Peak resident memory</h2><strong>{s['rss_peak']/MIB:,.2f} MiB</strong>
<small>Change since start {s['rss_change']/MIB:+,.2f} MiB</small>
{chart(session.memory,'MiB',MIB)}</section></main>
<aside>{compare}</aside><h2>Counter coverage</h2>
<table><thead><tr><th>Counter</th><th>Observed values</th><th>Samples</th></tr></thead><tbody>
{coverage('threads','Threads')}{coverage('descriptors','File descriptors')}
{coverage('handles','Windows handles')}{coverage('private_bytes','Private bytes')}</tbody></table>
<p>Change requires complete coverage. A rising count needs repeat measurements.
Unknown means unsupported, inaccessible or outside the counter limit.</p><h2>Process storage counters</h2>
<p>Read {volume('read_bytes')} · Written {volume('write_bytes')}. Missing or reset counters stay unknown.
The CSV includes private committed bytes when available.</p>
<footer>CPU can exceed 100% with multiple threads. Samples exclude child processes.
This run cannot establish sensor coverage, detection quality, disk wear or host safety.</footer></html>"""


def record(read, minutes, mode, parent, previous=None, *, now=None, wait=None):
    if minutes not in MINUTES or mode not in MODES:
        raise ValueError
    output = Path(tempfile.mkdtemp(prefix="MEGALODON-session-", dir=parent))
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
                  started_utc=started, minutes=minutes, samples=len(session.memory), summary=summary, counters=session.coverage)
    try:
        compare = comparison(previous, report)
    except (OSError, ValueError, RecursionError):
        compare = "Comparison skipped. Check the earlier report, platform, workload and duration."
    html = page(report, session, compare)
    (output/"index.html").write_text(html, encoding="utf-8")
    partial.rename(output/"samples.csv")
    (output/"report.json").write_text(json.dumps(report, allow_nan=False, indent=2)+"\n", encoding="utf-8")
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid")
    parser.add_argument("--minutes", choices=MINUTES, type=int)
    parser.add_argument("--workload", choices=MODES)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--previous", type=Path)
    args = parser.parse_args()
    try:
        if os.name == "posix" and os.geteuid() == 0:
            sys.exit("Use an ordinary account.")
        if sys.platform == "win32":
            import ctypes
            if ctypes.WinDLL("shell32.dll", winmode=0x800).IsUserAnAdmin():
                sys.exit("Use an ordinary session without administrator rights.")
        reader = {"linux": meter._linux, "win32": meter._windows, "darwin": meter._mac}.get(sys.platform)
        if reader is None:
            sys.exit("This platform has no reader.")
        print("MEGALODON · one running process · local files only. No monitoring settings will change.")
        pid = meter._number(args.pid or input("Verified MEGALODON process ID: ").strip(), 2**31-1)
        minutes = args.minutes or meter._number(input("Minutes 5, 15, 60, 240, 480, 1440 [5]: ").strip() or "5", 1440)
        mode = args.workload or input("Workload " + ", ".join(MODES) + " [visible]: ").strip() or "visible"
        parent = args.out or Path(input("Existing local report folder [current folder]: ").strip() or ".")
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
