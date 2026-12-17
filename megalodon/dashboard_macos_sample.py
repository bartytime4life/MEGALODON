"""Read-only page for a single launcher-owned Mac sample, with no live HUD polling."""

from __future__ import annotations

from datetime import datetime, timezone
import sqlite3
from typing import TYPE_CHECKING

from .dashboard_macos import MACOS_CSS, macos_setup
from .storage import MAX_DETECTIONS_PER_EVENT

if TYPE_CHECKING:
    from .dashboard import DashboardReader


def _utc(value: object) -> datetime:
    if type(value) is not str or len(value) > 40:
        raise ValueError("Invalid sample time")
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is not timezone.utc or stamp.isoformat() != value:
        raise ValueError("Invalid sample time")
    return stamp


def _receipt(store: DashboardReader, since: datetime) -> str:
    # No source filter. A second run of any kind disqualifies this private sample.
    runs = store.ingestion_runs(limit=2)
    if type(runs) is not list or len(runs) != 1 or type(runs[0]) is not dict:
        raise ValueError("Expected one sample run")
    run = runs[0]
    if (type(run["run_id"]) is not int or run["run_id"] != 1
            or type(run["receipt_version"]) is not int or run["receipt_version"] != 3
            or run["source"] != "sample" or run["status"] != "completed"
            or run["failure_code"] is not None or run["termination_reason"] != "source_exhausted"):
        raise ValueError("Incomplete sample")
    finished = _utc(run["finished_at"])
    if not since <= _utc(run["started_at"]) <= finished <= datetime.now(timezone.utc):
        raise ValueError("Receipt outside this launch")
    summary = store.summary()
    if type(summary) is not dict or set(summary) != {"events", "detections", "actions", "high_or_critical"}:
        raise ValueError("Invalid sample summary")
    for key, field in (("events", "processed_count"), ("detections", "detection_count"),
                       ("actions", "action_count")):
        if type(run[field]) is not int or run[field] != summary[key]:
            raise ValueError("Sample counts disagree")
    if (any(type(n) is not int or not 0 <= n <= 13 * MAX_DETECTIONS_PER_EVENT for n in summary.values())
            or summary["events"] != 13 or summary["actions"] != summary["detections"]
            or summary["high_or_critical"] > summary["detections"]):
        raise ValueError("Invalid sample counts")

    # Only checked integers and a reformatted timestamp reach the page.
    return f"""
    <dl class="counts">
      <div><dt>Stored events</dt><dd id="sample-events">{summary['events']}</dd></div>
      <div><dt>Detections</dt><dd id="sample-detections">{summary['detections']}</dd></div>
      <div><dt>Action records</dt><dd id="sample-actions">{summary['actions']}</dd></div>
    </dl>
    <details class="receipt">
      <summary>Ingestion receipt · Completed</summary>
      <p>Sample run 1 finished at <time datetime="{finished.isoformat()}">{finished:%Y-%m-%d %H:%M:%S} UTC</time>.
      All {run['processed_count']} sample events were processed.
      The stored totals match the receipt.</p>
      <p>{summary['high_or_critical']} high or critical detections.
      Action records describe decisions. This evaluation makes no firewall changes.</p>
    </details>"""


def sample_html(store: DashboardReader, since: datetime) -> str:
    try:
        receipt = _receipt(store, since)
    except (KeyError, TypeError, ValueError, OverflowError, sqlite3.Error, OSError):
        receipt = """
        <div class="unavailable" role="status"><strong>Sample totals unavailable</strong>
        <p>The stored totals and receipt could not be verified for this launch.
        Check the address in the app or Terminal. Stop and reopen the sample if needed.</p></div>"""
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>Mac sample · MEGALODON</title>
  <link rel="stylesheet" href="/assets/dashboard.css">
  <script src="/assets/dashboard.js" defer></script>
</head>
<body>
  <main>
    <nav aria-label="Mac evaluation">
      <a class="brand" href="#mac-sample-title">MEGALODON</a>
      <a href="#macos-software-title">Prepare your Mac ↓</a>
    </nav>
    <section class="sample" aria-labelledby="mac-sample-title">
      <div class="meta"><span>Mac evaluation</span><span>Live monitoring off</span></div>
      <h1 id="mac-sample-title">Synthetic sample</h1>
      <p>These totals cover generated events in this session only. Your files and live traffic are outside the sample.</p>
      {receipt}
      <p>The Mac sample does not collect live data or keep a permanent history.
      To remove the sample, choose <b>Stop sample</b> in the app or press <kbd>Control+C</kbd> in Terminal.</p>
    </section>
    <section id="workspace-setup" aria-label="Mac app setup">
      <h2>Supporting apps</h2>
      {macos_setup('darwin')}
    </section>
    <a href="#mac-sample-title">Back to sample ↑</a>
  </main>
</body>
</html>"""


SAMPLE_CSS = MACOS_CSS + """
:root {
  color-scheme:dark; --settings-line:#325261; --settings-surface:#0d2230;
  --settings-muted:#b5cad4; --accent:#85ede1;
  font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
  background:#07151f; color:#edf7fb;
}
* { box-sizing:border-box; }
body { margin:0; background:radial-gradient(ellipse at 20% 0,#103744 0,transparent 630px); }
main { max-width:1020px; padding:0 clamp(14px,4vw,40px) 36px; margin:auto; overflow-wrap:anywhere; }
nav,.meta { display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:8px; }
nav { padding:20px 0; }
a { color:var(--accent); text-underline-offset:4px; }
.brand,.meta,.eyebrow { font-size:.78rem; font-weight:750; letter-spacing:.1em; text-transform:uppercase; }
.brand { color:#edf7fb; text-decoration:none; letter-spacing:.18em; }
.meta,.eyebrow { color:var(--accent); }
.meta span+span { color:#ffd399; letter-spacing:.04em; }
.sample { border:1px solid #376371; background:linear-gradient(125deg,#103441,#0b202e 80%);
  padding:clamp(18px,4vw,36px); border-radius:16px; }
h1,h2,h3,p,dd { margin:0; }
h1 { margin:14px 0 6px; font-size:clamp(2rem,5vw,3rem); line-height:1.12; letter-spacing:-.04em; }
h2 { margin-top:30px; }
h3 { font-size:1.4rem; scroll-margin:36px; }
p { color:var(--settings-muted); margin:8px 0; }
.counts { display:grid; grid-template-columns:repeat(3,1fr); gap:12px; margin:24px 0 12px; }
.counts div,.unavailable,.receipt { border-radius:10px; background:#071a26; padding:16px; }
dt { color:var(--settings-muted); font-size:.9rem; }
dd { font-size:2rem; font-weight:700; font-variant-numeric:tabular-nums; }
.counts div:first-child dd { color:var(--accent); }
.receipt { margin:0 0 18px; padding:4px 16px; }
summary { cursor:pointer; color:var(--accent); padding:10px 0; }
.unavailable { border-left:4px solid #ffd399; margin:20px 0; }
#workspace-setup .macos-evaluation { padding:clamp(14px,3vw,28px); }
#workspace-setup .macos-os-summary { grid-template-columns:repeat(auto-fit,minmax(min(100%,170px),1fr)); }
#workspace-setup .macos-evaluation header { margin-bottom:12px; }
button,input,select { font:inherit; max-width:100%; color:inherit; background:#122e3f;
  border:1px solid #4e7486; border-radius:8px; padding:9px 12px; }
button { cursor:pointer; min-height:44px; }
button:hover { border-color:var(--accent); }
button:disabled { cursor:default; opacity:.65; }
.setup-primary { font-weight:700; color:#072733; background:var(--accent); }
:focus-visible { outline:3px solid #ffd399; outline-offset:3px; }
@media (max-width:560px) {
  .counts { grid-template-columns:1fr; gap:6px; }
  .counts div { display:flex; align-items:center; justify-content:space-between; padding:8px 14px; }
  dd { font-size:1.5rem; }
  nav { font-size:.9rem; }
}
"""
