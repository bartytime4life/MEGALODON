"""Offline workstation receipts. Presentation never grants acceptance."""
from collections import Counter
import csv
from html import escape
import math
from pathlib import Path
import re
import xml.etree.ElementTree as ET


STATES = {
    "PASS", "FAIL", "WARNING", "BLOCKED", "SKIP", "SKIPPED", "NOT_IMPLEMENTED",
    "NOT_APPLICABLE", "INCONCLUSIVE", "CANCELLED", "ERROR",
}
FIELDS = ("profile", "started_utc", "elapsed_ms", "platform", "python",
          "version", "package_sha256", "source_sha", "schema")
MATCH = ("schema", "profile", "platform", "python")


def _clean(value):
    return re.sub(r"[\x00-\x1f\ud800-\udfff\ufffe\uffff]", " ", str(value))


def _rows(report):
    checks = report.get("checks")
    if not isinstance(checks, list) or not checks:
        yield "Receipt", "ERROR", "No checks recorded. Repeat the run.", ""
        return
    for number, item in enumerate(checks, 1):
        row = item if isinstance(item, dict) else {}
        name, state, detail = (row.get(key) for key in ("check", "state", "detail"))
        metrics = row.get("metrics", {})
        if (not all(isinstance(s, str) and s.strip() for s in (name, state, detail))
                or state not in STATES or not isinstance(metrics, dict)
                or not all(isinstance(k, str) and k.strip() and
                           (type(v) is int or (type(v) is float and math.isfinite(v)))
                           for k, v in metrics.items())):
            yield f"Receipt row {number}", "ERROR", "Invalid check or measurement. Review raw evidence.", ""
            continue
        readings = " · ".join(f"{_clean(k)} = {v}" for k, v in metrics.items())
        yield _clean(name), state, _clean(detail), readings


def _history(report, previous, rows):
    if previous is None:
        return "No earlier receipt selected.", {}
    if not isinstance(previous, dict) or any(
            not report.get(k) or previous.get(k) != report[k] for k in MATCH):
        return "Comparison withheld. Check schema, profile, platform and Python version.", {}
    old = list(_rows(previous))
    if any(r[1] in {"ERROR", "CANCELLED"} for r in old):
        return "Earlier run contains errors or cancellations. Comparison withheld.", {}
    counts = Counter(r[0] for r in rows)
    prior = Counter(r[0] for r in old)
    missing = len(prior.keys() - counts.keys())
    baseline = _clean(previous.get("started_utc") or "undated run")
    note = (f"Earlier states from {baseline} for unique matching names only. "
            f"{missing} earlier names absent. Hardware and workload equivalence unverified. "
            "State changes alone cannot establish performance regressions.")
    return note, {name: state for name, state, *_ in old if counts[name] == prior[name] == 1}


def _cell(value):
    # CSV quoting alone does not stop spreadsheet formula execution.
    return "'" + value if re.match(r"^[\s\ufeff]*[=+@-]", value) else value


def _md(value):
    # Escape Markdown controls as well as HTML, including table separators.
    return re.sub(r"([^\w ])", lambda m: f"&#{ord(m[0])};", value)


STYLE = """
*{box-sizing:border-box}body{margin:auto;max-width:68rem;padding:4vw;background:#091622;
color:#eef6fa;font:1rem/1.55 system-ui;overflow-wrap:anywhere}
header,article,details{border:1px solid #345066;padding:1rem 1.3rem;background:#102536;
border-radius:.7rem;margin: .7rem 0}header{border-top:4px solid #63ead5}
h1,h2,p{margin:.5rem 0}h1{font-size:clamp(1.6rem,5vw,2.6rem);line-height:1.1}
h2{font-size:1.08rem}small,dt,code{color:#b4cee0}strong,b,summary{color:#63ead5}
strong{letter-spacing:.1em}summary,label,input{cursor:pointer}
dt{font-weight:600}dd{margin:0 0 .5rem}meter{display:block;width:100%;height:1.4rem}
article{border-left:4px solid #f6c16d}article b{color:#f6c16d}
.PASS{border-color:#63ead5}.PASS b{color:#63ead5}
.FAIL,.ERROR{border-color:#ff9797}.FAIL b,.ERROR b{color:#ff9797}
label{display:inline-block;padding:.6rem .5rem .6rem .2rem}
input:checked+label{font-weight:bold;text-decoration:underline}
@media screen{#review:checked~section .PASS,#changes:checked~section .same{display:none}}
@media print{*{color:black!important;background:white!important}article{break-inside:avoid}
input,label{display:none}details>*{display:block}}
"""


def _timing(stages):
    if not isinstance(stages, dict) or not stages or any(
            type(n) is not int or n < 0 for n in stages.values()):
        return ""
    peak = max(1, max(stages.values()))
    bars = "".join(
        f'<p>{escape(_clean(k))} · {n:,} ms<meter aria-label="{escape(_clean(k))} in milliseconds" '
        f'value="{n}" max="{peak}"></meter></p>' for k, n in stages.items())
    return f"<details><summary>Stage duration relative to longest stage</summary>{bars}</details>"


def export(directory: Path, report: dict, previous: dict | None = None):
    """Write derived files once to a private run folder. Preserve the original JSON."""
    rows = list(_rows(report))
    counts = Counter(row[1] for row in rows)
    note, prior = _history(report, previous, rows)
    facts = [(key, _clean(report.get(key) or ("0" if report.get(key) == 0 else "unknown")))
             for key in FIELDS]
    metadata = "".join(f"<dt>{key}</dt><dd>{escape(value)}</dd>" for key, value in facts)
    summary = " · ".join(f"{n} {state}" for state, n in sorted(counts.items()))
    heading = f"{counts['PASS']} of {len(rows)} checks passed"
    cards = []
    markdown = ["# MEGALODON workstation results", "", heading, "", summary, "",
                *(f"- {key} — {_md(value)}" for key, value in facts), "", _md(note), "",
                "| Check | Outcome | Observation | Metrics | Earlier |",
                "| --- | --- | --- | --- | --- |"]
    suite = ET.Element("testsuite", name="MEGALODON workstation", tests=str(len(rows)),
                       failures=str(counts["FAIL"]), errors=str(counts["ERROR"]),
                       skipped=str(len(rows) - counts["PASS"] - counts["ERROR"] - counts["FAIL"]))
    with (directory / "checks.csv").open("x", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, quoting=csv.QUOTE_ALL)
        writer.writerow(("check", "state", "detail", "metrics", "earlier"))
        for i, (name, state, detail, readings) in enumerate(rows, 1):
            earlier = prior.get(name, "")
            cells = (name, state, detail, readings, earlier)
            writer.writerow(map(_cell, cells))
            markdown.append("| " + " | ".join(map(_md, cells)) + " |")
            case = ET.SubElement(suite, "testcase", name=f"{i}. {name}", classname="workstation")
            if state != "PASS":
                tag = {"FAIL": "failure", "ERROR": "error"}.get(state, "skipped")
                ET.SubElement(case, tag, message=state).text = detail
            ET.SubElement(case, "system-out").text = f"{state} {detail} {readings}"
            change = "changed" if earlier and earlier != state else "same"
            was = f" · Previously {earlier}" if earlier else ""
            cards.append(f'<article class="{state} {change}"><b>{state}</b>{was}'
                         f'<h2>{escape(name)}</h2><p>{escape(detail)}</p>'
                         f'<code>{escape(readings)}</code></article>')
    page = f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>MEGALODON workstation results</title><style>{STYLE}</style>
<main><header><strong>MEGALODON / WORKSTATION</strong>
<h1>{heading}</h1><meter aria-label="Checks passed" value="{counts['PASS']}" max="{len(rows)}"></meter>
<p>{summary}</p><small>{escape(facts[0][1])} · {escape(facts[1][1])} · {escape(facts[2][1])} ms</small>
</header><details><summary>Run identity and environment</summary><dl>{metadata}</dl></details>
{_timing(report.get("stage_ms"))}{_trends(directory)}<p>{escape(note)}</p>
<input type="radio" name="view" id="all" checked><label for="all">All checks</label>
<input type="radio" name="view" id="review"><label for="review">Non-passing ({len(rows)-counts['PASS']})</label>
<input type="radio" name="view" id="changes"><label for="changes">State changes ({sum(bool(prior.get(r[0])) and prior[r[0]] != r[1] for r in rows)})</label>
<section aria-label="Observations">{''.join(cards)}</section>
<small>Results cover this run only. No release approval or operational protection claim.</small>
</main></html>"""
    with (directory / "junit.xml").open("wb") as stream:
        ET.ElementTree(suite).write(stream, encoding="utf-8", xml_declaration=True)
    for path, content in (("report.md", "\n".join(markdown)), ("index.html", page)):
        with (directory / path).open("x", encoding="utf-8") as stream:
            stream.write(content + "\n")


def _trends(directory):
    """Bound display size and keep the full original JSONL beside this report."""
    import json
    path = directory / "soak.jsonl"
    if not path.is_file() or path.stat().st_size > 24 * 1024**2:
        return ""
    try:
        with path.open(encoding="utf8") as stream:
            data = [json.loads(line) for line in stream]
        if len(data) < 2 or not all(isinstance(r, dict) for r in data):
            return ""
        panels = []
        for key, label in (("rss_bytes", "Runner RSS · bytes"), ("db_bytes", "Fixture database · bytes"),
                           ("cycle_ms", "Cycle duration · ms"), ("fds", "Open descriptors")):
            series = [sample.get(key) for sample in data]
            if not all(type(x) in (int, float) and math.isfinite(x) and x >= 0 for x in series):
                continue
            low, high = min(series), max(series)
            points = sorted({round(i*(len(series)-1)/239) for i in range(240)})
            line = " ".join(f"{600*i/(len(series)-1):.2f},{85-75*(series[i]-low)/max(1,high-low):.2f}"
                            for i in points)
            panels.append(f'<p>{label} · min {low} · max {high} · last {series[-1]}</p>'
                          f'<svg viewBox="0 0 600 96" role="img" aria-label="{label} by cycle">'
                          f'<polyline fill="none" stroke="#329c91" stroke-width="2" points="{line}"/></svg>')
        return (f'<details open><summary>Database workload · {len(data)} samples by cycle</summary>'
                '<p>Up to 240 plotted points per series. Ranges cover all cycles. No leak diagnosis.</p>'
                + "".join(panels) + '</details>')
    except (OSError, ValueError, RecursionError, OverflowError):
        return "<p>Trend data incomplete. Review the original samples.</p>"
