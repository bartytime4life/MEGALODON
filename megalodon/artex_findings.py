"""Offline triage of an ARTEX findings export against MEGALODON's own playbook.

Reads the JSON or CSV file that ARTEX's findings page exports, maps each finding
to a playbook class, and lists defensive actions that cite the export fields
behind them. Nothing here opens a socket, calls a model or changes the host.

Export text (names, summaries, evidence) comes from tested targets and is
untrusted. Only enumerated values, playbook identifiers and bounded integers
reach the model context; names are shown to the operator, never to the model.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
from importlib import resources
import io
import json
import os
import re
import stat

PLAYBOOK_SCHEMA = "megalodon-artex-playbook-v1"
PLAYBOOK_GZ_SHA256 = "6404581eca91500bb07567784ac6fbc1399435b5d77592af75965c50a1af4934"
REPORT_SCHEMA = "megalodon-artex-triage-v1"
CONTEXT_SCHEMA = "megalodon-artex-model-context-v1"
ANSWER_SCHEMA = "megalodon-artex-answer-check-v2"
# 0 only when every check passed; 3 when the citations hold but the plan skips or misorders urgent groups.
ANSWER_EXIT_CODES = {"citations_verified": 0, "incomplete": 3, "misordered": 3,
                     "partially_rejected": 1, "rejected": 1}
MAX_EXPORT_BYTES = 16 * 1024 * 1024
MAX_FINDINGS = 5000
MAX_PLAYBOOK_BYTES = 256 * 1024
MAX_CONTEXT_BYTES = 3072
MAX_ANSWER_BYTES = 8192
MAX_WHY = 240
SEVERITIES = ("critical", "high", "medium", "low")
STATUSES = frozenset({"pending", "in_progress", "confirmed", "resolved", "fixed",
                      "false_positive", "ignored", "duplicate", "risk_accepted"})
VERIFICATIONS = frozenset({"verified", "unverified", "blocked", "not_assessed", "false_positive"})
OPEN = frozenset({"pending", "in_progress", "confirmed", "unknown"})
COMMON_IDS = frozenset({"common.keep_export", "common.confirm_scope", "common.retest"})
BUCKETS = ("now", "soon", "plan", "review", "retest", "none")
KIND_ORDER = ("contain", "verify", "fix", "harden", "monitor", "retest", "record")
CSV_HEADER = ["ID", "Name", "Class", "Severity", "Status", "Report Stage", "Task", "Found At",
              "Summary", "Traffic Evidence Count", "Traffic Evidence IDs"]
# ARTEX 0.7.3 (December 30, 2026) writes four more columns at the end.
CSV_HEADER_SCORED = [*CSV_HEADER, "CWE", "CVSS Vector", "CVSS Score", "CVSS Rating"]
UNBOUND = ("UNBOUND advisory: reference guidance computed from the export; no action was taken "
           "and nothing here is a verdict on the host.")
_CWE = re.compile(r"\bCWE-([0-9]{1,4})\b", re.IGNORECASE)
_CVE = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,7}\b", re.IGNORECASE)
_CWE_CELL = re.compile(r"CWE-([1-9][0-9]{0,3})")
_SCORE = re.compile(r"10\.0|[0-9]\.[0-9]")
_KEY = re.compile(r"[^a-z0-9]+")
_ID = re.compile(r"[0-9]{1,19}")
_FENCE = re.compile(r"\A\s*```[a-z]*\s*\n(.*)\n\s*```\s*\Z", re.DOTALL)
_playbook_cache: dict | None = None


class ArtexInputError(ValueError):
    """A fixed diagnostic code, never a reflection of the export's text."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise ArtexInputError(code)


def _key(value: object) -> str:
    return _KEY.sub("_", value.lower()).strip("_")[:64] if isinstance(value, str) else ""


def _display(value: object, limit: int = 120) -> str:
    text = value if isinstance(value, str) else ""
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    return " ".join(text.split())[:limit]


def validate_playbook(book: object) -> dict:
    _require(type(book) is dict and book.get("schema") == PLAYBOOK_SCHEMA, "PLAYBOOK_SCHEMA")
    seen_actions: set[str] = set()
    seen_aliases: set[str] = set()
    classes = book.get("classes")
    _require(type(classes) is list and 0 < len(classes) <= 64, "PLAYBOOK_CLASSES")
    for action in book.get("common_actions", []):
        _require(action["id"].startswith("common.") and action["kind"] in KIND_ORDER, "PLAYBOOK_ACTION")
        seen_actions.add(action["id"])
    ids = set()
    for item in classes:
        cid = item.get("id")
        _require(type(cid) is str and re.fullmatch(r"[a-z][a-z_]{2,40}", cid) is not None
                 and cid not in ids, "PLAYBOOK_CLASS_ID")
        ids.add(cid)
        for alias in item["aliases"]:
            _require(alias == _key(alias) and alias not in seen_aliases, "PLAYBOOK_ALIAS")
            seen_aliases.add(alias)
        _require(all(type(c) is int and 0 < c < 10000 for c in item["cwe"]), "PLAYBOOK_CWE")
        _require(item["actions"], "PLAYBOOK_ACTIONS")
        for action in item["actions"]:
            _require(action["id"].startswith(cid + ".") and action["id"] not in seen_actions
                     and action["kind"] in KIND_ORDER and 0 < len(action["text"]) <= 400,
                     "PLAYBOOK_ACTION")
            seen_actions.add(action["id"])
    return book


def load_playbook() -> dict:
    """The bundled playbook, checked against its pinned digest."""
    global _playbook_cache
    if _playbook_cache is None:
        raw = resources.files("megalodon.reference").joinpath("artex-v1/playbook.json.gz").read_bytes()
        _require(len(raw) <= MAX_PLAYBOOK_BYTES, "PLAYBOOK_SIZE")
        _require(hashlib.sha256(raw).hexdigest() == PLAYBOOK_GZ_SHA256, "PLAYBOOK_DIGEST")
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            data = stream.read(MAX_PLAYBOOK_BYTES * 8 + 1)
        _require(len(data) <= MAX_PLAYBOOK_BYTES * 8, "PLAYBOOK_SIZE")
        _playbook_cache = validate_playbook(json.loads(data))
    return _playbook_cache


def read_export(path: str) -> bytes:
    """Read one regular file without following a final symlink, bounded."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        raise ArtexInputError("EXPORT_UNREADABLE") from None
    try:
        _require(stat.S_ISREG(os.fstat(fd).st_mode), "EXPORT_NOT_REGULAR_FILE")
        chunks, size = [], 0
        while size <= MAX_EXPORT_BYTES and (chunk := os.read(fd, 1 << 20)):
            chunks.append(chunk)
            size += len(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    _require(len(raw) <= MAX_EXPORT_BYTES, "EXPORT_TOO_LARGE")
    return raw


def _score(value: object) -> float | None:
    """A CVSS score as the export gives it, 0.0 to 10.0 in tenths, or None for anything else."""
    if type(value) in (int, float) and 0 <= value <= 10:
        value = f"{value:.1f}"
    return float(value) if isinstance(value, str) and _SCORE.fullmatch(value) else None


def _record(row: dict, *, name: str, vulnclass: str, text: str, assets: int, traffic: int) -> dict:
    sev = _key(row.get("severity"))
    status = _key(row.get("status"))
    ver = _key(row.get("verification_status"))
    poe = row.get("poe_level")
    raw_id = row.get("finding_id") or row.get("id")
    raw_id = str(raw_id) if type(raw_id) in (int, str) else ""
    # A CWE the export names in its own field comes before those its text mentions.
    named = _CWE_CELL.fullmatch(row["cwe"]) if isinstance(row.get("cwe"), str) else None
    cwes = [int(named[1])] if named else []
    cwes += sorted({int(m) for m in _CWE.findall(text) if 0 < int(m) < 10000} - set(cwes))
    return {
        "artex_id": raw_id if _ID.fullmatch(raw_id) else None,
        "name": _display(name),
        "vulnclass_key": _key(vulnclass),
        "severity": sev if sev in SEVERITIES else "unrated",
        "status": status if status in STATUSES else "unknown",
        "verification": ver if ver in VERIFICATIONS else "not_given",
        "poe_level": poe if type(poe) is int and 0 <= poe <= 4 else None,
        "reported_cvss": _score(row.get("cvss_score")),
        "cwe": cwes[:8],
        "cve": sorted({m.upper() for m in _CVE.findall(text)})[:8],
        "assets": min(assets, 10_000),
        "traffic_bindings": min(traffic, 10_000),
    }


def parse_export(raw: bytes) -> tuple[str, list[dict]]:
    """Return ("json" | "csv", records) from an ARTEX findings export."""
    _require(len(raw) <= MAX_EXPORT_BYTES, "EXPORT_TOO_LARGE")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ArtexInputError("EXPORT_NOT_UTF8") from None
    if text.lstrip().startswith("["):
        try:
            rows = json.loads(text)
        except (ValueError, RecursionError):
            raise ArtexInputError("EXPORT_JSON_INVALID") from None
        _require(type(rows) is list and len(rows) <= MAX_FINDINGS, "EXPORT_SHAPE")
        out = []
        for row in rows:
            _require(type(row) is dict and ("vulnclass" in row or "name" in row), "EXPORT_SHAPE")
            parts = [row.get(k) for k in ("vulnclass", "name", "summary", "evidence")]
            blob = " ".join(p for p in parts if isinstance(p, str))[:65536]
            assets = row.get("assets") if type(row.get("assets")) is list else []
            traffic = row.get("traffic_count")
            out.append(_record(row, name=row.get("name") or row.get("vulnclass"),
                               vulnclass=row.get("vulnclass"), text=blob, assets=len(assets),
                               traffic=traffic if type(traffic) is int and traffic >= 0 else 0))
        return "json", out
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    try:
        header = next(reader, None)
    except csv.Error:
        raise ArtexInputError("EXPORT_CSV_INVALID") from None
    _require(header in (CSV_HEADER, CSV_HEADER_SCORED), "EXPORT_FORMAT_UNKNOWN")
    out = []
    rows_iter = iter(reader)
    while True:
        try:
            cells = next(rows_iter)
        except StopIteration:
            break
        except csv.Error:  # Includes fields over the csv module's limit; JSON has none.
            raise ArtexInputError("EXPORT_CSV_INVALID") from None
        if not cells:
            continue
        _require(len(cells) == len(header) and len(out) < MAX_FINDINGS, "EXPORT_SHAPE")
        row = dict(zip(header, (c[1:] if c[:1] == "'" and c[1:2] in "=+-@\t\r" else c for c in cells), strict=True))
        traffic = row["Traffic Evidence Count"]
        # Stay below Python's configurable decimal conversion limit.
        if len(traffic) > 640:
            raise ArtexInputError("EXPORT_CSV_INVALID")
        out.append(_record({"id": row["ID"], "severity": row["Severity"], "status": row["Status"],
                            "cwe": row.get("CWE"), "cvss_score": row.get("CVSS Score")},
                           name=row["Name"], vulnclass=row["Class"],
                           text=" ".join((row["Class"], row["Name"], row["Summary"]))[:65536],
                           assets=0, traffic=int(traffic) if traffic.isdecimal() else 0))
    return "csv", out


def classify(record: dict, book: dict) -> tuple[str | None, dict | None]:
    """(class id, the closed evidence that chose it) or (None, None)."""
    key = record["vulnclass_key"]
    for item in book["classes"]:
        if key and key in item["aliases"]:
            return item["id"], {"field": "vulnclass", "value": key}
    for cwe in record["cwe"]:
        for item in book["classes"]:
            if cwe in item["cwe"]:
                return item["id"], {"field": "cwe", "value": f"CWE-{cwe}"}
    if record["cve"]:
        return "vulnerable_component", {"field": "cve", "value": record["cve"][0]}
    lowered = record["name"].lower()
    best = None
    for item in book["classes"]:
        for term in item["name_terms"]:
            if _term_in(term, lowered) and (best is None or len(term) > len(best[1])):
                best = (item["id"], term)
    if best:
        return best[0], {"field": "name", "value": best[1]}
    return None, None


def _proven(record: dict) -> bool:
    return (record["verification"] == "verified" or (record["poe_level"] or 0) >= 2
            or record["status"] == "confirmed")


def _term_in(term: str, text: str) -> bool:
    """Whole-word match, so "rce" does not match inside "source" or "resource"."""
    return re.search(r"(?<![a-z0-9])" + re.escape(term) + r"(?![a-z0-9])", text) is not None


def _bucket(record: dict) -> str:
    status, ver = record["status"], record["verification"]
    if status in {"false_positive", "duplicate", "ignored"} or ver == "false_positive":
        return "none"
    if status in {"fixed", "resolved"}:
        return "retest"
    if status == "risk_accepted":
        return "review"
    proven = _proven(record)
    if record["severity"] == "critical":
        return "now"
    if record["severity"] == "high":
        return "now" if proven else "soon"
    if record["severity"] == "medium":
        return "soon" if proven else "plan"
    return "plan"


def _actions(item: dict | None, bucket: str, proven: bool) -> list[str]:
    if bucket == "none":
        return []
    if item is None:
        return ["common.confirm_scope", "common.keep_export"]
    acts = item["actions"]
    if bucket == "retest":
        return [a["id"] for a in acts if a["kind"] == "retest"] + ["common.retest"]
    order = list(KIND_ORDER)
    if not proven:  # Confirm before containment when the export did not prove it.
        order.remove("verify")
        order.insert(0, "verify")
    chosen = sorted(acts, key=lambda a: order.index(a["kind"]))
    return [a["id"] for a in chosen] + ["common.retest"]


def triage(raw: bytes, book: dict | None = None) -> dict:
    """Deterministic triage report for one export; offline and side-effect free."""
    book = load_playbook() if book is None else book
    fmt, records = parse_export(raw)
    by_id = {item["id"]: item for item in book["classes"]}
    findings, used = [], set()
    for index, record in enumerate(records, 1):
        cid, basis = classify(record, book)
        bucket = _bucket(record)
        acts = _actions(by_id.get(cid), bucket, _proven(record))
        used.update(acts)
        evidence = [basis] if basis else []
        evidence += [{"field": f, "value": record[k]} for f, k in
                     (("severity", "severity"), ("status", "status"),
                      ("verification_status", "verification"))]
        if record["poe_level"] is not None:
            evidence.append({"field": "poe_level", "value": record["poe_level"]})
        findings.append({
            "ref": f"F{index}", "artex_id": record["artex_id"], "name": record["name"],
            "class": cid or "unclassified", "bucket": bucket, "severity": record["severity"],
            "status": record["status"], "verification": record["verification"],
            "poe_level": record["poe_level"], "reported_cvss": record["reported_cvss"],
            "cve": record["cve"], "actions": acts,
            "evidence": evidence,
            "corroborate": list(by_id[cid]["corroborate"]) if cid and bucket != "none" else [],
        })
    order = {b: i for i, b in enumerate(BUCKETS)}
    sev = {s: i for i, s in enumerate(SEVERITIES + ("unrated",))}
    findings.sort(key=lambda f: (order[f["bucket"]], sev[f["severity"]], int(f["ref"][1:])))
    catalog = {a["id"]: {"kind": a["kind"], "text": a["text"]}
               for a in book["common_actions"] + [a for c in book["classes"] for a in c["actions"]]
               if a["id"] in used}
    counts = {b: sum(f["bucket"] == b for f in findings) for b in BUCKETS}
    return {
        "schema": REPORT_SCHEMA, "export_format": fmt,
        "export_sha256": hashlib.sha256(raw).hexdigest(),
        "playbook": {"edition": book["edition"], "sha256": PLAYBOOK_GZ_SHA256},
        "finding_count": len(findings), "buckets": counts,
        "unclassified": sum(f["class"] == "unclassified" for f in findings),
        "findings": findings, "actions": dict(sorted(catalog.items())),
        "classes": {c: {"title": by_id[c]["title"], "cwe": by_id[c]["cwe"],
                        "attack": by_id[c]["attack"], "cautions": by_id[c]["cautions"]}
                    for c in sorted({f["class"] for f in findings} - {"unclassified"})},
        "binding": "UNBOUND", "advisory": UNBOUND,
        "network_access_performed": False, "action_status": "not_attempted",
    }


def evidence_html(report: dict, confinement: dict | None = None) -> str:
    """Render one triage result using only normalized labels and local references."""
    from html import escape

    def label(value: str) -> str:
        return escape(value.replace("_", " ").capitalize())

    items = report["findings"]
    missing = sum(item["verification"] == "not_given" for item in items)
    scored = any(item["reported_cvss"] is not None for item in items)     # an older export has no such column
    rows = []
    for item in items:
        verification = item["verification"]
        if verification == "not_given":
            source = "Not supplied" if report["export_format"] == "csv" else "Missing or unknown"
        else:
            source = label(verification)
        priority = item["bucket"]
        rows.append(
            f'<tr><th scope="row">{escape(item["ref"])}</th><td>{label(item["class"])}</td>'
            f'<td class="{escape(priority)}">{label(priority)}</td><td>{label(item["severity"])}</td>'
            f'<td>{source}</td><td>{label(item["status"])}</td>'
            + (f'<td>{"Not supplied" if item["reported_cvss"] is None else item["reported_cvss"]}</td>' if scored else "")
            + "</tr>"
        )
    if not items:
        rows.append('<tr><td colspan="6">No findings in this export. Coverage unknown.</td></tr>')
    state = confinement["state"] if confinement else "not_requested"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ARTEX evidence review | MEGALODON</title>
<style>
body{{margin:4vw auto;padding:0 4vw;max-width:68rem;background:#091922;color:#edf6fc;font:1rem/1.55 system-ui}}
header,footer{{color:#92e6d6;font-size:.9rem}}h1{{font-size:clamp(1.6rem,5vw,2.6rem);margin:.3em 0}}
ul{{display:grid;grid-template-columns:repeat(auto-fit,minmax(8rem,1fr));gap:.6rem;padding:0;list-style:none}}
li,thead{{background:#15323f}}li{{padding:.8rem;border-radius:.5rem}}b{{display:block;font-size:1.7rem}}
section{{overflow:auto}}table{{width:100%;border-collapse:collapse;text-align:left}}
th,td{{padding:.75rem;border-bottom:1px solid #31505e}}thead,p{{color:#c2d6e1}}
.now{{color:#ffb894;font-weight:bold}}.retest{{color:#95e8ff}}footer{{margin-top:1.4rem}}
</style></head><body><main>
<header>MEGALODON / ARTEX &middot; {escape(report["export_format"].upper())} &middot; Offline review</header>
<h1>Evidence review</h1>
<p>Priority sets review order. Verification and status come from the export.
Local corroboration is unknown.</p>
<ul><li><b>{len(items)}</b>Findings</li><li><b>{report["buckets"]["now"]}</b>Review now</li>
<li><b>{missing}</b>Verification unknown</li><li><b>{report["unclassified"]}</b>Unclassified</li></ul>
<section tabindex="0" aria-label="Findings by priority"><table>
<thead><tr><th>Ref</th><th>Class</th><th>Priority</th><th>Severity</th>
<th>Source verification</th><th>Source status</th>{"<th>Reported CVSS</th>" if scored else ""}</tr></thead>
<tbody>{''.join(rows)}</tbody></table></section>
<footer>Action: {label(report["action_status"])} &middot; AI: {escape(report["binding"])}
&middot; Read confinement: {label(state)} &middot; Playbook {escape(report["playbook"]["edition"])}</footer>
</main></body></html>"""


def model_context(report: dict) -> dict:
    """Closed-field grouping for a local model: no export text, bounded size."""
    groups: dict[tuple, dict] = {}
    for f in report["findings"]:
        if f["bucket"] == "none":
            continue
        verified = f["verification"] == "verified"
        # Actions encode proof (verify-first or not); never merge different orders.
        key = (f["bucket"], f["class"], f["severity"], verified, tuple(f["actions"]))
        group = groups.setdefault(key, {"bucket": f["bucket"], "class": f["class"],
                                        "severity": f["severity"], "verified": verified,
                                        "count": 0, "findings": [], "actions": f["actions"]})
        group["count"] += 1
        if len(group["findings"]) < 4:
            group["findings"].append(f["ref"])
    ordered = list(groups.values())
    for number, group in enumerate(ordered, 1):
        group["group"] = f"G{number}"
    context = {"schema": CONTEXT_SCHEMA, "export_sha256": report["export_sha256"],
               "playbook_sha256": report["playbook"]["sha256"], "groups": ordered,
               "dismissed": report["buckets"]["none"], "truncated": False}
    while len(json.dumps(context, separators=(",", ":"))) > MAX_CONTEXT_BYTES and context["groups"]:
        context["groups"] = context["groups"][:-1]
        context["truncated"] = True
    return context


def model_prompt(context: dict) -> str:
    return (
        "You help a defender order fixes after an authorized ARTEX penetration test.\n"
        "The facts below are closed fields computed by MEGALODON; there is no other evidence.\n"
        "Reply with JSON only: {\"plan\":[{\"group\":\"G1\",\"do\":[\"action.id\"],\"why\":\"one short sentence\"}]}.\n"
        "Use only group ids and action ids that appear in the facts, and only actions listed for that "
        "group or starting with common. Include every group whose bucket is now, and order the plan by bucket: "
        "now, soon, plan, review, retest. Do not invent hosts, CVEs or "
        "findings. Your answer is advice; a person decides.\n"
        "FACTS " + json.dumps(context, sort_keys=True, separators=(",", ":"))
    )


def check_answer(answer: str, context: dict) -> dict:
    """Keep only answer entries whose every citation exists in the context."""
    result = {"schema": ANSWER_SCHEMA, "binding": "UNBOUND", "accepted": [], "rejected": [],
              "missing_now_groups": [], "misordered_at": None, "status": "rejected", "advisory": UNBOUND}
    if not isinstance(answer, str) or len(answer.encode("utf-8", "replace")) > MAX_ANSWER_BYTES:
        result["rejected"].append({"index": None, "reason": "ANSWER_TOO_LARGE"})
        return result
    fenced = _FENCE.match(answer)
    try:
        value = json.loads(fenced.group(1) if fenced else answer)
    except (ValueError, RecursionError):
        value = None
    plan = value.get("plan") if type(value) is dict and set(value) == {"plan"} else None
    if type(plan) is not list or not 0 < len(plan) <= 24:
        result["rejected"].append({"index": None, "reason": "ANSWER_SHAPE"})
        return result
    groups = {g["group"]: g for g in context["groups"]}
    for index, entry in enumerate(plan):
        reason = None
        if type(entry) is not dict or set(entry) != {"group", "do", "why"}:
            reason = "ENTRY_SHAPE"
        elif type(entry["group"]) is not str or entry["group"] not in groups:
            reason = "UNKNOWN_GROUP"
        elif (type(entry["do"]) is not list or not 0 < len(entry["do"]) <= 8
              or any(type(a) is not str for a in entry["do"])):
            reason = "ACTIONS_SHAPE"
        elif any(a not in groups[entry["group"]]["actions"] and a not in COMMON_IDS
                 for a in entry["do"]):
            reason = "UNCITED_ACTION"
        elif type(entry["why"]) is not str or len(entry["why"]) > MAX_WHY or not entry["why"].isprintable():
            reason = "WHY_SHAPE"
        if reason:
            result["rejected"].append({"index": index, "reason": reason})
        else:
            result["accepted"].append({"group": entry["group"], "do": list(entry["do"]),
                                       "why_model_text": entry["why"]})
    _check_coverage(result, groups)
    return result


def _check_coverage(result: dict, groups: dict) -> None:
    """Citations alone let a plan skip what matters: also require every `now` group, most urgent first.

    A small local model follows prompt rules the checker does not enforce only loosely, so the prompt's two
    rules (cover the urgent groups, put the most urgent first) are checked here, not trusted.
    """
    planned = [entry["group"] for entry in result["accepted"]]
    rank = {bucket: index for index, bucket in enumerate(BUCKETS)}
    result["missing_now_groups"] = [g for g in groups if groups[g]["bucket"] == "now" and g not in planned]
    result["misordered_at"] = next(
        (index for index in range(1, len(planned))
         if rank[groups[planned[index]]["bucket"]] < rank[groups[planned[index - 1]]["bucket"]]), None)
    if not result["accepted"]:
        result["status"] = "rejected"
    elif result["rejected"]:
        result["status"] = "partially_rejected"
    elif result["missing_now_groups"]:
        result["status"] = "incomplete"
    elif result["misordered_at"] is not None:
        result["status"] = "misordered"
    else:
        result["status"] = "citations_verified"
