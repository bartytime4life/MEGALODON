"""Check the coverage ledger's claims against the evidence they cite.

Each row of docs/cybersecurity-coverage.tsv is a claim: an outcome, a status,
a source and one piece of evidence. This tool reads every row and reports:

* whether each cited local file exists (a missing one is an error);
* what kind of evidence backs the claim: a test, a hosted run, source code, a
  pull request, an issue, or a document only;
* whether any cited local file has changed since the assessed commit, which
  means the row needs re-reading before the next assessment repeats it;
* whether a row still marked `Should have` (proposed) already cites a producing
  test or source file, which means a built, tested capability is reading as
  missing and the row needs a human to re-classify it (`--check` fails on this).

It changes no status. A claim whose evidence moved, or whose proposed status
contradicts its own producing-code citation, is reported for review, not
rewritten: the ledger's classifications stay a human decision.

    python tools/claim_check.py            # readable report
    python tools/claim_check.py --json     # machine-readable report
    python tools/claim_check.py --check    # exit 1 on structural errors only
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / "docs" / "cybersecurity-coverage.tsv"
DOC = ROOT / "docs" / "cybersecurity-coverage.md"
COLUMNS = ["id", "function", "status", "outcome", "source", "evidence", "limit"]
STATUSES = ("Has", "Partial / held", "Should have")
_REPO = "https://github.com/bartytime4life/MEGALODON/"
_ASSESSED = re.compile(r"against \[`main@([0-9a-f]{7,40})`\]")


def evidence_kind(reference: str) -> str:
    if reference.startswith(_REPO + "actions/runs/"):
        return "hosted run"
    if reference.startswith(_REPO + "pull/"):
        return "pull request"
    if reference.startswith(_REPO + "issues/"):
        return "issue"
    if reference.startswith("https://"):
        return "external link"
    if reference.startswith("tests/") and reference.endswith(".py"):
        return "test"
    if reference.endswith(".py"):
        return "source code"
    return "document"


def read_ledger(path: Path = LEDGER) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.reader(handle, delimiter="\t")
        header = next(reader)
        if header != COLUMNS:
            raise SystemExit(f"unexpected ledger columns: {header}")
        return [dict(zip(COLUMNS, row, strict=True)) for row in reader if row]


def assessed_commit(doc: Path = DOC) -> str | None:
    match = _ASSESSED.search(doc.read_text(encoding="utf-8"))
    return match.group(1) if match else None


def _git(*args: str) -> str | None:
    try:
        result = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout if result.returncode == 0 else None


def changed_since(commit: str | None, paths: set[str]) -> dict[str, int] | None:
    """Commits touching each local path since the assessed commit, or None if unknown."""
    if commit is None or _git("cat-file", "-e", f"{commit}^{{commit}}") is None:
        return None
    counts = {}
    for path in sorted(paths):
        out = _git("rev-list", "--count", f"{commit}..HEAD", "--", path)
        if out is None:
            return None
        counts[path] = int(out.strip())
    return counts


def check(rows: list[dict[str, str]], commit: str | None) -> dict[str, object]:
    errors, claims = [], []
    seen = set()
    local = set()
    for row in rows:
        if row["id"] in seen:
            errors.append(f"{row['id']}: duplicate ID")
        seen.add(row["id"])
        if row["status"] not in STATUSES:
            errors.append(f"{row['id']}: unknown status {row['status']!r}")
        for column in ("source", "evidence"):
            reference = row[column]
            if not reference.startswith("https://"):
                if not (ROOT / reference).is_file():
                    errors.append(f"{row['id']}: {column} {reference} does not exist")
                else:
                    local.add(reference)
        if not row["limit"].strip():
            errors.append(f"{row['id']}: no stated limit")
    drift = changed_since(commit, local)
    for row in rows:
        cited = [ref for ref in (row["source"], row["evidence"]) if ref in local]
        moved = None if drift is None else sorted(ref for ref in cited if drift.get(ref))
        claims.append({
            "id": row["id"],
            "status": row["status"],
            "evidence_kind": evidence_kind(row["evidence"]),
            "changed_since_assessment": moved,
        })
    by_kind: dict[str, dict[str, int]] = {}
    for claim in claims:
        by_kind.setdefault(claim["status"], {}).setdefault(claim["evidence_kind"], 0)
        by_kind[claim["status"]][claim["evidence_kind"]] += 1
    # A proposed outcome that cites its own producing test or source file is a contradiction: the capability is built
    # and tested, so the row should no longer read as missing. Flagged for a human to re-classify, never rewritten.
    # Only `Should have` is checked, because a `Partial / held` row legitimately cites a synthetic test while the
    # installed or owner-side proof it names is still open.
    proposed_with_code = [row["id"] for row in rows if row["status"] == "Should have"
                          and ({evidence_kind(row["source"]), evidence_kind(row["evidence"])}
                               & {"test", "source code"})]
    return {
        "schema": "megalodon-claim-check-v1",
        "ledger": str(LEDGER.relative_to(ROOT)),
        "assessed_commit": commit,
        "drift_basis": "unknown (commit not in this checkout)" if drift is None
                       else f"git history from {commit} to HEAD",
        "errors": errors,
        "evidence_by_status": by_kind,
        "needs_rereading": [c["id"] for c in claims if c["changed_since_assessment"]],
        "has_without_test_or_run": [c["id"] for c in claims if c["status"] == "Has"
                                    and c["evidence_kind"] not in ("test", "hosted run")],
        "proposed_with_producing_code": proposed_with_code,
        "claims": claims,
    }


def render(report: dict[str, object]) -> str:
    lines = [f"Claim check of {report['ledger']} (assessed at {report['assessed_commit'] or 'unknown'})", ""]
    lines.append("Errors: " + ("none" if not report["errors"] else ""))
    lines += [f"  - {item}" for item in report["errors"]]
    lines.append("")
    lines.append("Evidence behind each status:")
    for status in STATUSES:
        kinds = report["evidence_by_status"].get(status, {})
        lines.append(f"  {status}: " + ", ".join(f"{n} {k}" for k, n in sorted(kinds.items())))
    lines.append("")
    lines.append("'Has' backed by something other than a test or hosted run: "
                 + (", ".join(report["has_without_test_or_run"]) or "none"))
    lines.append("'Should have' that already cites producing code or a test (re-classify): "
                 + (", ".join(report["proposed_with_producing_code"]) or "none"))
    lines.append(f"Cited files changed since the assessment ({report['drift_basis']}):")
    moved = [c for c in report["claims"] if c["changed_since_assessment"]]
    lines += [f"  {c['id']} ({c['status']}): {', '.join(c['changed_since_assessment'])}" for c in moved]
    if not moved:
        lines.append("  unknown" if report["drift_basis"].startswith("unknown") else "  none")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--json", action="store_true")
    group.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    report = check(read_ledger(), assessed_commit())
    if args.check:
        for item in report["errors"]:
            print(item, file=sys.stderr)
        for row_id in report["proposed_with_producing_code"]:
            print(f"{row_id}: marked 'Should have' but cites a producing test or source file; re-classify it",
                  file=sys.stderr)
        return 1 if report["errors"] or report["proposed_with_producing_code"] else 0
    print(json.dumps(report, indent=2, sort_keys=True) if args.json else render(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
