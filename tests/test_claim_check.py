import importlib.util
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("claim_check", ROOT / "tools" / "claim_check.py")
claim_check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(claim_check)

# The source distribution leaves the coverage ledger out on purpose (see
# tests/test_documentation_visuals.py). Skip only when CI names the extracted
# sdist explicitly, so a checkout that lost the ledger still fails.
needs_ledger = pytest.mark.skipif(
    os.environ.get("MEGALODON_DOCS_SDIST") == "1" and (ROOT / "PKG-INFO").is_file(),
    reason="extracted source distribution excludes docs/cybersecurity-coverage.tsv",
)


@needs_ledger
def test_every_ledger_claim_cites_evidence_that_exists():
    report = claim_check.check(claim_check.read_ledger(), None)
    assert report["errors"] == []
    assert len(report["claims"]) == 36


def test_missing_evidence_and_unknown_status_are_errors():
    rows = [
        {"id": "XX-01", "function": "Detect", "status": "Has", "outcome": "o",
         "source": "docs/no-such-file.md", "evidence": "tests/test_claim_check.py", "limit": "l"},
        {"id": "XX-01", "function": "Detect", "status": "Proven", "outcome": "o",
         "source": "README.md", "evidence": "README.md", "limit": " "},
    ]
    errors = claim_check.check(rows, None)["errors"]
    assert "XX-01: source docs/no-such-file.md does not exist" in errors
    assert "XX-01: duplicate ID" in errors
    assert "XX-01: unknown status 'Proven'" in errors
    assert "XX-01: no stated limit" in errors


def test_evidence_kinds():
    repo = "https://github.com/bartytime4life/MEGALODON/"
    assert claim_check.evidence_kind(repo + "actions/runs/1") == "hosted run"
    assert claim_check.evidence_kind(repo + "pull/2") == "pull request"
    assert claim_check.evidence_kind(repo + "issues/3") == "issue"
    assert claim_check.evidence_kind("tests/test_fleet.py") == "test"
    assert claim_check.evidence_kind("megalodon/vuln_check.py") == "source code"
    assert claim_check.evidence_kind("SECURITY_REVIEW.md") == "document"


@needs_ledger
def test_drift_is_unknown_without_the_assessed_commit():
    report = claim_check.check(claim_check.read_ledger(), "0" * 40)
    assert report["drift_basis"].startswith("unknown")
    assert all(claim["changed_since_assessment"] is None for claim in report["claims"])
    assert "unknown" in claim_check.render(report)


def test_assessed_commit_is_read_from_the_coverage_page():
    assert claim_check.assessed_commit() == "819deb8e"


def test_a_proposed_row_that_cites_producing_code_is_flagged():
    rows = [
        # Built and tested, yet still marked proposed: a candidate the guard surfaces for a human re-read.
        {"id": "AA-01", "function": "Identify", "status": "Should have", "outcome": "o",
         "source": "docs/fleet.md", "evidence": "tests/test_fleet.py", "limit": "was not found"},
        # Proposed and document-only: genuinely not built, not flagged.
        {"id": "AA-02", "function": "Identify", "status": "Should have", "outcome": "o",
         "source": "docs/fleet.md", "evidence": "docs/completeness-vision.md", "limit": "proposed"},
        # Partial / held legitimately cites a synthetic test while its installed proof stays open: not flagged.
        {"id": "AA-03", "function": "Respond", "status": "Partial / held", "outcome": "o",
         "source": "docs/response-engine.md", "evidence": "tests/test_response_engine.py",
         "limit": "no complete installed run"},
    ]
    report = claim_check.check(rows, None)
    assert report["proposed_with_producing_code"] == ["AA-01"]
    assert report["errors"] == []


@needs_ledger
def test_current_ledger_has_no_built_but_still_proposed_rows():
    report = claim_check.check(claim_check.read_ledger(), None)
    assert report["proposed_with_producing_code"] == []
