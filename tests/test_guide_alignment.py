"""Read documentation and source only. No GitHub, PowerShell or workstation access."""

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DECISION = "docs/adr/0006-evidence-status-badges.md"


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def test_desktop_check():
    guide = read("windows/InstalledDesktopCheck.md")
    script = read("windows/Test-InstalledDesktop.ps1")
    delay = re.search(r"waits (\d+) seconds between readings", guide)
    assert delay and delay[1] == "12"
    assert (script.index("$first = Read-MonitorSummary $statusFile")
            < script.index(f"Start-Sleep -Seconds {delay[1]}")
            < script.index("$second = Read-MonitorSummary $statusFile"))
    assert "Never overwrite earlier evidence" in guide
    assert script.index("-NoClobber") < script.index("$read -cne $content")
    monitor = read("windows/WINDOWS-MONITOR.md").lower()
    assert "-executionpolicy" not in monitor and "unblock" not in monitor


def test_issue_intake():
    assert "| ◇ | Contract only |" in read(DECISION)
    for name, limit, controls in (
        ("bug_report", "not an acceptance receipt", "negative controls"),
        ("feature_or_evidence_gap", "not implementation or acceptance", "positive and negative"),
    ):
        form = " ".join(read(f".github/ISSUE_TEMPLATE/{name}.md").split())
        assert "Template status: **Contract only.**" in form
        assert limit in form and controls in form


def test_badge_contract():
    badges = re.findall(r"^\| (.) \| ([^|]+) \|", read(DECISION), re.M)
    form = re.findall(r"^- `(.) ([^`]+)`", read(".github/PULL_REQUEST_TEMPLATE.md"), re.M)
    assert len(set(badges)) == 5
    assert form == badges


def test_proposed_decision():
    template = read("docs/adr/TEMPLATE.md")
    decision = read(DECISION)
    assert "explicit dated review receipt" in " ".join(template.split())
    for text in (template, decision):
        assert "Decision state: **Proposed**" in text
    assert re.findall("^## .+", decision, re.M) == re.findall("^## .+", template, re.M)
    link = f"[ADR-0006]({Path(DECISION).name})"
    rows = [row for row in read("docs/adr/README.md").splitlines() if link in row]
    assert len(rows) == 1 and rows[0].endswith("| Proposed |")


def test_delegated_instructions():
    assert "@AGENTS.md" in read("CLAUDE.md").splitlines()
    assert "Keep Stage 0 offline, general AI UNBOUND and release HOLD" in read("AGENTS.md")


def test_reporting_routes():
    conduct = read("CODE_OF_CONDUCT.md")
    security = read("SECURITY.md")
    assert "[MAINTAINER: fill in a named enforcement contact" in conduct
    assert "privately to the repository owner" in conduct
    assert "[MAINTAINER: fill in a disclosure contact" in security
    assert "https://github.com/bartytime4life/MEGALODON/security/advisories/new" in security
    assert "Keep private reports and machine inventories out of public issues" in security
