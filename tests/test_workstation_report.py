"""Negative controls for offline export and baseline matching."""
import csv
import importlib.util
from pathlib import Path
import xml.etree.ElementTree as ET

import pytest


spec = importlib.util.spec_from_file_location(
    "workstation_report", Path(__file__).resolve().parents[1] / "tools/workstation_report.py")
reporter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reporter)


def run(*states):
    return dict(schema="v1", profile="quick", platform="linux", python="3.11",
                checks=[dict(check=f"check {i}", state=s, detail="measured", metrics={"ms": i})
                        for i, s in enumerate(states)])


def test_exports_reconcile_and_preserve_prior_files(tmp_path):
    data = run("PASS", "FAIL", "SKIP", "BLOCKED", "ERROR", "WARNING")
    data["stage_ms"] = {"<startup>": 500, "tests": 0}
    reporter.export(tmp_path, data, run("FAIL", "FAIL"))
    page = (tmp_path / "index.html").read_text()
    assert "1 of 6 checks passed" in page and "State changes (1)" in page
    assert "&lt;startup&gt; · 500 ms" in page
    assert "Previously FAIL" in page and "ms = 5" in page
    assert page.count("<article") == 6
    xml = ET.parse(tmp_path / "junit.xml").getroot()
    for tag, n in (("failure", 1), ("error", 1), ("skipped", 3)):
        assert len(xml.findall(f"testcase/{tag}")) == n
    assert xml.attrib["tests"] == "6" and xml.attrib["skipped"] == "3"
    with pytest.raises(FileExistsError):
        reporter.export(tmp_path, run("PASS"))


def test_escapes_untrusted_fields(tmp_path):
    data = run("PASS")
    data["checks"][0].update(check="\t=2+2", detail="@<script>|[x](url)\0", metrics={"-2": 1})
    reporter.export(tmp_path, data)
    with (tmp_path / "checks.csv").open() as stream:
        row = next(csv.DictReader(stream))
        assert all(row[k].startswith("'") for k in ("check", "metrics", "detail"))
    for file in ("report.md", "index.html"):
        assert "<script>" not in (tmp_path / file).read_text()
    assert "[x](url)" not in (tmp_path / "report.md").read_text()
    ET.parse(tmp_path / "junit.xml")


@pytest.mark.parametrize("checks", [[], None, [{}], [dict(check="x", detail="ok", state="UNKNOWN")],
                                    [dict(check="x", detail="ok", state="PASS", metrics={"x": float("nan")})]])
def test_invalid_receipt_yields_error(tmp_path, checks):
    reporter.export(tmp_path, dict(checks=checks))
    assert ET.parse(tmp_path / "junit.xml").getroot().attrib["errors"] == "1"


def test_incompatible_run_and_duplicate_names(tmp_path):
    reporter.export(tmp_path, run("PASS"), dict(run("FAIL"), profile="other"))
    assert "Comparison withheld" in (tmp_path / "index.html").read_text()
    old = run("FAIL", "PASS")
    old["checks"][1]["check"] = "check 0"
    assert reporter._history(run("PASS"), old, list(reporter._rows(run("PASS"))))[1] == {}
