"""Portable parts of the owned-Windows receipt tool; the native run is in windows-synthetic-core.yml."""
import json
import subprocess
from pathlib import Path

import pytest

from tools import windows_owned_receipt as receipt

ROOT = Path(__file__).parents[1]
MATRIX = json.loads((ROOT / receipt.MATRIX).read_text(encoding="utf-8"))
ME = "S-1-5-21-1-2-3-1001"
PRIVATE = f"O:{ME}G:{ME}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{ME})"
WINDOWS_11 = {"build": 26100, "edition": "Professional", "workstation": True, "architecture": "AMD64"}


def test_access_review_accepts_a_private_folder_without_recording_the_account():
    found = receipt.review_sddl(PRIVATE, ME)
    assert found == {"status": "passed", "owner": "you", "allowed": ["Administrators", "SYSTEM", "you"]}
    assert receipt.review_sddl(PRIVATE + "S:AI(AU;SAFA;FA;;;WD)", ME)["status"] == "passed"


@pytest.mark.parametrize(("sddl", "named"), [
    (PRIVATE + "(A;;FR;;;WD)", "Everyone"),
    (PRIVATE + "(A;ID;0x1200a9;;;BU)", "Users"),
    (PRIVATE + "(A;;FA;;;S-1-5-21-9-9-9-1005)", "another account"),
])
def test_access_review_names_who_else_is_admitted(sddl, named):
    found = receipt.review_sddl(sddl, ME)
    assert found["status"] == "failed" and named in found["allowed"]
    assert "S-1-5-21" not in json.dumps(found)


@pytest.mark.parametrize("sddl", [
    "", f"O:{ME}G:{ME}", f"O:{ME}D:", f"O:{ME}D:NO_ACCESS_CONTROL", f"O:{ME}D:(A;;FA;;;{ME}",
    f"O:{ME}D:(XA;;FA;;;{ME};(Member_of))", f"O:S-1-5-21-9-9-9-1005D:(A;;FA;;;{ME})",
])
def test_access_review_never_passes_what_it_cannot_read(sddl):
    assert receipt.review_sddl(sddl, ME)["status"] == "failed"


def test_counts_name_failing_tests_but_not_their_text(tmp_path):
    report = tmp_path / "report.xml"
    report.write_text(
        '<testsuites><testsuite><testcase classname="tests.test_a" name="ok"/>'
        '<testcase classname="tests.test_a" name="bad[C:\\Users\\ann]"><failure message="C:\\Users\\ann"/></testcase>'
        '<testcase classname="tests.test_a" name="linux"><skipped/></testcase></testsuite></testsuites>',
        encoding="utf-8")
    found = receipt.count_tests(report)
    assert found == {"passed": 1, "failed": 1, "skipped": 1, "failing": ["tests.test_a::bad"]}


def test_failure_text_is_shown_only_when_asked_and_never_in_the_results(tmp_path, monkeypatch):
    def failing(command, *_args):
        name = next(part for part in command if part.startswith("--junitxml=")).partition("=")[2]
        Path(name).write_text('<testsuite><testcase classname="t" name="bad"><failure>C:\\Users\\ann broke</failure>'
                              "</testcase></testsuite>", encoding="utf-8")
        return subprocess.CompletedProcess(command, 1)

    monkeypatch.setattr(receipt, "_run", failing)
    shown = []
    quiet = receipt.selected_test_checks("python", tmp_path, tmp_path, MATRIX)
    assert receipt.selected_test_checks("python", tmp_path, tmp_path, MATRIX, shown.append) == quiet
    assert len(shown) == len(quiet) and all("ann broke" in text for text in shown)
    assert "ann" not in str(quiet) and {row["status"] for row in quiet} == {"failed"}


def test_every_test_and_refusal_in_the_contract_is_run():
    chosen = receipt.selected_tests(MATRIX)
    assert chosen == {item["id"]: item["tests"] for item in MATRIX["features"] if item["tests"]}
    said = {item["id"]: item["diagnostic"] for item in MATRIX["unsupported_operations"]}
    assert {row["status"] for row in receipt.refusal_checks(MATRIX, said)} == {"passed"}
    for silent in (None, {}, dict.fromkeys(said, "not refused")):
        assert {row["status"] for row in receipt.refusal_checks(MATRIX, silent)} == {"failed"}
    with pytest.raises(ValueError):
        receipt.selected_tests({**MATRIX, "schema": "other"})
    with pytest.raises(ValueError):
        receipt.selected_tests({**MATRIX, "features": [{"id": "x", "tests": ["--co"]}]})


def test_page_check_needs_the_count_the_script_draws():
    from megalodon.dashboard_assets import INDEX_HTML
    assert not receipt.page_shows_events(INDEX_HTML)
    assert receipt.page_shows_events('<div class="metric-value">165</div>')
    assert not receipt.page_shows_events('<div class="metric-value">0</div>')


def test_only_an_ordinary_window_on_windows_11_counts_as_an_owned_pc():
    assert receipt.refusal(WINDOWS_11, False, False) is None
    assert receipt.refusal(WINDOWS_11, True, False)
    assert receipt.refusal({**WINDOWS_11, "build": 19045}, False, False)
    assert receipt.refusal({**WINDOWS_11, "workstation": False}, False, False)
    assert receipt.refusal({**WINDOWS_11, "workstation": False}, True, True) is None


def test_a_skipped_check_is_never_a_pass():
    assert receipt.verdict([{"status": "passed"}]) == "passed"
    assert receipt.verdict([{"status": "passed"}, {"status": "not_run"}]) == "incomplete"
    assert receipt.verdict([{"status": "not_run"}, {"status": "failed"}, {"status": "passed"}]) == "failed"
    assert receipt.verdict([{"status": "passed"}, {"status": "timeout"}]) == "failed"


@pytest.mark.skipif(receipt.sys.platform == "win32", reason="refusal on other systems")
def test_other_systems_are_refused_before_anything_runs(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(receipt.subprocess, "run", lambda *a, **k: pytest.fail("nothing may run"))
    assert receipt.main(["--output", str(tmp_path / "receipt.json")]) == 2
    assert "Windows 11" in capsys.readouterr().err
    assert not (tmp_path / "receipt.json").exists()
