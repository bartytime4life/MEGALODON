"""A finding is gone only after a complete re-read: a run with a gap, a cut result or one that could not run keeps
the findings the run before had open, and the report says they are still open, not fixed."""
from __future__ import annotations

from datetime import datetime, timezone
import json

import pytest

from megalodon import results
from megalodon import security_report as sr

NOW = datetime(2026, 11, 26, 8, 0, tzinfo=timezone.utc)
EARLY, LATER, LAST = "2026-11-26T05:00:00Z", "2026-11-26T06:00:00Z", "2026-11-26T07:00:00Z"
A = dict(rule_id="SECRET_FILE_READABLE", severity="HIGH", path="/srv/app/.env")
B = dict(rule_id="SECRET_FILE_READABLE", severity="MEDIUM", path="/srv/app/old.key")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home/.config/megalodon").mkdir(parents=True)
    return tmp_path / "home"


def keep(findings, at, gaps=(), code=None):
    result = dict(findings=list(findings), gaps=list(gaps))
    return results.keep("secrets", result, (1 if findings else 0) if code is None else code, now=at)


def record():
    return results.latest()["secrets"]


def view():
    report = sr.build(now=NOW, system=False)
    return next(c for c in report["checks"] if c["check"] == "secrets")


def test_a_complete_run_that_no_longer_sees_a_finding_counts_it_as_gone(home):
    keep([A, B], EARLY)
    keep([A], LATER)
    assert "carried" not in record()
    assert record()["cleared"] == dict(count=1, after_complete_read=True)
    shown = view()
    assert shown["finding_count"] == 1 and shown["cleared"] == 1
    assert "1 earlier finding gone after a complete re-read" in shown["status_text"]


def test_a_run_with_a_gap_keeps_earlier_findings_open(home):
    keep([A, B], EARLY)
    keep([A], LATER, gaps=["/srv/app/private could not be read"])
    carried = record()["carried"]
    assert carried["total"] == 1 and carried["findings"] == [dict(finding=B, last_seen=EARLY)]
    shown = view()
    assert shown["status"] == "findings" and shown["finding_count"] == 2 and shown["still_open"] == 1
    assert "1 earlier finding still open: not counted as fixed until a run reads everything" in shown["status_text"]
    still = [f for f in shown["findings"] if f["detail"] and f["detail"].startswith("Still open")]
    assert len(still) == 1 and EARLY in still[0]["detail"]
    assert shown["severities"]["MEDIUM"] == 1, "a finding still open still counts"


def test_findings_stay_open_across_incomplete_runs_and_keep_when_they_were_last_seen(home):
    keep([A, B], EARLY)
    keep([A], LATER, gaps=["one folder unreadable"])
    keep([], LAST, gaps=["one folder unreadable"])
    carried = record()["carried"]
    assert carried["total"] == 2
    assert sorted((e["finding"]["path"], e["last_seen"]) for e in carried["findings"]) == [
        ("/srv/app/.env", LATER), ("/srv/app/old.key", EARLY)]
    shown = view()
    assert shown["status"] == "findings", "never 'Nothing found' while earlier findings are unchecked"
    assert shown["status_text"].startswith("2 to review")
    # Then a complete run: both are gone, and said so.
    keep([], "2026-11-26T07:30:00Z")
    assert "carried" not in record() and record()["cleared"]["count"] == 2
    assert view()["status"] == "clean"


def test_a_run_that_could_not_finish_does_not_clear_findings(home):
    keep([A], EARLY)
    results.keep("secrets", None, 2, now=LATER, reason="the scan ran out of time")
    shown = view()
    assert record()["carried"]["total"] == 1
    assert shown["status"] == "findings" and shown["finding_count"] == 1
    assert "could not run: the scan ran out of time" in shown["status_text"]
    assert "found what follows, then failed" not in shown["status_text"], "it found nothing new"


def test_a_check_that_exits_with_an_error_code_is_not_complete(home):
    assert not results.complete(dict(findings=[], gaps=[]), 2)
    assert not results.complete(dict(findings=[], gaps=["x"]), 0)
    assert not results.complete(dict(findings=[], gaps=[], truncated=True), 0)
    assert not results.complete(None, 0)
    assert results.complete(dict(findings=[]), 0) and results.complete(dict(findings=[A], gaps=[]), 1)


def test_nothing_found_with_a_gap_says_so(home):
    keep([], EARLY, gaps=["one folder unreadable"])
    assert view()["status_text"] == "Nothing found in what it could read"
    keep([], LATER)
    assert view()["status_text"] == "Nothing found"


def test_carried_findings_are_bounded_and_still_counted(home, monkeypatch):
    monkeypatch.setattr(results, "MAX_CARRIED", 3)
    many = [dict(A, path=f"/srv/app/{i}.env") for i in range(5)]
    keep(many, EARLY)
    keep([], LATER, gaps=["x"])
    assert record()["carried"]["total"] == 5 and len(record()["carried"]["findings"]) == 3
    keep([], LAST, gaps=["x"])
    assert record()["carried"]["total"] == 5, "counted but not listed stays counted"
    assert view()["finding_count"] == 5
    keep([], "2026-11-26T07:30:00Z")
    assert record()["cleared"]["count"] == 5


def test_accepting_ends_what_was_carried_but_keeps_the_result(home):
    keep([A, B], EARLY)
    keep([A], LATER, gaps=["x"])
    assert results.drop_carried("secrets") is True
    assert "carried" not in record() and record()["findings"] == 1
    assert results.drop_carried("secrets") is False


def test_accept_baseline_and_learn_end_what_was_carried(home, monkeypatch):
    from megalodon import cli, hardening_drift
    calls = []
    monkeypatch.setattr(hardening_drift, "accept", lambda *a, **k: dict(findings=[], gaps=[]))
    monkeypatch.setattr(results, "drop_carried", lambda check, **k: calls.append(check))
    with pytest.raises(SystemExit) as done:
        cli.main(["hardening", "accept"])
    assert done.value.code == 0 and calls == ["hardening"]
    args = cli.build_parser().parse_args(["hardening", "check"])
    assert not cli._carried_ends(args)


def test_a_carried_section_changed_by_hand_is_not_trusted(home):
    keep([A, B], EARLY)
    path = keep([A], LATER, gaps=["x"])
    data = json.loads(path.read_text())
    data["carried"]["findings"] = "nothing"
    path.write_text(json.dumps(data))
    assert "unsupported format" in record()["error"]
    # The next run does not trust it either: it starts from what it finds.
    keep([A], LAST, gaps=["x"])
    assert "carried" not in record()


def test_findings_past_a_cut_result_stay_counted_by_severity(home, monkeypatch):
    monkeypatch.setattr(results, "MAX_BYTES", 2500)
    monkeypatch.setattr(results, "MAX_FINDINGS", 5)
    many = [dict(A, path=f"/srv/app/{i:03}.env", severity="LOW") for i in range(40)]
    keep(many + [dict(A, path="/srv/app/zz.env", severity="CRITICAL")], EARLY)
    assert record()["truncated"] and record()["findings"] == 41
    keep([], LATER, gaps=["x"])
    carried = record()["carried"]
    assert carried["total"] == 41
    assert carried["severities"] == {"CRITICAL": 1, "LOW": 35}
    shown = view()
    assert shown["severities"]["CRITICAL"] == 1 and "the worst critical" in shown["status_text"]
    assert sr.build(now=NOW, system=False)["verdict"] == "act"


def test_a_serious_finding_past_the_carry_cap_still_decides_the_worst(home, monkeypatch):
    monkeypatch.setattr(results, "MAX_CARRIED", 3)
    lows = [dict(A, path=f"/srv/app/{i}.env", severity="LOW") for i in range(3)]
    keep(lows + [dict(A, path="/srv/app/z.env", severity="CRITICAL")], EARLY)
    keep([], LATER, gaps=["x"])
    carried = record()["carried"]
    assert len(carried["findings"]) == 3 and carried["total"] == 4
    shown = view()
    assert shown["finding_count"] == 4 and shown["severities"]["CRITICAL"] == 1
    assert "the worst critical" in shown["status_text"]


def test_persistence_suspicious_entries_stay_open_and_are_not_doubled(home):
    account = dict(category="account", location="/etc/passwd:toor", severity="CRITICAL", detail="uid 0 account")
    results.keep("persistence", dict(findings=[], suspicious=[account], gaps=[]), 1, now=EARLY)
    results.keep("persistence", dict(findings=[], suspicious=[], gaps=["/etc/shadow unreadable"]), 0, now=LATER)
    carried = results.latest()["persistence"]["carried"]
    assert carried["total"] == 1 and carried["findings"][0]["finding"]["change"] == "suspicious"
    report = sr.build(now=NOW, system=False)
    shown = next(c for c in report["checks"] if c["check"] == "persistence")
    assert shown["status"] == "findings" and shown["finding_count"] == 1
    # Seen again: listed once, not carried.
    results.keep("persistence", dict(findings=[], suspicious=[account], gaps=["/etc/shadow unreadable"]), 1, now=LAST)
    assert "carried" not in results.latest()["persistence"]
    shown = next(c for c in sr.build(now=NOW, system=False)["checks"] if c["check"] == "persistence")
    assert shown["finding_count"] == 1


def test_an_accept_that_exits_1_after_recording_still_ends_what_was_carried(home, monkeypatch):
    from megalodon import cli, hardening_drift
    calls = []
    monkeypatch.setattr(hardening_drift, "accept", lambda *a, **k: dict(findings=[A], gaps=[]))
    monkeypatch.setattr(results, "drop_carried", lambda check, **k: calls.append(check))
    with pytest.raises(SystemExit) as done:
        cli.main(["hardening", "accept"])
    assert done.value.code == 1 and calls == ["hardening"]


def test_returning_findings_beyond_the_carry_cap_are_not_reported_gone(home, monkeypatch):
    monkeypatch.setattr(results, "MAX_CARRIED", 1)
    keep([A, B], EARLY)
    keep([], LATER, gaps=["partial"])
    assert record()["carried"]["severities"] == {"MEDIUM": 1}
    keep([A, B], LAST)
    assert "cleared" not in record() and "carried" not in record()
    assert "cleared" not in view()


def test_cut_result_only_credits_proven_removals_on_reread(home, monkeypatch):
    monkeypatch.setattr(results, "MAX_BYTES", 2500)
    monkeypatch.setattr(results, "MAX_FINDINGS", 1)
    many = [dict(A, path=f"/srv/app/{i}.env") for i in range(40)]
    keep(many, EARLY)
    assert record()["truncated"]
    keep(many[1:], LATER)
    assert record()["cleared"]["count"] == 1


def test_known_match_cannot_also_account_for_an_unlisted_finding(home, monkeypatch):
    monkeypatch.setattr(results, "MAX_CARRIED", 1)
    keep([A, dict(A, path="/srv/app/other.env")], EARLY)
    keep([], LATER, gaps=["partial"])
    keep([A], LAST)
    assert record()["cleared"]["count"] == 1
