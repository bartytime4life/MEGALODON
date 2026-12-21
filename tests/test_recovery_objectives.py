"""Recovery point and time objectives (coverage RC-06) against verified, synthetic backup evidence."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path

import pytest

from megalodon import backup_evidence as evidence
from megalodon import cli
from megalodon import recovery_objectives as ro

from test_backup_evidence import NOW, install_evidence   # backup created 09:00 on Oct 21, restore 10:05-10:10 Oct 22


def rules(report):
    return [f["rule_id"] for f in report["findings"]]


def test_verified_evidence_inside_both_targets_is_met(private_tmp_path):
    install_evidence(private_tmp_path)
    result, started = evidence.snapshot_with_restore_start(private_tmp_path, now=NOW)
    assert result == evidence.snapshot(private_tmp_path, now=NOW) and started == "2026-10-22T10:05:00Z"
    report = ro.evaluate(result, started, rpo_hours=48, rto_minutes=30, now=NOW)
    assert report["met"] is True and rules(report) == []
    assert report["measured"]["backup_age_hours"] == 27.0 and report["measured"]["restore_minutes"] == 5.0


def test_an_old_backup_and_a_slow_restore_each_miss_their_target(private_tmp_path):
    install_evidence(private_tmp_path)
    result, started = evidence.snapshot_with_restore_start(private_tmp_path, now=NOW)
    report = ro.evaluate(result, started, rpo_hours=24, rto_minutes=4, now=NOW)
    assert report["met"] is False
    assert rules(report) == ["RECOVERY_POINT_MISSED", "RECOVERY_TIME_MISSED"]
    assert all(f["severity"] == "HIGH" for f in report["findings"])
    assert "27.0 hours old" in report["findings"][0]["detail"]


def test_without_verified_evidence_nothing_is_called_met(private_tmp_path):
    result, started = evidence.snapshot_with_restore_start(private_tmp_path, now=NOW)
    assert result == evidence.unavailable() and started is None
    report = ro.evaluate(result, started, rpo_hours=24, rto_minutes=60, now=NOW)
    assert report["met"] is None and rules(report) == ["RECOVERY_OBJECTIVES_UNVERIFIED"]
    assert report["measured"] == {"backup_age_hours": None, "restore_minutes": None}
    install_evidence(private_tmp_path)
    late = datetime(2026, 11, 30, tzinfo=timezone.utc)                       # past every receipt's expiry
    expired, started = evidence.snapshot_with_restore_start(private_tmp_path, now=late)
    assert expired["reason"] == "expired" and started is None
    assert "(expired)" in ro.evaluate(expired, started, rpo_hours=24, rto_minutes=60, now=late)["findings"][0]["detail"]


@pytest.mark.parametrize("rpo, rto", [(0, 60), (24, 0), (-1, 60), (24, ro.MAX_RTO_MINUTES + 1)])
def test_targets_out_of_range_are_refused(rpo, rto):
    with pytest.raises(ValueError):
        ro.evaluate(evidence.unavailable(), None, rpo_hours=rpo, rto_minutes=rto)


def test_the_command_reads_the_fixed_private_files(private_tmp_path, monkeypatch, capsys):
    install_evidence(private_tmp_path)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: private_tmp_path))
    real = evidence.snapshot_with_restore_start
    monkeypatch.setattr(evidence, "snapshot_with_restore_start", lambda home: real(home, now=NOW))
    monkeypatch.setattr(ro, "datetime", type("D", (), {"now": staticmethod(lambda tz=None: NOW)}))
    with pytest.raises(SystemExit) as exit_:
        cli.main(["recovery", "objectives", "--rpo-hours", "48", "--rto-minutes", "30"])
    assert exit_.value.code == 0 and json.loads(capsys.readouterr().out)["met"] is True
    with pytest.raises(SystemExit) as exit_:
        cli.main(["recovery", "objectives", "--rpo-hours", "12", "--rto-minutes", "30"])
    assert exit_.value.code == 1 and rules(json.loads(capsys.readouterr().out)) == ["RECOVERY_POINT_MISSED"]
    with pytest.raises(SystemExit) as exit_:
        cli.main(["recovery", "objectives", "--rpo-hours", "0", "--rto-minutes", "30"])
    assert exit_.value.code == 2
