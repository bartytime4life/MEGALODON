"""The scheduled asset register and recovery target checks: opt-in, kept for the report, and alerting once."""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
from types import SimpleNamespace

import pytest

from megalodon import asset_register as ar
from megalodon import backup_evidence, cli, fleet, host_checks_view, results
from megalodon import recovery_objectives as ro
from megalodon import schedule as sc
from megalodon import security_report as sr

VERIFIED = dict(state="verified_external_evidence", backup_id="backup-1", test_id="test-1",
                test_completed_at="2026-12-21T10:10:00Z")


@pytest.fixture
def host(tmp_path, monkeypatch):
    """A home of its own, with the alerts it would send, the machines and addresses it sees, and its receipts."""
    monkeypatch.setenv("HOME", str(tmp_path))
    config = tmp_path / ".config" / "megalodon"
    config.mkdir(parents=True)
    state = SimpleNamespace(config=config, sent=[], seen={"192.168.1.10": 4}, alert=None, evidence=None, rows=[])

    class Reader:
        def address_counts(self, _since):
            return dict(state.seen), False

    @contextmanager
    def reader(_path, **_kw):
        if state.seen is None:
            raise OSError("locked")
        yield Reader()

    def alert(_args, findings, _title, _why):
        if state.alert is None:
            state.sent.append([(f["rule_id"], f["subject"]) for f in findings])
        return state.alert

    monkeypatch.setattr(cli, "_dashboard_reader", reader)
    monkeypatch.setattr(cli, "_load", lambda _config: SimpleNamespace(
        db_path=tmp_path / "audit.db", threat=SimpleNamespace(internal_networks=())))
    monkeypatch.setattr(cli, "_host_alert", alert)
    monkeypatch.setattr(fleet, "status", lambda **_kw: dict(machines=state.rows))
    monkeypatch.setattr(backup_evidence, "snapshot_with_restore_start", lambda _home: (
        (backup_evidence.unavailable(), None) if state.evidence is None else (state.evidence, "2026-12-21T10:05:00Z")))
    data = tmp_path / ".local" / "share" / "megalodon" / "fleet"
    data.mkdir(parents=True)
    (data / "machines.json").write_text("{}")

    def run(*words):
        with pytest.raises(SystemExit) as exit_:
            cli.entry([*words, *(["--alert"] if words[1] == "check" else [])])
        return exit_.value.code

    def register(*assets):
        (config / "assets.json").write_text(json.dumps(dict(schema=ar.SCHEMA, assets=list(assets))))

    state.run, state.register = run, register
    return state


WEB = dict(name="web-1", owner="Ops", sensor=True, addresses=["192.168.1.10"])


def test_neither_job_is_planned_or_reported_until_its_file_exists(host, tmp_path):
    def planned():
        plan = sc.plan(system=False, directory=tmp_path / "units", launcher=["megalodon"])
        return {r["job"] for r in plan["jobs"]}, {r["job"]: r["reason"] for r in plan["skipped"]}

    def reported():
        return {c["check"]: c["status"] for c in sr.build()["checks"]}

    jobs, skipped = planned()
    assert not {"assets", "recovery"} & jobs
    assert "recovery set" in skipped["recovery"] and "fleet assets --draft" in skipped["assets"]
    assert not {"assets", "recovery"} & set(reported())
    assert host.run("recovery", "set", "--rpo-hours", "24", "--rto-minutes", "60") == 0
    host.register(WEB)
    jobs, skipped = planned()
    assert {"assets", "recovery"} <= jobs and not {"assets", "recovery"} & set(skipped)
    assert reported()["assets"] == reported()["recovery"] == "never_run"


def test_extensions_is_opt_in_until_a_baseline_is_recorded(host, tmp_path):
    def planned():
        plan = sc.plan(system=False, directory=tmp_path / "units", launcher=["megalodon"])
        return {r["job"] for r in plan["jobs"]}, {r["job"]: r["reason"] for r in plan["skipped"]}

    def reported():
        return {c["check"]: c["status"] for c in sr.build()["checks"]}

    jobs, skipped = planned()
    assert "extensions" not in jobs and "extensions baseline" in skipped["extensions"]
    assert "extensions" not in set(reported()), "a machine with no baseline stays silent on extensions"
    assert host.run("extensions", "baseline") == 0
    jobs, skipped = planned()
    assert "extensions" in jobs and "extensions" not in skipped
    assert reported()["extensions"] == "never_run"


def test_naming_an_optional_job_without_its_file_says_what_to_do(host, tmp_path):
    with pytest.raises(sc.ScheduleError, match="recovery: megalodon recovery set"):
        sc.install(system=False, only=["recovery"], directory=tmp_path / "units", launcher=["megalodon"],
                   runner=lambda *_a: None)
    assert not (tmp_path / "units").exists()


def test_a_sensor_that_goes_silent_is_alerted_once_and_again_after_it_returned(host):
    host.register(WEB)
    host.rows = [dict(machine="web-1", state="ok")]
    assert host.run("assets", "check") == 0 and host.sent == []
    host.rows = [dict(machine="web-1", state="silent")]
    assert host.run("assets", "check") == 1 and host.run("assets", "check") == 1
    assert host.sent == [[("ASSET_SENSOR_SILENT", "web-1")]]
    host.rows = [dict(machine="web-1", state="ok")]
    assert host.run("assets", "check") == 0
    host.rows = [dict(machine="web-1", state="silent")]
    assert host.run("assets", "check") == 1 and len(host.sent) == 2


def test_low_findings_are_listed_but_not_sent_and_quiet_machines_are_neither(host):
    host.register(WEB, dict(name="printer", owner="Desk", addresses=["192.168.1.50"]), dict(name="spare", owner="Ops"))
    host.rows = [dict(machine="web-1", state="ok")]
    host.seen["192.168.1.77"] = 2
    assert host.run("assets", "check") == 0 and host.sent == []
    kept = results.latest()["assets"]["result"]
    assert [(f["rule_id"], f["subject"]) for f in kept["findings"]] == [("ADDRESS_UNREGISTERED", "192.168.1.77")]
    assert kept["not_observed"] == ["printer"] and kept["gaps"] == [] and "no address" in kept["notes"][0]
    [view] = [c for c in sr.build()["checks"] if c["check"] == "assets"]
    assert view["status"] == "findings" and view["findings"][0]["meaning"] == ar.RULES["ADDRESS_UNREGISTERED"]


def test_a_settled_finding_does_not_stay_open_while_the_store_is_unreadable(host):
    host.register(dict(WEB, owner=""))
    host.rows = [dict(machine="web-1", state="ok")]
    host.seen = None
    assert host.run("assets", "check") == 1
    host.register(WEB)
    assert host.run("assets", "check") == 0
    record = results.latest()["assets"]
    assert "carried" not in record and any("could not be read" in g for g in record["result"]["gaps"])
    [view] = [c for c in sr.build()["checks"] if c["check"] == "assets"]
    assert view["status"] == "clean" and view["gaps"], "unread is said, not called clear"
    # A register that cannot be read says nothing about what it found before: that stays open.
    host.register(dict(WEB, owner=""))
    assert host.run("assets", "check") == 1
    (host.config / "assets.json").write_text("{")
    assert host.run("assets", "check") == 2
    assert results.latest()["assets"]["carried"]["total"] == 1


def test_missed_recovery_targets_are_kept_shown_and_alerted_once(host):
    assert host.run("recovery", "check") == 2                            # no targets yet
    assert "recovery set" in results.latest()["recovery"]["reason"]
    assert host.run("recovery", "set", "--rpo-hours", "24", "--rto-minutes", "2") == 0
    assert os.stat(host.config / "recovery-targets.json").st_mode & 0o777 == 0o600
    host.evidence = dict(VERIFIED, backup_created_at="2026-01-01T00:00:00Z")
    assert host.run("recovery", "check") == 1 and host.run("recovery", "check") == 1
    assert host.sent == [[("RECOVERY_POINT_MISSED", "backup-1"), ("RECOVERY_TIME_MISSED", "test-1")]]
    host.evidence = None                                                 # the receipts expired
    assert host.run("recovery", "check") == 1
    assert host.sent[1] == [("RECOVERY_OBJECTIVES_UNVERIFIED", "backup evidence")]
    [card] = [c for c in host_checks_view.project(sr.build())["checks"] if c["check"] == "recovery"]
    assert card["findings"][0]["meaning"] == ro.RULES["RECOVERY_OBJECTIVES_UNVERIFIED"]
    assert card["findings"][0]["command"] == "megalodon recovery check"


def test_an_alert_that_failed_is_sent_next_time(host):
    host.run("recovery", "set", "--rpo-hours", "24", "--rto-minutes", "60")
    host.alert = cli._ALERTS_UNAVAILABLE
    assert host.run("recovery", "check") == 2
    host.alert = None
    assert host.run("recovery", "check") == 1 and len(host.sent) == 1


@pytest.mark.parametrize("text", [
    "", "[]", "{", '{"schema": "megalodon-recovery-targets-v1", "rpo_hours": true, "rto_minutes": 1}',
    '{"schema": "megalodon-recovery-targets-v1", "rpo_hours": NaN, "rto_minutes": 1}',
    '{"schema": "megalodon-recovery-targets-v1", "rpo_hours": 0, "rto_minutes": 1}',
    '{"schema": "x", "rpo_hours": 1, "rto_minutes": 1}', " " * 5000])
def test_targets_that_cannot_be_used_are_refused(tmp_path, text):
    path = tmp_path / "targets.json"
    path.write_text(text)
    with pytest.raises(ro.TargetsError, match="usable targets"):
        ro.read_targets(path)
    link = tmp_path / "link.json"
    link.symlink_to(path)
    with pytest.raises(ro.TargetsError, match="cannot be opened"):
        ro.read_targets(link)


def test_every_finding_has_a_plain_meaning():
    for check, module in (("assets", ar), ("recovery", ro)):
        for rule, meaning in module.RULES.items():
            assert rule in module.__doc__ and sr._meaning(check, rule) == meaning
