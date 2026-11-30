"""The response engine runs each slow check as often as its own timer does, not on every five-minute pass."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

import pytest

from megalodon import response_engine as re_

NOW = datetime(2026, 11, 30, 2, 0, tzinfo=timezone.utc)
OFF = {"audit_db": "", "process_review": False, "ancestry_allow_file": "", "rootkit_check": False,
       "credential_allow_file": "", "logins_manifest": ""}


@pytest.fixture
def paths(tmp_path):
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    return dict(policy_path=policy, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
                protected=set())


def _policy(paths, sources, minutes=None):
    policy = re_.load_policy(paths["policy_path"])
    return re_.Policy(**{**policy.__dict__, "sources": {**OFF, **sources},
                         **({"source_minutes": minutes} if minutes is not None else {})})


class Counted:
    """A check that is fed its findings (no system is read), and counts how often it was run."""
    def __init__(self, findings=(), error=None):
        self.calls, self.findings, self.error = 0, list(findings), error

    def __call__(self, manifest, *args, **kwargs):
        self.calls += 1
        if self.error:
            raise self.error
        return {"findings": self.findings, "gaps": [], "checked_at": "2026-11-30T02:00:00Z"}


def test_the_default_policy_runs_the_slow_checks_as_often_as_their_timers(paths):
    policy = re_.load_policy(paths["policy_path"])
    assert policy.source_minutes == {"binaries_manifest": 1440, "secrets_manifest": 1440,
                                     "hardening_manifest": 60, "packages_manifest": 60, "rootkit_check": 60}
    assert policy.source_minutes == re_.SOURCE_MINUTES


def test_a_policy_written_before_this_runs_them_at_the_same_intervals(paths):
    text = paths["policy_path"].read_text(encoding="utf-8")
    start = text.index("[response.source_minutes]")
    paths["policy_path"].write_text(text[:start] + text[text.index("[response.campaign]"):], encoding="utf-8")
    assert re_.load_policy(paths["policy_path"]).source_minutes == re_.SOURCE_MINUTES


@pytest.mark.parametrize("line, error", [("secrets_manifest = -1", "from 0 to 10080"),
                                         ("secrets_manifest = 10081", "from 0 to 10080"),
                                         ("secrets_manifest = true", "from 0 to 10080"),
                                         ("secrets_manifest = \"daily\"", "from 0 to 10080"),
                                         ("listeners_manifest = 15", "takes only")])
def test_an_interval_outside_its_bounds_or_for_another_check_is_refused(paths, line, error):
    text = paths["policy_path"].read_text(encoding="utf-8")
    old = "secrets_manifest = 1440\n"
    assert text.count(old) == 1
    paths["policy_path"].write_text(text.replace(old, line + "\n"), encoding="utf-8")
    with pytest.raises(re_.ResponseError, match=error):
        re_.load_policy(paths["policy_path"])


def test_one_value_overrides_its_default_and_leaves_the_others(paths):
    text = paths["policy_path"].read_text(encoding="utf-8")
    paths["policy_path"].write_text(text.replace("hardening_manifest = 60\n", "hardening_manifest = 0\n"),
                                    encoding="utf-8")
    minutes = re_.load_policy(paths["policy_path"]).source_minutes
    assert minutes["hardening_manifest"] == 0 and minutes["secrets_manifest"] == 1440


def test_a_slow_check_runs_once_in_its_interval_and_again_after_it(paths, monkeypatch):
    from megalodon import exposed_secrets
    check = Counted()
    monkeypatch.setattr(exposed_secrets, "check", check)
    policy, state = _policy(paths, {"secrets_manifest": "/x/secrets.json"}), {}
    re_.collect(policy, state, NOW)
    assert check.calls == 1 and state["deferred"] == []
    assert state["source_checked"] == {"secrets_manifest": "2026-11-30T02:00:00Z"}
    for minutes in (5, 60, 1439):
        re_.collect(policy, state, NOW + timedelta(minutes=minutes))
        assert check.calls == 1 and state["deferred"] == ["secrets_manifest"], minutes
    re_.collect(policy, state, NOW + timedelta(minutes=1440))
    assert check.calls == 2 and state["deferred"] == []
    assert state["source_checked"]["secrets_manifest"] == "2026-12-01T02:00:00Z"


def test_a_check_that_failed_is_run_again_on_the_next_pass(paths, monkeypatch):
    from megalodon import hardening_drift
    check = Counted(error=hardening_drift.HardeningError("the baseline could not be read"))
    monkeypatch.setattr(hardening_drift, "check", check)
    policy, state = _policy(paths, {"hardening_manifest": "/x/hardening.json"}), {}
    _signals, gaps = re_.collect(policy, state, NOW)
    assert gaps == ["hardening: the baseline could not be read"] and "hardening_manifest" not in state["source_checked"]
    re_.collect(policy, state, NOW + timedelta(minutes=5))
    assert check.calls == 2 and state["deferred"] == []


def test_a_clock_set_back_runs_the_check_again(paths, monkeypatch):
    from megalodon import package_sources
    check = Counted()
    monkeypatch.setattr(package_sources, "check", check)
    policy, state = _policy(paths, {"packages_manifest": "/x/packages.json"}), {}
    re_.collect(policy, state, NOW)
    re_.collect(policy, state, NOW - timedelta(minutes=10))
    assert check.calls == 2


def test_zero_runs_the_check_on_every_pass_and_the_fast_checks_are_never_deferred(paths, monkeypatch):
    from megalodon import binary_integrity, listener_watch
    binaries, listeners = Counted(), Counted()
    monkeypatch.setattr(binary_integrity, "check", binaries)
    monkeypatch.setattr(listener_watch, "check", listeners)
    policy = _policy(paths, {"binaries_manifest": "/x/b.json", "listeners_manifest": "/x/l.json"},
                     dict(re_.SOURCE_MINUTES, binaries_manifest=0))
    state = {}
    for minutes in (0, 5, 10):
        re_.collect(policy, state, NOW + timedelta(minutes=minutes))
        assert state["deferred"] == []
    assert (binaries.calls, listeners.calls) == (3, 3)


def test_the_rootkit_cross_checks_run_hourly(paths, monkeypatch):
    from megalodon import rootkit_check
    calls = []
    monkeypatch.setattr(rootkit_check, "check", lambda root, ports=False: calls.append(root) or {"findings": [],
                                                                                                "gaps": []})
    policy, state = _policy(paths, {"rootkit_check": True}), {}
    for minutes in (0, 5, 55, 60, 65):
        re_.collect(policy, state, NOW + timedelta(minutes=minutes))
    assert len(calls) == 2 and state["deferred"] == ["rootkit_check"]


def test_a_pass_lists_what_it_deferred_and_keeps_when_each_ran(paths, monkeypatch):
    """Through `respond run`: the times are kept in the engine's state between passes, and each pass's summary
    lists the checks it left out."""
    from megalodon import exposed_secrets, hardening_drift
    secrets, hardening = Counted(), Counted()
    monkeypatch.setattr(exposed_secrets, "check", secrets)
    monkeypatch.setattr(hardening_drift, "check", hardening)
    text = paths["policy_path"].read_text(encoding="utf-8")
    for name, value in OFF.items():
        old = next(line for line in text.splitlines() if line.startswith(f"{name} = "))
        text = text.replace(old + "\n", f"{name} = {json.dumps(value)}\n", 1)
    for name in ("listeners", "persistence", "binaries", "logwatch", "devices", "webroot", "tamper", "egress",
                 "boot", "ebpf", "containers", "packages"):
        old = next(line for line in text.splitlines() if line.startswith(f"{name}_manifest = "))
        text = text.replace(old + "\n", f'{name}_manifest = ""\n', 1)
    paths["policy_path"].write_text(text, encoding="utf-8")
    first = re_.run(now=NOW, **paths)
    second = re_.run(now=NOW + timedelta(minutes=5), **paths)
    later = re_.run(now=NOW + timedelta(minutes=65), **paths)
    assert (first["deferred"], second["deferred"], later["deferred"]) == \
        ([], ["hardening_manifest", "secrets_manifest"], ["secrets_manifest"])
    assert (secrets.calls, hardening.calls) == (1, 2)
    saved = json.loads(paths["state_path"].read_text(encoding="utf-8"))
    assert saved["source_checked"] == {"secrets_manifest": "2026-11-30T02:00:00Z",
                                       "hardening_manifest": "2026-11-30T03:05:00Z"}
    assert "deferred" not in saved, "what one pass left out is in its summary, not the state"
