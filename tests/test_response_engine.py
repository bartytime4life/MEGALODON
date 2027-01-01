"""Response engine, shadow mode: policy, correlation, playbooks, guards, ledger, and that nothing is carried out."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from dataclasses import replace
import inspect
import json
import re
import os
from pathlib import Path
import stat

import pytest

from megalodon import response_engine as re_

NOW = datetime(2026, 11, 18, 22, 0, tzinfo=timezone.utc)
ATTACKER, C2 = "203.0.114.9", "203.0.114.77"


@pytest.fixture
def paths(tmp_path):
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    return dict(policy_path=policy, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
                protected=set())


def edit_policy(paths, old, new):
    path = paths["policy_path"]
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new), encoding="utf-8")


def process_signal(flag="STDIO_SHELL_ON_NETWORK", exe="/tmp/.cache/agent", remotes=(f"{ATTACKER}:4444",), pids=()):
    review = {"reviewed_at": "2026-11-18T22:00:00Z", "programs": [
        {"program": "agent", "executable": exe, "flags": [flag], "remotes": list(remotes),
         "flag_processes": {flag: list(pids)} if pids else {}}]}
    return re_.process_signals(review)


def network_signal(rule, target, row=1, severity="HIGH", src="192.168.1.20"):
    return re_.Signal(f"network:{row}", "network", rule, severity, "2026-11-18T22:00:00Z", rule,
                      re_._entities(address=[target], peer=[src, target]))


def ledger(paths):
    return [json.loads(line) for line in Path(paths["ledger"]).read_text().splitlines()]


def actions(decision):
    return [(a["action"], a["target"], a["status"]) for a in decision["actions"]]


# ------------------------------------------------------------- policy

def test_default_policy_is_private_and_only_shadow_mode_exists(paths):
    policy = re_.load_policy(paths["policy_path"])
    assert len(policy.playbooks) == 50 and stat.S_IMODE(paths["policy_path"].stat().st_mode) == 0o600
    with pytest.raises(re_.ResponseError, match="exists"):
        re_.write_default_policy(paths["policy_path"])
    for old, new, message in [
            ('mode = "shadow"', 'mode = "enforce"', "only records decisions"),
            ('"collect_evidence", "suspend_process", "block_address", "notify"]', '"run_command"]', "actions must"),
            ('min_severity = "MEDIUM"', 'min_severity = "URGENT"', "min_severity"),
            ("correlation_minutes = 30", "correlation_minutes = 30\nauto_apply = true", "unsupported settings"),
            ('name = "ransomware"', 'name = "reverse-shell"', "distinct"),
            ("never_touch_addresses = []", 'never_touch_addresses = ["nope"]', "invalid address")]:
        original = paths["policy_path"].read_text(encoding="utf-8")
        edit_policy(paths, old, new)
        with pytest.raises(re_.ResponseError, match=message):
            re_.load_policy(paths["policy_path"])
        paths["policy_path"].write_text(original, encoding="utf-8")
    os.chmod(paths["policy_path"], 0o622)
    with pytest.raises(re_.ResponseError, match="writable only by you"):
        re_.load_policy(paths["policy_path"])


# ------------------------------------------------------------- decisions

def test_a_reverse_shell_gets_evidence_suspension_and_a_block(paths):
    result = re_.run(signals=process_signal(), now=NOW, **paths)
    assert (result["decisions"], result["carried_out"]) == (1, 0)
    decision = ledger(paths)[0]
    assert decision["playbook"] == "reverse-shell" and decision["mode"] == "shadow" and decision["carried_out"] is False
    assert actions(decision) == [("collect_evidence", None, "would_apply"),
                                 ("suspend_process", "/tmp/.cache/agent", "would_apply"),
                                 ("block_address", ATTACKER, "would_apply"),
                                 ("notify", None, "would_apply")]
    assert decision["actions"][2]["minutes"] == 15
    assert decision["policy_sha256"] == re_.load_policy(paths["policy_path"]).digest


def test_guards_refuse_what_would_cut_off_or_break_the_machine(paths):
    paths["protected"] = {"8.8.8.8"}
    edit_policy(paths, "never_touch_addresses = []", 'never_touch_addresses = ["203.0.115.0/24"]')
    signals = (process_signal(exe="/usr/sbin/sshd", remotes=["8.8.8.8:53"])
               + process_signal(flag="SHELL_HOLDS_SOCKET", exe="/bin/bash", remotes=["192.168.1.30:4444"])
               + process_signal(flag="PIPED_TO_SHELL", exe="/home/u/x", remotes=["203.0.115.8:80"]))
    re_.run(signals=signals, now=NOW, **paths)
    refused = {(a["action"], a["target"]): a["guard"] for d in ledger(paths) for a in d["actions"]
               if a["status"] == "refused"}
    assert "system program" in refused[("suspend_process", "/usr/sbin/sshd")]
    assert "gateway, DNS server or own address" in refused[("block_address", "8.8.8.8")]
    assert "not a public address" in refused[("block_address", "192.168.1.30")]
    assert "never_touch_addresses" in refused[("block_address", "203.0.115.8")]
    # A shell is shared by every login: pausing "/bin/bash" would pause them all, so a finding that names no
    # specific process is refused, and one that does is planned against that process only.
    assert "shared program" in refused[("suspend_process", "/bin/bash")]
    re_.run(signals=process_signal(flag="SHELL_HOLDS_SOCKET", exe="/bin/bash", remotes=["203.0.113.9:4444"],
                                   pids=["4242@987654"]), now=NOW + timedelta(minutes=1), **paths)
    last = ledger(paths)[-1]
    assert ("suspend_process", "4242@987654:/bin/bash", "would_apply") in actions(last)
    assert not any(a["action"] == "suspend_process" and a["target"] == "/bin/bash" for a in last["actions"])


def test_the_dns_servers_guarded_are_those_glibc_reads_from_resolv_conf(tmp_path):
    # Each as glibc 2.39 read it: it skipped the lines it could not read and asked the servers after them, and took
    # `1.0.257` as inet_aton does, for 1.0.1.1. A line the guard could not read used to hide every one after it.
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/resolv.conf").write_bytes(
        b"# written by hand\n"
        b"nameserver dns.quad9.net\n"
        b"nameserver 9.9.9.9;quad9\n"
        b"nameserver [2620:fe::fe]\n"
        b"nameserver caf\xe9\n"
        b"nameserver 1.1.1.1\n"
        b"nameserver 1.0.257\n"
        b"nameserver 2620:fe::9 # second\n"
        b"nameserver fe80::1%eth0\n"
        b"options edns0 trust-ad\n")
    assert re_._protected_addresses(str(tmp_path)) == {"1.1.1.1", "1.0.1.1", "2620:fe::9", "fe80::1"}


@pytest.mark.parametrize("stub, upstream", [
    ("127.0.0.53", "run/systemd/resolve/resolv.conf"),          # systemd-resolved
    ("127.0.1.1", "run/NetworkManager/no-stub-resolv.conf"),    # NetworkManager's dnsmasq
])
def test_the_dns_servers_behind_a_local_stub_are_guarded_too(tmp_path, stub, upstream):
    """resolv.conf names only the stub; the servers it forwards to, the ones a block would cut off, are in its list."""
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/resolv.conf").write_text(f"nameserver {stub}\noptions edns0 trust-ad\nsearch .\n")
    (tmp_path / upstream).parent.mkdir(parents=True)
    (tmp_path / upstream).write_text("# This is a dynamic resolv.conf file\nnameserver 1.1.1.1\n"
                                     "nameserver 2606:4700:4700::1111\nsearch example.net\n")
    assert re_._protected_addresses(str(tmp_path)) == {stub, "1.1.1.1", "2606:4700:4700::1111"}


def test_corroboration_turns_a_network_signal_into_an_action(paths):
    re_.run(signals=[network_signal("BEACONING", C2)], now=NOW, **paths)
    first = ledger(paths)[0]
    assert first["playbook"] == "command-and-control-or-exfiltration"
    assert ("block_address", C2, "refused") in actions(first) and first["incident"]["corroborated"] is False
    assert "second, independent source" in first["actions"][1]["guard"]
    # A host finding about the same address joins the incident.
    re_.run(signals=process_signal(remotes=[f"{C2}:443"]), now=NOW + timedelta(minutes=5), **paths)
    re_.run(signals=[network_signal("BEACONING", C2, row=2)], now=NOW + timedelta(minutes=6), **paths)
    third = ledger(paths)[-1]
    assert third["incident"]["corroborated"] is True and third["incident"]["sources"] == ["network", "process_review"]
    assert ("block_address", C2, "would_apply") in actions(third)


@pytest.mark.parametrize("program", ["/usr/lib/openssh/sshd-session", "/usr/libexec/openssh/sshd-session",
                                     "/usr/lib/openssh/sshd-auth", "/usr/bin/sshd"])
def test_the_process_sshd_runs_a_connection_in_is_sshd(paths, program):
    # From OpenSSH 9.8 a connection's process runs sshd-session, not sshd: pausing it is pausing sshd.
    re_.run(signals=process_signal(exe=program, remotes=["203.0.113.9:4444"], pids=["4242@987654"]), now=NOW,
            **paths)
    suspended = [a for d in ledger(paths) for a in d["actions"] if a["action"] == "suspend_process"]
    assert [(a["target"], a["status"]) for a in suspended] == [(f"4242@987654:{program}", "refused")]
    assert "system program" in suspended[0]["guard"]


@pytest.mark.parametrize("shared", ["192.168.1.20", "2001:db8::20", "8.8.8.8"])
def test_protected_endpoint_does_not_corroborate_an_unrelated_remote(paths, shared):
    # This PC, its gateway and its DNS server can be shared by unrelated flows.
    # Keep the endpoint as evidence, but never let it join the remotes' incidents.
    other = "203.0.114.78"
    paths["protected"] = {shared}
    re_.run(signals=[network_signal("BEACONING", C2, row=1, src=shared),
                     network_signal("BEACONING", other, row=2, src=shared)], now=NOW, **paths)
    # The next pass reads the shared endpoint back from retained incident state.
    re_.run(signals=[*process_signal(remotes=[f"{C2}:443"]),
                     network_signal("BEACONING", C2, row=3, src=shared),
                     network_signal("BEACONING", other, row=4, src=shared)],
            now=NOW + timedelta(minutes=1), **paths)
    decisions = {d["signal"]["key"]: d for d in ledger(paths)}
    related, unrelated = decisions["network:3"], decisions["network:4"]
    assert related["incident"]["corroborated"] is True
    assert ("block_address", C2, "would_apply") in actions(related)
    assert unrelated["incident"]["corroborated"] is False
    assert ("block_address", other, "refused") in actions(unrelated)
    assert "second, independent source" in unrelated["actions"][1]["guard"]
    assert related["incident"]["id"] != unrelated["incident"]["id"]
    # Neither the incident's retained evidence nor the observation is redacted.
    state = json.loads(Path(paths["state_path"]).read_text())
    assert len(state["incidents"]) == 2
    assert all(f"address:{shared}" in i["entities"] for i in state["incidents"])
    observations = [json.loads(line) for line in re_.observations_path(paths["ledger"]).read_text().splitlines()]
    assert not any(o["kind"] == "merge" for o in observations)
    assert all(shared in o["signal"]["entities"]["peer"] for o in observations
               if o["kind"] == "finding" and o["signal"]["source"] == "network")


@pytest.mark.parametrize("marked", [False, True], ids=["legacy-state", "changed-protection-scope"])
@pytest.mark.parametrize("truncated", [False, True], ids=["endpoint-retained", "endpoint-truncated"])
def test_retained_shared_endpoint_incident_cannot_lend_old_corroboration(paths, marked, truncated):
    shared, other = "fe80::20", "203.0.114.78"
    old_signals = [network_signal("BEACONING", C2, row=1, src=shared),
                   network_signal("BEACONING", other, row=2, src=shared),
                   *process_signal(remotes=[f"{C2}:443"])]
    state = {}
    # Previously discovered without the shared infrastructure in the exclusion
    # set, or retained from an engine that did not record exclusion provenance.
    re_.correlate(state, old_signals, NOW, 30)
    old_incident, = state["incidents"]
    if truncated:
        # The bounded state can lose the very endpoint that caused an older
        # false join. Its absence cannot prove those source labels are safe.
        crowded = re_.Signal("old-many", "network", "BRUTE_FORCE", "HIGH", NOW.isoformat(), "",
                             re_._entities(address=[C2], account=[f"old-{i:03d}" for i in range(254)]))
        re_.correlate(state, [crowded], NOW, 30)
        assert len(old_incident["entities"]) == 256
        assert f"address:{shared}" not in old_incident["entities"]
    if not marked:
        old_incident.pop("correlation_exclusions_sha256", None)
    expected_old = json.loads(json.dumps(old_incident))
    Path(paths["state_path"]).write_text(json.dumps(state))
    Path(paths["state_path"]).chmod(0o600)
    paths["protected"] = {shared}
    re_.run(signals=[network_signal("BEACONING", C2, row=3, src=shared),
                     network_signal("BEACONING", other, row=4, src=shared),
                     *process_signal(remotes=[f"{C2}:443"])],
            now=NOW + timedelta(minutes=1), **paths)
    decisions = {d["signal"]["key"]: d for d in ledger(paths)}
    assert decisions["network:3"]["incident"]["corroborated"] is True
    assert ("block_address", C2, "would_apply") in actions(decisions["network:3"])
    unrelated = decisions["network:4"]
    assert unrelated["incident"]["corroborated"] is False
    assert ("block_address", other, "refused") in actions(unrelated)
    retained = json.loads(Path(paths["state_path"]).read_text())["incidents"]
    assert len(retained) == 3
    assert next(i for i in retained if i["id"] == expected_old["id"]) == expected_old
    assert all(d["incident"]["id"] != expected_old["id"] for d in decisions.values())


def test_each_finding_is_decided_once_and_rate_limits_hold(paths):
    re_.run(signals=process_signal(), now=NOW, **paths)
    assert re_.run(signals=process_signal(), now=NOW + timedelta(minutes=10), **paths)["decisions"] == 0
    assert re_.run(signals=process_signal(), now=NOW + timedelta(hours=25), **paths)["decisions"] == 1, \
        "the same finding a day later is decided again"
    edit_policy(paths, "max_actions_per_hour = 20", "max_actions_per_hour = 3")
    signals = [replace(s, observed_at=re_._iso(NOW + timedelta(days=3))) for i in range(3)
               for s in process_signal(exe=f"/tmp/t{i}", remotes=[f"203.0.114.{20 + i}:1"])]
    re_.run(signals=signals, now=NOW + timedelta(days=3), **paths)
    statuses = [a["status"] for d in ledger(paths)[-3:] for a in d["actions"]
                if a["action"] in ("suspend_process", "block_address")]
    assert statuses == ["would_apply", "would_apply", "would_apply", "refused", "refused", "refused"]
    assert "rate limit" in ledger(paths)[-1]["actions"][1]["guard"]


AHEAD = NOW + timedelta(days=3650)     # a machine that booted with its clock years ahead, set right later


def observed(signals, when):
    return [replace(s, observed_at=re_._iso(when)) for s in signals]


def test_a_finding_decided_while_the_clock_ran_years_ahead_is_decided_again(paths):
    re_.run(signals=process_signal(), now=AHEAD, **paths)
    assert re_.run(signals=process_signal(), now=NOW, **paths)["decisions"] == 1
    state = json.loads(Path(paths["state_path"]).read_text())
    assert all(at <= re_._iso(NOW) for at in state["seen"].values())


def test_actions_counted_while_the_clock_ran_years_ahead_do_not_hold_the_rate_limit(paths):
    edit_policy(paths, "max_actions_per_hour = 20", "max_actions_per_hour = 3")
    signals = [s for i in range(3) for s in process_signal(exe=f"/tmp/t{i}", remotes=[f"203.0.114.{20 + i}:1"])]
    re_.run(signals=observed(signals, AHEAD), now=AHEAD, **paths)
    assert "rate limit" in ledger(paths)[-1]["actions"][1]["guard"]
    re_.run(signals=process_signal(exe="/tmp/t9", remotes=["203.0.114.29:1"]), now=NOW, **paths)
    assert [a["status"] for a in ledger(paths)[-1]["actions"]
            if a["action"] in ("suspend_process", "block_address")] == ["would_apply", "would_apply"]


def test_a_clock_set_back_less_than_a_day_keeps_the_rate_limit(paths):
    edit_policy(paths, "max_actions_per_hour = 20", "max_actions_per_hour = 3")
    signals = [s for i in range(3) for s in process_signal(exe=f"/tmp/t{i}", remotes=[f"203.0.114.{20 + i}:1"])]
    later = NOW + timedelta(minutes=30)
    re_.run(signals=observed(signals, later), now=later, **paths)
    re_.run(signals=process_signal(exe="/tmp/t9", remotes=["203.0.114.29:1"]), now=NOW, **paths)
    assert "rate limit" in ledger(paths)[-1]["actions"][1]["guard"]


def test_an_incident_seen_while_the_clock_ran_years_ahead_is_not_open(paths):
    re_.run(signals=process_signal(), now=AHEAD, **paths)
    old = ledger(paths)[-1]["incident"]["id"]
    assert re_.run(signals=[network_signal("BEACONING", ATTACKER)], now=NOW, **paths)["decisions"] == 1
    assert ledger(paths)[-1]["incident"]["id"] != old, "a finding of today does not join an incident of 2036"
    assert ledger(paths)[-1]["incident"]["corroborated"] is False


def test_backdoor_accounts_are_locked_but_never_root(paths):
    report = {"checked_at": "2026-11-18T22:00:00Z", "findings": [
        {"change": "added", "category": "account", "location": "svc-backup", "severity": "CRITICAL"},
        {"change": "changed", "category": "account", "location": "root", "severity": "CRITICAL"},
        {"change": "added", "category": "cron", "location": "/etc/cron.d/x", "severity": "CRITICAL"}]}
    re_.run(signals=re_.persistence_signals(report), now=NOW, **paths)
    decisions = ledger(paths)
    assert [d["signal"]["entities"].get("account") for d in decisions] == [["svc-backup"], ["root"], None]
    assert [d["playbook"] for d in decisions] == ["new-backdoor-account", "new-backdoor-account",
                                                  "new-persistence-entry"], \
        "the cron finding matches no account playbook: it is a new persistence entry"
    assert ("disable_persistence", "cron:/etc/cron.d/x", "would_apply") in actions(decisions[2])
    assert ("lock_account", "svc-backup", "would_apply") in actions(decisions[0])
    assert ("lock_account", "root", "refused") in actions(decisions[1])


def test_quarantine_never_touches_system_files(paths):
    with open(paths["policy_path"], "a", encoding="utf-8") as out:
        # A rule no default playbook decides, so this one does.
        out.write('\n[[response.playbook]]\nname = "dropped-program"\nrules = ["PROGRAM_CHANGED"]\n'
                  'min_severity = "MEDIUM"\nactions = ["quarantine_file"]\n')
    report = {"checked_at": re_._iso(NOW), "findings": [{"rule_id": "PROGRAM_CHANGED", "severity": "HIGH", "path": "/usr/bin/x"},
                                             {"rule_id": "PROGRAM_CHANGED", "severity": "HIGH", "path": "/tmp/x"}]}
    re_.run(signals=re_.path_signals(report, "binaries", "path"), now=NOW, **paths)
    assert [actions(d)[0] for d in ledger(paths)] == [("quarantine_file", "/usr/bin/x", "refused"),
                                                     ("quarantine_file", "/tmp/x", "would_apply")]


# ------------------------------------------------------------- sources

def test_network_detections_are_read_once_from_the_audit_store(paths, tmp_path):
    from megalodon.capture import iter_sample
    from megalodon.config import Settings
    from megalodon.service import MegalodonService
    from megalodon.storage import Store
    settings = Settings(db_path=tmp_path / "audit.db")
    with Store(settings.db_path) as store:
        service = MegalodonService(settings, store)
        for event in iter_sample(include_demo_threat=True):
            service.process(event)
    written = re.search(r'^audit_db = .*$', paths["policy_path"].read_text(), re.M).group(0)
    edit_policy(paths, written, f'audit_db = "{settings.db_path}"')
    edit_policy(paths, "process_review = true", "process_review = false")
    edit_policy(paths, 'ancestry_allow_file = "~/.config/megalodon/ancestry-allow.json"', 'ancestry_allow_file = ""')
    edit_policy(paths, "ai_assistants = true", "ai_assistants = false")
    edit_policy(paths, "rootkit_check = true", "rootkit_check = false")
    edit_policy(paths, 'credential_allow_file = "~/.config/megalodon/credential-allow.json"',
                'credential_allow_file = ""')
    for name in ("listeners", "persistence", "binaries", "logwatch", "devices", "webroot", "tamper", "egress",
                 "logins", "boot", "ebpf", "containers", "hardening", "packages", "secrets"):
        edit_policy(paths, f'{name}_manifest = "~/', f'{name}_manifest = "" # ~/')
    first = re_.run(now=NOW, **paths)
    assert first["signals"] > 0 and first["gaps"] == []
    assert {d["signal"]["source"] for d in ledger(paths)} == {"network"}
    assert re_.run(now=NOW, **paths)["signals"] == 0, "the cursor moved past every detection"
    # A store started again numbers its findings from 1, below what was read: unread, which the pass must say.
    settings.db_path.unlink()
    with Store(settings.db_path) as store:
        pass
    again = re_.run(now=NOW, **paths)
    [gap] = [g for g in again["gaps"] if g.startswith("network: ")]
    assert "is not the one read before" in gap and "go up to number 0" in gap


def test_the_finding_right_after_the_last_one_read_is_not_skipped(tmp_path):
    import sqlite3
    db = tmp_path / "audit.db"
    connection = sqlite3.connect(db)
    connection.execute("CREATE TABLE detections(id INTEGER PRIMARY KEY AUTOINCREMENT, detected_at, rule_id, severity, "
                       "src_ip, dst_ip, message, evidence_json, suppressed_reason)")

    def find():
        with connection:
            connection.execute("INSERT INTO detections(detected_at, rule_id, severity, src_ip, dst_ip, message, "
                               "evidence_json) VALUES (?, 'BEACONING', 'HIGH', '192.168.1.5', ?, 'm', '{}')",
                               (re_._iso(NOW), C2))
    find()
    signals, cursor = re_.network_signals(db, 0, NOW)
    assert [s.key for s in signals] == ["network:1"]
    find()
    signals, cursor = re_.network_signals(db, cursor, NOW)
    assert [s.key for s in signals] == ["network:2"] and re_.network_signals(db, cursor, NOW) == ([], 2)
    connection.close()


def test_findings_left_unread_by_their_number_are_said(tmp_path):
    import sqlite3
    db = tmp_path / "audit.db"
    with sqlite3.connect(db) as connection:
        connection.execute("CREATE TABLE detections(id INTEGER PRIMARY KEY AUTOINCREMENT, x)")
        connection.executemany("INSERT INTO detections(x) VALUES (?)", [(n,) for n in range(20)])
    connection.close()
    assert "go up to number 20, and 21 was already read" in re_.unread_store(db, 21)
    assert re_.unread_store(db, 20) is None and re_.unread_store(db, 0) is None
    with sqlite3.connect(db) as connection:
        connection.execute("DELETE FROM detections")          # retention removes old rows, never their numbers
    connection.close()
    assert re_.unread_store(db, 20) is None


def test_piped_findings_such_as_ransomware_are_decided(paths):
    line = json.dumps({"schema": "megalodon-ransomware-finding-v1", "rule_id": "RANSOMWARE_ENCRYPTION",
                       "detected_at": re_._iso(NOW),
                       "severity": "CRITICAL", "message": "files encrypted", "evidence": {
                           "folder": "/home/u/Documents", "processes": [{"pid": 4242, "program": "/tmp/enc"}]}})
    # JSON nested past Python's limit does not parse either: refused like the rest, and the pipe goes on.
    result = re_.ingest([line, "not json", "{}", "[" * 100_000], now=NOW, **paths)
    assert result["refused_lines"] == 3 and result["decisions"] == 1
    assert ("suspend_process", "/tmp/enc", "would_apply") in actions(ledger(paths)[0])



@pytest.mark.parametrize("severity", [{}, [], ["CRITICAL"], {"level": "HIGH"}, 3, None, True])
def test_a_piped_finding_whose_severity_is_not_text_is_decided_as_medium(paths, severity):
    """A line piped in can give any JSON as its severity. One that is no known severity name is MEDIUM, as an
    unknown name already was: a list or an object is not one either, and the pipe goes on to the next line."""
    line = json.dumps({"rule_id": "RANSOMWARE_ENCRYPTION", "detected_at": re_._iso(NOW), "severity": severity,
                       "message": "files encrypted", "evidence": {
                           "folder": "/home/u/Documents", "processes": [{"pid": 4242, "program": "/tmp/enc"}]}})
    [signal], refused = re_.ingest_signals([line], NOW)
    assert refused == 0 and signal.severity == "MEDIUM"
    # Below the ransomware playbook's severity, it is recorded without a decision; the finding after it is decided.
    critical = line.replace(json.dumps({"severity": severity})[1:-1], '"severity": "CRITICAL"').replace("/tmp/enc",
                                                                                                     "/tmp/enc2")
    result = re_.ingest([line, critical], now=NOW, **paths)
    assert result["signals"] == 2 and result["decisions"] == 1
    assert ledger(paths)[0]["signal"]["severity"] == "CRITICAL"

# ------------------------------------------------------------- ledger, report, and no action

@pytest.mark.parametrize("line", ['[]', '"x"', '{}', '{"decided_at": "2026-01-01T00:00:00"}',
                                  '{"decided_at": "%s", "playbook": "x", "policy_sha256": "y", "actions": [5]}'
                                  % re_._iso(NOW)])
def test_a_ledger_line_the_report_cannot_count_is_counted_as_skipped(paths, line):
    re_.run(signals=process_signal(), now=NOW, **paths)
    with open(paths["ledger"], "a") as stream:
        stream.write(line + "\n")               # changed by hand, or by someone else
    summary = re_.report(ledger=paths["ledger"], now=NOW + timedelta(hours=1))
    assert summary["decisions"] == 1 and summary["skipped_lines"] == 1
    assert summary["by_playbook"] == {"reverse-shell": 1}


def test_ledger_and_report(paths):
    re_.run(signals=process_signal(), now=NOW, **paths)
    assert stat.S_IMODE(Path(paths["ledger"]).stat().st_mode) == 0o600
    summary = re_.report(ledger=paths["ledger"], now=NOW + timedelta(hours=1))
    assert summary["decisions"] == 1 and summary["by_playbook"] == {"reverse-shell": 1}
    assert summary["actions"]["suspend_process would_apply"] == 1
    assert summary["top_targets"] == {f"block_address {ATTACKER}": 1, "suspend_process /tmp/.cache/agent": 1}
    assert re_.report(ledger=paths["ledger"], now=NOW + timedelta(days=30))["decisions"] == 0
    os.chmod(paths["ledger"], 0o644)
    with pytest.raises(re_.ResponseError, match="mode-600"):
        re_.run(signals=process_signal(exe="/tmp/other"), now=NOW, **paths)


def test_a_report_with_no_ledger_says_so(paths):
    summary = re_.report(ledger=paths["ledger"], now=NOW)
    assert summary["decisions"] == 0 and "there is no ledger at" in summary["gaps"][0]
    re_.run(signals=process_signal(), now=NOW, **paths)
    assert re_.report(ledger=paths["ledger"], now=NOW)["gaps"] == []


def test_a_report_counts_the_ledger_set_aside_when_full(paths, monkeypatch):
    re_.run(signals=process_signal(), now=NOW, **paths)
    monkeypatch.setattr(re_, "MAX_LEDGER_BYTES", 1)
    re_.run(signals=process_signal(exe="/tmp/other"), now=NOW, **paths)
    assert Path(str(paths["ledger"]) + ".1").exists() and len(ledger(paths)) == 1
    monkeypatch.undo()
    assert re_.report(ledger=paths["ledger"], now=NOW)["decisions"] == 2


def test_the_engine_cannot_act(paths, monkeypatch):
    source = inspect.getsource(re_)
    for forbidden in ("subprocess", "os.kill", "killpg", "import signal", "os.system", "popen", "pkexec", "nft ",
                      "shutil", "os.rename", "os.chmod", "os.chown", "usermod", "passwd -l", "systemctl"):
        assert forbidden not in source, forbidden

    def refuse(*args, **kwargs):
        raise AssertionError("the shadow engine tried to act")
    import subprocess
    for name in ("kill", "killpg", "system"):
        monkeypatch.setattr(os, name, refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    result = re_.run(signals=process_signal(), now=NOW, **paths)
    assert result["would_apply"] == 4 and result["carried_out"] == 0


def test_cli(paths, monkeypatch, capsys):
    from megalodon.cli import main

    def code(*argv):
        with pytest.raises(SystemExit) as exit_:
            main(list(argv))
        return exit_.value.code
    files = ["--policy", str(paths["policy_path"]), "--ledger", str(paths["ledger"]), "--state",
             str(paths["state_path"])]
    monkeypatch.setattr(re_, "collect", lambda policy, state, now, root="/": (
        [replace(s, observed_at=re_._iso(now)) for s in process_signal()], []))
    assert code("respond", "run", *files) == 0
    assert json.loads(capsys.readouterr().out)["would_apply"] == 4
    assert code("respond", "report", "--ledger", str(paths["ledger"])) == 0
    assert json.loads(capsys.readouterr().out)["decisions"] == 1
    assert code("respond", "init", "--policy", str(paths["policy_path"])) == 2
    edit_policy(paths, 'mode = "shadow"', 'mode = "enforce"')
    assert code("respond", "run", *files) == 2


def test_cli_ingest_decides_each_line_as_it_arrives(paths, monkeypatch, capsys):
    import io

    from megalodon.cli import main
    files = ["--policy", str(paths["policy_path"]), "--ledger", str(paths["ledger"]), "--state",
             str(paths["state_path"])]
    decided = []
    real = re_.ingest

    def spy(lines, **options):
        decided.append(len(list(lines)) if not isinstance(lines, list) else len(lines))
        return real(lines, **options)
    monkeypatch.setattr(re_, "ingest", spy)
    finding = {"rule_id": "RANSOMWARE_ENCRYPTION", "severity": "CRITICAL",
               "evidence": {"processes": [{"program": "/tmp/enc"}]}}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(finding) + "\n\n" + json.dumps(
        dict(finding, message="again")) + "\n"))
    with pytest.raises(SystemExit) as exit_:
        main(["respond", "ingest", *files])
    assert exit_.value.code == 0 and decided == [1, 1]
    assert [json.loads(line)["decisions"] for line in capsys.readouterr().out.splitlines()] == [1, 1]


def test_the_default_playbooks_blocks_are_the_default_policys_own(paths):
    blocks = re_.default_playbook_blocks()
    policy = re_.load_policy(paths["policy_path"])
    assert [(b["name"], b["rules"]) for b in blocks] == [(p.name, sorted(p.rules)) for p in policy.playbooks]
    assert all(b["toml"].startswith("[[response.playbook]]\n") and b["toml"].endswith("\n") for b in blocks)


def test_a_new_policy_lacks_no_default_playbook(paths):
    result = re_.missing_playbooks(paths["policy_path"])
    assert result["missing"] == [] and result["playbooks"] == len(re_.default_playbook_blocks())


def _without(paths, *names):
    """The default policy as written before the playbooks `names` were added: without their blocks."""
    path = paths["policy_path"]
    text = path.read_text(encoding="utf-8")
    for block in re_.default_playbook_blocks():
        if block["name"] in names:
            assert block["toml"] in text
            text = text.replace(block["toml"], "")
    path.write_text(text, encoding="utf-8")
    return path


def test_a_policy_written_before_new_playbooks_lists_them_and_is_not_changed(paths):
    path = _without(paths, "sudo-misuse", "privilege-granted", "login-screen-guessing")
    before, mode = path.read_bytes(), stat.S_IMODE(path.stat().st_mode)
    result = re_.missing_playbooks(path)
    assert [b["name"] for b in result["missing"]] == ["login-screen-guessing", "sudo-misuse", "privilege-granted"]
    assert result["missing"][1]["rules"] == ["SUDO_DENIED", "SUDO_FAILURES"]
    assert path.read_bytes() == before and stat.S_IMODE(path.stat().st_mode) == mode, "read only"
    with path.open("a", encoding="utf-8") as policy:              # what the owner appends, after review
        policy.write("".join("\n" + block["toml"] for block in result["missing"]))
    assert re_.missing_playbooks(path)["missing"] == []
    assert len(re_.load_policy(path).playbooks) == len(re_.default_playbook_blocks())


def test_respond_missing_prints_them_as_json_or_as_toml(paths, capsys):
    from megalodon.cli import main
    path = _without(paths, "sudo-misuse")
    with pytest.raises(SystemExit) as exit_:
        main(["respond", "missing", "--policy", str(path)])
    out = json.loads(capsys.readouterr().out)
    assert exit_.value.code == 0 and [b["name"] for b in out["missing"]] == ["sudo-misuse"]
    with pytest.raises(SystemExit) as exit_:
        main(["respond", "missing", "--policy", str(path), "--toml"])
    toml = capsys.readouterr().out
    assert exit_.value.code == 0 and toml == "\n" + out["missing"][0]["toml"]
    assert 'name = "sudo-misuse"' in toml and 'actions = ["notify"]' in toml


def test_a_full_policy_says_how_many_more_fit(paths):
    path = _without(paths, "sudo-misuse", "privilege-granted")
    text = path.read_text(encoding="utf-8")
    room = re_.MAX_PLAYBOOKS - len(re_.load_policy(path).playbooks)
    extra = "".join(f'\n[[response.playbook]]\nname = "own-{n}"\nrules = ["PORT_SCAN"]\nmin_severity = "HIGH"\n'
                    f'actions = ["notify"]\n' for n in range(room - 1))
    path.write_text(text + extra, encoding="utf-8")
    note = re_.missing_playbooks(path)["note"]
    assert f"at most {re_.MAX_PLAYBOOKS} playbooks: 1 more fit" in note


def test_toml_refuses_to_print_more_than_fit(paths, capsys):
    """63 playbooks and 3 missing: appended, all 3 would make the policy fail to load. Print none, and say why."""
    from megalodon.cli import main
    path = _without(paths, "sudo-misuse", "privilege-granted", "login-screen-guessing")
    text = path.read_text(encoding="utf-8")
    room = re_.MAX_PLAYBOOKS - len(re_.load_policy(path).playbooks)
    path.write_text(text + "".join(f'\n[[response.playbook]]\nname = "own-{n}"\nrules = ["PORT_SCAN"]\n'
                                   f'min_severity = "HIGH"\nactions = ["notify"]\n' for n in range(room - 1)),
                    encoding="utf-8")
    assert re_.missing_playbooks(path)["room"] == 1
    with pytest.raises(SystemExit) as exit_:
        main(["respond", "missing", "--policy", str(path), "--toml"])
    captured = capsys.readouterr()
    assert exit_.value.code == 2 and captured.out == ""
    assert "the 3 missing default playbooks, appended, would make this policy fail to load" in captured.err
    assert f"up to {re_.MAX_PLAYBOOKS} [[response.playbook]] entries are allowed" in captured.err
    with path.open("a", encoding="utf-8") as policy:              # what `--toml >> policy` appends: nothing
        policy.write(captured.out)
    assert len(re_.load_policy(path).playbooks) == re_.MAX_PLAYBOOKS - 1, "the policy still loads"


def test_toml_refuses_what_would_make_the_policy_too_large(paths, capsys):
    """A policy near the size limit with room for many playbooks: the blocks would push it over, so print none."""
    from megalodon.cli import main
    path = _without(paths, "sudo-misuse")
    text = path.read_text(encoding="utf-8")
    padding = re_.MAX_POLICY_BYTES - len(text.encode("utf-8")) - 100      # 100 bytes left: less than the block
    path.write_text(text + "#" * (padding - 1) + "\n", encoding="utf-8")
    result = re_.missing_playbooks(path)
    assert result["room"] > 1 and result["appendable"] is False and "larger than" in result["refused"]
    with pytest.raises(SystemExit) as exit_:
        main(["respond", "missing", "--policy", str(path), "--toml"])
    captured = capsys.readouterr()
    assert exit_.value.code == 2 and captured.out == "" and "larger than" in captured.err
    with path.open("a", encoding="utf-8") as policy:
        policy.write(captured.out)
    assert re_.load_policy(path).playbooks, "the policy still loads"


def test_what_toml_prints_is_exactly_what_was_checked(paths):
    path = _without(paths, "sudo-misuse", "privilege-granted")
    result = re_.missing_playbooks(path)
    assert result["appendable"] and result["toml"] == "".join("\n" + b["toml"] for b in result["missing"])


def test_toml_prints_them_when_they_just_fit(paths, capsys):
    from megalodon.cli import main
    path = _without(paths, "sudo-misuse", "privilege-granted")
    text = path.read_text(encoding="utf-8")
    room = re_.MAX_PLAYBOOKS - len(re_.load_policy(path).playbooks)
    path.write_text(text + "".join(f'\n[[response.playbook]]\nname = "own-{n}"\nrules = ["PORT_SCAN"]\n'
                                   f'min_severity = "HIGH"\nactions = ["notify"]\n' for n in range(room - 2)),
                    encoding="utf-8")
    with pytest.raises(SystemExit) as exit_:
        main(["respond", "missing", "--policy", str(path), "--toml"])
    out = capsys.readouterr().out
    assert exit_.value.code == 0 and out.count("[[response.playbook]]") == 2
    with path.open("a", encoding="utf-8") as policy:
        policy.write(out)
    assert len(re_.load_policy(path).playbooks) == re_.MAX_PLAYBOOKS


def test_a_missing_policy_is_an_error_not_an_empty_list(tmp_path):
    with pytest.raises(re_.ResponseError):
        re_.missing_playbooks(tmp_path / "none.toml")


def test_a_large_state_is_read_back(paths):
    signals = [network_signal("HOST_SWEEP", f"203.0.{110 + i // 250}.{i % 250 + 1}", row=i, severity="LOW",
                              src=f"10.{i // 250}.{i % 250}.9") for i in range(1500)]
    re_.run(signals=signals, now=NOW, **paths)
    assert Path(paths["state_path"]).stat().st_size > re_.MAX_POLICY_BYTES
    assert re_.run(signals=process_signal(), now=NOW, **paths)["decisions"] == 1


def test_gaps_reported_by_the_source_checks_are_kept(paths, monkeypatch):
    from megalodon import listener_watch, process_network
    monkeypatch.setattr(listener_watch, "check", lambda manifest: {
        "findings": [], "gaps": ["no visible program owns tcp:2024"], "checked_at": ""})
    monkeypatch.setattr(process_network, "review", lambda root="/", with_pids=False: {
        "programs": [], "gaps": ["A socket table was not fully read"]})
    policy = re_.load_policy(paths["policy_path"])
    policy = re_.Policy(**{**policy.__dict__, "sources": {"audit_db": "", "process_review": True,
                                                         "ancestry_allow_file": "", "rootkit_check": False,
                                                         "credential_allow_file": "", "logins_manifest": "",
                                                         "listeners_manifest": "/x/listeners.json"}})
    _signals, gaps = re_.collect(policy, {}, NOW)
    assert gaps == ["process_review: A socket table was not fully read",
                    "listeners: no visible program owns tcp:2024"]


def test_a_finding_that_links_two_incidents_corroborates_both(paths):
    paths["protected"] = {"192.168.1.21", "192.168.1.22"}
    other = "203.0.114.78"
    signals = [network_signal("BEACONING", C2, row=1, src="192.168.1.21"),
               network_signal("BEACONING", other, row=2, src="192.168.1.22"),
               *process_signal(remotes=[f"{C2}:443", f"{other}:443"])]
    re_.run(signals=signals, now=NOW, **paths)
    beacons = [d for d in ledger(paths) if d["signal"]["rule_id"] == "BEACONING"]
    assert [d["incident"]["corroborated"] for d in beacons] == [True, True]
    assert len({d["incident"]["id"] for d in ledger(paths)}) == 1
    assert {a[1] for d in beacons for a in actions(d) if a[0] == "block_address" and a[2] == "would_apply"} == \
        {C2, other}


def test_a_repeated_old_host_finding_keeps_context_but_cannot_renew_action_support(paths):
    host = process_signal(remotes=[f"{C2}:443"])
    re_.run(signals=host, now=NOW, **paths)
    later = NOW + timedelta(minutes=31)
    re_.run(signals=host + [network_signal("BEACONING", C2, row=9)], now=later, **paths)
    beacon = ledger(paths)[-1]
    assert beacon["signal"]["rule_id"] == "BEACONING" and beacon["incident"]["corroborated"] is False
    assert ("block_address", C2, "refused") in actions(beacon)
    assert len(ledger(paths)) == 2, "the repeated host finding is not decided again"


def test_init_writes_the_audit_store_in_full_and_a_missing_one_says_what_to_set(paths, tmp_path, monkeypatch):
    # The scheduled pass runs from another folder than `megalodon run`: a relative path would name nothing there.
    written = re.search(r'^audit_db = "(.*)"$', paths["policy_path"].read_text(), re.M).group(1)
    assert Path(written).is_absolute() and written.endswith("data/megalodon.db")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(re_.ResponseError) as missing:
        re_.network_signals("data/megalodon.db", 0, NOW)
    assert str(tmp_path / "data/megalodon.db") in str(missing.value) and "set audit_db" in str(missing.value)
    with pytest.raises(re_.ResponseError) as absolute:
        re_.network_signals(str(tmp_path / "gone.db"), 0, NOW)
    assert "set audit_db" not in str(absolute.value)


@pytest.mark.parametrize("name", ["\U0001F600", 'a "quoted" \\ folder', "del\x7fhere", "tab\there"])
def test_init_writes_any_folder_as_valid_toml(tmp_path, monkeypatch, name):
    # json.dumps writes \U0001F600 as a surrogate pair, which TOML refuses; DEL must be escaped too.
    folder = tmp_path / name
    folder.mkdir()
    monkeypatch.chdir(folder)
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    assert re_.load_policy(policy).sources["audit_db"] == str(folder / "data/megalodon.db")


def test_a_folder_name_that_is_not_utf8_keeps_the_relative_store(tmp_path, monkeypatch):
    folder = os.path.join(os.fsencode(tmp_path), b"bad\xff")
    os.mkdir(folder)
    monkeypatch.chdir(folder)             # restores the original folder for the tests that follow
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    assert re_.load_policy(policy).sources["audit_db"] == "data/megalodon.db"


def ledger_disk_with_room(monkeypatch, path, room):
    """The ledger's disk with `room` bytes left, as the kernel fills one: a write that does not fit writes what does
    and raises nothing; only the next write fails with ENOSPC."""
    import errno
    real, left = os.write, [room]

    def write(fd, data):
        try:
            target = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            target = ""
        if target != str(path) or left[0] is None:
            return real(fd, data)
        if left[0] <= 0:
            raise OSError(errno.ENOSPC, "No space left on device")
        done = real(fd, bytes(data[:left[0]]))
        left[0] -= done
        return done
    monkeypatch.setattr(os, "write", write)
    return left


def test_a_decision_cut_short_by_a_full_disk_never_hides_the_next_from_enforcement(tmp_path, monkeypatch):
    from megalodon import enforcement
    ledger = tmp_path / "ledger.jsonl"
    re_._append_ledger(ledger, [dict(id="d1")])
    room = ledger_disk_with_room(monkeypatch, ledger, 40)
    with pytest.raises(OSError):
        # The disk fills part way through d2: the pass fails, and the next one writes d2 whole.
        re_._append_ledger(ledger, [dict(id="d2", note="x" * 100)])
    assert ledger.read_bytes().endswith(b"\n"), "what was written of d2 is taken back"
    room[0] = None
    re_._append_ledger(ledger, [dict(id="d3")])
    assert [d["id"] for d in enforcement._decisions(ledger, {})] == ["d1", "d3"]


def test_a_decision_after_a_line_torn_by_a_crash_is_still_read(tmp_path):
    from megalodon import enforcement
    ledger = tmp_path / "ledger.jsonl"
    re_._append_ledger(ledger, [dict(id="d1")])
    with open(ledger, "ab") as stream:
        stream.write(b'{"id":"d2","no')                      # the machine lost power mid-line
    re_._append_ledger(ledger, [dict(id="d3")])
    assert [d["id"] for d in enforcement._decisions(ledger, {})] == ["d1", "d3"]


def full_disk_at(monkeypatch, paths, fails, meanwhile):
    """Fail the pass's first state save ("record"), its observation lines, its decisions, or its last state save,
    calling `meanwhile` first, as another program can run at that moment."""
    import errno
    real_write, real_replace = os.write, os.replace
    files = dict(observations=str(re_.observations_path(paths["ledger"])), decisions=str(paths["ledger"]))
    saves = []

    def write(fd, data):
        if os.readlink(f"/proc/self/fd/{fd}") == files.get(fails):
            meanwhile()
            raise OSError(errno.ENOSPC, "No space left on device")
        return real_write(fd, data)

    def replace(source, target):
        if str(target) == str(paths["state_path"]):
            saves.append(target)
            if (fails, len(saves)) in (("record", 1), ("state", 2)):
                meanwhile()
                raise OSError(errno.ENOSPC, "No space left on device")
        return real_replace(source, target)
    monkeypatch.setattr(os, "write", write)
    monkeypatch.setattr(os, "replace", replace)
    return lambda: (monkeypatch.setattr(os, "write", real_write), monkeypatch.setattr(os, "replace", real_replace))


@pytest.mark.parametrize("fails", ["record", "observations", "decisions", "state"])
def test_a_pass_a_full_disk_stops_part_way_is_finished_once_and_never_taken_back(paths, monkeypatch, fails):
    from megalodon import enforcement
    observations = re_.observations_path(paths["ledger"])
    following, read = {}, []
    # Enforcement reads the ledger as the pass stops; what it read is never taken back from under it.
    restore = full_disk_at(monkeypatch, paths, fails, lambda: read.extend(enforcement._decisions(paths["ledger"],
                                                                                                 following)))
    with pytest.raises(OSError, match="No space"):
        re_.run(signals=process_signal(), now=NOW, **paths)
    restore()
    re_.run(signals=process_signal(), now=NOW + timedelta(minutes=1), **paths)
    read += enforcement._decisions(paths["ledger"], following)
    assert len(ledger(paths)) == 1, "the finding is decided once, and enforcement has one decision to carry out"
    assert [d["decided_at"] for d in read] == [d["decided_at"] for d in ledger(paths)]
    assert len([line for line in observations.read_text().splitlines() if '"finding"' in line]) == 1
    assert "unwritten" not in json.loads(Path(paths["state_path"]).read_text())


def test_decisions_a_full_disk_cuts_short_are_finished_without_hiding_any_from_enforcement(paths, monkeypatch):
    from megalodon import enforcement
    signals = process_signal(exe="/tmp/.cache/one") + process_signal(exe="/tmp/.cache/two")
    probe = dict(paths, ledger=Path(paths["ledger"]).with_name("probe.jsonl"),
                 state_path=Path(paths["state_path"]).with_name("probe.json"))
    re_.run(signals=signals, now=NOW, **probe)
    first = len(Path(probe["ledger"]).read_bytes().splitlines(keepends=True)[0])
    assert len(ledger(probe)) == 2
    room = ledger_disk_with_room(monkeypatch, paths["ledger"], first + 20)
    with pytest.raises(OSError, match="No space"):
        re_.run(signals=signals, now=NOW, **paths)
    following = {}
    read = enforcement._decisions(paths["ledger"], following)
    assert len(read) == 1, "the whole decision the disk took stays where enforcement read it"
    room[0] = None
    re_.run(signals=signals, now=NOW + timedelta(minutes=1), **paths)
    read += enforcement._decisions(paths["ledger"], following)
    assert ledger(paths) == ledger(probe), "the next pass writes the decision cut short and decides nothing again"
    assert read == ledger(probe)
