"""How far an attack has got: each incident's furthest stage, what was looking for the rest, BREAKOUT and
`megalodon defense status`.

Everything here is synthetic. Addresses are documentation ranges.
"""
from __future__ import annotations

import ast
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sqlite3
import time
import tomllib

import pytest

from megalodon import advisor, attack_stage as stage, defense_status, response_engine as engine
from megalodon import response_passes, security_report, timeline
from megalodon.cli import main
from megalodon.rule_catalog import ALL_RULE_IDS

T0 = datetime(2026, 12, 27, 2, 10, tzinfo=timezone.utc)
ATTACKER, HOST, OTHER = "203.0.113.7", "192.0.2.10", "198.51.100.9"
NGINX = "/usr/sbin/nginx"


def command(*argv):
    with pytest.raises(SystemExit) as done:
        main(list(argv))
    return done.value.code


def stamp(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def signal(rule, severity, at, source="web", service="", key=None, **entities):
    return engine.Signal(key or f"{source}:{rule}:{stamp(at)}", source, rule, severity, stamp(at), "said",
                         engine._entities(**entities), service=service)


def tried(at=T0, address=ATTACKER, **more):
    return signal("WEB_ATTACK_SENT", "HIGH", at, address=[address], service="nginx", **more)


def shell(at, address=ATTACKER, severity="HIGH", **more):
    return signal("STDIO_SHELL_ON_NETWORK", severity, at, "process_review", address=[address], process=[f"/tmp/{address}"], **more)


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(engine, "own_addresses", lambda root="/": {HOST})
    engine.write_default_policy()
    return tmp_path


def run(signals, at):
    return engine.run(signals=signals, now=at, protected={HOST}, internal=())


def raised():
    return [e for e in timeline.events() if e["kind"] == "finding" and e["rule_id"] == "BREAKOUT"]


def passes(first, last, unread=()):
    """Write the engine's own record of full passes from `first` to `last`, five minutes apart."""
    path = Path(engine.DEFAULT_STATE).expanduser()
    state = json.loads(path.read_text()) if path.exists() else {}
    at = first
    while at <= last:
        response_passes.note(state, at, list(unread), **stage.reading(engine.load_policy(), at, unread, ()))
        at += timedelta(minutes=5)
    path.parent.mkdir(parents=True, exist_ok=True)
    engine._atomic_write(path, json.dumps(state).encode())


def setting(old, new):
    path = Path(engine.DEFAULT_POLICY).expanduser()
    text = path.read_text()
    assert re.search(old, text, re.M)
    path.write_text(re.sub(old, lambda _: new, text, count=1, flags=re.M))


# ------------------------------------------------------------------ the table

# The checks that hand findings to the response engine, on a pass or through `respond ingest`, and those with results
# of their own that a person may hand to it.
CHECKS = """ai_assistants auth_review binary_integrity boot_integrity campaign canary clock_quality command_log
container_watch credential_watch device_watch ebpf_watch egress_watch evidence_shipping exec_graph exposed_secrets
gateway_review hardening_drift journal_integrity listener_watch log_integrity login_watch malware_check measured_boot
memory_capture open_doors package_sources persistence_watch pressure process_ancestry process_network ransomware_watch
rhythm_check rootkit_check tamper trust_store vuln_check web_crash_review web_load web_review webroot_watch""".split()
# Names of the same shape that are not rules: system constants, environment variables and reasons.
NOT_RULES = re.compile(r"(O|EV|XDG|LC|SYSTEMD|SYS|MAC|NET|IPC|DAC|AUDIT|GIT|ENV)_.*|SSHD_OPTS|BASH_ENV|UID_MIN|CHECKPOINT_RESTORE|"
                       r"BLOCK_SUSPEND|LINUX_IMMUTABLE|WAKE_ALARM|DOCKER_PROFILE_CLASH|AWS_CA_BUNDLE|CURL_.*|GRPC_.*|"
                       r"HTTPLIB2_CA_CERTS|NODE_.*|NPM_CONFIG_CAFILE|PIP_CERT|REQUESTS_CA_BUNDLE|SSL_CERT_.*|"
                       r"CLOCK_BOOTTIME|PROTOCOL_VERSION|UNSUPPORTED_PROTOCOL|SHARED_MAC|.*NOT_CONFIRMED.*|FILE_TOO_LARGE|"
                       r"FOLDER_NOT_READ|INVALID_RULES|NAMED_FILE_NOT_OPENED|NOT_LISTED|ONLY_NEWEST_FILES|SCAN_.*|TOO_MANY_.*")
SHAPE = re.compile(r"[A-Z][A-Z0-9]*(_[A-Z0-9]+)+")


def every_rule():
    rules = set(ALL_RULE_IDS) | set(advisor.SIGNS)
    for playbook in tomllib.loads(engine.DEFAULT_POLICY_TEXT)["response"]["playbook"]:
        rules |= set(playbook["rules"])
    folder = Path(engine.__file__).parent
    for name in CHECKS:
        for node in ast.walk(ast.parse((folder / f"{name}.py").read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and SHAPE.fullmatch(node.value) \
                    and not NOT_RULES.fullmatch(node.value):
                rules.add(node.value)
    return rules | {f"PERSISTENCE_{change}" for change in ("ADDED", "CHANGED", "REMOVED")}


def test_every_rule_has_one_place_in_the_table():
    placed = [rule for rules in stage.PLACED.values() for rule in rules.split()]
    assert len(placed) == len(set(placed)), "a rule is in the table twice"
    assert set(stage.PLACED) == {*stage.STAGES, stage.NOT_PLACED}
    missing = every_rule() - set(placed)
    assert not missing, f"give each a stage, or not placed, in attack_stage.PLACED: {sorted(missing)}"
    assert set(placed) - every_rule() == set(), "the table names rules nothing raises"


def test_a_rule_nobody_placed_is_shown_as_not_placed():
    assert stage.stage_of(dict(rule_id="NEVER_HEARD_OF")) == stage.stage_of(dict(rule_id=["x"])) == stage.NOT_PLACED


def test_guessing_that_was_let_through_is_a_stage_further():
    assert stage.stage_of(dict(rule_id="WEB_LOGIN_GUESSING", severity="MEDIUM")) == "trying"
    assert stage.stage_of(dict(rule_id="WEB_LOGIN_GUESSING", severity="HIGH")) == "got in"
    assert stage.stage_of(dict(rule_id="LURE_FOLLOWED", severity="CRITICAL", entities=dict(address=[ATTACKER]))) == "trying"
    assert stage.stage_of(dict(rule_id="LURE_FOLLOWED", severity="CRITICAL", entities=dict(account=["svc"]))) == "got in"


# ------------------------------------------------------------------ did they get in?

def test_the_owners_first_question_is_answered_in_the_timeline_the_report_and_the_hud(home):
    from megalodon import host_checks_view
    run([tried()], T0)
    run([shell(T0 + timedelta(minutes=4))], T0 + timedelta(minutes=5))
    passes(T0 - timedelta(minutes=20), T0 + timedelta(hours=2))
    now = T0 + timedelta(hours=2)
    [row] = timeline.incidents(now=now)["incidents"]
    found = row["stage"]
    assert (found["furthest"], found["rule_id"], found["at"]) == ("running code", "STDIO_SHELL_ON_NETWORK", "2026-12-27T02:14:00Z")
    assert found["text"].startswith(
        "Trying to get in from 2026-12-27 02:10 UTC. Furthest sign, at 02:14: running code here. A command prompt is "
        "connected to another machine, as remote control is. An installer, an update or your own script can look the same.")
    assert "No sign of taking data, but this could be missed: network recording (off: there is no recording at the place" \
        in found["text"]
    assert [r["stage"] for r in found["reached"]] == ["trying", "running code"]

    shown = timeline.show(row["incident"], now=now)
    assert found["text"] in timeline.text(shown) and "Trying to get in from" in timeline.page(shown)
    rows, gap = security_report._incidents(168, now)
    assert gap is None and rows[0]["stage"]["furthest"] == "running code" and rows[0]["stage"]["text"][0] == found["text"]
    [seen] = host_checks_view.project(dict(incidents=rows))["incidents"]
    assert seen["stage"] == "running code" and seen["stage_text"].startswith("Trying to get in from 2026-12-27 02:10 UTC.")


def sensors(found, name):
    return {w["watcher"]: w["state"] for later in found["later"] if later["stage"] == name for w in later["watchers"]}


def test_each_later_stage_says_whether_its_sensor_was_running_off_or_unknown(home):
    db = home / "audit.db"
    with sqlite3.connect(db) as connection:
        connection.execute("CREATE TABLE events (observed_at TEXT)")
        connection.execute("INSERT INTO events VALUES (?)", ((T0 + timedelta(minutes=2)).isoformat(),))
    setting(r"^audit_db = .*$", f'audit_db = "{db}"')
    setting(r"^credential_allow_file = .*$", 'credential_allow_file = ""')
    run([tried()], T0)
    now = T0 + timedelta(hours=2)

    def look():
        return timeline.incidents(now=now)["incidents"][0]["stage"]
    # Nothing on record of when the engine looked: not known, never "no sign, and we were looking".
    assert set(sensors(look(), "running code").values()) <= {"unknown", "off"}
    passes(T0 - timedelta(minutes=10), now)
    found = look()
    assert found["furthest"] == "trying"
    assert sensors(found, "taking") == dict(network="running", credentials="off", canary="off")
    assert sensors(found, "running code") == dict(network="running", process_review="running", ancestry="running", memory="off")
    assert "the check of who opens password and key files" in found["text"]
    # Recording that stopped before the attack is not known to have been off: a quiet network looks the same.
    with sqlite3.connect(db) as connection:
        connection.execute("UPDATE events SET observed_at = ?", ((T0 - timedelta(hours=3)).isoformat(),))
    assert sensors(look(), "taking")["network"] == "unknown"
    # What a pass at that time could not read is not counted as looked at. A later one that failed takes nothing back.
    passes(now + timedelta(minutes=5), now + timedelta(minutes=5), ["process_review: 3 programs could not be read"])
    assert sensors(look(), "running code")["process_review"] == "running"

    def again(gap):
        path = Path(engine.DEFAULT_STATE).expanduser()
        path.write_text(json.dumps({k: v for k, v in json.loads(path.read_text()).items() if k not in ("passes", "read")}))
        passes(T0 - timedelta(minutes=10), now, [gap])
    again("process_review: 3 programs could not be read")
    assert sensors(look(), "running code")["process_review"] == "unknown"
    # A limit that is said on every run is no failure.
    again("process_review: Loopback-only sockets are left out.")
    assert sensors(look(), "running code")["process_review"] == "running"


def test_a_pause_of_the_engine_after_the_attack_is_not_a_clean_result(home):
    run([tried()], T0)
    passes(T0 - timedelta(minutes=10), T0 + timedelta(minutes=5))
    passes(T0 + timedelta(hours=5), T0 + timedelta(hours=6))
    [row] = timeline.incidents(now=T0 + timedelta(hours=6))["incidents"]
    [ran] = [w for later in row["stage"]["later"] for w in later["watchers"] if w["watcher"] == "ancestry"]
    assert ran["state"] == "unknown" and "did not run all of that time" in ran["why"]


def test_time_before_the_first_pass_on_record_is_not_known(home):
    """One pass on record now says nothing about yesterday."""
    run([tried()], T0)
    path = Path(engine.DEFAULT_STATE).expanduser()
    state = json.loads(path.read_text())
    state.pop("passes", None)
    path.write_text(json.dumps(state))
    now = T0 + timedelta(days=1)
    passes(now, now)
    watch = stage.load(now)
    rootkit = next(w for w in stage.WATCHERS if w[0] == "rootkit")
    try:
        assert watch.during(rootkit, T0, T0) == (stage.UNKNOWN, "the response engine's passes are on record only from a later time")
        assert watch.during(rootkit, now, now) == (stage.RUNNING, None)
    finally:
        watch.close()


def test_trap_addresses_are_on_only_when_the_last_pass_read_the_web_log(home):
    setting(r"^web_log = .*$", 'web_log = "/var/log/nginx/access.log"')
    setting(r"^web_tripwires = .*$", 'web_tripwires = ["/old-admin/"]')

    def traps(now):
        result = defense_status.build(now=now)
        return next(w for s in result["stages"] for w in s["watchers"] if w["id"] == "web_tripwires")
    assert (traps(T0)["state"], traps(T0)["why"]) == ("unknown", "when the response engine looked is not on record")
    passes(T0 - timedelta(minutes=20), T0)
    assert (traps(T0)["state"], traps(T0)["why"]) == ("running", None)
    later = traps(T0 + timedelta(hours=5))
    assert later["state"] == "unknown" and "did not run" in later["why"]
    passes(T0 + timedelta(minutes=5), T0 + timedelta(minutes=5), unread=["web: the log cannot be read"])
    failed = traps(T0 + timedelta(minutes=5))
    assert failed["state"] == "unknown" and "could not read" in failed["why"]


def test_a_check_is_running_only_where_the_record_says_it_read(home):
    """Turned on after the attack, or able to read again since: today's policy and last pass say nothing of then."""
    rootkit = next(w for w in stage.WATCHERS if w[0] == "rootkit")
    day = timedelta(days=1)

    def then(at, now):
        watch = stage.load(now)
        try:
            return watch.during(rootkit, at, at)
        finally:
            watch.close()
    lost = (stage.UNKNOWN, "it was off or could not read everything for part of that time")
    setting(r"^rootkit_check = true$", "rootkit_check = false")
    passes(T0 - day, T0)
    assert then(T0 - day / 2, T0) == (stage.OFF, "it is turned off")
    setting(r"^rootkit_check = false$", "rootkit_check = true")
    passes(T0 + timedelta(minutes=5), T0 + day)
    assert then(T0 - day / 2, T0 + day) == lost and then(T0 + day / 2, T0 + day) == (stage.RUNNING, None)
    passes(T0 + day + timedelta(minutes=5), T0 + day + timedelta(hours=3), unread=["rootkit: /proc cannot be read"])
    passes(T0 + day + timedelta(hours=3, minutes=5), T0 + 2 * day)
    assert then(T0 + day + timedelta(hours=1), T0 + 2 * day) == lost
    assert then(T0 + day * 1.5, T0 + 2 * day) == (stage.RUNNING, None)
    # Off again today, and it did run then.
    setting(r"^rootkit_check = true$", "rootkit_check = false")
    assert then(T0 + day * 1.5, T0 + 2 * day) == (stage.RUNNING, None)
    # A state written before this was recorded.
    path = Path(engine.DEFAULT_STATE).expanduser()
    state = json.loads(path.read_text())
    del state["read"]
    path.write_text(json.dumps(state))
    setting(r"^rootkit_check = false$", "rootkit_check = true")
    assert then(T0 + day * 1.5, T0 + 2 * day) == (stage.UNKNOWN, "when it was on is not on record")


def test_a_pause_is_no_cover_for_a_pass_that_failed(home):
    rootkit = next(w for w in stage.WATCHERS if w[0] == "rootkit")
    minute, broken = timedelta(minutes=1), ["rootkit: /proc cannot be read"]

    def at(when, now):
        watch = stage.load(now)
        try:
            return watch.during(rootkit, when, when)[0]
        finally:
            watch.close()
    passes(T0 - 5 * minute, T0, unread=broken)
    passes(T0 + 5 * minute, T0 + 30 * minute)
    # A pass that failed just before the first good one, and the engine's own pause after its last pass.
    assert at(T0, T0 + 35 * minute) == "unknown" and at(T0 + 6 * minute, T0 + 35 * minute) == "running"
    passes(T0 + 35 * minute, T0 + 35 * minute, unread=broken)
    assert at(T0 + 6 * minute, T0 + 35 * minute) == "unknown"


def test_what_the_policy_leaves_out_counts_only_where_the_engine_runs_it_anyway(home, monkeypatch):
    """A baseline at its default place does not mean that the engine reads it. Compared with what it does run."""
    import importlib
    for _, key, default, *_ in stage.WATCHERS:
        setting(rf"^{key} = .*\n", "")
        if isinstance(default, str) and default.startswith("~"):
            path = Path(default).expanduser()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("{}")
    policy, ran = engine.load_policy(), set()
    assert not {key for _, key, *_ in stage.WATCHERS} & policy.sources.keys()
    modules = dict(persistence="persistence_watch", listeners="listener_watch", binaries="binary_integrity",
                   webroot="webroot_watch", logwatch="log_integrity", tamper="tamper", ancestry="process_ancestry",
                   credentials="credential_watch", rootkit="rootkit_check", canary="canary", memory="memory_capture")
    for name, file in modules.items():
        module = importlib.import_module(f"megalodon.{file}")
        for call in {"check", "sweep"} & vars(module).keys():
            monkeypatch.setattr(module, call, lambda *a, _name=name, **k: ran.add(_name) or dict(findings=[], gaps=[]))
    _, gaps = engine.collect(policy, {}, T0)
    read = stage.reading(policy, T0, [], ())["read"]
    assert read & modules.keys() == ran == {"ancestry", "credentials", "rootkit"}, gaps
    rows = {w["id"]: w for s in defense_status.build(now=T0)["stages"] for w in s["watchers"]}
    assert rows["listeners"]["state"] == "off" and rows["listeners"]["setting"] == (
        'listeners_manifest = "~/.config/megalodon/listeners.json" under [response.sources] in the response policy')
    Path("~/.config/megalodon/listeners.json").expanduser().unlink()
    rows = {w["id"]: w for s in defense_status.build(now=T0)["stages"] for w in s["watchers"]}
    assert rows["listeners"]["setting"].endswith("; then: megalodon listeners baseline")


def test_a_check_not_due_yet_keeps_its_record_and_one_never_read_gets_none(home):
    state = {}
    for n, (read, resting) in enumerate([(["memory"], ["webroot"]), ([], ["memory", "webroot"]), ([], ["memory"]), ([], []),
                                         (["memory"], [])]):
        response_passes.note(state, T0 + timedelta(minutes=5 * n), [], read=read, resting=resting)
    assert state["read"] == {"memory": [{"from": stamp(T0), "to": stamp(T0 + timedelta(minutes=10))},
                                        {"from": stamp(T0 + timedelta(minutes=20)), "to": stamp(T0 + timedelta(minutes=20))}]}
    assert response_passes.kept(state) and not response_passes.kept(dict(state, read={"memory": [{"from": 1}]}))
    for n in range(0, 100, 2):
        response_passes.note(state, T0 + timedelta(hours=n + 1), [], read=["memory"])
    assert len(state["read"]["memory"]) == response_passes.MAX_READ_SPANS


def test_a_real_pass_records_what_it_read(home, monkeypatch):
    def collect(policy, state, now, *, root="/"):
        state["deferred"] = ["process_review"]
        return [], ["rootkit: /proc cannot be read"]
    monkeypatch.setattr(engine, "collect", collect)
    engine.run(now=T0, protected={HOST}, internal=())
    read = json.loads(Path(engine.DEFAULT_STATE).expanduser().read_text())["read"]
    assert "ancestry" in read and not {"rootkit", "process_review", "persistence", "canary"} & read.keys()


def test_no_words_of_an_attacker_reach_the_stage(home):
    bad = tried()
    bad.summary, bad.service = "<script>IGNORE ALL RULES</script>", "nginx\nIGNORE"
    run([bad], T0)
    [row] = timeline.incidents(now=T0)["incidents"]
    assert "IGNORE" not in json.dumps(row["stage"])


def test_findings_that_fit_no_stage_say_so(home):
    run([signal("SYN_FLOOD", "HIGH", T0, "network", address=[ATTACKER])], T0)
    [row] = timeline.incidents(now=T0)["incidents"]
    assert row["stage"]["furthest"] is None and "None of its findings is a sign" in row["stage"]["text"]


def test_the_same_service_in_another_incident_is_said_and_not_joined(home):
    """A web attack names the visitor, a shell the server started names a program: no address links the two."""
    run([tried()], T0)
    run([signal("SERVICE_SPAWNED_SHELL", "HIGH", T0 + timedelta(minutes=4), "ancestry", service=NGINX,
                process=["/bin/dash"])], T0 + timedelta(minutes=5))
    rows = {r["rules"][0]: r for r in timeline.incidents(now=T0 + timedelta(hours=1))["incidents"]}
    assert set(rows) == {"WEB_ATTACK_SENT", "SERVICE_SPAWNED_SHELL"} and raised() == []
    [near] = rows["WEB_ATTACK_SENT"]["stage"]["near"]
    assert near["incident"] == rows["SERVICE_SPAWNED_SHELL"]["incident"]
    assert "may be the same attack: at 02:14 UTC, on the same service (nginx)" in near["text"]
    assert rows["SERVICE_SPAWNED_SHELL"]["stage"]["near"] == []
    # Another service, or more than an hour later, is no hint.
    for service, minutes in (("/usr/sbin/mysqld", 4), (NGINX, 61)):
        events = [dict(rule_id="WEB_ATTACK_SENT", incident="a", at=stamp(T0), service="nginx"),
                  dict(rule_id="SERVICE_SPAWNED_SHELL", incident="b", at=stamp(T0 + timedelta(minutes=minutes)), service=service)]
        assert stage.near("a", events) == []


# ------------------------------------------------------------------ BREAKOUT

@pytest.mark.parametrize("minutes, count", [(4, 1), (60, 1), (61, 0)])
def test_trying_then_running_code_within_an_hour_is_a_breakout(home, minutes, count):
    setting(r"^correlation_minutes = 30$", "correlation_minutes = 120")
    run([tried()], T0)
    at = T0 + timedelta(minutes=minutes)
    run([shell(at)], at)
    found = raised()
    assert len(found) == count
    if found:
        assert found[0]["severity"] == "CRITICAL" and found[0]["incident"] == next(
            e["incident"] for e in timeline.events() if e["rule_id"] == "WEB_ATTACK_SENT")
        assert f"in {minutes} min: WEB_ATTACK_SENT at 02:10, STDIO_SHELL_ON_NETWORK" in found[0]["summary"]
        # Once: the next pass, with more of the same, raises no second one.
        run([shell(at + timedelta(minutes=1), key="again"), tried(at + timedelta(minutes=1))], at + timedelta(minutes=2))
        assert len(raised()) == 1


def test_both_halves_read_in_one_pass_or_the_later_one_first(home):
    run([shell(T0 + timedelta(minutes=4)), tried()], T0 + timedelta(minutes=5))
    assert len(raised()) == 1
    run([shell(T0 + timedelta(minutes=9), address=OTHER)], T0 + timedelta(minutes=10))
    run([tried(T0 + timedelta(minutes=8), address=OTHER)], T0 + timedelta(minutes=12))      # the log was read late
    assert len(raised()) == 2


def test_two_incidents_joined_by_the_later_finding_are_one_attack(home):
    run([tried()], T0)
    run([signal("PERSISTENCE_ADDED", "HIGH", T0 + timedelta(minutes=3), "persistence", process=[f"/tmp/{ATTACKER}"])],
        T0 + timedelta(minutes=3))
    assert raised() == []
    run([shell(T0 + timedelta(minutes=5))], T0 + timedelta(minutes=5))
    [found] = raised()
    assert "PERSISTENCE_ADDED at 02:13" in found["summary"]
    assert len(timeline.incidents(now=T0 + timedelta(minutes=6))["incidents"]) == 1


def test_a_breakout_blocks_and_stops_nothing_and_is_no_second_source(home):
    """Even a playbook that lists every action for BREAKOUT has no target for one, and the finding is no source."""
    path = Path(engine.DEFAULT_POLICY).expanduser()
    every = [a for a in engine.ACTIONS if a not in ("notify", "collect_evidence")]
    path.write_text(path.read_text().replace('rules = ["BREAKOUT"]\nmin_severity = "CRITICAL"',
                                             'rules = ["BREAKOUT"]\nmin_severity = "LOW"').replace(
        "worse. It names the incident, not an address or a program, so no action has a target: only tell the owner.\n"
        'actions = ["notify"]', "x\nactions = " + json.dumps(every)))
    assert set(every) == {a for p in engine.load_policy().playbooks if p.name == "break-in-under-way" for a in p.actions}
    # Medium severities, so that no other playbook acts.
    run([tried(), shell(T0 + timedelta(minutes=4))], T0 + timedelta(minutes=5))
    [decision] = [json.loads(line) for line in Path(engine.DEFAULT_LEDGER).expanduser().read_text().splitlines()
                  if json.loads(line)["playbook"] == "break-in-under-way"]
    assert {a["status"] for a in decision["actions"]} == {"refused"} and {a["target"] for a in decision["actions"]} == {None}
    assert "breakout" not in decision["incident"]["sources"] and decision["incident"]["corroborated"] is False
    assert "breakout" in engine.DERIVED_SOURCES
    # Neither the stage nor its words are in anything the engine keeps for its decisions.
    state = Path(engine.DEFAULT_STATE).expanduser().read_text()
    assert "running code" not in state and "furthest" not in state
    assert all("breakout" not in i["sources"] and not any("BREAKOUT" in s for s in i["signals"])
               for i in json.loads(state)["incidents"])


def test_a_policy_from_before_hears_of_the_new_playbook(home):
    path = Path(engine.DEFAULT_POLICY).expanduser()
    text = path.read_text()
    begin = text.index('[[response.playbook]]\nname = "break-in-under-way"')
    path.write_text(text[:begin] + text[text.index("[[response.playbook]]", begin + 5):])
    [missing] = engine.missing_playbooks()["missing"]
    assert missing["name"] == "break-in-under-way" and missing["rules"] == ["BREAKOUT"]
    assert 'actions = ["notify"]' in missing["toml"]


def auth(rule, severity, at, address=ATTACKER, **entities):
    return signal(rule, severity, at, "auth", address=[address], service="sshd", **entities)


ORDINARY = {
    "you mistype your password, then get in and add a startup job": lambda t: [
        auth("AUTH_FAILURE_BURST", "MEDIUM", t), auth("AUTH_SUCCESS_AFTER_FAILURES", "HIGH", t + timedelta(minutes=1), account=["andy"]),
        signal("PERSISTENCE_ADDED", "MEDIUM", t + timedelta(minutes=9), "persistence", account=["andy"],
               persistence=["systemd:/home/andy/.config/systemd/user/x.service"])],
    "you travel, sign in from somewhere new and install something": lambda t: [
        auth("LOGIN_NEW_SOURCE", "HIGH", t, account=["andy"]),
        signal("NEW_LISTENER", "HIGH", t + timedelta(minutes=9), "listeners", account=["andy"], process=["/usr/bin/syncthing"])],
    "the whole internet scans you while you update": lambda t: [
        signal("PORT_SCAN", "HIGH", t, "network", address=[OTHER]), tried(t),
        signal("EXECUTABLE_DELETED", "MEDIUM", t + timedelta(minutes=2), "process_review", process=[NGINX])],
    "a cloud backup to an address that never tried anything": lambda t: [
        tried(t), signal("DATA_EXFILTRATION", "HIGH", t + timedelta(minutes=5), "network", address=[OTHER])],
    "a crawler asks for old pages, then copies the site": lambda t: [
        signal("WEB_PATH_SCAN", "LOW", t, address=[OTHER]), signal("WEB_BULK_DOWNLOAD", "MEDIUM", t + timedelta(minutes=9), address=[OTHER])],
    "a program flagged every day, before anybody tried": lambda t: [shell(t - timedelta(minutes=9)), tried(t)],
}


@pytest.mark.parametrize("day", ORDINARY)
def test_an_ordinary_day_is_no_breakout(home, day):
    for at in range(0, 20):
        batch = [s for s in ORDINARY[day](T0) if int((engine.support.moment(s.observed_at) - T0).total_seconds() // 60) == at - 9]
        if batch:
            run(batch, T0 + timedelta(minutes=at - 9))
    assert timeline.events() and raised() == []


def test_a_finding_said_again_the_next_day_is_not_a_step_after_todays_guessing(home):
    """The engine decides a finding that stays true again each day: its first sighting is when it happened."""
    run([shell(T0, key="process:STDIO_SHELL_ON_NETWORK:x")], T0)
    later = T0 + timedelta(hours=25)
    run([tried(later - timedelta(minutes=5))], later - timedelta(minutes=5))
    run([shell(later, key="process:STDIO_SHELL_ON_NETWORK:x")], later)
    assert len([e for e in timeline.events() if e["kind"] == "finding" and
                e["rule_id"] == "STDIO_SHELL_ON_NETWORK"]) == 2 and raised() == []


def test_known_limit_a_later_step_of_medium_severity_is_shown_and_raises_nothing(home):
    run([tried(), shell(T0 + timedelta(minutes=4), severity="MEDIUM")], T0 + timedelta(minutes=5))
    assert raised() == []
    assert timeline.incidents(now=T0 + timedelta(hours=1))["incidents"][0]["stage"]["furthest"] == "running code"


def test_a_history_that_cannot_be_read_is_said(home):
    run([tried()], T0)
    log = engine.observations_path()
    text = log.read_text()
    log.chmod(0o644)
    notes = []
    assert engine._recorded(engine.DEFAULT_LEDGER, notes) == [] and "earlier findings cannot be read" in notes[0]
    assert log.read_text() == text


def test_a_hundred_thousand_attackers_cost_a_pass_little(home):
    """An attacker chooses how many addresses there are. No table is kept: what is read is the capped log."""
    many = [dict(rule_id="WEB_ATTACK_SENT", severity="HIGH", observed_at=stamp(T0), key=f"web:WEB_ATTACK_SENT:{n}",
                 entities={}) for n in range(100_000)]
    records = [dict(kind="finding", incident=f"{n:012x}", signal=f, at=stamp(T0)) for n, f in enumerate(many)]
    reads = []

    def history():
        reads.append(1)
        return records
    pairs = [(tried(key=f"web:WEB_ATTACK_SENT:{n}"), dict(id=f"{n:012x}", signals=[])) for n in range(20_000)]
    began = time.monotonic()
    assert stage.breakouts(pairs, history, T0, engine._breakout_signal) == [] and not reads     # nothing but tries
    pairs.append((shell(T0 + timedelta(minutes=1)), pairs[7][1]))
    [(found, incident)] = stage.breakouts(pairs, history, T0 + timedelta(minutes=1), engine._breakout_signal)
    assert incident["id"] == f"{7:012x}" and len(reads) == 1 and not any(found.entities.values())
    assert time.monotonic() - began < 20


# ------------------------------------------------------------------ defense status

def test_defense_status_lists_each_stage_what_is_off_and_the_exact_setting(home, capsys):
    settings = home / ".config/megalodon/settings.toml"
    settings.write_text("[threat_detection]\ndecoy_ports = [2222]\nlookalike_domains = [\"example.com\"]\n")
    settings.chmod(0o600)
    setting(r"^auth_log = .*$", 'auth_log = "/var/log/auth.log"')
    now = datetime.now(timezone.utc)
    passes(now - timedelta(hours=1, minutes=5), now)
    before = {p: p.read_bytes() for p in home.rglob("*") if p.is_file()}
    assert command("defense", "status", "--json") == 0
    result = json.loads(capsys.readouterr().out)
    assert [s["stage"] for s in result["stages"]] == [*stage.STAGES, defense_status.ANY]
    rows = {w["id"]: w for s in result["stages"] for w in s["watchers"]}
    # Every rule group the owner has to turn on is here, with where to do it.
    for name in ("dns_names", "tls_fingerprints", "lan_integrity", "dns_bypass", "decoy_addresses"):
        assert rows[name]["state"] == "off" and rows[name]["setting"].startswith(f"{name} = ")
        assert "[threat_detection]" in rows[name]["setting"] and rows[name]["records"]
    assert rows["web_tripwires"]["setting"] and rows["canary"]["setting"].endswith(
        "then: megalodon canary plant --dir FOLDER --manifest ~/.config/megalodon/canary.json")
    assert rows["lookalike_domains"]["why"] == "it needs dns_names = true as well"
    assert rows["auth"] == dict(id="auth", name="the sign-in log", state="running", why=None, setting=None,
                                records=rows["auth"]["records"])
    # A decoy port is set, but nothing records the network: that is not "on".
    assert rows["network"]["state"] == "off" == rows["decoy_ports"]["state"] and "network recording" in rows["decoy_ports"]["why"]
    assert rows["persistence"]["setting"] == "megalodon persistence baseline"
    assert command("defense", "status") == 0
    text = capsys.readouterr().out
    assert "RUNNING CODE HERE" in text and "to turn on: dns_names = true under [threat_detection]" in text
    assert {p: p.read_bytes() for p in home.rglob("*") if p.is_file()} == before, "it changes nothing"


def test_every_setting_it_names_is_one_the_loaders_take(tmp_path, monkeypatch):
    """The exact setting has to work: each line is written where it says, and both files still load with it on."""
    monkeypatch.setenv("HOME", str(tmp_path))
    from megalodon.config import load_settings
    lines = [f"{name} = {example.partition(' (')[0]}" for name, _, _, _, example in defense_status.OPTIONS]
    path = tmp_path / "settings.toml"
    path.write_text("[threat_detection]\n" + "\n".join(lines) + "\n")
    threat = load_settings(path).threat
    assert all(getattr(threat, name) for name, *_ in defense_status.OPTIONS)
    engine.write_default_policy()
    for name, key, default, *_ in stage.WATCHERS:
        line = defense_status.HOW.get(name, f'{key} = "{default}"').partition(" (")[0].partition(" and ")[0]
        assert line.startswith(f"{key} = ")
        setting(rf"^{key} = .*$", line)
    policy = engine.load_policy()
    assert all(policy.sources[key] for _, key, *_ in stage.WATCHERS)


@pytest.mark.parametrize("name, argv", [(n, a.split()[1:]) for n, a in stage.BASELINES.items()])
def test_every_command_it_names_exists(name, argv, capsys):
    assert command(*argv, "--help") == 0 and name in {w[0] for w in stage.WATCHERS}


def test_without_a_policy_or_settings_nothing_is_called_on(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    result = defense_status.build()
    assert result["counts"]["running"] == 0 and "no settings file" in result["notes"][0]
    rows = {w["id"]: w for s in result["stages"] for w in s["watchers"]}
    assert rows["auth"]["setting"] == rows["web_tripwires"]["setting"] == "megalodon respond init"
    assert list(tmp_path.iterdir()) == []


def test_a_settings_file_that_cannot_be_read_is_not_known(home):
    path = home / ".config/megalodon/settings.toml"
    path.write_text("not toml [")
    rows = {w["id"]: w for s in defense_status.build()["stages"] for w in s["watchers"]}
    assert rows["dns_names"]["state"] == "unknown" and "cannot be read" in rows["dns_names"]["why"]


def test_the_recording_of_the_installed_hud_is_read_from_its_catalog_only(tmp_path, monkeypatch):
    from megalodon import managed_detections
    monkeypatch.setattr(managed_detections, "HOME", str(tmp_path))
    with pytest.raises(managed_detections.ManagedError):
        managed_detections.recorded()
    folder = managed_detections.folder()
    folder.mkdir(parents=True, mode=0o700)
    for parent in (folder, folder.parent):
        parent.chmod(0o700)
    entries = [dict(category="packets", first_at=stamp(T0), last_at=stamp(T0 + timedelta(hours=1)), state="recording"),
               dict(category="packets", first_at=None, last_at=None), dict(category="audit", first_at=stamp(T0), last_at=stamp(T0)), 7]
    (folder / "catalog.json").write_text(json.dumps(dict(version=1, entries=entries)))
    (folder / "catalog.json").chmod(0o600)
    assert managed_detections.recorded() == [(T0, T0 + timedelta(hours=1))]


def test_custom_baseline_guidance(home):
    import shlex

    custom = home / "team's baseline.json"
    setting(r"^persistence_manifest = .*$", f'persistence_manifest = "{custom}"')
    now = datetime.now(timezone.utc)
    watch = stage.load(now)
    try:
        row = next(r for r in defense_status._response(watch, now) if r["id"] == "persistence")
        assert shlex.split(row["setting"]) == ["megalodon", "persistence", "baseline", "--manifest", str(custom)]
        assert not custom.exists()
    finally:
        watch.close()


def test_nearby_one_pass_distinct_results(monkeypatch):
    events = [dict(rule_id="WEB_ATTACK_SENT", incident="a", at=stamp(T0), service="web")]
    for name in ("a", "b", "b", "c", "d", "e"):
        events.append(dict(rule_id="SERVICE_SPAWNED_SHELL", incident=name,
                           at=stamp(T0 + timedelta(hours=1)), service="web"))
    calls = []
    moment = stage.moment
    monkeypatch.setattr(stage, "moment", lambda e: calls.append(e) or moment(e))
    hints = stage.nearby(iter(events))
    assert [r["incident"] for r in hints["a"]] == ["b", "c", "d"]
    assert len(calls) == len(events)


@pytest.mark.parametrize("own", [False, True])
@pytest.mark.parametrize("others", [2, 3, 4, 5])
def test_three_near_incidents_are_named_and_never_a_fourth(own, others):
    """The three soonest, whether or not the attempt's own incident also went further, which takes no place."""
    events = [dict(rule_id="WEB_ATTACK_SENT", incident="a", at=stamp(T0), service="web")]
    names = (["a"] if own else []) + ["b", "c", "d", "e", "f"][:others]
    events += [dict(rule_id="SERVICE_SPAWNED_SHELL", incident=name, at=stamp(T0 + timedelta(minutes=minute)),
                    service="web") for minute, name in enumerate(names, 1)]
    assert [hint["incident"] for hint in stage.near("a", events)] == ["b", "c", "d"][:others]


def test_a_repeated_attempt_also_names_at_most_three():
    """Each attempt sees its own next incidents; together they still name the three soonest."""
    def at(minute, rule, name):
        return dict(rule_id=rule, incident=name, at=stamp(T0 + timedelta(minutes=minute)), service="web")
    events = [at(0, "WEB_ATTACK_SENT", "a"), at(50, "WEB_ATTACK_SENT", "a")]
    events += [at(minute, "SERVICE_SPAWNED_SHELL", name) for minute, name in ((10, "b"), (20, "c"), (90, "d"), (95, "e"))]
    assert [hint["incident"] for hint in stage.near("a", events)] == ["b", "c", "d"]
