"""An incident says whether the service it attacked has a security fix waiting, as context that decides nothing.

All attacks, hosts and package lists here are synthetic. Addresses are documentation ranges.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

import pytest

from megalodon import attack_weakness as aw
from megalodon import response_engine as engine
from megalodon import results, security_report, timeline, vuln_check

T0 = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
AT = "2026-12-24T11:00:00Z"
HOST = "192.0.2.10"
NGINX, SSHD = "/usr/sbin/nginx", "/usr/sbin/sshd"


def stamp(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def service(pid, program, *listening, packaged=True):
    return dict(pid=pid, program=program, listening=list(listening), packaged=packaged)


def waiting(pid, program, packages, *listening):
    return dict(rule_id="VULNERABLE_EXPOSED_SERVICE", severity="CRITICAL", subject=f"process:{pid}",
                packages=packages, listening=list(listening), evidence=dict(processes=[dict(pid=pid, program=program)]))


def replaced(pid, program):
    return dict(rule_id="FIX_NOT_RUNNING_EXPOSED", severity="HIGH", subject=f"process:{pid}",
                evidence=dict(processes=[dict(pid=pid, program=program)]))


BOTH = [service(300, NGINX, "0.0.0.0:443"), service(22, SSHD, "0.0.0.0:22", ":::22")]


def vulns(findings=(), services=BOTH, **extra):
    return dict(dict(schema=vuln_check.SCHEMA, manager="apt", lists_age_days=0.5, services=list(services),
                     findings=list(findings), gaps=[], cves=dict(state="unknown")), **extra)


def record(result, at=AT, **extra):
    findings = result["findings"]
    return dict(dict(schema=results.SCHEMA, check="vulns", at=at, ran=True, exit_code=1 if findings else 0,
                     findings=len(findings), severities={}, result=result), **extra)


def weakness(result, *events, now=T0, **extra):
    known = aw.Weakness(record(result, **extra) if result is not None else None, now, {HOST})
    return known.of(list(events))


def event(name="", **entities):
    return dict(kind="finding", entities=entities, **({"service": name} if name else {}))


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(engine, "own_addresses", lambda root="/": {HOST})
    engine.write_default_policy()
    return tmp_path


def ssh_attack(row, source, port=22, dst=HOST):
    """A brute force against one of this host's ports, as the network detector's store holds it."""
    return engine._detection_signal(f"network:{row}", (
        row, stamp(T0), "BRUTE_FORCE", "HIGH", source, dst, f"10 connection attempts to a service/{port} on one host",
        json.dumps(dict(response_target=source, service_port=port))))


# ------------------------------------------------------------------ the step's own test

def test_the_same_attack_ranks_higher_on_the_service_with_a_fix_waiting(home):
    """One attack, twice: on nginx, which waits for a libssl3 fix, and (later, so it would be listed first) on an
    up-to-date sshd. The vulnerable one is listed first, and both keep their severity."""
    results.keep("vulns", vulns([waiting(300, NGINX, ["libssl3"], "0.0.0.0:443")]), 1, now=AT)
    engine.run(signals=[ssh_attack(1, "203.0.113.7", 443)], now=T0, protected={HOST}, internal=())
    engine.run(signals=[ssh_attack(2, "198.51.100.9", 22)], now=T0 + timedelta(minutes=5), protected={HOST},
               internal=())
    first, second = timeline.incidents(now=T0 + timedelta(minutes=10))["incidents"]
    assert first["last"] < second["last"] and first["severity"] == second["severity"] == "HIGH"
    assert (first["weakness"]["state"], second["weakness"]["state"]) == ("fix_waiting", "none_waiting")
    assert first["weakness"]["text"] == (
        f"The attacked service, {NGINX} (listening on 0.0.0.0:443), has a security fix waiting: libssl3 "
        f"(checked {AT}).")
    assert SSHD in second["weakness"]["text"] and "A flaw with no published fix would not show" in \
        second["weakness"]["text"]

    # Without the vulns result the order is the old one: the most recent first. Nothing is called safe.
    results.forget("vulns")
    first, second = timeline.incidents(now=T0 + timedelta(minutes=10))["incidents"]
    assert first["last"] > second["last"]
    assert {first["weakness"]["state"], second["weakness"]["state"]} == {"unknown"}
    assert "has not run here" in first["weakness"]["text"]


def test_severity_still_comes_first(home):
    results.keep("vulns", vulns([waiting(300, NGINX, ["libssl3"], "0.0.0.0:443")]), 1, now=AT)
    worse = ssh_attack(2, "198.51.100.9", 22)
    worse.severity = "CRITICAL"
    engine.run(signals=[ssh_attack(1, "203.0.113.7", 443), worse], now=T0, protected={HOST}, internal=())
    assert [(r["severity"], r["weakness"]["state"]) for r in timeline.incidents(now=T0)["incidents"]] == [
        ("CRITICAL", "none_waiting"), ("HIGH", "fix_waiting")]


# ------------------------------------------------------------------ it decides nothing

def test_a_known_weakness_changes_no_decision(home, tmp_path):
    """The same attack is decided the same with a vulnerable service, a patched one and no result at all: the same
    actions, guards, sources and corroboration, and nothing of the weakness in the engine's own files."""
    told = {}
    for name, found in (("vulnerable", vulns([waiting(300, NGINX, ["libssl3"], "0.0.0.0:443")])),
                        ("patched", vulns()), ("never", None)):
        results.forget("vulns")
        if found is not None:
            results.keep("vulns", found, 1 if found["findings"] else 0, now=AT)
        folder = tmp_path / name
        engine.run(signals=[ssh_attack(1, "203.0.113.7", 443)], now=T0, protected={HOST}, internal=(),
                   ledger=folder / "ledger.jsonl", state_path=folder / "state.json")
        timeline.incidents(now=T0, ledger=folder / "ledger.jsonl")           # showing it writes nothing back
        told[name] = [(folder / f).read_text() for f in ("ledger.jsonl", "observations.jsonl", "state.json")]
    assert told["vulnerable"] == told["patched"] == told["never"]
    decision = json.loads(told["vulnerable"][0])
    assert decision["incident"]["sources"] == ["network"]
    assert "libssl3" not in "".join(told["vulnerable"]) and "weakness" not in "".join(told["vulnerable"])


def test_the_check_is_no_source_and_the_service_is_no_entity(home):
    assert "vulns" not in engine.SOURCES
    named, plain = ssh_attack(1, "203.0.113.7", 443), ssh_attack(1, "203.0.113.7", 443)
    assert named.service == f"{HOST}:443" and HOST not in named.entities["address"]
    plain.service = ""
    assert named.entities == plain.entities and not named.entities["port"]
    assert {k: v for k, v in named.to_dict().items() if k != "service"} == plain.to_dict()
    # Two attackers of one service share only the service: they stay two incidents.
    engine.run(signals=[named, ssh_attack(2, "198.51.100.9", 443)], now=T0, protected={HOST}, internal=())
    assert len(timeline.incidents(now=T0)["incidents"]) == 2


def test_the_fleet_collector_is_sent_neither_the_service_nor_the_weakness(home):
    engine.run(signals=[ssh_attack(1, "203.0.113.7", 443)], now=T0, protected={HOST}, internal=())
    assert any(e.get("service") for e in timeline.events())
    sent = timeline.pending(dict(last_at="", ids=[]))
    assert sent and not any("service" in e or "weakness" in e for e in sent)


# ------------------------------------------------------------------ which service was attacked

@pytest.mark.parametrize("name, state", [
    ("nginx", "fix_waiting"), (NGINX, "fix_waiting"), ("/sbin/nginx", "fix_waiting"), (f"{HOST}:443", "fix_waiting"),
    ("sshd", "none_waiting"), (f"{HOST}:22", "none_waiting"),
    (f"{HOST}:8080", "unknown"), ("apache2", "unknown"),
    ("192.0.2.99:443", "not_named"), ("not-an-address:443", "not_named"),      # another machine's port, seen passing by
])
def test_the_attacked_service_is_matched_by_program_name_or_own_port(name, state):
    found = weakness(vulns([waiting(300, NGINX, ["libssl3"], "0.0.0.0:443")]), event(name))
    assert found["state"] == state and bool(found["text"]) == (state != "not_named")


def test_a_port_bound_to_one_address_matches_only_that_address():
    found = weakness(vulns([waiting(300, NGINX, ["libssl3"], "192.0.2.77:443")],
                           [service(300, NGINX, "192.0.2.77:443")]), event(f"{HOST}:443"))
    assert found["state"] == "unknown"


def test_systemd_holding_a_socket_is_not_the_attacked_service():
    init = "/usr/lib/systemd/systemd"
    held = [service(1, init, "0.0.0.0:22"), service(22, SSHD, "0.0.0.0:22")]
    found = weakness(vulns([waiting(1, init, ["systemd"], "0.0.0.0:22")], held), event(f"{HOST}:22"))
    assert found["state"] == "none_waiting" and [s["program"] for s in found["services"]] == [SSHD]
    found = weakness(vulns([waiting(1, init, ["systemd"], "0.0.0.0:22")], held[:1]), event(f"{HOST}:22"))
    assert found["state"] == "unknown"


def test_a_service_named_as_a_process_is_said_to_be_in_the_incident():
    found = weakness(vulns([waiting(300, NGINX, ["libssl3"], "0.0.0.0:443")]), event(process=[NGINX]))
    assert found["state"] == "fix_waiting" and found["text"].startswith("A service in this incident, /usr/sbin/nginx")
    assert weakness(vulns(), event(process=["/tmp/x"], address=["203.0.113.7"]))["state"] == "not_named"


def test_an_interpreter_is_matched_by_its_process_never_by_its_path():
    python = "/usr/bin/python3.12"
    result = vulns([waiting(500, python, ["python3.12"], "0.0.0.0:8000")], [service(500, python, "0.0.0.0:8000")])
    assert weakness(result, event(process=[python], process_id=[f"900@55:{python}"]))["state"] == "not_named"
    assert weakness(result, event(process=[python], process_id=[f"500@55:{python}"]))["state"] == "fix_waiting"


def test_each_source_names_the_service_it_saw_attacked(monkeypatch):
    from megalodon import web_review
    monkeypatch.setattr(web_review, "WEB_SERVERS", (
        ("nginx", "/var/log/nginx/access.log"), ("apache2", "/var/log/apache2/access.log")))
    finding = dict(rule_id="AUTH_FAILURE_BURST", severity="HIGH", observed_at=stamp(T0), subject="203.0.113.7",
                   message="m", identity="203.0.113.7", evidence=dict(source="203.0.113.7"))
    [signal], _ = engine.auth_signals(dict(findings=[finding]))
    assert signal.service == "sshd"
    local = dict(finding, rule_id="SUDO_FAILURES", evidence=dict(user="eve"))
    [signal], _ = engine.auth_signals(dict(findings=[local]))
    assert signal.service == "" and "service" not in signal.to_dict()
    page = dict(finding, rule_id="WEB_PATH_SCAN")
    for path, name in (("/var/log/nginx/access.log", "nginx"), ("/var/log/apache2/access.log", "apache2"),
                       ("/srv/logs/site.log", ""), (None, "")):
        [signal], _ = engine.web_signals(dict(findings=[page]), path=path)
        assert signal.service == name
    shell = dict(rule_id="SERVICE_SPAWNED_SHELL", severity="HIGH", message="m", evidence=dict(
        program="/usr/bin/dash", pid=9, start=9, service=dict(program=NGINX)))
    [signal] = engine.ancestry_signals(dict(findings=[shell]))
    assert signal.service == NGINX and signal.entities["process"] == {"/usr/bin/dash"}
    logins = dict(findings=[dict(rule_id="LOGIN_NEW_SOURCE", user="a", src_ip="203.0.113.7", when=stamp(T0)),
                            dict(rule_id="SUDO_NEW", user="a", when=stamp(T0))])
    assert [s.service for s in engine.login_signals(logins)] == ["sshd", ""]


@pytest.mark.parametrize("port", [None, 0, 70000, "443", True, 443.0])
def test_a_detection_without_a_real_port_names_no_service(port):
    assert ssh_attack(1, "203.0.113.7", port).service == ""


# ------------------------------------------------------------------ never a false all clear

@pytest.mark.parametrize("change, why", [
    (dict(result=dict(gaps=["3 processes could not be read; run as root to see every service"])), "read everything"),
    (dict(result=dict(manager="dnf")), "only on systems that use apt"),
    (dict(result=dict(lists_age_days=None)), "package lists are out of date"),
    (dict(result=dict(lists_age_days=9.0)), "package lists are out of date"),
    (dict(result=dict(services=[service(22, SSHD, "0.0.0.0:22", packaged=False)])), "package manager"),
    (dict(result=dict(services=[])), "did not match it"),
    (dict(at="2026-12-20T11:00:00Z"), "4 days ago"),
    (dict(at="2026-12-26T11:00:00Z"), "in the future"),
    (dict(at="soon"), "no readable time"),
    (dict(exit_code=2), "read everything"),
    (dict(truncated=True), "read everything"),
])
def test_no_fix_is_never_claimed_from_a_result_that_cannot_say(change, why):
    change = dict(change)
    result = dict(vulns(), **change.pop("result", {}))
    found = weakness(result, event("sshd"), **change)
    assert found["state"] == "unknown" and found["text"].startswith("Cannot tell whether") and why in found["text"]


def test_results_kept_before_services_were_listed_still_tell_what_waits():
    old = vulns([waiting(300, NGINX, ["libssl3"], "0.0.0.0:443")])
    del old["services"]
    assert weakness(old, event("nginx"))["state"] == "fix_waiting"
    assert weakness(old, event("sshd"))["state"] == "unknown"


def test_a_missing_or_untrusted_result_is_unknown():
    assert weakness(None, event("sshd"))["state"] == "unknown"
    known = aw.Weakness(dict(check="vulns", error="vulns.json must be a mode-600 file owned by you"), T0, {HOST})
    assert "cannot be trusted" in known.of([event("sshd")])["text"]


def test_a_fix_last_seen_by_an_earlier_check_stays_with_its_date():
    carried = dict(findings=[dict(finding=waiting(300, NGINX, ["libssl3"], "0.0.0.0:443"),
                                  last_seen="2026-12-22T06:41:00Z")], total=1)
    found = weakness(vulns(gaps=["x"]), event("nginx"), carried=carried)
    assert found["state"] == "fix_waiting" and "last seen 2026-12-22T06:41:00Z" in found["text"]


@pytest.mark.parametrize("result", [
    dict(findings=[None, 3, dict(rule_id="VULNERABLE_EXPOSED_SERVICE"), dict(
        rule_id="VULNERABLE_EXPOSED_SERVICE", evidence=dict(processes=[None, dict(pid="x"), dict(pid=1)]))],
         services=[None, 4, dict(pid="1", program=NGINX), dict(pid=1, program=7)], cves=[1]),
    dict(findings=[], services="x", cves=dict(behind=[None, dict(cves=5, packages=6)])),
])
def test_a_malformed_result_is_unknown_not_a_crash(result):
    assert weakness(result, event("nginx"), event(process=NGINX), event(process_id=["x", 4]))["state"] == "unknown"


# ------------------------------------------------------------------ what it says

def test_the_waiting_cves_are_named_exploited_first_and_rank_first():
    rows = [dict(cve="CVE-2026-0002", kev=None, exploitation="poc", epss=0.4),
            dict(cve="CVE-2026-0001", kev=True, exploitation=None, epss=None)]
    cves = dict(state="compared", behind=[dict(source="openssl", packages=["libssl3", "openssl"], cves=rows),
                                          dict(source="curl", packages=["curl"], cves=[dict(cve="CVE-2026-0009")])])
    used = weakness(vulns([waiting(300, NGINX, ["libssl3:amd64"], "0.0.0.0:443")], cves=cves), event("nginx"))
    assert used["exploited"] and used["services"][0]["cves"] == ["CVE-2026-0001", "CVE-2026-0002"]
    assert "for CVE-2026-0001, CVE-2026-0002; attackers are known to use one of these flaws" in used["text"]
    assert "CVE-2026-0009" not in used["text"]
    plain = weakness(vulns([waiting(300, NGINX, ["libssl3"], "0.0.0.0:443")]), event("nginx"))
    patched, unknown = weakness(vulns(), event("nginx")), weakness(None, event("nginx"))
    assert [aw.order(w) for w in (used, plain, patched, unknown)] == [0, 1, 2, 2]


def test_code_an_update_replaced_asks_for_a_restart():
    found = weakness(vulns([replaced(300, NGINX)]), event("nginx"))
    assert found["state"] == "fix_waiting" and "still runs code an update replaced: restart it" in found["text"]


def test_one_program_with_many_processes_is_said_once():
    found = weakness(vulns([waiting(p, NGINX, ["libssl3"], "0.0.0.0:443") for p in (300, 301, 302)],
                           [service(p, NGINX, "0.0.0.0:443") for p in (300, 301, 302)]), event("nginx"))
    assert len(found["services"]) == 1 and found["text"].count(NGINX) == 1


def test_the_report_and_the_timeline_show_it(home):
    results.keep("vulns", vulns([waiting(300, NGINX, ["libssl3"], "0.0.0.0:443")]), 1, now=AT)
    engine.run(signals=[ssh_attack(1, "203.0.113.7", 443)], now=T0, protected={HOST}, internal=())
    report = security_report.build(now=T0, system=False)
    [incident] = report["incidents"]
    said = incident["weakness"]["text"]
    assert incident["weakness"]["state"] == "fix_waiting" and "libssl3" in said
    assert incident["choices"][0]["label"] == "See what happened, in order"
    assert incident["choices"][-1]["command"] == "megalodon vulns check"
    assert said in security_report.text(report) and said in security_report.page(report)
    shown = timeline.show(incident["incident"], now=T0)
    assert f"weakness: {said}" in timeline.text(shown) and said in timeline.page(shown)
    assert said in timeline.text(timeline.incidents(now=T0))


def test_the_check_lists_the_services_it_looked_at(tmp_path):
    from test_process_network import proc, row, tables
    root = tmp_path / "root"
    (root / "var/lib/dpkg/info").mkdir(parents=True)
    (root / "var/lib/dpkg/status").write_text("")
    (root / "var/lib/dpkg/info/nginx-core.list").write_text("/usr/sbin/nginx\n")
    tables(root, tcp=[row(("0.0.0.0", 443), ("0.0.0.0", 0), "0A", 801), row(("0.0.0.0", 81), ("0.0.0.0", 0), "0A", 802),
                      row(("127.0.0.1", 82), ("0.0.0.0", 0), "0A", 803)])
    for pid, program, inode in ((300, NGINX, 801), (301, "/opt/app/server", 802), (302, NGINX, 803)):
        proc(root, pid, program, [inode])
        (root / f"proc/{pid}/maps").write_text("")
    report = vuln_check.check(str(root), run=lambda argv: ("", ""), release="6.1.0")
    assert report["services"] == [service(300, NGINX, "0.0.0.0:443"),
                                  service(301, "/opt/app/server", "0.0.0.0:81", packaged=False)]
