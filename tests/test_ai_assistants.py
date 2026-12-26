"""AI assistants another device can steer. Every process, account and settings file here is made up; one test starts a
real process under an assistant's name."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone

import pytest

from megalodon import advisor, ai_assistants as ai, response_engine as engine, security_report

if not sys.platform.startswith("linux"):
    pytest.skip("reads Linux /proc", allow_module_level=True)

CODEX = "/home/a/.codex/packages/app-server-daemon/releases/0.180.0-x86_64-unknown-linux-musl/bin/codex"


def row(kind="claude", account="andy", said=(), pid=10, program="/home/andy/.local/bin/claude"):
    return dict(kind=kind, account=account, pid=pid, said=set(said), program=program)


def look(*rows, configured=(), allowed_file="/nonexistent/allow.json"):
    return ai.check(found=(list(rows)), configured=list(configured), allowed_file=allowed_file)


def rules(report):
    return [(f["rule_id"], f["severity"]) for f in report["findings"]]


def said(*argv, exe=""):
    known = ai.recognise(list(argv), exe)
    return None if known is None else (known[0], ai.modes(*known))


# The Codex daemon's line is the one codex-cli 0.180.0 started; the others follow each tool's own help or guide.
@pytest.mark.parametrize("argv, kind, modes", [
    (["claude", "remote-control"], "claude", {"remote"}),
    (["/home/a/.local/bin/claude", "rc", "--name", "x"], "claude", {"remote"}),
    (["claude", "--model", "opus", "--remote-control", "My Project"], "claude", {"remote"}),
    (["claude", "--rc"], "claude", {"remote"}),
    (["claude", "remote-control", "--permission-mode", "bypassPermissions"], "claude", {"remote", "unasked"}),
    (["claude", "--rc", "--dangerously-skip-permissions"], "claude", {"remote", "unasked"}),
    ([CODEX, "app-server", "--remote-control", "--listen", "unix://", "--managed-daemon"], "codex", {"remote"}),
    (["codex", "remote-control", "--no-daemon"], "codex", {"remote"}),
    (["codex", "app-server", "--listen", "ws://0.0.0.0:4500"], "codex", {"remote", "port", "port_no_login"}),
    (["codex", "app-server", "--listen=ws://[::]:4500", "--ws-auth", "capability-token"], "codex", {"remote", "port"}),
    (["agy", "--remote-control"], "gemini", {"remote"}),
    (["agy", "remote-control", "start", "--name", "pc"], "gemini", {"remote"}),
])
def test_a_remote_mode_on_the_command_line_is_seen(argv, kind, modes):
    assert said(*argv) == (kind, modes)


@pytest.mark.parametrize("argv", [
    ["claude"], ["claude", "-p", "explain rc and remote-control to me"], ["claude", "--", "--rc"],
    ["claude", "mcp", "serve"], ["claude", "--name", "rc"],
    ["codex"], ["codex", "exec", "remote-control"], ["codex", "--remote", "ws://10.0.0.5:4500"],
    ["codex", "app-server"], ["codex", "app-server", "--listen", "ws://127.0.0.1:4500"],
    ["codex", "app-server", "--listen", "ws://[::1]:4500"], ["codex", "app-server", "daemon", "pid-update-loop"],
    ["codex", "remote-control", "stop"], ["agy", "remote-control", "status"], ["agy", "remote-control", "stop"],
    ["grok"], ["grok", "-p", "/remote"],
])
def test_ordinary_use_is_no_finding(argv):
    kind, modes = said(*argv)
    assert not modes
    report = look(row(kind, said=modes))
    assert not report["findings"] and report["assistants"][0]["remote_control"] == "cannot_tell"
    assert report["assistants"][0]["look"]


def test_an_assistant_is_known_by_the_name_it_was_started_under():
    claude = "/home/a/.local/share/claude/versions/2.1.358"
    assert ai.recognise([claude, "--rc"], claude) == ("claude", ["--rc"])
    # Claude's program is also its own search tool: these are words to search for.
    assert ai.recognise(["ugrep", "claude", "remote-control"], claude) is None
    assert ai.recognise(["timeout", "9", "claude", "remote-control"], "/usr/bin/timeout") is None
    script = "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"
    assert ai.recognise(["node", "--no-warnings", script, "remote-control"], "/usr/bin/node") == ("claude", ["remote-control"])
    assert ai.recognise(["node", "/srv/app/server.js", "claude"], "/usr/bin/node") is None
    assert ai.recognise(["/usr/local/bin/artex-runner"], "/usr/local/bin/artex-runner") == ("artex", [])
    assert ai.recognise([], "") is None


@pytest.mark.parametrize("signs, expected", [
    ({"remote"}, ("AI_REMOTE_CONTROL", "LOW")),
    ({"remote", "no_terminal"}, ("AI_REMOTE_CONTROL_STANDING", "MEDIUM")),
    ({"remote", "root"}, ("AI_REMOTE_CONTROL_STANDING", "MEDIUM")),
    ({"remote", "port"}, ("AI_CONTROL_PORT", "MEDIUM")),
    ({"remote", "port", "port_no_login"}, ("AI_CONTROL_PORT", "HIGH")),
    ({"remote", "unasked", "no_terminal"}, ("AI_REMOTE_CONTROL_NO_APPROVALS", "HIGH")),
    ({"remote", "unasked", "temporary"}, ("AI_REMOTE_CONTROL_OUT_OF_PLACE", "HIGH")),
    ({"remote", "service_account"}, ("AI_REMOTE_CONTROL_OUT_OF_PLACE", "HIGH")),
])
def test_what_makes_a_remote_mode_worth_a_look(signs, expected):
    report = look(row(said=signs))
    assert rules(report) == [expected]
    # Without a remote mode the same signs are no finding: they say how an ordinary tool was started.
    assert not look(row(said=signs - {"remote"}))["findings"]


def test_signs_of_two_processes_are_not_added_up():
    report = look(row(said={"remote"}), row(pid=11, said={"unasked", "no_terminal", "temporary"}))
    assert rules(report) == [("AI_REMOTE_CONTROL", "LOW")]
    assert report["findings"][0]["evidence"]["pids"] == [10]


def test_no_finding_says_someone_is_connected_or_attacking():
    for rule, (_severity, _techniques, meaning) in ai.RULES.items():
        assert "attacker" not in meaning.lower() and "is connected" not in meaning
        if rule not in ("AI_REMOTE_CONTROL_OUT_OF_PLACE", "AI_ATTACK_AGENT"):
            assert ai.LEAD in meaning
    report = look(row(said={"remote"}))
    assert "not that anyone is connected" in report["note"] and report["action_authority"] == "none"
    assert report["findings"][0]["turn_off"] == ai.ASSISTANTS["claude"]["off"]


def test_a_program_named_like_artex_is_reported_and_can_be_allowed(tmp_path):
    allow = tmp_path / "allow.json"
    rows = [row("artex", said={"no_terminal"}, program="/usr/local/bin/artex-runner")]
    assert rules(look(*rows, allowed_file=allow)) == [("AI_ATTACK_AGENT", "HIGH")]
    ai.allow("artex:andy", allow)
    assert not look(*rows, allowed_file=allow)["findings"]


def test_allowing_one_use_does_not_hide_a_worse_one(tmp_path):
    allow = tmp_path / "x/allow.json"
    first = look(row(said={"remote", "no_terminal"}))["findings"][0]
    assert first["allow_as"] == "claude:andy"
    ai.allow(first["allow_as"], allow)
    assert stat.S_IMODE(allow.stat().st_mode) == 0o600
    quiet = look(row(said={"remote", "no_terminal"}), allowed_file=allow)
    assert not quiet["findings"] and quiet["allowed"][0]["key"] == "claude:andy"
    assert rules(look(row(account="eve", said={"remote"}), allowed_file=allow)) == [("AI_REMOTE_CONTROL", "LOW")]
    worse = look(row(said={"remote", "unasked"}), allowed_file=allow)["findings"][0]
    assert worse["allow_as"] == "claude:andy:no-approvals"
    ai.allow(worse["allow_as"], allow)
    assert not look(row(said={"remote", "unasked"}), allowed_file=allow)["findings"]
    odd = look(row(said={"remote", "unasked", "temporary"}), allowed_file=allow)["findings"][0]
    assert odd["rule_id"] == "AI_REMOTE_CONTROL_OUT_OF_PLACE" and odd["allow_as"] is None


@pytest.mark.parametrize("entry", ["claude", "claude:", "bard:andy", "claude:andy:", "claude:andy:all", "claude:andy:port",
                                   "artex:andy:no-approvals", "claude:a b", "claude:andy:port:x", ""])
def test_an_unknown_allow_entry_is_refused(tmp_path, entry):
    with pytest.raises(ai.AssistantError):
        ai.allow(entry, tmp_path / "allow.json")


def test_an_allow_file_another_account_could_write_is_not_trusted(tmp_path):
    allow = tmp_path / "allow.json"
    ai.allow("claude:andy", allow)
    allow.chmod(0o666)
    report = look(row(said={"remote"}), allowed_file=allow)
    assert report["findings"] and any("refusing to trust" in gap for gap in report["gaps"])
    allow.chmod(0o600)
    allow.write_text('{"schema": "megalodon-ai-assistants-allow-v1", "allowed": [7]}')
    assert look(row(said={"remote"}), allowed_file=allow)["findings"]


def put(root, path, text):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)


def test_settings_say_whether_a_remote_mode_starts_by_itself_or_is_off(tmp_path):
    put(tmp_path, "home/a/.claude/settings.json", '{"remoteControlAtStartup": true, "env": {"TOKEN": "hush"}}')
    put(tmp_path, "home/b/.claude/settings.json", '{"remoteControlAtStartup": true, "disableRemoteControl": true}')
    put(tmp_path, "home/a/.grok/config.toml", "[features]\nremote_control = false\n")
    put(tmp_path, "home/b/.config/systemd/user/antigravity-cli-daemon.service", "[Service]\n")
    put(tmp_path, "home/b/.config/systemd/user/default.target.wants/antigravity-cli-daemon.service", "[Service]\n")
    put(tmp_path, "home/b/.grok/config.toml", "[features\n")
    found, gaps = ai.settings(tmp_path, homes=[("a", "/home/a"), ("b", "/home/b"), ("c", "/home/c")])
    assert found == [("claude", "a", "on"), ("grok", "a", "off"), ("claude", "b", "off"), ("gemini", "b", "on")]
    assert len(gaps) == 1 and "config.toml could not be understood" in gaps[0]
    report = look(row("grok", "a"), configured=found)
    assert rules(report) == [("AI_REMOTE_CONTROL_STANDING", "MEDIUM")] * 2
    assert {f["subject"] for f in report["findings"]} == {"claude:a", "gemini:b"}
    assert next(a for a in report["assistants"] if a["account"] == "a" and "Grok" in a["assistant"])["remote_control"] == "off"
    assert "hush" not in json.dumps([report, found])


def test_a_service_file_that_does_not_start_by_itself_is_no_finding(tmp_path):
    put(tmp_path, "home/a/.config/systemd/user/antigravity-cli-daemon.service", "[Service]\n")
    (tmp_path / "home/b/.config/systemd/user").mkdir(parents=True)
    (tmp_path / "home/b/.config/systemd/user/antigravity-cli-daemon.service").symlink_to("/dev/null")
    found, gaps = ai.settings(tmp_path, homes=[("a", "/home/a"), ("b", "/home/b")])
    assert found == [("gemini", "a", "cannot_tell"), ("gemini", "b", "off")] and not gaps
    report = look(configured=found)
    assert not report["findings"]
    assert [(a["account"], a["remote_control"]) for a in report["assistants"]] == [("a", "cannot_tell")]


def test_accounts_past_the_limit_are_named_as_a_gap(tmp_path):
    homes = [(f"u{n}", f"/home/u{n}") for n in range(ai.MAX_HOMES + 1)]
    put(tmp_path, f"home/u{ai.MAX_HOMES}/.claude/settings.json", '{"remoteControlAtStartup": true}')
    found, gaps = ai.settings(tmp_path, homes=homes)
    assert not found and len(gaps) == 1 and str(len(homes)) in gaps[0]


def test_an_account_with_no_entry_is_read_by_its_home_or_named_as_a_gap(tmp_path, monkeypatch):
    def nobody(uid):
        raise KeyError(uid)
    monkeypatch.setattr(ai.os, 'geteuid', lambda: 1001)
    monkeypatch.setattr(ai.os, 'getuid', lambda: 1001)
    monkeypatch.setattr(ai.pwd, 'getpwuid', nobody)
    (tmp_path / 'h/.claude').mkdir(parents=True)
    (tmp_path / 'h/.claude/settings.json').write_text('{"remoteControlAtStartup": true}')
    monkeypatch.setenv('HOME', '/h')
    assert ai.settings(tmp_path) == ([('claude', '1001', 'on')], [])
    monkeypatch.delenv('HOME')
    found, gaps = ai.settings(tmp_path)
    assert found == [] and len(gaps) == 1 and '1001' in gaps[0]


def test_a_settings_file_that_is_no_file_is_a_gap_and_never_waits(tmp_path):
    (tmp_path / "home/a/.claude").mkdir(parents=True)
    os.mkfifo(tmp_path / "home/a/.claude/settings.json")
    found, gaps = ai.settings(tmp_path, homes=[("a", "/home/a")])
    assert not found and len(gaps) == 1


def fake(root, pid, argv, *, exe, tty=34816, cgroup="0::/user.slice"):
    base = root / "proc" / str(pid)
    base.mkdir(parents=True)
    (base / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
    os.symlink(exe, base / "exe")
    (base / "stat").write_text(f"{pid} (a ) b) S 1 {pid} {pid} {tty} " + "0 " * 40)
    (base / "cgroup").write_text(cgroup + "\n")


def test_the_process_list_gives_signs_and_keeps_no_argument(tmp_path):
    fake(tmp_path, 5, ["claude", "remote-control", "--name", "secret-project"], exe="/tmp/x/claude")
    fake(tmp_path, 6, ["/opt/a/agy"], exe="/opt/a/agy", tty=0,
         cgroup="0::/user.slice/user-1000.slice/user@1000.service/app.slice/antigravity-cli-daemon.service")
    fake(tmp_path, 7, ["vim", "claude"], exe="/usr/bin/vim")
    (tmp_path / "proc/8").mkdir()
    rows, gaps = ai.processes(tmp_path)
    assert [r["pid"] for r in rows] == [5, 6] and not gaps
    assert {"remote", "temporary"} <= rows[0]["said"] and "no_terminal" not in rows[0]["said"]
    assert {"remote", "service", "no_terminal"} <= rows[1]["said"]
    assert "secret-project" not in repr(rows) + json.dumps(ai.check(tmp_path, configured=[]))


@pytest.mark.parametrize("argv, cwd, program, temporary", [
    (["/usr/bin/node", "/tmp/x/claude", "--rc"], "/home/a", "/tmp/x/claude", True),
    (["node", "./claude", "--rc"], "/tmp/x", "/tmp/x/claude", True),
    (["/usr/bin/node", "/usr/lib/claude", "--rc"], "/tmp", "/usr/lib/claude", False),
    # Started under a bare name: a folder among its arguments is not where it runs from.
    (["claude", "--rc", "--add-dir", "/tmp/x"], "/tmp", "/usr/bin/node", False),
])
def test_an_interpreted_assistant_is_placed_by_its_script(tmp_path, argv, cwd, program, temporary):
    fake(tmp_path, 5, argv, exe="/usr/bin/node")
    os.symlink(cwd, tmp_path / "proc/5/cwd")
    (found,), gaps = ai.processes(tmp_path)
    assert not gaps and "remote" in found["said"]
    assert found["program"] == program and ("temporary" in found["said"]) == temporary


def test_a_real_process_under_an_assistants_name_is_found():
    process = subprocess.Popen(["claude", "-c", "read x", "--rc"], executable="/bin/bash", stdin=subprocess.PIPE)
    try:
        for _ in range(50):
            rows = [r for r in ai.processes()[0] if r["pid"] == process.pid]
            if rows:
                break
            time.sleep(0.1)
        assert rows and rows[0]["kind"] == "claude" and "remote" in rows[0]["said"]
    finally:
        process.communicate(b"\n", timeout=10)


def test_the_response_engine_gets_no_target():
    report = look(row(said={"remote", "unasked", "temporary"}))
    signal, = engine.assistant_signals(report)
    assert signal.source in engine.SOURCES and not any(signal.entities.values())
    assert "\nai_assistants = true\n" in engine.DEFAULT_POLICY_TEXT


def test_an_unchanged_assistant_keeps_its_incident():
    state, now = {}, datetime(2026, 12, 25, 12, tzinfo=timezone.utc)
    for account, minutes in (("a", 0), ("a", 5), ("a", 10), ("b", 10)):
        report = look(row(said={"remote", "unasked"}, account=account))
        engine.correlate(state, engine.assistant_signals(report), now + timedelta(minutes=minutes), 60)
    assert [len(i["signals"]) for i in state["incidents"]] == [1, 1]
    assert state["incidents"][0]["last_seen"] == "2026-12-25T12:10:00Z"


def test_the_advice_is_calm_unless_it_is_out_of_place():
    def advice(rule, severity):
        return advisor.advise(advisor.make_case("linux", [(rule, severity, 1, 1)]))
    calm = advice("AI_REMOTE_CONTROL", "LOW")
    assert calm["level"] == "watch" and [s["id"] for s in calm["steps"]] == ["was_it_you", "check_ai_account", "end_remote_ai"]
    assert advice("AI_REMOTE_CONTROL_NO_APPROVALS", "HIGH")["level"] == "look_today"
    assert advice("AI_REMOTE_CONTROL_OUT_OF_PLACE", "HIGH")["level"] == "act_now"
    assert set(ai.RULES) <= set(advisor.SIGNS)


def test_the_report_offers_the_switch_and_the_allowance_not_containment():
    finding = look(row(said={"remote", "unasked"}))["findings"][0]
    choices = security_report._choices("assistants", finding, finding["rule_id"], finding["subject"])
    assert [c["choice"] for c in choices] == ["look", "fix", "expected"]
    assert choices[-1]["command"] == "megalodon assistants allow claude:andy:no-approvals"


def test_only_medium_and_above_is_sent(monkeypatch, capsys):
    from megalodon import cli
    sent = []
    monkeypatch.setattr(cli, "_alert_dispatcher", lambda args: type("D", (), dict(submit=lambda self, n: sent.extend(n)))())
    monkeypatch.setattr(cli, "_keep", lambda *a, **k: None)
    check = ai.check
    for signs, count in (({"remote"}, 0), ({"remote", "no_terminal"}, 1)):
        report = look(row(said=signs))
        monkeypatch.setattr(ai, "check", lambda report=report: report)
        assert cli._assistants(cli.build_parser().parse_args(["assistants", "check", "--alert"])) == 1
        assert len(sent) == count
        monkeypatch.setattr(ai, "check", check)
    assert "your own use" in repr(sent[0])
    capsys.readouterr()
