"""A process-review flag the owner reviewed and allowed is left out, only while the program file is the one allowed."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import secrets
import stat

import pytest

from megalodon import response_engine as re_

NOW = datetime(2026, 11, 30, 3, 0, tzinfo=timezone.utc)


@pytest.fixture
def program(tmp_path):
    path = tmp_path / "apps" / "agent"
    path.parent.mkdir()
    path.write_bytes(secrets.token_bytes(4096))          # made here; no real program is read
    path.chmod(0o755)
    return path


def review(*rows):
    """A process review as `process_network.review` gives it, fed to the engine as values."""
    return {"reviewed_at": "2026-11-30T03:00:00Z", "programs": [
        {"program": os.path.basename(exe), "executable": exe, "flags": list(flags),
         "remotes": ["192.0.2.10:443"], "flag_processes": {f: [f"{4000 + i}@77"] for i, f in enumerate(flags)}}
        for exe, flags in rows], "gaps": []}


def rules(signals):
    return sorted((s.rule_id, next(iter(s.entities["process"]))) for s in signals)


def test_allowing_pins_the_program_file_in_an_owner_only_list(tmp_path, program):
    allow = tmp_path / "process-allow.json"
    result = re_.allow_process(str(program), "PIPED_TO_SHELL", path=allow)
    assert result["entries"] == 1 and len(result["sha256"]) == 64
    assert stat.S_IMODE(allow.stat().st_mode) == 0o600
    document = json.loads(allow.read_text(encoding="utf-8"))
    assert document == {"schema": "megalodon-process-allow-v1",
                        "allow": [{"program": str(program), "flag": "PIPED_TO_SHELL", "sha256": result["sha256"]}]}
    assert re_.load_process_allow(allow) == {(str(program), "PIPED_TO_SHELL"): result["sha256"]}


def test_an_allowed_flag_is_left_out_and_listed_and_nothing_else_is(tmp_path, program):
    allow = tmp_path / "process-allow.json"
    re_.allow_process(str(program), "PIPED_TO_SHELL", path=allow)
    other = tmp_path / "apps" / "other"
    other.write_bytes(secrets.token_bytes(64))
    left_out = []
    signals = re_.process_signals(review((str(program), ["PIPED_TO_SHELL", "STDIO_ON_NETWORK"]),
                                         (str(other), ["PIPED_TO_SHELL"])),
                                  re_.load_process_allow(allow), left_out)
    assert rules(signals) == [("PIPED_TO_SHELL", str(other)), ("STDIO_ON_NETWORK", str(program))]
    assert left_out == [f"PIPED_TO_SHELL {program}"]


def test_a_changed_program_file_is_flagged_again(tmp_path, program):
    allow = tmp_path / "process-allow.json"
    re_.allow_process(str(program), "PIPED_TO_SHELL", path=allow)
    with open(program, "ab") as stream:
        stream.write(b"\0")
    left_out = []
    signals = re_.process_signals(review((str(program), ["PIPED_TO_SHELL"])), re_.load_process_allow(allow), left_out)
    assert rules(signals) == [("PIPED_TO_SHELL", str(program))] and left_out == []


def test_a_program_replaced_by_a_link_to_the_allowed_file_is_flagged_again(tmp_path, program):
    allow = tmp_path / "process-allow.json"
    re_.allow_process(str(program), "PIPED_TO_SHELL", path=allow)
    kept = tmp_path / "kept"
    program.rename(kept)
    program.symlink_to(kept)
    signals = re_.process_signals(review((str(program), ["PIPED_TO_SHELL"])), re_.load_process_allow(allow))
    assert rules(signals) == [("PIPED_TO_SHELL", str(program))]


@pytest.mark.parametrize("program_path, flag, error", [("agent", "PIPED_TO_SHELL", "absolute path"),
                                                       (None, "NOT_A_FLAG", "must be one of"),
                                                       ("/nonexistent/agent", "PIPED_TO_SHELL", "could not be read"),
                                                       ("DIR", "PIPED_TO_SHELL", "could not be read")])
def test_allow_refuses_what_it_cannot_pin(tmp_path, program, program_path, flag, error):
    target = {None: str(program), "DIR": str(tmp_path)}.get(program_path, program_path)
    with pytest.raises(re_.ResponseError, match=error):
        re_.allow_process(target, flag, path=tmp_path / "process-allow.json")
    assert not (tmp_path / "process-allow.json").exists()


@pytest.mark.parametrize("damage", ["group-writable", "not json", "other schema", "unknown flag", "short digest",
                                    "relative program"])
def test_an_allow_list_that_cannot_be_trusted_is_refused(tmp_path, program, damage):
    allow = tmp_path / "process-allow.json"
    digest = re_.allow_process(str(program), "PIPED_TO_SHELL", path=allow)["sha256"]
    entry = {"program": str(program), "flag": "PIPED_TO_SHELL", "sha256": digest}
    document = {"schema": "megalodon-process-allow-v1", "allow": [entry]}
    if damage == "group-writable":
        allow.chmod(0o620)
    elif damage == "not json":
        allow.write_text("{", encoding="utf-8")
    else:
        if damage == "other schema":
            document["schema"] = "megalodon-process-allow-v0"
        elif damage == "unknown flag":
            entry["flag"] = "NOT_A_FLAG"
        elif damage == "short digest":
            entry["sha256"] = digest[:40]
        else:
            entry["program"] = "agent"
        allow.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(re_.ResponseError):
        re_.load_process_allow(allow)


def test_no_allow_list_allows_nothing(tmp_path):
    assert re_.load_process_allow(tmp_path / "absent.json") == {}


def _policy(tmp_path, allow_file):
    policy_path = tmp_path / "policy.toml"
    re_.write_default_policy(policy_path, replace=True)
    policy = re_.load_policy(policy_path)
    sources = {"audit_db": "", "process_review": True, "ancestry_allow_file": "", "rootkit_check": False,
               "credential_allow_file": "", "logins_manifest": ""}
    if allow_file is not None:
        sources["process_allow_file"] = allow_file
    return re_.Policy(**{**policy.__dict__, "sources": sources})


def test_a_pass_leaves_out_the_allowed_flag_and_says_so(tmp_path, program, monkeypatch):
    from megalodon import process_network
    allow = tmp_path / "process-allow.json"
    re_.allow_process(str(program), "PIPED_TO_SHELL", path=allow)
    monkeypatch.setattr(process_network, "review", lambda root="/", with_pids=False: review(
        (str(program), ["PIPED_TO_SHELL"])))
    state = {}
    signals, gaps = re_.collect(_policy(tmp_path, str(allow)), state, NOW)
    assert signals == [] and gaps == [] and state["allowed"] == [f"PIPED_TO_SHELL {program}"]
    state = {}
    signals, _ = re_.collect(_policy(tmp_path, ""), state, NOW)
    assert rules(signals) == [("PIPED_TO_SHELL", str(program))] and state["allowed"] == [], '"" allows none'


def test_a_pass_with_an_untrusted_allow_list_allows_nothing_and_says_why(tmp_path, program, monkeypatch):
    from megalodon import process_network
    allow = tmp_path / "process-allow.json"
    re_.allow_process(str(program), "PIPED_TO_SHELL", path=allow)
    allow.chmod(0o666)
    monkeypatch.setattr(process_network, "review", lambda root="/", with_pids=False: review(
        (str(program), ["PIPED_TO_SHELL"])))
    signals, gaps = re_.collect(_policy(tmp_path, str(allow)), {}, NOW)
    assert rules(signals) == [("PIPED_TO_SHELL", str(program))]
    assert gaps == [f"process_allow: {allow} must be a regular file owned by you and writable only by you"]


def test_a_policy_without_the_setting_reads_the_default_allow_list(tmp_path, program, monkeypatch):
    from megalodon import process_network
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    re_.allow_process(str(program), "PIPED_TO_SHELL")
    assert (home / ".config/megalodon/process-allow.json").exists()
    monkeypatch.setattr(process_network, "review", lambda root="/", with_pids=False: review(
        (str(program), ["PIPED_TO_SHELL"])))
    state = {}
    signals, _ = re_.collect(_policy(tmp_path, None), state, NOW)
    assert signals == [] and state["allowed"] == [f"PIPED_TO_SHELL {program}"]


def test_the_default_policy_names_the_allow_list(tmp_path):
    policy_path = tmp_path / "policy.toml"
    re_.write_default_policy(policy_path)
    assert re_.load_policy(policy_path).sources["process_allow_file"] == "~/.config/megalodon/process-allow.json"


def test_respond_run_lists_what_it_left_out(tmp_path, program, monkeypatch):
    from megalodon import process_network
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    re_.allow_process(str(program), "PIPED_TO_SHELL")
    monkeypatch.setattr(process_network, "review", lambda root="/", with_pids=False: review(
        (str(program), ["PIPED_TO_SHELL"])))
    policy_path = tmp_path / "policy.toml"
    re_.write_default_policy(policy_path)
    text = policy_path.read_text(encoding="utf-8")
    start, end = text.index("[response.sources]"), text.index("[response.source_minutes]")
    lines = []
    for line in text[start:end].splitlines():          # only the sources, not the intervals named after them
        name = line.split(" = ")[0]
        if name.endswith(("_manifest", "_file", "audit_db", "auth_log", "web_log")) and name != "process_allow_file":
            line = f'{name} = ""'
        lines.append("rootkit_check = false" if name == "rootkit_check" else line)
    text = text[:start] + "\n".join(lines) + "\n" + text[end:]
    policy_path.write_text(text, encoding="utf-8")
    result = re_.run(policy_path=policy_path, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
                     now=NOW, protected=set())
    assert result["allowed"] == [f"PIPED_TO_SHELL {program}"] and result["signals"] == 0
    assert "allowed" not in json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))


def test_the_cli_allows_and_refuses(tmp_path, program, capsys):
    from megalodon.cli import main
    allow = tmp_path / "process-allow.json"

    def code(*argv):
        with pytest.raises(SystemExit) as exit_:
            main(list(argv))
        return exit_.value.code
    assert code("respond", "allow", str(program), "--flag", "PIPED_TO_SHELL", "--file", str(allow)) == 0
    assert json.loads(capsys.readouterr().out)["flag"] == "PIPED_TO_SHELL"
    assert code("respond", "allow", str(program), "--flag", "NOT_A_FLAG", "--file", str(allow)) != 0
    assert "must be one of" in capsys.readouterr().err
