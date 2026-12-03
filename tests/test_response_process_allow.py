"""A process-review flag the owner reviewed and allowed is left out, only while the process runs the file allowed."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
import secrets
import signal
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


def running(path):
    """The SHA-256 the review would give the file a process runs: here, the file now at the path."""
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def review(*rows):
    """A process review as `process_network.review` gives it, fed to the engine as values. Each row is (path, flags),
    with the running file's hash taken from the file at the path, or (path, flags, sha256, hash_status)."""
    out = []
    for row in rows:
        exe, flags = row[:2]
        digest, status = row[2:] if len(row) == 4 else (running(exe), "hashed")
        out.append({"program": os.path.basename(exe), "executable": exe, "flags": list(flags),
                    "remotes": ["192.0.2.10:443"], "sha256": digest, "hash_status": status,
                    "flag_processes": {f: [f"{4000 + i}@77"] for i, f in enumerate(flags)}})
    return {"reviewed_at": "2026-11-30T03:00:00Z", "programs": out, "gaps": []}


class within:
    """Fails the test, rather than hanging it, if the block takes longer than `seconds`."""
    def __init__(self, seconds):
        self.seconds = seconds

    def __enter__(self):
        def stop(*_):
            raise AssertionError(f"still blocked after {self.seconds} s")
        self.previous = signal.signal(signal.SIGALRM, stop)
        signal.alarm(self.seconds)

    def __exit__(self, *exc):
        signal.alarm(0)
        signal.signal(signal.SIGALRM, self.previous)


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


def test_a_process_running_a_changed_file_is_flagged_again(tmp_path, program):
    allow = tmp_path / "process-allow.json"
    re_.allow_process(str(program), "PIPED_TO_SHELL", path=allow)
    with open(program, "ab") as stream:
        stream.write(b"\0")
    left_out = []
    signals = re_.process_signals(review((str(program), ["PIPED_TO_SHELL"])), re_.load_process_allow(allow), left_out)
    assert rules(signals) == [("PIPED_TO_SHELL", str(program))] and left_out == []


def test_another_file_started_from_the_allowed_path_is_flagged_once_the_allowed_one_is_back(tmp_path, program):
    """A different program is started from the path, then the allowed file is put back there: the process still runs
    the other one, and that is the file compared, not the one now at the path."""
    allow = tmp_path / "process-allow.json"
    re_.allow_process(str(program), "PIPED_TO_SHELL", path=allow)
    other = hashlib.sha256(secrets.token_bytes(64)).hexdigest()
    left_out = []
    signals = re_.process_signals(review((str(program), ["PIPED_TO_SHELL"], other, "hashed")),
                                  re_.load_process_allow(allow), left_out)
    assert rules(signals) == [("PIPED_TO_SHELL", str(program))] and left_out == []


@pytest.mark.parametrize("status", ["deferred", "unreadable", "too_large", "changed", None])
def test_a_process_whose_running_file_was_not_hashed_is_flagged(tmp_path, program, status):
    allow = tmp_path / "process-allow.json"
    pin = re_.allow_process(str(program), "PIPED_TO_SHELL", path=allow)["sha256"]
    for digest in (None, pin):          # whatever the row says, only a hash the review made counts
        signals = re_.process_signals(review((str(program), ["PIPED_TO_SHELL"], digest, status)),
                                      re_.load_process_allow(allow))
        assert rules(signals) == [("PIPED_TO_SHELL", str(program))], (status, digest)


def test_allow_refuses_a_link(tmp_path, program):
    link = tmp_path / "link"
    link.symlink_to(program)
    with pytest.raises(re_.ResponseError, match="could not be read"):
        re_.allow_process(str(link), "PIPED_TO_SHELL", path=tmp_path / "process-allow.json")


def test_a_fifo_is_refused_at_once_not_waited_on(tmp_path):
    """A FIFO with no writer, as an allow list or as the program to allow: the open does not wait for a writer."""
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo, 0o600)
    with within(5), pytest.raises(re_.ResponseError, match="regular file"):
        re_.load_process_allow(fifo)
    with within(5), pytest.raises(re_.ResponseError, match="could not be read"):
        re_.allow_process(str(fifo), "PIPED_TO_SHELL", path=tmp_path / "process-allow.json")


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
    monkeypatch.setattr(process_network, "review", lambda root="/", with_pids=False, **_: review(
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
    monkeypatch.setattr(process_network, "review", lambda root="/", with_pids=False, **_: review(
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
    monkeypatch.setattr(process_network, "review", lambda root="/", with_pids=False, **_: review(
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
    monkeypatch.setattr(process_network, "review", lambda root="/", with_pids=False, **_: review(
        (str(program), ["PIPED_TO_SHELL"])))
    policy_path = tmp_path / "policy.toml"
    re_.write_default_policy(policy_path)
    text = policy_path.read_text(encoding="utf-8")
    start, end = text.index("[response.sources]"), text.index("[response.source_minutes]")
    lines = []
    for raw_line in text[start:end].splitlines():          # only the sources, not the intervals named after them
        name = raw_line.split(" = ")[0]
        line = f'{name} = ""' if name.endswith(("_manifest", "_file", "audit_db", "auth_log", "web_log")) \
            and name != "process_allow_file" else raw_line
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


def test_a_program_larger_than_the_review_hashes_is_refused(tmp_path, monkeypatch):
    """The review never hashes a running file above its limit for an allowed program (it reports it too_large), so a
    pin for one could never match: allow refuses it, and the limit is the review's own."""
    from megalodon import process_network
    monkeypatch.setattr(process_network, "MAX_ALLOWED_HASH_FILE", 1024)
    at_limit, over = tmp_path / "at-limit", tmp_path / "over"
    at_limit.write_bytes(secrets.token_bytes(1024))
    over.write_bytes(secrets.token_bytes(1025))
    allow = tmp_path / "process-allow.json"
    assert re_.allow_process(str(at_limit), "PIPED_TO_SHELL", path=allow)["entries"] == 1
    with pytest.raises(re_.ResponseError, match="larger than the process review hashes"):
        re_.allow_process(str(over), "PIPED_TO_SHELL", path=allow)
    assert re_.load_process_allow(allow) == {(str(at_limit), "PIPED_TO_SHELL"): running(at_limit)}


def test_a_pass_hands_the_review_its_allowed_programs_and_keeps_their_hashes(tmp_path, program, monkeypatch):
    """The review hashes allowed programs past its usual limit and keeps their hashes by file identity: the engine
    hands it the allowed paths and what earlier passes kept, keeps what it adds, and keeps no more than its bound."""
    from megalodon import process_network
    allow = tmp_path / "process-allow.json"
    re_.allow_process(str(program), "PIPED_TO_SHELL", path=allow)
    calls = []

    def review_(root="/", with_pids=False, **options):
        calls.append(options)
        options["kept_hashes"][f"9:{len(calls)}:1:1:1"] = running(program)
        return review((str(program), ["PIPED_TO_SHELL"]))
    monkeypatch.setattr(process_network, "review", review_)
    policy = _policy(tmp_path, str(allow))
    state = {"program_hashes": {f"8:{i}:1:1:1": "e" * 64 for i in range(re_.MAX_PROGRAM_HASHES)}}
    signals, _ = re_.collect(policy, state, NOW)
    assert calls[0]["large"] == {str(program)} and len(calls[0]["kept_hashes"]) == re_.MAX_PROGRAM_HASHES + 1
    assert signals == [] and len(state["program_hashes"]) == re_.MAX_PROGRAM_HASHES
    assert list(state["program_hashes"])[-1] == "9:1:1:1:1" and "8:0:1:1:1" not in state["program_hashes"], \
        "the oldest is let go first"


def test_a_pass_with_nothing_allowed_asks_the_review_for_nothing_more(tmp_path, monkeypatch):
    from megalodon import process_network
    calls = []
    monkeypatch.setattr(process_network, "review", lambda root="/", with_pids=False, **options: calls.append(options)
                        or {"programs": [], "gaps": []})
    re_.collect(_policy(tmp_path, ""), {}, NOW)
    assert calls == [{}]


def test_respond_run_keeps_the_allowed_programs_hashes_between_passes(tmp_path, program, monkeypatch):
    from megalodon import process_network
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    re_.allow_process(str(program), "PIPED_TO_SHELL")
    seen = []

    def review_(root="/", with_pids=False, **options):
        seen.append(dict(options["kept_hashes"]))
        options["kept_hashes"].setdefault("7:7:7:7:7", running(program))
        return review((str(program), ["PIPED_TO_SHELL"]))
    monkeypatch.setattr(process_network, "review", review_)
    policy_path = tmp_path / "policy.toml"
    re_.write_default_policy(policy_path)
    paths = dict(policy_path=policy_path, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
                 protected=set())
    re_.run(now=NOW, **paths)
    re_.run(now=NOW, **paths)
    assert seen == [{}, {"7:7:7:7:7": running(program)}]
    assert json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))["program_hashes"] == \
        {"7:7:7:7:7": running(program)}


def test_allow_refuses_a_program_larger_than_one_review_reads(tmp_path, monkeypatch):
    """Pinned, a program larger than one review's read budget would be deferred on every pass and its flag never
    left out: allow refuses it, whatever the allowed-program limit says."""
    from megalodon import process_network
    monkeypatch.setattr(process_network, "MAX_ALLOWED_HASH_FILE", 4096)
    monkeypatch.setattr(process_network, "MAX_HASH_REVIEW", 1024)
    over = tmp_path / "over"
    over.write_bytes(secrets.token_bytes(1025))
    with pytest.raises(re_.ResponseError, match=r"larger than the process review hashes for an allowed program \(0 MiB\)"):
        re_.allow_process(str(over), "PIPED_TO_SHELL", path=tmp_path / "process-allow.json")
