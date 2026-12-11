"""Tamper-evident command log: forward-secure signatures, gaps, cuts, crashes and the heartbeat's view from outside."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import threading

import pytest

from megalodon import command_log as cl
from megalodon import tamper
from test_process_network import proc


class Clock:
    def __init__(self):
        self.now = datetime(2026, 11, 19, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        self.now += timedelta(seconds=1)
        return self.now


@pytest.fixture
def log(tmp_path):
    paths = dict(state=tmp_path / "state.json", log=tmp_path / "commands.jsonl")
    key = cl.init(**paths)["key"]
    recorder = cl.Recorder(clock=Clock(), **paths)
    recorder.add("start", mode="given")
    for number in range(1, 6):
        recorder.add("exec", pid=1000 + number, uid=1000, program="/usr/bin/true", argv=["true", str(number)])
    recorder.add("stop", recorded=5)
    recorder.flush()
    recorder.close()
    return dict(paths, key=key, path=tmp_path)


def rewrite(path, change):
    lines = [json.loads(line) for line in Path(path).read_text().splitlines()]
    lines = change(lines)
    Path(path).write_text("".join(json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n" for e in lines))


def rules(report):
    return [(f["rule_id"], f["subject"]) for f in report["findings"]]


def test_a_clean_log_verifies_and_the_key_is_not_kept(log):
    report = cl.verify(log["key"], log=log["log"])
    assert (report["lines"], report["verified"], report["first"], report["last"], report["findings"]) == (
        7, 7, 1, 7, [])
    state = json.loads(log["state"].read_text())
    assert state["key"] != log["key"], "the first key is gone from the machine once a line is written"
    assert log["key"] not in log["log"].read_text()
    assert oct(log["state"].stat().st_mode & 0o777) == oct(log["log"].stat().st_mode & 0o777) == "0o600"
    assert cl.head(log["state"]) == dict(sequence=7, mac=state["last_mac"], key_id=state["key_id"])
    with pytest.raises(cl.CommandLogError, match="not the one this log was started with"):
        cl.verify("11" * 32, log=log["log"])
    with pytest.raises(cl.CommandLogError, match="already set up"):
        cl.init(state=log["state"], log=log["log"])


def test_an_intruder_with_todays_key_cannot_rewrite_the_past(log):
    stolen = bytes.fromhex(json.loads(log["state"].read_text())["key"])

    def forge(lines):
        # Line 3 changed and signed again with every key the intruder can make from the one they stole.
        lines[2]["argv"] = ["true", "nothing to see"]
        lines[2]["mac"] = cl.sign(stolen, lines[2])
        return lines
    rewrite(log["log"], forge)
    assert rules(cl.verify(log["key"], log=log["log"])) == [("COMMAND_LOG_FORGED", "line:3"),
                                                            ("COMMAND_LOG_FORGED", "line:4")], \
        "line 3 fails its own key, and line 4 no longer follows it"


def test_removed_reordered_and_cut_lines(log, tmp_path):
    original = log["log"].read_text()
    rewrite(log["log"], lambda lines: lines[:3] + lines[4:])
    assert rules(cl.verify(log["key"], log=log["log"])) == [("COMMAND_LOG_GAP", "lines:4-4")]
    log["log"].write_text(original)
    rewrite(log["log"], lambda lines: lines[:2] + [lines[3], lines[2]] + lines[4:])
    assert ("COMMAND_LOG_FORGED", "line:3") in rules(cl.verify(log["key"], log=log["log"]))
    log["log"].write_text(original)
    rewrite(log["log"], lambda lines: lines[:-2])
    assert cl.verify(log["key"], log=log["log"])["findings"] == [], "a cut end looks whole from inside alone"
    assert rules(cl.verify(log["key"], log=log["log"], expect_sequence=7)) == [
        ("COMMAND_LOG_TRUNCATED", "lines:6-7")], "the heartbeat's last line shows it"


def test_a_crash_between_the_log_and_its_state(log):
    saved = log["state"].read_text()
    recorder = cl.Recorder(clock=Clock(), state=log["state"], log=log["log"])
    recorder.add("start", mode="given")
    recorder.add("exec", pid=2001, program="/usr/bin/id", argv=["id"])
    recorder.flush()
    recorder.close()
    log["state"].write_text(saved)                  # the lines reached the disk, the state did not
    os.chmod(log["state"], 0o600)
    again = cl.Recorder(clock=Clock(), state=log["state"], log=log["log"])
    assert again.next == 10, "the key moved past the lines already written"
    again.add("exec", pid=2002, program="/usr/bin/id", argv=["id"])
    again.flush()
    again.close()
    report = cl.verify(log["key"], log=log["log"])
    assert report["verified"] == report["lines"] == 10
    assert rules(report) == [("COMMAND_LOG_STOPPED_UNCLEANLY", "line:8")] or rules(report) == [], \
        "only a restart without a stop is reported"


def test_restarts_lost_events_and_recording(log):
    class Source:
        def __init__(self, stop, me):
            self.stop, self.batches = stop, [[("exec", me, 0), ("lost", 0, 0)], []]

        def events(self, timeout):
            if not self.batches:
                self.stop.set()
                return []
            return self.batches.pop(0)

        def close(self):
            pass
    crashed = cl.Recorder(clock=Clock(), state=log["state"], log=log["log"])
    crashed.add("start", mode="given")
    crashed.flush()                                  # no stop line: it was killed
    crashed.close()                                  # as its process ending would
    stop = threading.Event()
    assert cl.record(stop, state=log["state"], log=log["log"], source=Source(stop, os.getpid()), clock=Clock()) == 1
    report = cl.verify(log["key"], log=log["log"])
    assert rules(report) == [("COMMAND_LOG_STOPPED_UNCLEANLY", "line:9"), ("COMMAND_LOG_EVENTS_LOST", "line:11")]
    mine = [e for e in cl.entries(log["log"]) if e.get("pid") == os.getpid()]
    assert mine and mine[0]["program"] == os.readlink("/proc/self/exe")


@pytest.mark.parametrize(("argv", "logged"), [
    # The password is in -u's own word: the URL after it, port and all, is kept.
    (["curl", "-ume:{pw}", "https://api.internal:8443/v1"], ["curl", "-ume:[hidden]", "https://api.internal:8443/v1"]),
    (["curl", "-su", "me:{pw}", "https://api.internal"], ["curl", "-su", "me:[hidden]", "https://api.internal"]),
    (["curl", "-U", "me:{pw}", "https://example.org"], ["curl", "-U", "me:[hidden]", "https://example.org"]),
    (["curl", "--header", "-o", "--user", "me:{pw}", "https://example.org"],
     ["curl", "--header", "-o", "--user", "me:[hidden]", "https://example.org"]),
    (["curl", "--oauth2-bearer", "{pw}", "https://api.internal"],
     ["curl", "--oauth2-bearer", "[hidden: 11 characters]", "https://api.internal"]),
    (["curl", "-Eclient.pem:{pw}", "https://api.internal"], ["curl", "-Eclient.pem:[hidden]", "https://api.internal"]),
    (["curl", "--cert", "cli\\:x.pem:{pw}", "https://api.internal"],
     ["curl", "--cert", "cli\\:x.pem:[hidden]", "https://api.internal"]),
    (["wget", "-qehttp_password={pw}", "http://mirror.internal:8080/f"],
     ["wget", "-qehttp_password=[hidden: 11 characters]", "http://mirror.internal:8080/f"]),
    (["wget", "-e", "--password={pw}", "http://mirror.internal:8080/f"],
     ["wget", "-e", "--password=[hidden: 11 characters]", "http://mirror.internal:8080/f"]),
    (["curl", "--user=me:{pw}", "https://api.internal"], ["curl", "--user=me:[hidden]", "https://api.internal"]),
    (["curl", "--oauth2-bearer={pw}", "https://api.internal"],
     ["curl", "--oauth2-bearer=[hidden: 11 characters]", "https://api.internal"]),
    (["wget", "--user=me:{pw}", "http://mirror.internal:8080/f"],
     ["wget", "--user=me:[hidden]", "http://mirror.internal:8080/f"]),
    (["wget", "--http-password={pw}", "http://mirror.internal:8080/f"],
     ["wget", "--http-password=[hidden: 11 characters]", "http://mirror.internal:8080/f"]),
    # sshpass's options end at the command it runs: ssh's own -p is its port.
    (["sshpass", "-p{pw}", "ssh", "-p", "41235", "db.internal"],
     ["sshpass", "-p[hidden: 11 characters]", "ssh", "-p", "41235", "db.internal"]),
    (["sshpass", "-p", "{pw}", "ssh", "-p", "41235", "db.internal"],
     ["sshpass", "-p", "[hidden: 11 characters]", "ssh", "-p", "41235", "db.internal"]),
])
def test_a_password_is_blanked_where_the_program_reads_it(argv, logged):
    secret = "Hunter" + "2pass"
    out, hidden = cl._redact([arg.format(pw=secret) for arg in argv])
    assert out == logged and hidden == 1


def test_passwords_and_tokens_are_blanked(tmp_path):
    secret = "Hunter" + "2pass"
    argv, hidden = cl._redact(["mysql", "-uroot", "-p" + secret, "db"])
    assert argv == ["mysql", "-uroot", f"-p[hidden: {len(secret)} characters]", "db"] and hidden == 1
    argv, _ = cl._redact(["deploy", "--password", secret, "--token=" + secret])
    assert secret not in " ".join(argv) and "--password" in argv
    argv, _ = cl._redact(["curl", "-u", "me:" + secret, "https://api.internal"])
    assert argv == ["curl", "-u", "me:[hidden]", "https://api.internal"]
    proc(tmp_path, 4242, "/usr/bin/deploy", [], cmdline=b"\0".join([b"deploy", b"--password", secret.encode()]))
    (tmp_path / "proc/4242/loginuid").write_text("1000")
    (tmp_path / "proc/4242/sessionid").write_text("7")
    entry = cl.describe(tmp_path / "proc", 4242)
    assert entry["argv"] == ["deploy", "--password", f"[hidden: {len(secret)} characters]"] and entry["hidden"] == 1
    assert (entry["login_uid"], entry["session"], entry["program"]) == (1000, 7, "/usr/bin/deploy")
    assert cl.describe(tmp_path / "proc", 4242, redact=False)["argv"][2] == secret


def heartbeat_lines(key, logs):
    lines = []
    for sequence, log in enumerate(logs, 1):
        body = dict(schema=tamper.HEARTBEAT_SCHEMA, sensor="web-1", sequence=sequence,
                    sent_at=f"2026-11-19T12:{sequence:02d}:00Z", state_digest="0" * 64, tamper_baseline=False,
                    findings=[])
        if log:
            body["command_log"] = dict(sequence=log[0], mac="a" * 64, key_id=log[1])
        body["mac"] = tamper._sign(key, body)
        lines.append(json.dumps(body))
    return lines


def test_the_heartbeat_carries_the_last_line_off_the_machine(log, tmp_path):
    config = tmp_path / "heartbeat.json"
    tamper.init_heartbeat("https://monitor.example/beat", config=config)
    _settings, body = tamper.heartbeat(config, manifest=tmp_path / "none.json", sequence_path=tmp_path / "seq.json",
                                       runner=lambda *a: "", uptime=lambda: 1.0, command_state=log["state"])
    assert body["command_log"]["sequence"] == 7 and body["command_log"]["key_id"] == cl.head(log["state"])["key_id"]
    key = "ab" * 32
    now = datetime(2026, 11, 19, 12, 10, tzinfo=timezone.utc)
    found = tamper.monitor(heartbeat_lines(key, [(10, "k1"), (12, "k1"), (5, "k1")]), key, now=now)
    assert [f["rule_id"] for f in found["findings"]] == ["COMMAND_LOG_ROLLED_BACK"]
    assert found["command_log_sequence"] == 5
    found = tamper.monitor(heartbeat_lines(key, [(10, "k1"), (3, "k2")]), key, now=now)
    assert [f["rule_id"] for f in found["findings"]] == ["COMMAND_LOG_RESTARTED"]
    found = tamper.monitor(heartbeat_lines(key, [(10, "k1"), None]), key, now=now)
    assert [f["rule_id"] for f in found["findings"]] == ["COMMAND_LOG_LOST"]
    # A replayed old heartbeat is reported as a replay, not as the log going back.
    beats = heartbeat_lines(key, [(10, "k1"), (12, "k1")])
    found = tamper.monitor(beats + beats[:1], key, now=now)
    assert [f["rule_id"] for f in found["findings"]] == ["HEARTBEAT_REPLAYED"]


def test_the_cli(log, tmp_path, capsys):
    from megalodon.cli import main
    key_file = tmp_path / "key.txt"
    key_file.write_text(log["key"] + "\n")
    os.chmod(key_file, 0o600)
    with pytest.raises(SystemExit) as exit_:
        main(["commands", "verify", "--key-file", str(key_file), "--log", str(log["log"])])
    assert exit_.value.code == 0 and json.loads(capsys.readouterr().out)["verified"] == 7
    with pytest.raises(SystemExit) as exit_:
        main(["commands", "show", "--contains", "true 3", "--log", str(log["log"])])
    out = capsys.readouterr().out
    assert exit_.value.code == 0 and "#4" in out and "true 3" in out and "true 4" not in out
    with pytest.raises(SystemExit) as exit_:
        main(["commands", "init", "--state", str(tmp_path / "s2.json"), "--log", str(tmp_path / "l2.jsonl"),
              "--key-file", str(key_file)])
    assert exit_.value.code == 2, "an existing key file is never overwritten"
    assert not (tmp_path / "s2.json").exists(), "and no log is set up with a key saved nowhere"
    second = tmp_path / "second-key.txt"
    with pytest.raises(SystemExit) as exit_:
        main(["commands", "init", "--state", str(tmp_path / "s2.json"), "--log", str(tmp_path / "l2.jsonl"),
              "--key-file", str(second)])
    assert exit_.value.code == 0 and oct(second.stat().st_mode & 0o777) == "0o600"
    assert len(second.read_text().strip()) == 64 and second.read_text().strip() not in capsys.readouterr().out


@pytest.mark.parametrize("disk", ["key fits part", "key full", "state full"])
def test_a_key_a_full_disk_cut_short_sets_nothing_up(log, tmp_path, monkeypatch, disk):
    # The key file is the only key kept: a full disk writes what fits and raises nothing, or raises ENOSPC.
    import errno
    real, real_state, key_file = os.write, cl._write_state, tmp_path / "usb" / "key.txt"
    key_file.parent.mkdir()

    def write(fd, data):
        if disk == "state full" or os.readlink(f"/proc/self/fd/{fd}") != str(key_file):
            return real(fd, data)
        if disk == "key full":
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(fd, bytes(data[:20]))

    def write_state(path, state):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(os, "write", write)
    if disk == "state full":
        monkeypatch.setattr(cl, "_write_state", write_state)
    before = log["log"].read_bytes(), log["state"].read_bytes()
    with pytest.raises(cl.CommandLogError, match=r"could not be (saved|written).*nothing was set up"):
        cl.init(state=log["state"], log=log["log"], replace=True, key_file=key_file)
    assert not key_file.exists(), "no key is left for a log that was not set up"
    assert (log["log"].read_bytes(), log["state"].read_bytes()) == before, "the log and its key carry on"
    assert list(tmp_path.glob("commands.jsonl.before-*")) == []
    monkeypatch.setattr(os, "write", real)
    monkeypatch.setattr(cl, "_write_state", real_state)
    with cl.Recorder(state=log["state"], log=log["log"]) as recorder:
        recorder.add("exec", pid=1, program="/bin/true", argv=["true"])
    assert cl.verify(log["key"], log=log["log"])["findings"] == []


def test_one_recorder_at_a_time(log):
    first = cl.Recorder(state=log["state"], log=log["log"])
    with pytest.raises(cl.CommandLogError, match="another command recorder is running"):
        cl.Recorder(state=log["state"], log=log["log"])
    first.close()
    with cl.Recorder(state=log["state"], log=log["log"]) as second:
        second.add("exec", pid=1, program="/bin/true", argv=["true"])
    assert cl.verify(log["key"], log=log["log"])["findings"] == []


def test_a_line_numbered_far_ahead_is_reported_not_stepped_to(log, monkeypatch):
    """Each line is checked with the key stepped forward to its number, and the number is in the log, where an
    intruder can write any: one line numbered 10**30 would have kept verify stepping for ever."""
    original = log["log"].read_text()
    rewrite(log["log"], lambda lines: lines[:4] + [dict(lines[4], seq=10**30), dict(lines[5], seq=10**30 + 1)])
    report = cl.verify(log["key"], log=log["log"])
    assert rules(report) == [("COMMAND_LOG_FORGED", f"lines:{10**30}-")]
    assert (report["verified"], report["last"]) == (4, 4), "the lines before it are checked, and the end is theirs"
    assert "and the 1 lines after it were not checked" in report["findings"][0]["detail"]
    assert rules(cl.verify(log["key"], log=log["log"], expect_sequence=7)) == [
        ("COMMAND_LOG_FORGED", f"lines:{10**30}-"), ("COMMAND_LOG_TRUNCATED", "lines:5-7")]
    # Below the limit, missing lines are stepped across and the lines after them checked, as before.
    monkeypatch.setattr(cl, "MAX_LINES_SKIPPED", 2)
    for kept, expected in ((4, [("COMMAND_LOG_GAP", "lines:5-6")]), (3, [("COMMAND_LOG_FORGED", "lines:7-")])):
        log["log"].write_text(original)
        rewrite(log["log"], lambda lines, kept=kept: lines[:kept] + lines[6:])
        assert rules(cl.verify(log["key"], log=log["log"])) == expected


def test_lines_that_are_not_records_fail_verification(log):
    log["log"].write_text("not json\n")
    report = cl.verify(log["key"], log=log["log"])
    assert rules(report) == [("COMMAND_LOG_FORGED", "file:commands.jsonl:1")] and report["unreadable"] == 1
    log["log"].write_text(json.dumps(dict(kind="exec", argv=["ls"])) + "\n")     # a record with no number
    assert rules(cl.verify(log["key"], log=log["log"])) == [("COMMAND_LOG_FORGED", "file:commands.jsonl:1")]


@pytest.mark.parametrize("number", [0, -1, -10**30])
def test_a_line_numbered_before_the_first_fails_verification_and_is_not_shown(log, number):
    """No recorder writes a line before line 1. Such a line was passed over by verify, which checks from line 1, while
    show listed it among the recorded programs: a root command written in by hand, unreported."""
    with open(log["log"], "a") as stream:
        stream.write(json.dumps(dict(schema=cl.SCHEMA, seq=number, at="2026-01-01T00:00:00.000000Z", kind="exec",
                                     pid=99, uid=0, program="/usr/bin/curl", argv=["curl", "http://x.invalid/"],
                                     prev="0" * 64, mac="0" * 64)) + "\n")
    report = cl.verify(log["key"], log=log["log"])
    assert rules(report) == [("COMMAND_LOG_FORGED", "file:commands.jsonl:8")] and report["unreadable"] == 1
    assert report["verified"] == report["lines"] == 7, "the lines the recorder wrote still verify"
    assert "/usr/bin/curl" not in [row["program"] for row in cl.show(log=log["log"])]


DEEP = b"[" * 100_000          # JSON nested past Python's limit: json.loads raises RecursionError, not ValueError


def test_a_line_nested_past_pythons_limit_fails_verification_like_any_other_that_is_not_a_record(log):
    """Anyone who can rewrite the log can write such a line. It is reported, and the lines after it are still checked
    and listed: it does not end verify, show or a recorder catching up with a traceback."""
    saved = log["state"].read_text()
    with open(log["log"], "ab") as stream:
        stream.write(DEEP + b"\n")
    recorder = cl.Recorder(clock=Clock(), state=log["state"], log=log["log"])
    recorder.add("exec", pid=2001, program="/usr/bin/id", argv=["id"])
    recorder.flush()
    recorder.close()
    report = cl.verify(log["key"], log=log["log"], state=log["state"])
    assert rules(report) == [("COMMAND_LOG_FORGED", "file:commands.jsonl:8")] and report["unreadable"] == 1
    assert report["verified"] == report["lines"] == 8
    assert [row["program"] for row in cl.show(log=log["log"])][-1] == "/usr/bin/id"
    log["state"].write_text(saved)                  # line 8 reached the disk, the state did not
    os.chmod(log["state"], 0o600)
    again = cl.Recorder(clock=Clock(), state=log["state"], log=log["log"])
    assert again.next == 9, "the recorder caught up past the nested line to the line after it"
    again.close()


def test_rotation_keeps_every_file_and_a_chosen_start(log, monkeypatch):
    monkeypatch.setattr(cl, "ROTATE_BYTES", 1)                  # every flush starts a new file
    with cl.Recorder(clock=Clock(), state=log["state"], log=log["log"]) as recorder:
        for batch in range(3):
            recorder.add("exec", pid=3000 + batch, program="/bin/true", argv=["true", str(batch)])
            recorder.flush()
    files = cl.log_files(log["log"])
    assert len(files) == 4 and files[-1] == log["log"], "three rotated files, none written over"
    assert cl.verify(log["key"], log=log["log"])["findings"] == []
    assert cl.verify(log["key"], log=log["log"], from_sequence=8)["findings"] == [], "earlier lines are skipped"
    # The oldest file moved off the machine on purpose: the verifier says where its own copy ends.
    oldest = files[0]
    oldest.unlink()
    assert rules(cl.verify(log["key"], log=log["log"])) == [("COMMAND_LOG_GAP", "lines:1-7")]
    report = cl.verify(log["key"], log=log["log"], from_sequence=8)
    assert report["findings"] == [] and report["first"] == 8


def test_a_log_cut_before_the_recorders_last_line_is_reported(log, tmp_path, capsys):
    assert cl.verify(log["key"], log=log["log"], state=log["state"])["findings"] == [], "a whole log is clean"
    rewrite(log["log"], lambda lines: lines[:5])                       # the last two lines are gone
    assert rules(cl.verify(log["key"], log=log["log"], state=log["state"])) == [
        ("COMMAND_LOG_TRUNCATED", "lines:6-7")]
    assert rules(cl.verify(log["key"], log=log["log"], state=log["state"], expect_sequence=7)) == [
        ("COMMAND_LOG_TRUNCATED", "lines:6-7")], "said once, from the end carried off the machine"
    os.remove(log["log"])                                              # the whole log is gone
    found = cl.verify(log["key"], log=log["log"], state=log["state"])
    assert rules(found) == [("COMMAND_LOG_TRUNCATED", "lines:1-7")] and found["lines"] == 0
    fresh = dict(state=tmp_path / "fresh.json", log=tmp_path / "fresh.jsonl")
    started = cl.init(**fresh)["key"]
    assert cl.verify(started, **fresh)["findings"] == [], "a log not written to yet is not cut"
    from megalodon.cli import main
    for command in ("status", "show"):
        with pytest.raises(SystemExit) as exit_:
            main(["commands", command, "--state", str(tmp_path / "none.json"), "--log", str(tmp_path / "none.jsonl")])
        assert exit_.value.code == 2 and "no command log is set up here" in capsys.readouterr().err


def disk_with_room(monkeypatch, path, room):
    """The log's disk with `room` bytes left, as the kernel fills one: a write that does not fit writes what does and
    raises nothing; only the next write fails with ENOSPC."""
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


def test_a_full_disk_leaves_no_torn_line_to_read_as_forged(log, monkeypatch):
    recorder = cl.Recorder(clock=Clock(), state=log["state"], log=log["log"])
    for number in range(40):
        recorder.add("exec", pid=2000 + number, uid=1000, program="/usr/bin/true", argv=["true", "x" * 60])
    room = disk_with_room(monkeypatch, log["log"], 2000)
    with pytest.raises(OSError):
        recorder.flush()
    text = Path(log["log"]).read_bytes()
    assert text.endswith(b"\n"), "the end a full disk cut short is taken back"
    kept = len(text.splitlines()) - 7
    assert 0 < kept < 40 and len(recorder.pending) == 40 - kept, "lines written whole stay, the rest wait"
    # Room again: the same recorder writes what waited, and the log is whole.
    room[0] = None
    recorder.flush()
    recorder.close()
    report = cl.verify(log["key"], log=log["log"], state=log["state"])
    assert (report["lines"], report["verified"], report["findings"]) == (47, 47, [])


def test_a_recorder_started_after_a_full_disk_catches_up_on_the_lines_written_whole(log, monkeypatch):
    recorder = cl.Recorder(clock=Clock(), state=log["state"], log=log["log"])
    for number in range(40):
        recorder.add("exec", pid=2000 + number, uid=1000, program="/usr/bin/true", argv=["true", "x" * 60])
    room = disk_with_room(monkeypatch, log["log"], 2000)
    with pytest.raises(OSError):
        recorder.flush()
    recorder.close()                              # the recorder stopped there, its waiting lines with it
    room[0] = None
    again = cl.Recorder(clock=Clock(), state=log["state"], log=log["log"])
    again.add("start", mode="given")
    again.flush()
    again.close()
    report = cl.verify(log["key"], log=log["log"], state=log["state"])
    assert report["verified"] == report["lines"] > 8 and (report["unreadable"], report["findings"]) == (0, [])


def test_a_line_torn_by_a_crash_does_not_swallow_the_next(log):
    with open(log["log"], "ab") as stream:
        stream.write(b'{"at":"2026-11-19T12:00:09.000000Z","kind":"ex')    # the machine lost power mid-line
    recorder = cl.Recorder(clock=Clock(), state=log["state"], log=log["log"])
    recorder.add("start", mode="given")
    recorder.flush()
    recorder.close()
    report = cl.verify(log["key"], log=log["log"], state=log["state"])
    # The torn bytes are reported as they are, and the line after them is read and verified.
    assert report["unreadable"] == 1 and report["verified"] == report["lines"] == 8
    assert [f["rule_id"] for f in report["findings"]] == ["COMMAND_LOG_FORGED"], "and no line is missing"


@pytest.mark.parametrize("mac", ["é" + "0" * 63, "٠" * 64, 12345, None])
def test_a_signature_that_is_not_ascii_text_fails_as_forged(log, mac):
    def forge(lines):
        lines[2]["mac"] = mac                   # one edited character can be all it takes
        return lines
    rewrite(log["log"], forge)
    report = cl.verify(log["key"], log=log["log"])
    assert rules(report) == [("COMMAND_LOG_FORGED", "line:3"), ("COMMAND_LOG_FORGED", "line:4")], \
        "line 3 does not match its signature, and line 4 no longer follows it"
    assert (report["lines"], report["verified"]) == (7, 5)


def test_a_recorder_catching_up_stops_at_a_signature_that_is_not_ascii_text(log):
    saved = log["state"].read_text()
    recorder = cl.Recorder(clock=Clock(), state=log["state"], log=log["log"])
    recorder.add("start", mode="given")
    recorder.add("exec", pid=2001, program="/usr/bin/id", argv=["id"])
    recorder.flush()
    recorder.close()
    log["state"].write_text(saved)                  # the lines reached the disk, the state did not
    os.chmod(log["state"], 0o600)

    def forge(lines):
        lines[8]["mac"] = "é" + lines[8]["mac"][1:]
        return lines
    rewrite(log["log"], forge)
    again = cl.Recorder(clock=Clock(), state=log["state"], log=log["log"])
    assert again.next == 9, "the key moved past line 8 only: line 9 is not taken as signed"
    again.close()

@pytest.mark.parametrize(("argv", "logged"), [
    (["psql", "host=db.internal user=app password={pw} dbname=sales"],
     ["psql", "host=db.internal user=app password=[hidden: 11 characters] dbname=sales"]),
    (["psql", "postgresql://app@db.internal/sales?password={pw}&sslmode=require"],
     ["psql", "postgresql://app@db.internal/sales?password=[hidden: 11 characters]&sslmode=require"]),
])
def test_a_password_in_a_connection_string_is_blanked_where_libpq_reads_it(argv, logged):
    secret = "Hunter" + "2pass"
    out, hidden = cl._redact([arg.format(pw=secret) for arg in argv])
    assert out == logged and hidden == 1


@pytest.mark.parametrize("arg, logged", [
    ("host=db.internal password={a} password={b}",
     "host=db.internal password=[hidden: 13 characters] password=[hidden: 14 characters]"),
    ("postgresql://app@db.internal/app?password={a}&password={b}",
     "postgresql://app@db.internal/app?password=[hidden: 13 characters]&password=[hidden: 14 characters]"),
])
def test_every_password_in_one_argument_is_blanked(arg, logged):
    # libpq takes the last; the log keeps neither.
    out, hidden = cl._redact(["psql", arg.format(a="First" + "Secret23", b="Actual" + "Secret45")])
    assert out == ["psql", logged] and hidden == 2
