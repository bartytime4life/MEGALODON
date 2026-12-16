"""Evidence collection: a sealed, hashed, read-only snapshot; deleted programs recovered; tampering detected."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import inspect
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import struct
import subprocess
import sys
import threading
import time

import pytest

from megalodon import evidence as ev

linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")


def unseal(path):
    for item in [Path(path), *Path(path).rglob("*")]:
        os.chmod(item, 0o700)


@pytest.fixture
def bundle_dir(tmp_path):
    target = tmp_path / "bundle"
    yield target
    if target.exists():
        unseal(target)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


@pytest.fixture
def no_reports(monkeypatch):
    monkeypatch.setattr(ev, "reports", lambda root="/", verify_programs=True: ({"stub": {"ok": True}}, []))


# ------------------------------------------------------------------ a real collection

@linux
def test_a_deleted_running_program_is_recovered_and_the_bundle_is_sealed(tmp_path, bundle_dir, no_reports):
    # Keep the applet name for multicall sleep; its temporary/deleted path is the evidence.
    program = tmp_path / "sleep"
    shutil.copy("/bin/sleep", program)
    original = sha256(program)
    child = subprocess.Popen([str(program), "30"])
    try:
        time.sleep(0.2)
        program.unlink()
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            port = server.getsockname()[1]
            result = ev.collect(output=bundle_dir, hours=1, verify_programs=False)
    finally:
        child.kill()
        child.wait()
    assert result["counts"]["programs_copied"] >= 1
    processes = json.loads((bundle_dir / "processes.json").read_text())
    mine = next(p for p in processes if p["pid"] == child.pid)
    assert {"deleted", "temporary"} <= set(mine["flags"]) and mine["sha256"] == original
    assert "command_line" not in mine, "command lines are off by default"
    copied = next(c for c in json.loads((bundle_dir / "programs.json").read_text()) if c["pid"] == child.pid)
    assert copied["copied"] is True and sha256(bundle_dir / copied["file"]) == original
    assert stat.S_IMODE((bundle_dir / copied["file"]).stat().st_mode) == 0o400, "never executable"
    sockets = json.loads((bundle_dir / "network.json").read_text())
    assert any(s["local"] == f"127.0.0.1:{port}" and s["state"] == "listen" and os.getpid() in s["pids"]
               for s in sockets)
    manifest = json.loads((bundle_dir / "manifest.json").read_text())
    assert result["manifest_sha256"] == sha256(bundle_dir / "manifest.json")
    assert {f["file"] for f in manifest["files"]} >= {"processes.json", "network.json", "report_stub.json",
                                                      copied["file"]}
    assert stat.S_IMODE(bundle_dir.stat().st_mode) == 0o500
    assert all(stat.S_IMODE(p.stat().st_mode) == 0o400 for p in bundle_dir.rglob("*") if p.is_file())
    assert ev.verify(bundle_dir, expected=result["manifest_sha256"])["intact"] is True


@linux
def test_command_lines_only_when_asked(bundle_dir, no_reports):
    ev.collect(output=bundle_dir, hours=1, verify_programs=False, command_lines=True, copy_suspicious=False)
    me = next(p for p in json.loads((bundle_dir / "processes.json").read_text()) if p["pid"] == os.getpid())
    assert me["command_line"] and not (bundle_dir / "programs").exists()


def test_tampering_is_detected(tmp_path, bundle_dir, no_reports):
    result = ev.collect(output=bundle_dir, hours=1, verify_programs=False, copy_suspicious=False)
    with pytest.raises(ev.EvidenceError, match="never overwritten"):
        ev.collect(output=bundle_dir, hours=1, verify_programs=False)
    assert ev.verify(bundle_dir, expected="0" * 64)["problems"] == [
        {"file": "manifest.json", "problem": "differs from the expected digest"}]
    unseal(bundle_dir)
    with open(bundle_dir / "sessions.json", "a") as out:
        out.write(" ")
    (bundle_dir / "extra.txt").write_text("planted")
    (bundle_dir / "network.json").unlink()
    report = ev.verify(bundle_dir, expected=result["manifest_sha256"])
    assert report["intact"] is False and sorted(map(tuple, (p.values() for p in report["problems"]))) == [
        ("extra.txt", "not in the manifest"), ("network.json", "missing"), ("sessions.json", "changed")]
    with pytest.raises(ev.EvidenceError, match="cannot be read"):
        ev.verify(tmp_path / "nothing")



fifos = pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes")


def finishes(call, *fifos_to_release, seconds=10):
    """Run call in a thread; True if it returned. A reader stuck opening a FIFO is let go, so a failure does not
    hang the run."""
    outcome = []
    worker = threading.Thread(target=lambda: outcome.append(call()), daemon=True)
    worker.start()
    worker.join(seconds)
    if worker.is_alive():
        for fifo in fifos_to_release:
            try:
                os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
            except OSError:
                pass
        worker.join(seconds)
        return False
    return True


@fifos
def test_a_named_pipe_in_place_of_the_manifest_is_refused_not_waited_on(tmp_path):
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    os.mkfifo(bundle / "manifest.json")
    errors = []

    def run():
        try:
            ev.verify(bundle)
        except ev.EvidenceError as exc:
            errors.append(str(exc))

    assert finishes(run, bundle / "manifest.json"), "verify waited for something to write to the pipe"
    assert errors and "cannot be read" in errors[0]


@fifos
def test_a_pipe_or_a_link_added_to_a_bundle_is_reported(bundle_dir, no_reports):
    """`verify` exits 1 if anything was added: a named pipe, a link to nothing or a link to a folder is not a
    file the manifest lists."""
    ev.collect(output=bundle_dir, hours=1, verify_programs=False, copy_suspicious=False)
    unseal(bundle_dir)
    os.mkfifo(bundle_dir / "planted")
    os.symlink(bundle_dir / "nothing-here", bundle_dir / "dangling")
    os.symlink(bundle_dir.parent, bundle_dir / "folder-link")
    try:
        report = ev.verify(bundle_dir)
    finally:
        for link in ("dangling", "folder-link"):     # the fixture's clean-up changes modes through links
            os.unlink(bundle_dir / link)
    assert report["intact"] is False and sorted(map(tuple, (p.values() for p in report["problems"]))) == [
        ("dangling", "not in the manifest"), ("folder-link", "not in the manifest"),
        ("planted", "not in the manifest")]


@pytest.mark.parametrize("files", ["abc", None, [{"name": "network.json"}], [{"file": "network.json", "sha256": 1}],
                                   [["network.json"]], [{"file": ["network.json"], "sha256": "0" * 64}]])
def test_a_manifest_changed_out_of_shape_is_reported_not_fallen_over_on(bundle_dir, no_reports, files):
    ev.collect(output=bundle_dir, hours=1, verify_programs=False, copy_suspicious=False)
    unseal(bundle_dir)
    manifest = json.loads((bundle_dir / "manifest.json").read_text())
    manifest["files"] = files
    (bundle_dir / "manifest.json").write_text(json.dumps(manifest))
    report = ev.verify(bundle_dir)
    assert report["intact"] is False and report["files"] == 0
    assert report["problems"][0] == {"file": "manifest.json", "problem": "does not list each file with its SHA-256"}
    assert {"file": "network.json", "problem": "not in the manifest"} in report["problems"]


def disk_filling_on(monkeypatch, name):
    """A disk that fills while `name` is written: it takes half of one write, then refuses the rest."""
    real, full = os.write, []

    def write(fd, data):
        if not os.readlink(f"/proc/self/fd/{fd}").endswith(name):
            return real(fd, data)
        if full:
            raise OSError(28, "No space left on device")
        full.append(True)
        return real(fd, bytes(data[:max(1, len(data) // 2)]))
    monkeypatch.setattr(os, "write", write)


@linux
@pytest.mark.parametrize("name", ["manifest.json", "sessions.json"])
def test_a_file_a_full_disk_cut_short_never_seals_a_bundle(bundle_dir, no_reports, monkeypatch, name):
    disk_filling_on(monkeypatch, name)
    message = rf"{name} could not be written \(No space left on device\); .*incomplete"
    with pytest.raises(ev.EvidenceError, match=message):
        ev.collect(output=bundle_dir, hours=1, verify_programs=False, copy_suspicious=False)


@linux
def test_a_program_copy_a_full_disk_cut_short_is_not_reported_copied(tmp_path, monkeypatch):
    root = tmp_path / "root"
    (root / "proc/4242").mkdir(parents=True)
    (root / "proc/4242/exe").write_bytes(b"y" * 300)
    (tmp_path / "programs").mkdir()
    disk_filling_on(monkeypatch, ".bin")
    with pytest.raises(OSError, match="No space left"):
        ev.copy_programs([{"pid": 4242, "sha256": hashlib.sha256(b"y" * 300).hexdigest(), "size": 300}],
                         tmp_path / "programs", root=str(root))

# ------------------------------------------------------------------ parts, on a constructed root

def test_recent_files_in_sensitive_folders(tmp_path):
    root = tmp_path / "root"
    now = datetime(2026, 11, 18, 23, 0, tzinfo=timezone.utc)
    for path, age in (("tmp/new.sh", 1), ("etc/cron.d/new", 2), ("etc/old.conf", 72), ("var/lib/other", 1)):
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(path)
        stamp = (now - timedelta(hours=age)).timestamp()
        os.utime(target, (stamp, stamp))
    os.symlink("/tmp/new.sh", root / "tmp/link")
    found, gaps = ev.recent_files(str(root), hours=24, now=now)
    paths = {f["path"]: f for f in found}
    # ctime cannot be set back, so the old file is excluded only by a window narrower than its ctime age.
    assert {"/tmp/new.sh", "/etc/cron.d/new", "/tmp/link"} <= set(paths) and "/var/lib/other" not in paths
    assert paths["/tmp/new.sh"]["sha256"] == hashlib.sha256(b"tmp/new.sh").hexdigest()
    assert paths["/tmp/link"]["link"] == "/tmp/new.sh" and gaps == []



def test_a_recent_file_with_a_time_past_year_9999_is_listed(tmp_path):
    # tmpfs (/tmp, /dev/shm) keeps any time a file's owner sets; one such file must not end the collection.
    root = tmp_path / "root"
    (root / "tmp").mkdir(parents=True)
    planted = root / "tmp/planted"
    planted.write_text("x")
    os.utime(planted, (300000000000, 300000000000))
    if planted.stat().st_mtime != 300000000000:
        pytest.skip("this file system keeps no time past the year 9999")
    found, gaps = ev.recent_files(str(root), hours=24)
    item = next(f for f in found if f["path"] == "/tmp/planted")
    assert item["modified"] == "@300000000000" and item["changed"].startswith("20") and gaps == []


def test_file_times_outside_the_years_1_to_9999_are_shown_as_seconds():
    assert ev._file_time(1_500_000_000) == "1970-01-01T00:00:01Z"
    assert ev._file_time(300000000000 * 10**9) == "@300000000000"
    assert ev._file_time(-100000000000000 * 10**9 - 1) == "@-100000000000001"


def test_sessions_are_read_from_utmp(tmp_path):
    (tmp_path / "run").mkdir()
    record = struct.pack(ev.UTMP_FORMAT, 7, 4242, b"pts/0", b"ts/0", b"alice", b"198.51.100.7", 0, 0, 0,
                         1795561200, 0, b"\0" * 16)
    dead = struct.pack(ev.UTMP_FORMAT, 8, 1, b"pts/1", b"", b"", b"", 0, 0, 0, 0, 0, b"\0" * 16)
    (tmp_path / "run/utmp").write_bytes(record + dead)
    found, gaps = ev.sessions(str(tmp_path))
    assert gaps == [] and found == [{"type": "user", "pid": 4242, "user": "alice", "line": "pts/0",
                                     "host": "198.51.100.7", "since": "2026-11-24T23:00:00Z"}]
    assert ev.sessions(str(tmp_path / "none")) == ([], ["no utmp session record found"])


def test_the_collector_changes_nothing_on_the_machine():
    source = inspect.getsource(ev)
    for forbidden in ("subprocess", "os.kill", "killpg", "os.system", "popen", "unlink", "os.remove", "rmtree",
                      "os.rename", "os.replace", "shutil"):
        assert forbidden not in source, forbidden


def test_cli(tmp_path, bundle_dir, no_reports, capsys):
    from megalodon.cli import main

    def code(*argv):
        with pytest.raises(SystemExit) as exit_:
            main(list(argv))
        return exit_.value.code
    assert code("evidence", "collect", "--output", str(bundle_dir), "--hours", "1", "--skip-program-verification",
                "--no-program-copies") == 0
    digest = json.loads(capsys.readouterr().out)["manifest_sha256"]
    assert code("evidence", "verify", str(bundle_dir), "--expected", digest) == 0
    assert code("evidence", "verify", str(bundle_dir), "--expected", "0" * 64) == 1
    assert code("evidence", "collect", "--output", str(bundle_dir)) == 2


# ------------------------------------------------------------------ limits hold while reading

def _claims(size):
    """An fstat that reports a smaller size than the file really has, as for a file still growing."""
    real = os.fstat

    def fstat(fd):
        info = real(fd)
        return os.stat_result((info.st_mode, info.st_ino, info.st_dev, info.st_nlink, info.st_uid, info.st_gid,
                               size, int(info.st_atime), int(info.st_mtime), int(info.st_ctime)))
    return fstat


def test_a_file_growing_past_the_hashing_limits_is_skipped(tmp_path, monkeypatch):
    target = tmp_path / "growing.log"
    target.write_bytes(b"x" * 300)
    monkeypatch.setattr(ev.os, "fstat", _claims(5))
    for size_limit, total, reason in ((50, 1000, "too large"), (1000, 40, "hashing budget reached")):
        budget = ev._Budget(total)
        fd = os.open(target, os.O_RDONLY)
        try:
            assert ev._sha256_fd(fd, size_limit, budget) == (None, reason)
            assert os.lseek(fd, 0, os.SEEK_CUR) <= min(size_limit, total) + 1, "read stops at the allowance"
        finally:
            os.close(fd)
        assert 0 <= budget.left < total


def test_a_program_growing_past_the_copy_limit_is_not_copied_whole(tmp_path, monkeypatch):
    root = tmp_path / "root"
    (root / "proc/4242").mkdir(parents=True)
    (root / "proc/4242/exe").write_bytes(b"y" * 300)
    (tmp_path / "programs").mkdir()
    monkeypatch.setattr(ev, "MAX_COPY_FILE", 64)
    saved = ev.copy_programs([{"pid": 4242, "sha256": "a" * 64, "size": 10}], tmp_path / "programs", root=str(root))
    assert saved[0]["copied"] is False and "grew past" in saved[0]["reason"]
    assert (tmp_path / "programs" / f"{'a' * 64}.bin").stat().st_size <= 64


def test_recent_file_limits_hold_inside_one_flat_folder(tmp_path, monkeypatch):
    root = tmp_path / "root"
    (root / "tmp").mkdir(parents=True)
    for number in range(20):
        (root / f"tmp/drop-{number}").write_text("new")
    monkeypatch.setattr(ev, "MAX_RECENT_FILES", 3)
    found, gaps = ev.recent_files(str(root), hours=24)
    assert len(found) == 3 and gaps
    monkeypatch.setattr(ev, "MAX_RECENT_FILES", 5000)
    monkeypatch.setattr(ev, "MAX_WALK_ENTRIES", 7)
    found, gaps = ev.recent_files(str(root), hours=24)
    assert len(found) == 7 and gaps


def test_an_explicitly_requested_digest_is_sent_below_the_alert_minimum(tmp_path, bundle_dir, no_reports, monkeypatch,
                                                                         capsys):
    from megalodon import alerts
    from megalodon.cli import main
    sent, made = [], []

    def dispatcher_for(settings):
        if not settings.enabled:
            return None
        made.append(alerts.AlertDispatcher(settings, transport=sent.append))
        return made[-1]
    monkeypatch.setattr(alerts, "dispatcher_for", dispatcher_for)
    config = tmp_path / "settings.toml"
    config.write_text('[alerts]\nenabled = true\nmin_severity = "HIGH"\n[[alerts.destination]]\nname = "siem"\n'
                      'kind = "syslog"\nhost = "127.0.0.1"\n', encoding="utf-8")
    with pytest.raises(SystemExit) as exit_:
        main(["evidence", "collect", "--output", str(bundle_dir), "--hours", "1", "--skip-program-verification",
              "--no-program-copies", "--alert", "--config", str(config)])
    assert exit_.value.code == 0
    made[0].close(timeout=5)
    digest = json.loads(capsys.readouterr().out)["manifest_sha256"]
    assert [item["rule_id"] for item in sent] == ["EVIDENCE_COLLECTED"] and sent[0]["digest"] == digest
    # What each transport actually sends at the default detail level carries the digest.
    destination = made[0].settings.destinations[0]
    assert digest in alerts.syslog_message(destination, sent[0]).decode()
    for kind in alerts.FORMATS:
        hook = alerts.AlertDestination(name="hook", kind="webhook", url_file="/unused", format=kind)
        assert digest in alerts.webhook_request(hook, "https://example.invalid", "", sent[0])[0].decode()
    config.write_text("[alerts]\nenabled = false\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exit_:
        main(["evidence", "collect", "--output", str(tmp_path / "second"), "--hours", "1",
              "--skip-program-verification", "--no-program-copies", "--alert", "--config", str(config)])
    assert exit_.value.code == 1 and "digest was not sent" in capsys.readouterr().err
    unseal(tmp_path / "second")


def test_a_folder_failing_mid_listing_is_a_gap_not_a_failed_collection(tmp_path, monkeypatch):
    root = tmp_path / "root"
    (root / "tmp").mkdir(parents=True)
    (root / "etc").mkdir()
    (root / "etc/new.conf").write_text("new")
    for number in range(3):
        (root / f"tmp/drop-{number}").write_text("new")
    real = os.scandir

    class Failing:
        def __init__(self, path):
            self.inner = real(path)
            self.given = 0

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.inner.close()

        def __iter__(self):
            return self

        def __next__(self):
            if self.given == 1:
                raise OSError(5, "Input/output error")
            self.given += 1
            return next(self.inner)

    monkeypatch.setattr(ev.os, "scandir", lambda path: Failing(path) if str(path).endswith("/tmp") else real(path))
    found, gaps = ev.recent_files(str(root), hours=24)
    paths = {f["path"] for f in found}
    assert "/etc/new.conf" in paths and len(paths & {f"/tmp/drop-{n}" for n in range(3)}) == 1
    assert gaps == ["/tmp could not be read whole"]


def test_a_manifest_nested_past_pythons_limit_cannot_be_read(tmp_path, json_past_limit):
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    # json.loads raises RecursionError, not ValueError, for a file nested this deep.
    (bundle / "manifest.json").write_text(json_past_limit)
    with pytest.raises(ev.EvidenceError, match="cannot be read"):
        ev.verify(bundle)



@pytest.mark.parametrize("year,shown", [(999, "0999-06-01T00:00:00Z"), (1, "0001-06-01T00:00:00Z"),
                                        (1000, "1000-06-01T00:00:00Z")])
def test_file_times_before_the_year_1000_keep_four_year_digits(year, shown):
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    seconds = int((datetime(year, 6, 1, tzinfo=timezone.utc) - epoch).total_seconds())
    assert ev._file_time(seconds * 10**9) == shown


def test_origin_says_whether_the_kept_digest_was_compared(tmp_path, bundle_dir, no_reports):
    """A self-consistent bundle proves only that its files match its own manifest.

    Someone who can rewrite the folder can write a fresh manifest too, so without the digest kept
    off the machine the origin is `absent`, never assumed. With it, `matched` or `differs`.
    """
    result = ev.collect(output=bundle_dir, hours=1, verify_programs=False, copy_suspicious=False)
    assert ev.verify(bundle_dir, expected=result["manifest_sha256"])["origin"] == "matched"
    assert ev.verify(bundle_dir, expected=result["manifest_sha256"].upper())["origin"] == "matched"
    unknown = ev.verify(bundle_dir)
    assert (unknown["intact"], unknown["origin"]) == (True, "absent")
    # A rewritten bundle with a matching fresh manifest: internally consistent, origin not established.
    unseal(bundle_dir)
    with open(bundle_dir / "sessions.json", "a") as out:
        out.write(" ")
    manifest = json.loads((bundle_dir / "manifest.json").read_text())
    for item in manifest["files"]:
        if item["file"] == "sessions.json":
            item["sha256"] = sha256(bundle_dir / "sessions.json")
    (bundle_dir / "manifest.json").write_text(json.dumps(manifest))
    rewritten = ev.verify(bundle_dir)
    assert (rewritten["intact"], rewritten["origin"]) == (True, "absent")
    caught = ev.verify(bundle_dir, expected=result["manifest_sha256"])
    assert (caught["intact"], caught["origin"]) == (False, "differs")
    for bad in ("", "  ", "not-a-digest"):
        assert ev.verify(bundle_dir, expected=bad)["origin"] == ("absent" if not bad.strip() else "differs")
