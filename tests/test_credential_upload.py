"""One process reads passwords it should not, then connects out: the two watches, joined through their notes."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from megalodon import credential_upload as cu
from megalodon import credential_watch as cw
from megalodon import egress_watch as ew
from megalodon import response_engine as re_
from megalodon import security_report as sr

linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
CASES = json.loads((Path(__file__).parent / "fixtures/credential-upload-cases.json").read_text("utf-8"))["cases"]
PAIRS = json.loads((Path(__file__).parent / "fixtures/credential-pipeline-cases.json").read_text("utf-8"))["cases"]


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


class Host:
    """Both watches on made-up events: the credential watch's own judging, and the egress watch's own scans."""

    def __init__(self, tmp_path, monkeypatch, *, learned=(), allowed=()):
        self.clock, self.open, self.found, self.warnings = Clock(), {}, [], []
        self.folder = tmp_path / "state/credential-reads"
        manifest = tmp_path / "egress.json"
        ew._write(manifest, dict(ew._empty(), programs={p: dict(ports=["tcp/443"], networks=[], any_port=True)
                                                        for p in learned}))
        self.notes = cu.Notes("credentials", self.folder, clock=self.clock)
        self.judge = cw.Judge({(p, "any") for p in allowed}, own_pid=1, notes=self.notes)
        monkeypatch.setattr(ew, "observe", lambda *a, **k: ([dict(c) for c in self.open.values()], []))
        self.egress = ew.Watcher(manifest, self.found.append, clock=self.clock, closings=None,
                                 warn=self.warnings.append, reads=cu.Seen(self.folder))
        self.watched = cw.patterns(["/home/u"])

    def read(self, event):
        info = dict(path=event["program"], deleted=False, argv=event["argv"], start=event["start"], cwd="/")
        return self.judge.judge(event["pid"], info, event["path"], cw.classify(event["path"], self.watched),
                                self.clock())

    def connect(self, event):
        info = dict(path=event["program"], deleted=False, argv=event["argv"], start=event["start"], cwd="/")
        address = ew.ipaddress.ip_address(event["address"])
        self.open[id(event)] = dict(
            inode=1, protocol=event["protocol"], address=event["address"], port=event["port"], local_port=50000,
            scope=ew._scope(address), pid=event["pid"], start=event["start"], program=ew.identity(info),
            executable=info["path"], script=ew.script(info), deleted=False, argv=info["argv"])

    def uploads(self):
        return [f for f in self.found if f["rule_id"] == cu.RULE]


def play(case, tmp_path, monkeypatch):
    """Run one made-up case through both watches; the egress watch looks twice a second."""
    host = Host(tmp_path, monkeypatch, learned=case.get("learned", ()), allowed=case.get("allowed", ()))
    programs = {(e["pid"], e["start"]): e["program"] for e in case["events"] if "pid" in e}
    ties = {(e["pid"], e["start"]): dict(
        {k: e.get(k) for k in ("parent", "above", "above_program", "stdin", "stdout", "inherited")},
        parent_program=e.get("parent_program") or programs.get(tuple(e.get("parent") or ()), "/usr/bin/bash"))
        for e in case["events"] if "pid" in e}
    monkeypatch.setattr(cu, "family", lambda pid, start, info=None: ties[pid, start])
    names = {}
    host.egress.names = type("Names", (), {"lookup": lambda self, address, port, local: names.get(address, [])})()
    steps = []
    for event in case["events"]:
        if event["do"] == "open":
            steps.append((event["at"], 1, lambda e=event: host.read(e)))
        elif event["do"] == "start":
            steps.append((event["at"], 1, lambda e=event: host.notes.started(e)))
        elif not event.get("unseen"):
            names[event["address"]] = event["names"]
            steps += [(event["at"], 0, lambda e=event: host.connect(e)),
                      (event["until"], 2, lambda e=event: host.open.pop(id(e)))]
    times = sorted({t for at, _, _ in steps for t in (at, at + 0.5)})
    for at in times:
        host.clock.now = 1000.0 + at
        for when, _, act in sorted(steps, key=lambda s: s[:2]):
            if when == at:
                act()
        host.egress.poll()
    return host.uploads()


@linux
@pytest.mark.parametrize("case", CASES + PAIRS, ids=lambda c: c["name"])
def test_each_made_up_case_has_its_label(case, tmp_path, monkeypatch):
    got = play(case, tmp_path, monkeypatch)
    assert [f["severity"] for f in got] == ([case["label"]] if case["label"] else []), case["why"]
    if got:
        reader = next(e for e in case["events"] if e["do"] == "open")
        assert reader["path"] in got[0]["files"] and "What was sent is not known" in got[0]["detail"]


@linux
@pytest.mark.parametrize("case", [c for c in PAIRS if c["label"]], ids=lambda c: c["name"])
def test_a_pair_says_which_program_read_and_which_one_sent(case, tmp_path, monkeypatch):
    [found] = play(case, tmp_path, monkeypatch)
    reader = next(e for e in case["events"] if e["do"] == "open")
    sender = next(e for e in case["events"] if e["do"] == "connect")
    assert [(p["pid"], p["start"]) for p in found["evidence"]["processes"]] == [
        (reader["pid"], reader["start"]), (sender["pid"], sender["start"])]
    told = found["detail"]
    assert told.index(f"(pid {reader['pid']}) opened") < told.index(f"(pid {sender['pid']}), which within")
    assert "does not prove what was in it" in told and found["reader"].startswith(reader["program"])


@linux
def test_notes_of_an_older_watch_tie_nothing_and_made_up_ties_are_refused(tmp_path):
    notes = cu.Notes("credentials", tmp_path / "n")
    notes.add(7, 70, "/tmp/x", "/home/u/.ssh/id_1", "ssh", True, 1000.0)
    value = json.loads(notes.path.read_text("utf-8"))
    entry = value["processes"][0]
    older = {k: v for k, v in entry.items() if k in ("pid", "start", "program", "dropped", "first", "last",
                                                         "categories", "files")}
    seen = cu.Seen(tmp_path / "n")
    for change, good in ((older, True), (dict(entry, parent=[1]), False), (dict(entry, parent=["1", 2]), False),
                         (dict(entry, above=[1]), False), (dict(entry, parent_program=5), False),
                         (dict(entry, pipes=[True]), False), (dict(entry, pipes=list(range(99))), False),
                         (dict(entry, terminal="no"), False)):
        notes.path.write_text(json.dumps(dict(value, processes=[change])), "utf-8")
        opened = seen.read()
        assert bool(opened) is good, change
        other = dict(pid=8, start=71, family=dict(parent=None, stdin=5, stdout=None))
        assert cu.Related(opened).find(other, 1001.0) is None


@linux
def test_a_connection_a_scan_saw_lasts_until_it_is_heard_closing(tmp_path, monkeypatch):
    """Seen by a scan, then the read, then closed before the next scan: the read still came first."""
    host = Host(tmp_path, monkeypatch)
    read, connect = CASES[0]["events"]
    host.connect(connect)
    host.egress.poll()
    host.clock.now += 0.1
    host.read(read)
    host.clock.now += 0.1
    host.open.clear()
    closed = dict(protocol=connect["protocol"], address=connect["address"], port=connect["port"], local_port=50000)
    monkeypatch.setattr(ew, "heard", lambda *a, **k: dict(closed))
    host.egress.closings = type("Closings", (), dict(drain=lambda self: [(None, {})], gaps=set(), missed=0))()
    host.egress.hear()
    assert [f["severity"] for f in host.uploads()] == ["HIGH"]


@linux
def test_the_exec_trace_names_who_ran_a_reader_through_a_shell_that_is_gone(tmp_path, monkeypatch):
    """Node runs `sh -c "cat key"`: cat and the shell are gone when the open is handled."""
    gone, key = 4_000_000, tmp_path / ".ssh/id_ed25519"
    key.parent.mkdir()
    key.write_text("made up")

    def ran(pid, parent, path, *argv):
        return dict(kind="exec", pid=pid, parent=parent, uid=0, gid=0, comm="x", start=50 + pid - gone, path=path,
                    deleted=False, argv=list(argv), cwd="/")

    def forked(pid, parent):
        return dict(kind="fork", pid=pid, parent=parent, start=50 + pid - gone)

    records = [ran(gone, 7, "/usr/bin/node", "node", "/x.js"), forked(gone + 1, gone),
               ran(gone + 1, gone, "/usr/bin/dash", "/bin/sh", "-c", "cat key"), forked(gone + 2, gone + 1),
               ran(gone + 2, gone + 1, "/usr/bin/cat", "cat", "key")]
    source = type("Source", (), dict(mode="file-access notifications", close=lambda self: None))()
    trace = type("Trace", (), dict(drain=lambda self: records, dropped=lambda self: 0, close=lambda self: None))()
    notes = cu.Notes("credentials", tmp_path / "n")
    watch = cw.Watcher(lambda f: None, home_dirs=[str(tmp_path)], allow_path=None, source=source, trace=trace, notes=notes)
    watch._traced()
    watch.handle(gone + 2, str(key))
    [entry] = cu.Seen(tmp_path / "n").read().values()
    assert (entry["parent"], entry["parent_program"]) == ([gone + 1, 51], "/usr/bin/dash")
    assert (entry["above"], entry["above_program"]) == ([gone, 50], "/usr/bin/node")


@linux
def test_ties_are_read_from_a_real_pipeline():
    run = subprocess.Popen(["/bin/sh", "-c", "sleep 30 | sleep 31 & echo ready; wait"], stdout=subprocess.PIPE, text=True)
    try:
        assert run.stdout.readline() == "ready\n"
        import time
        members = []
        for _ in range(100):
            members = [int(p) for p in os.listdir("/proc") if p.isdigit() and cu._parent(p) == run.pid]
            if len(members) == 2 and all("sleep" in os.readlink(f"/proc/{p}/exe") or "coreutils" in
                                         os.readlink(f"/proc/{p}/exe") for p in members):
                break
            time.sleep(0.05)
        first, second = (cu.family(p, cu._start(p)) for p in sorted(members))
        assert first["stdout"] and first["stdout"] == second["stdin"]
        assert first["parent"] == second["parent"] == [run.pid, cu._start(run.pid)]
        gone = cu.family(members[0], 1, dict(traced=dict(parent=run.pid), stdout=9))
        assert gone["stdout"] == 9 and gone["parent"] is None, "a parent that started later is another process"
    finally:
        for p in members:
            os.kill(p, 9)
        run.kill()
        run.communicate()


@linux
def test_a_name_heard_later_raises_the_finding_once(tmp_path, monkeypatch):
    """A scan can see the connection before its server name was read: HIGH first, then CRITICAL, then quiet."""
    host, names = Host(tmp_path, monkeypatch), []
    host.egress.names = type("Names", (), {"lookup": lambda self, *a: list(names)})()
    theft = CASES[0]["events"]
    host.read(theft[0])
    host.connect(theft[1])
    host.egress.poll()
    names.append("discord.com")
    for _ in range(3):
        host.clock.now += 1
        host.egress.poll()
    assert [(f["severity"], f["service"]) for f in host.uploads()] == [("HIGH", None), ("CRITICAL", "discord.com")]


@linux
def test_it_answers_by_saving_evidence_and_telling_and_never_by_pausing_or_blocking(tmp_path, monkeypatch):
    host = Host(tmp_path, monkeypatch)
    theft = next(c for c in CASES if c["name"] == "dropped-program-to-unknown-address")["events"]
    host.read(theft[0])
    host.connect(theft[1])
    host.egress.poll()
    [found] = host.uploads()
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    signals = re_.egress_signals(dict(checked_at=re_._iso(re_._now()), findings=[found]))
    assert "address" not in signals[0].entities or not signals[0].entities["address"]
    run = re_.run(signals=signals, policy_path=policy, ledger=tmp_path / "l.jsonl", state_path=tmp_path / "s.json")
    [line] = (tmp_path / "l.jsonl").read_text().splitlines()
    decision = json.loads(line)
    assert run["decisions"] == 1 and decision["playbook"] == "credentials-then-upload"
    assert [a["action"] for a in decision["actions"]] == ["collect_evidence", "notify"]
    choice = next(c for c in sr._choices("egress", found, found["rule_id"], "") if c["choice"] == "expected")
    assert choice["argv"][:3] == ["megalodon", "credentials", "allow"], "allowing its connection would not silence it"


def test_a_policy_written_before_this_rule_decides_nothing_for_it_and_lists_what_it_lacks(tmp_path):
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    block = next(b for b in re_.default_playbook_blocks() if b["name"] == "credentials-then-upload")
    policy.write_text(policy.read_text("utf-8").replace(block["toml"], ""), "utf-8")
    found = dict(rule_id=cu.RULE, severity="CRITICAL", program="/tmp/x", protocol="tcp", port=443,
                 address="93.184.215.50", files=["/home/u/.ssh/id_ed25519"], detail="made up", detected_at=re_._iso(re_._now()),
                 evidence=dict(processes=[dict(program="/tmp/x", pid=5, start=6)]))
    run = re_.run(signals=re_.egress_signals(dict(checked_at=re_._iso(re_._now()), findings=[found])), policy_path=policy,
                  ledger=tmp_path / "l.jsonl", state_path=tmp_path / "s.json")
    assert run["decisions"] == 0
    assert [b["name"] for b in re_.missing_playbooks(policy)["missing"]] == ["credentials-then-upload"]


@linux
def test_a_watch_that_is_not_running_is_said_not_taken_for_silence(tmp_path, monkeypatch):
    host = Host(tmp_path, monkeypatch)
    host.egress.poll()
    assert host.warnings == [], "the credential watch runs: nothing to say"
    monkeypatch.setattr(cu, "_start", lambda pid: None)          # its process is gone
    host.egress.poll()
    host.egress.poll()
    assert len(host.warnings) == 1 and "the credential watch is not running" in host.warnings[0]
    monkeypatch.undo()
    empty = cu.Seen(tmp_path / "nowhere")
    assert empty.read() == {} and "credentials watch" in empty.missing("credentials")
    report = ew.check(host.egress.manifest, root=str(tmp_path), reads=empty)
    assert report["findings"] == [] and "the credential watch is not running" in report["coverage_scope"][0]
    here = cu.Seen(host.folder)
    here.read()
    assert here.missing("credentials") is None and "egress watch" in here.missing("egress")


@linux
def test_notes_are_private_bounded_and_refused_when_someone_else_could_write_them(tmp_path):
    clock = Clock()
    notes = cu.Notes("credentials", tmp_path / "a/b", clock=clock)
    assert oct(notes.path.stat().st_mode & 0o777) == "0o600" and oct(notes.folder.stat().st_mode & 0o777) == "0o700"
    for n in range(cu.MAX_FILES + 5):
        notes.add(7, 70, "/tmp/x", f"/home/u/.ssh/id_{n}", "ssh", True, clock.now)
    notes.add(8, None, "/tmp/y", "/home/u/.ssh/id_1", "ssh", True, clock.now)
    seen = cu.Seen(tmp_path / "a/b")
    [entry] = seen.read().values()
    assert len(entry["files"]) == cu.MAX_FILES and entry["pid"] == 7
    clock.now += cu.WINDOW_SECONDS + 1
    notes.add(9, 90, "/tmp/z", "/home/u/.ssh/id_1", "ssh", True, clock.now)
    assert set(seen.read()) == {(9, 90)}, "what is too old to count is dropped"
    good = notes.path.read_text("utf-8")
    for text in ("[]", "{", good.replace('"pid":9', '"pid":"9"'), good.replace(cu.SCHEMA, "other"),
                 good.replace('"files":[', '"files":[1,')):
        notes.path.write_text(text, "utf-8")
        assert seen.read() == {} and "could not be read" in seen.missing("credentials"), text
    notes.path.write_text(good, "utf-8")
    notes.path.chmod(0o666)
    assert seen.read() == {} and seen.missing("credentials")
    notes.path.chmod(0o600)
    notes.path.write_text(good.replace(cu._boot(), "another start of this machine"), "utf-8")
    assert seen.read() == {} and "not running" in seen.missing("credentials"), "process IDs begin again at a restart"
    blocked = tmp_path / "file"
    blocked.write_text("")
    assert cu.Notes("credentials", blocked / "x").error, "a folder that cannot be written is said"


@linux
def test_steady_reading_is_shared_and_a_read_long_after_the_last_starts_a_new_count(tmp_path):
    clock = Clock()
    notes, seen = cu.Notes("credentials", tmp_path / "n", clock=clock), cu.Seen(tmp_path / "n")
    for half in range(1203):                                     # every half second, for just over ten minutes
        notes.add(7, 70, "/tmp/x", "/home/u/.ssh/id_1", "ssh", True, 1000.0 + half / 2)
    [entry] = seen.read().values()
    assert entry["first"] == 1000.0 and 1600.0 <= entry["last"] and cu.joined(entry, 1601.0)
    notes.add(7, 70, "/tmp/x", "/home/u/.ssh/id_2", "ssh", True, 3000.0)
    [entry] = seen.read().values()
    assert (entry["first"], entry["last"], entry["files"]) == (3000.0, 3000.0, ["/home/u/.ssh/id_2"])
    assert not cu.joined(entry, 2950.0), "closed before this read, and long after the earlier ones"


@linux
@pytest.mark.parametrize("start", ["gone", "1", True, 1.5])
def test_notes_without_a_usable_writer_start_are_refused_not_a_crash(tmp_path, start):
    notes = cu.Notes("credentials", tmp_path / "n")
    value = json.loads(notes.path.read_text("utf-8"))
    value["start"] = start
    if start == "gone":
        del value["start"]
    notes.path.write_text(json.dumps(value), "utf-8")
    seen = cu.Seen(tmp_path / "n")
    assert seen.read() == {} and "not in the expected form" in seen.missing("credentials")


@linux
@pytest.mark.parametrize("namespace", [None, "net:[4026532000]"])
def test_piped_in_the_address_is_no_target_either(tmp_path, monkeypatch, namespace):
    host = Host(tmp_path, monkeypatch)
    host.read(CASES[0]["events"][0])
    host.connect(CASES[0]["events"][1])
    host.egress.poll()
    [found] = host.uploads()
    found = dict(found, namespace=namespace) if namespace else found
    [[piped], refused] = re_.ingest_signals([json.dumps(found)], re_._now())
    [direct] = re_.egress_signals(dict(checked_at="", findings=[found]))
    assert refused == 0 and piped.actor == ""
    for signal in (piped, direct):
        assert not signal.entities.get("address") and not signal.entities.get("namespace_address")
        assert signal.entities["peer"] == {found["address"]} and signal.entities["file"] == set(found["files"])


@pytest.mark.parametrize("name, service", [
    ("discord.com", True), ("DISCORD.com.", True), ("cdn.discord.com", True), ("api.telegram.org", True),
    ("web.telegram.org", False), ("notdiscord.com", False), ("discord.com.evil.example", False),
    ("store3.gofile.io", True), ("files.catbox.moe", True), ("", False)])
def test_only_a_listed_service_or_a_name_below_it_counts(name, service):
    assert bool(cu.upload_service([name])) is service


@linux
@pytest.mark.skipif(os.geteuid() != 0, reason="file-access notifications need root")
def test_two_separate_processes_join_a_real_read_with_a_real_connection(tmp_path, monkeypatch):
    """The credential watch in one process, the egress watch in another, and a made-up thief in a third."""
    key = tmp_path / "home/.ssh/id_ed25519"
    key.parent.mkdir(parents=True)
    key.write_text("made up")
    folder = tmp_path / "notes"
    watch = subprocess.Popen(
        [sys.executable, "-c", (
            "import sys, threading\n"
            "from megalodon import credential_upload as cu, credential_watch as cw\n"
            "w = cw.Watcher(lambda f: None, home_dirs=[sys.argv[1]], allow_path=None,\n"
            "               notes=cu.Notes('credentials', sys.argv[2]))\n"
            "print(w.mode, flush=True)\n"
            "w.run(threading.Event(), timeout=0.05)\n"), str(tmp_path / "home"), str(folder)],
        stdout=subprocess.PIPE, text=True)
    try:
        if "file-access" not in watch.stdout.readline():
            pytest.skip("file-access notifications are not available here")
        thief = subprocess.Popen([sys.executable, "-c", (
            "import socket, sys\n"
            "open(sys.argv[1]).read()\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
            "s.connect(('93.184.215.50', 443))\n"       # a connected datagram socket: nothing is sent
            "print('open', flush=True); sys.stdin.read()\n"), str(key)], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, text=True)
        try:
            assert thief.stdout.readline() == "open\n"
            manifest, found = tmp_path / "egress.json", []
            ew._write(manifest, ew._empty())
            egress = ew.Watcher(manifest, found.append, closings=None, warn=found.append, reads=cu.Seen(folder))
            import time
            for _ in range(50):
                egress.poll()
                if any(isinstance(f, dict) and f["rule_id"] == cu.RULE for f in found):
                    break
                time.sleep(0.1)
            [upload] = [f for f in found if isinstance(f, dict) and f["rule_id"] == cu.RULE]
            assert upload["files"] == [str(key)] and upload["evidence"]["processes"][0]["pid"] == thief.pid
        finally:
            thief.kill()
            thief.communicate()
    finally:
        watch.kill()
        watch.communicate()
