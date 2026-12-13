"""Evidence off the machine: command log lines and evidence bundles copied to the collector, kept as first sent."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import threading
import urllib.error
import urllib.request

import pytest

from megalodon import command_log as cl
from megalodon import evidence, fleet, tamper
from megalodon import evidence_shipping as shipping
from test_fleet import collector, machine  # noqa: F401


class Clock:
    def __init__(self):
        self.now = datetime(2026, 11, 19, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        self.now += timedelta(seconds=1)
        return self.now


class Machine:
    """One enrolled machine with a command log and a folder of evidence bundles."""

    def __init__(self, tmp_path, url, data, name="web-1"):
        self.dir = tmp_path / name
        self.dir.mkdir()
        self.config, key = machine(tmp_path, url, name)
        fleet.enroll(name, key, data=data)
        self.name, self.data = name, data
        self.state, self.log, self.bundles = self.dir / "state.json", self.dir / "commands.jsonl", self.dir / "evidence"
        self.key = cl.init(state=self.state, log=self.log)["key"]
        self.clock = Clock()

    def run(self, *programs):
        with cl.Recorder(clock=self.clock, state=self.state, log=self.log) as recorder:
            for number, program in enumerate(programs):
                recorder.add("exec", pid=2000 + number, uid=1000, program=program, argv=[program])

    def bundle(self, name, files):
        """A sealed bundle the way `evidence collect` leaves one."""
        base = self.bundles / name
        base.mkdir(parents=True)
        listed = []
        for file, content in files.items():
            (base / file).parent.mkdir(parents=True, exist_ok=True)
            (base / file).write_bytes(content)
            listed.append(dict(file=file, size=len(content), sha256=hashlib.sha256(content).hexdigest()))
        (base / "manifest.json").write_text(json.dumps(dict(schema=evidence.SCHEMA, collected_at="2026-11-19T12:00:00Z",
                                                            files=listed)))
        evidence._seal(base)
        return base

    def push(self, **kw):
        return shipping.push(config=self.config, cursor_path=self.dir / "cursor.json", log=self.log,
                             evidence_root=self.bundles, **kw)

    def heartbeat(self):
        settings, body = tamper.heartbeat(self.config, manifest=self.dir / "none.json",
                                          sequence_path=self.dir / "beats.json", runner=lambda *a: "",
                                          uptime=lambda: 1.0, command_state=self.state)
        tamper.send(settings, body)


def unseal(path):
    for item in [path, *path.rglob("*")]:
        os.chmod(item, 0o700 if item.is_dir() else 0o600)


def rewrite_line(path, sequence, change):
    lines = [json.loads(line) for line in Path(path).read_text().splitlines()]
    for line in lines:
        if line["seq"] == sequence:
            change(line)
    Path(path).write_text("".join(json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n" for e in lines))


def rules(report):
    return sorted(f["rule_id"] for f in report["findings"])


def test_the_log_and_a_bundle_leave_the_machine_and_verify_there(collector, tmp_path):
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    web.run("/usr/bin/id", "/usr/bin/uname", "/tmp/.x")
    big = os.urandom(shipping.CHUNK * 2 + 1000)        # more than one piece
    bundle = web.bundle("20261119T120000Z", {"processes.json": b"[]\n", "programs/dropped": big})
    result = web.push()
    assert (result["command_lines"], result["manifests"], result["files_completed"], result["bundles_incomplete"]) \
        == (3, 1, 2, 0), "three programs; the manifest; both files"
    assert web.push()["command_lines"] == 0 and web.push()["requests"] == 0, "nothing is sent twice"
    # The intruder deletes everything on the machine. The collector's copy still checks out with the key.
    unseal(bundle)
    shutil.rmtree(web.bundles)
    for path in cl.log_files(web.log):
        path.unlink()
    checked = shipping.verify(data, "web-1", key_hex=web.key)
    assert checked["findings"] == [] and checked["commands"]["verified"] == 3
    assert checked["bundles"] == [dict(bundle="20261119T120000Z", intact=True, problems=[])]
    copy = Path(shipping.held(data, "web-1")["bundles"][0]["path"])
    assert (copy / "programs/dropped").read_bytes() == big
    assert evidence.verify(copy)["intact"], "the copy is an ordinary bundle: `evidence verify` reads it too"
    row = fleet.status(data=data)["machines"][0]
    assert row["evidence"]["command_lines"] == 3 and row["evidence"]["bundles_complete"] == 1


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes")
@pytest.mark.parametrize("swapped,manifests,incomplete", [("manifest.json", 0, 0), ("processes.json", 1, 1)])
def test_a_named_pipe_in_a_bundle_does_not_stop_the_push(collector, tmp_path, swapped, manifests, incomplete):
    """A pipe in place of the manifest leaves that bundle unsent, as an unreadable manifest does; a pipe in place of
    a listed file leaves it incomplete on the collector. Neither waits for something to write to the pipe."""
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    bundle = web.bundle("20261119T120000Z", {"processes.json": b"[]\n"})
    unseal(bundle)
    (bundle / swapped).unlink()
    os.mkfifo(bundle / swapped)
    results = []
    worker = threading.Thread(target=lambda: results.append(web.push()), daemon=True)
    worker.start()
    worker.join(30)
    if worker.is_alive():
        try:
            os.close(os.open(bundle / swapped, os.O_WRONLY | os.O_NONBLOCK))
        except OSError:
            pass
        worker.join(30)
        pytest.fail("the push waited for something to write to the pipe")
    assert (results[0]["manifests"], results[0]["bundles_incomplete"]) == (manifests, incomplete)


def test_the_end_the_heartbeat_named_is_checked(collector, tmp_path):
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    web.run("/usr/bin/id")
    web.push()
    web.run("/usr/bin/curl", "/usr/bin/nc")              # recorded, and named by the heartbeat ...
    web.heartbeat()
    checked = shipping.verify(data, "web-1", key_hex=web.key)
    assert rules(checked) == ["COMMAND_LOG_TRUNCATED"], "... but cut from the machine before the next push"
    web.push()
    assert shipping.verify(data, "web-1", key_hex=web.key)["findings"] == []


def test_a_line_nested_past_pythons_limit_is_never_sent_and_the_rest_are(collector, tmp_path):
    """A line in the log that is JSON nested past Python's limit is not a record, like any other that does not
    parse: it is not sent, and the push goes on to the signed lines after it."""
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    web.run("/usr/bin/id")
    with open(web.log, "ab") as stream:
        stream.write(b"[" * 100_000 + b"\n")
    web.run("/usr/bin/uname")
    assert web.push()["command_lines"] == 2
    copy = shipping.verify(data, "web-1", key_hex=web.key)["commands"]
    assert copy["verified"] == 2 and copy["unreadable"] == 0


def test_a_log_rewritten_after_it_left_is_caught(collector, tmp_path):
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    web.run("/usr/bin/id", "/tmp/.x", "/usr/bin/uname")
    web.push()
    original = Path(shipping.held(data, "web-1")["command_logs"][0]["path"])
    before = original.read_bytes()
    # The intruder rewrites the line that ran their tool, and clears the push record to have it sent again.
    rewrite_line(web.log, 3, lambda line: line.update(program="/usr/bin/true", mac="0" * 64))
    (web.dir / "cursor.json").unlink()
    web.push()
    assert original.read_bytes() == before, "the first copy is kept"
    assert rules(shipping.held(data, "web-1")) == ["SHIPPED_COMMANDS_REWRITTEN"]
    assert "SHIPPED_COMMANDS_REWRITTEN" in [f["rule_id"] for f in fleet.status(data=data)["findings"]]
    assert shipping.verify(data, "web-1", key_hex=web.key)["commands"]["findings"] == [], \
        "the copy itself still verifies: only the machine's log was changed"


def test_lines_removed_before_they_left(collector, tmp_path):
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    web.run("/usr/bin/id", "/usr/bin/w", "/tmp/.x", "/tmp/.y", "/usr/bin/uname")
    lines = web.log.read_text().splitlines()
    web.log.write_text("\n".join(lines[:2] + lines[4:]) + "\n")
    web.push()
    held = shipping.held(data, "web-1")
    assert rules(held) == ["SHIPPED_COMMANDS_GAP"] and held["command_logs"][0]["gaps"] == [[3, 4]]
    assert "COMMAND_LOG_GAP" in rules(shipping.verify(data, "web-1", key_hex=web.key))


def test_a_bundle_changed_on_the_machine(collector, tmp_path):
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    bundle = web.bundle("b1", {"network.json": b'{"sockets": 1}\n'})
    web.push()
    # Sent again after a change, with the push record gone: the first copy stays, the change is reported.
    unseal(bundle)
    (bundle / "network.json").write_bytes(b'{"sockets": 0}\n')
    (web.dir / "cursor.json").unlink()
    web.push()
    held = shipping.held(data, "web-1")
    assert rules(held) == ["SHIPPED_EVIDENCE_CHANGED"]
    assert (Path(held["bundles"][0]["path"]) / "network.json").read_bytes() == b'{"sockets": 1}\n'
    # A new manifest for the same bundle is refused, and kept aside.
    manifest = json.loads((bundle / "manifest.json").read_text())
    manifest["files"][0]["sha256"] = hashlib.sha256(b'{"sockets": 0}\n').hexdigest()
    (bundle / "manifest.json").write_text(json.dumps(manifest))
    web.push()
    assert rules(shipping.held(data, "web-1")) == ["SHIPPED_EVIDENCE_CHANGED"] * 2
    # A file changed before it was ever sent does not match its manifest: never placed in the bundle.
    other = web.bundle("b2", {"sessions.json": b"[]\n"})
    unseal(other)
    (other / "sessions.json").write_bytes(b"{}\n")
    web.push()
    held = shipping.held(data, "web-1")
    b2 = next(b for b in held["bundles"] if b["bundle"] == "b2")
    assert (b2["files_received"], len(held["findings"])) == (0, 3)
    checked = shipping.verify(data, "web-1")
    assert next(b for b in checked["bundles"] if b["bundle"] == "b2")["intact"] is None



def test_a_collector_copy_whose_manifest_was_changed_out_of_shape_is_a_finding(collector, tmp_path):
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    web.bundle("b1", {"network.json": b"[]\n"})
    web.bundle("b2", {"sessions.json": b"[]\n"})
    web.push()
    copy = next(Path(b["path"]) for b in shipping.held(data, "web-1")["bundles"] if b["bundle"] == "b1")
    unseal(copy)
    manifest = json.loads((copy / "manifest.json").read_text())
    manifest["files"] = [{"name": "network.json"}]
    (copy / "manifest.json").write_text(json.dumps(manifest))
    checked = shipping.verify(data, "web-1")
    assert [(b["bundle"], b["intact"]) for b in checked["bundles"]] == [("b1", False), ("b2", True)], \
        "the other bundle is still checked"
    assert rules(checked) == ["SHIPPED_EVIDENCE_CHANGED"]

def test_a_limited_push_resumes_even_without_its_record(collector, tmp_path):
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    content = os.urandom(shipping.CHUNK * 3)
    web.bundle("b1", {"programs/tool": content})
    first = web.push(budget=shipping.CHUNK)
    assert (first["file_bytes"], first["bundles_incomplete"]) == (shipping.CHUNK, 1)
    (web.dir / "cursor.json").unlink()                   # lost: the collector says where the file stands
    second = web.push(budget=2 * shipping.CHUNK)
    assert second["file_bytes"] == 2 * shipping.CHUNK, "the piece it already had, then the next"
    assert shipping.held(data, "web-1")["findings"] == [], "a piece sent again unchanged is no conflict"
    web.push()
    held = shipping.held(data, "web-1")
    assert held["findings"] == [] and held["bundles"][0]["files_received"] == 1
    assert (Path(held["bundles"][0]["path"]) / "programs/tool").read_bytes() == content


def post(url, body):
    request = urllib.request.Request(url + "/evidence", data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, None


def test_forged_replayed_unknown_and_unsafe_batches(collector, tmp_path):
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    web.run("/usr/bin/id")
    bodies = []
    web.push(send=lambda settings, body: (bodies.append(body), shipping.send(settings, body))[1])
    assert post(url, bodies[0])[0] == 409, "a batch sent again adds nothing"
    forged = dict(bodies[0], sequence=bodies[0]["sequence"] + 10)
    forged["items"][0]["lines"][0]["program"] = "/usr/bin/true"
    assert post(url, forged)[0] == 401
    assert post(url, dict(forged, sensor="stranger"))[0] == 403
    assert post(url, dict(schema="other"))[0] == 400
    import http.client
    connection = http.client.HTTPConnection(url.split("//")[1], timeout=5)
    connection.putrequest("POST", "/evidence")
    connection.putheader("Content-Length", str(shipping.MAX_BODY + 1))
    connection.endheaders()
    assert connection.getresponse().status == 413, "the larger limit still has an end"
    connection.close()
    assert shipping.held(data, "web-1")["command_logs"][0]["lines"] == 1
    # A manifest naming a path outside its bundle is refused before anything is written.
    settings = json.loads(web.config.read_text())
    settings["url"] = url + "/evidence"
    bad = json.dumps(dict(schema=evidence.SCHEMA, files=[dict(file="../../machines.json", size=1, sha256="0")]))
    body = dict(schema=shipping.BATCH_SCHEMA, sensor="web-1", sequence=bodies[0]["sequence"] + 20,
                sent_at="2026-11-19T12:00:00Z",
                items=[dict(kind="manifest", bundle="evil", sha256="", data=shipping._b64(bad.encode())),
                       dict(kind="chunk", bundle="evil", file="../../machines.json", offset=0, size=1, sha256="0",
                            data=shipping._b64(b"x"))])
    body["mac"] = tamper._sign(settings["key"], body)
    status, answer = post(url, body)
    assert status == 200 and [i["ok"] for i in answer["items"]] == [False, False]
    assert shipping.held(data, "web-1")["bundles"] == []
    assert fleet.machines(data)["web-1"]["sensor"] == "web-1"


def test_names_that_are_not_text_are_refused_item_by_item(collector, tmp_path):
    # Each was checked by the text it reads as, then used as a path or a key: a number such as 1234567890123456
    # passed for a key id or bundle name, and a list for a kind, and the request stopped with a TypeError, its
    # other items unanswered. A log line with such a key id was sent from the machine for the same reason.
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    web.run("/usr/bin/id")
    with open(web.log, "a") as stream:
        stream.write(json.dumps(dict(seq=9, mac="00", key_id=1234567890123456, at="2026-11-19T12:00:00Z")) + "\n")
    bodies = []
    web.push(send=lambda settings, body: (bodies.append(body), shipping.send(settings, body))[1])
    sent = [line for body in bodies for item in body["items"] for line in item.get("lines", [])]
    assert [type(line["key_id"]) for line in sent] == [str], "the line keyed by a number never leaves"
    settings = json.loads(web.config.read_text())
    manifest = shipping._b64(json.dumps(dict(schema=evidence.SCHEMA, files=[dict(file="a", size=1,
                                                                                    sha256="0" * 64)])).encode())
    body = dict(schema=shipping.BATCH_SCHEMA, sensor="web-1", sequence=bodies[-1]["sequence"] + 1,
                items=[dict(kind="commands", key_id=1234567890123456, lines=[]),
                       dict(kind="manifest", bundle=5, data=manifest),
                       dict(kind="manifest", bundle="5", data=manifest),
                       dict(kind="chunk", bundle=5, file="a", offset=0, data=shipping._b64(b"x")),
                       dict(kind="manifest_part", bundle=6, sha256="0" * 64, size=10, offset=0,
                            data=shipping._b64(b"x")),
                       dict(kind=["commands"], key_id="0" * 16, lines=[])])
    body["mac"] = tamper._sign(settings["key"], body)
    status, answer = post(url, body)
    assert status == 200 and [i["ok"] for i in answer["items"]] == [False, False, True, False, False, False]
    assert [b["bundle"] for b in shipping.held(data, "web-1")["bundles"]] == ["5"]
    assert shipping.held(data, "web-1")["command_logs"][0]["lines"] == 1


def test_a_manifest_nested_past_pythons_limit_is_refused_and_the_rest_are_taken(collector, tmp_path,
                                                                               json_past_limit):
    # JSON nested deeper than Python's reader goes raises RecursionError, not ValueError: a manifest made of brackets
    # stopped the whole request with a traceback, its other items unanswered.
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    web.run("/usr/bin/id")
    bodies = []
    web.push(send=lambda settings, body: (bodies.append(body), shipping.send(settings, body))[1])
    settings = json.loads(web.config.read_text())
    manifest = shipping._b64(json.dumps(dict(schema=evidence.SCHEMA, files=[dict(file="a", size=1,
                                                                                    sha256="0" * 64)])).encode())
    body = dict(schema=shipping.BATCH_SCHEMA, sensor="web-1", sequence=bodies[-1]["sequence"] + 1,
                items=[dict(kind="manifest", bundle="deep", data=shipping._b64(json_past_limit.encode())),
                       dict(kind="manifest", bundle="5", data=manifest)])
    body["mac"] = tamper._sign(settings["key"], body)
    status, answer = post(url, body)
    assert status == 200 and answer["items"] == [
        dict(ok=False, error="not a manifest"), dict(ok=True)]
    assert [b["bundle"] for b in shipping.held(data, "web-1")["bundles"]] == ["5"]


def test_the_cli_and_the_schedule(collector, tmp_path, capsys):
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    web.run("/usr/bin/id")
    web.bundle("b1", {"processes.json": b"[]\n"})
    from megalodon import schedule
    from megalodon.cli import main
    common = ["--config", str(web.config), "--log", str(web.log), "--evidence-root", str(web.bundles),
              "--cursor", str(web.dir / "cursor.json")]
    with pytest.raises(SystemExit) as exit_:
        main(["evidence", "push", "--url", url + "/nowhere", *common])
    assert exit_.value.code == 0 and "keeps no evidence" in capsys.readouterr().out
    with pytest.raises(SystemExit) as exit_:
        main(["evidence", "push", *common])
    assert exit_.value.code == 0 and json.loads(capsys.readouterr().out)["command_lines"] == 1
    key_file = tmp_path / "commands.key"
    key_file.write_text(web.key + "\n")
    key_file.chmod(0o600)
    with pytest.raises(SystemExit) as exit_:
        main(["fleet", "evidence", "web-1", "--verify", "--key-file", str(key_file), "--data", str(data)])
    assert exit_.value.code == 0 and json.loads(capsys.readouterr().out)["machines"][0]["commands"]["verified"] == 1
    with pytest.raises(SystemExit) as exit_:
        main(["fleet", "evidence", "--data", str(data)])
    assert exit_.value.code == 0 and json.loads(capsys.readouterr().out)["machines"][0]["bundles"][0]["files"] == 1
    assert "evidence-push" in {job.name for job in schedule.JOBS}


def test_a_long_backlog_one_push_at_a_time_and_a_full_collector(collector, tmp_path, monkeypatch):
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    with cl.Recorder(clock=web.clock, state=web.state, log=web.log) as recorder:
        for number in range(400):                       # about 2 MiB of long command lines
            recorder.add("exec", pid=number, uid=0, program="/usr/bin/env", argv=["env", "x" * 4000, str(number)])
    sizes = []
    result = web.push(send=lambda settings, body: (sizes.append(len(json.dumps(body))),
                                                     shipping.send(settings, body))[1])
    assert result["command_lines"] == 400 and len(sizes) > 1 and max(sizes) < shipping.MAX_BODY, \
        "split into requests the collector takes"
    assert shipping.verify(data, "web-1", key_hex=web.key)["commands"]["verified"] == 400
    with shipping._PushLock(web.dir / "cursor.json"):
        with pytest.raises(shipping.ShippingError, match="another evidence push"):
            web.push()
    # A full collector takes nothing more, and the machine keeps it for later.
    monkeypatch.setattr(shipping, "MAX_STORED", 0)
    web.run("/usr/bin/id")
    assert web.push()["command_lines"] == 0
    monkeypatch.setattr(shipping, "MAX_STORED", 1 << 40)
    assert web.push()["command_lines"] == 1


def test_a_resent_line_must_match_in_every_field(collector, tmp_path):
    """A rewrite that keeps the line's signature is still a rewrite."""
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    web.run("/usr/bin/id", "/tmp/.x")
    web.push()
    rewrite_line(web.log, 2, lambda line: line.update(program="/usr/bin/true"))     # mac kept as it was
    (web.dir / "cursor.json").unlink()
    web.push()
    assert rules(shipping.held(data, "web-1")) == ["SHIPPED_COMMANDS_REWRITTEN"]


def test_the_first_lines_removed_before_any_left(collector, tmp_path):
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    web.run("/usr/bin/id", "/tmp/.x", "/usr/bin/uname")
    web.log.write_text(web.log.read_text().splitlines()[2] + "\n")       # only line 3 is left
    web.push()
    held = shipping.held(data, "web-1")
    assert rules(held) == ["SHIPPED_COMMANDS_GAP"] and held["command_logs"][0]["gaps"] == [[1, 2]]
    checked = shipping.verify(data, "web-1", key_hex=web.key)
    assert "COMMAND_LOG_GAP" in rules(checked), "verified from line 1, not from what the machine kept"
    # A boundary the operator sets, for lines they moved off the machine on purpose, is honoured.
    bounded = shipping.verify(data, "web-1", key_hex=web.key, from_sequence=3)
    assert "COMMAND_LOG_GAP" not in rules(bounded) and bounded["commands"]["verified"] == 1


def test_an_empty_file_completes_its_bundle(collector, tmp_path):
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    web.bundle("b1", {"sessions.json": b"", "processes.json": b"[]\n"})
    web.push()
    held = shipping.held(data, "web-1")
    assert held["bundles"][0]["files_received"] == 2 and held["findings"] == []
    assert shipping.verify(data, "web-1")["bundles"][0]["intact"] is True


def test_refused_manifests_have_an_allowance(collector, tmp_path, monkeypatch):
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    bundle = web.bundle("b1", {"processes.json": b"[]\n"})
    web.push()
    monkeypatch.setattr(shipping, "MAX_REJECTED", 600)
    unseal(bundle)
    for number in range(8):                              # eight different manifests for the same bundle
        manifest = json.loads((bundle / "manifest.json").read_text())
        manifest["collected_at"] = f"2026-11-19T12:00:0{number}Z"
        (bundle / "manifest.json").write_text(json.dumps(manifest))
        web.push()
    kept = list((data / "machines/web-1/shipped/evidence-rejected/b1").iterdir())
    assert 0 < len(kept) < 8, "kept until the allowance is spent, then only reported"
    usage = json.loads((data / "machines/web-1/shipped/usage.json").read_text())
    assert usage["rejected"] == sum(p.stat().st_size for p in kept) <= 600


def test_a_batch_not_taken_holds_back_the_ones_after_it(collector, tmp_path, monkeypatch):
    """A nearly full collector refuses a large batch: a smaller one after it must not be taken past it."""
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    with cl.Recorder(clock=web.clock, state=web.state, log=web.log) as recorder:
        for number in range(100):                       # about 400 KiB: one large batch and a smaller one
            recorder.add("exec", pid=number, uid=0, program="/usr/bin/env", argv=["env", "x" * 4000])
    monkeypatch.setattr(shipping, "MAX_STORED", 150 * 1024)
    assert web.push()["command_lines"] == 0
    monkeypatch.setattr(shipping, "MAX_STORED", 1 << 40)
    assert web.push()["command_lines"] == 100
    held = shipping.held(data, "web-1")
    assert held["findings"] == [] and held["command_logs"][0]["lines"] == 100
    assert shipping.verify(data, "web-1", key_hex=web.key)["findings"] == []


def test_the_machine_holds_back_a_log_after_a_refused_batch(collector, tmp_path, monkeypatch):
    """Even if a collector took a later batch, the push record stops at the first one not taken."""
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    web.run(*[f"/usr/bin/p{n}" for n in range(6)])
    monkeypatch.setattr(shipping, "MAX_BATCH_BYTES", 1200)          # a few lines per batch
    sent = []

    def answer(settings, body):
        sent.append(len(body["items"]))
        # The very first batch is not taken; every one after it is.
        return dict(items=[dict(ok=not (len(sent) == 1 and index == 0)) for index, _item in enumerate(body["items"])])
    result = web.push(send=answer)
    assert sum(sent) > 1 and result["command_lines"] == 0
    assert len(sent) == 1, "after a refusal, no later request sends more lines of this log"
    assert json.loads((web.dir / "cursor.json").read_text())["commands"] == {}


def test_a_manifest_cannot_name_itself(collector, tmp_path):
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    base = web.bundle("b1", {"processes.json": b"[]\n"})
    unseal(base)
    manifest = json.loads((base / "manifest.json").read_text())
    manifest["files"].append(dict(file="manifest.json", size=0, sha256=hashlib.sha256(b"").hexdigest()))
    (base / "manifest.json").write_text(json.dumps(manifest))
    web.push()
    assert shipping.held(data, "web-1")["bundles"] == [], "refused before anything is written"
    # A copy that cannot be read is reported, and the check goes on.
    good = web.bundle("b2", {"processes.json": b"[]\n"})
    web.push()
    copy = Path(next(b for b in shipping.held(data, "web-1")["bundles"] if b["bundle"] == "b2")["path"])
    os.chmod(copy, 0o700)
    os.chmod(copy / "manifest.json", 0o600)
    (copy / "manifest.json").write_text("not json")
    checked = shipping.verify(data, "web-1")
    assert rules(checked) == ["SHIPPED_EVIDENCE_CHANGED"] and checked["bundles"][0]["intact"] is False
    assert good.exists()


def test_a_manifest_still_arriving_in_pieces_is_an_incomplete_bundle_not_a_changed_one(collector, tmp_path,
                                                                                        monkeypatch):
    # Its pieces are recorded beside the bundle records; read as a bundle, it was one named NAME.manifest-part,
    # counted complete in the fleet status, that `--verify` reported changed (CRITICAL): a push cut off part way
    # through a large manifest, such as a dying machine's, made the collector report tampering that never was.
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    web.bundle("mem1", {f"region-{n:04d}.bin": bytes([n]) for n in range(40)})
    monkeypatch.setattr(shipping, "MAX_BATCH_BYTES", 2000)
    monkeypatch.setattr(shipping, "CHUNK", 1000)
    monkeypatch.setattr(shipping, "MAX_REQUESTS", 1)
    web.push()
    held = shipping.held(data, "web-1")["bundles"]
    assert [(b["bundle"], b["files"], b["files_received"], b["manifest_sha256"]) for b in held] == [
        ("mem1", None, 0, None)]
    assert held[0]["manifest_received"] == 1000 and held[0]["manifest_bytes"] > 1000
    assert shipping.summary(data, "web-1")["bundles_complete"] == 0
    checked = shipping.verify(data, "web-1")
    assert checked["findings"] == [] and checked["bundles"] == [dict(
        bundle="mem1", intact=None,
        note=f"its manifest is still arriving: 1000 of {held[0]['manifest_bytes']} bytes")]
    monkeypatch.setattr(shipping, "MAX_REQUESTS", 400)
    web.push()
    held = shipping.held(data, "web-1")["bundles"]
    assert [(b["bundle"], b["files"], b["files_received"]) for b in held] == [("mem1", 40, 40)]
    assert shipping.summary(data, "web-1")["bundles_complete"] == 1
    assert shipping.verify(data, "web-1")["findings"] == []


def test_a_manifest_that_completes_while_it_is_being_listed_is_no_error(collector, tmp_path, monkeypatch):
    # The receiver removes the pieces once the manifest is whole, without waiting for readers: found by one look and
    # gone by the next, measuring them raised FileNotFoundError out of `fleet evidence`, `--verify` and the status.
    data, url, _view = collector
    web = Machine(tmp_path, url, data)
    web.bundle("mem1", {f"region-{n:04d}.bin": bytes([n]) for n in range(40)})
    monkeypatch.setattr(shipping, "MAX_BATCH_BYTES", 2000)
    monkeypatch.setattr(shipping, "CHUNK", 1000)
    monkeypatch.setattr(shipping, "MAX_REQUESTS", 1)
    web.push()
    pieces = shipping._store(data, "web-1") / "evidence-partial" / "mem1" / "manifest.json"
    assert pieces.is_file()
    real_exists, real_stat = Path.exists, Path.stat

    def exists(self, *args, **kwargs):
        return True if self == pieces else real_exists(self, *args, **kwargs)

    def stat(self, *args, **kwargs):
        if self == pieces:
            raise FileNotFoundError(2, "No such file or directory", str(self))
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "exists", exists)
    monkeypatch.setattr(Path, "stat", stat)
    held = shipping.held(data, "web-1")["bundles"]
    assert [(b["bundle"], b["files"], b["manifest_received"]) for b in held] == [("mem1", None, 0)]
    assert shipping.summary(data, "web-1")["bundles_complete"] == 0
    assert shipping.verify(data, "web-1")["findings"] == []

def filling(monkeypatch, name, room):
    """Writes to files called `name` as on a disk with `room` bytes left: a write that does not fit writes what does
    and raises nothing; only the next write fails with ENOSPC."""
    import errno
    real, left = os.write, [room]

    def write(fd, data):
        try:
            target = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            target = ""
        if Path(target).name != name or left[0] is None:
            return real(fd, data)
        if left[0] <= 0:
            raise OSError(errno.ENOSPC, "No space left on device")
        done = real(fd, bytes(data[:left[0]]))
        left[0] -= done
        return done
    monkeypatch.setattr(os, "write", write)
    return left


def test_a_full_collector_disk_never_leaves_its_copy_reading_as_forged(tmp_path, monkeypatch):
    paths = dict(state=tmp_path / "s.json", log=tmp_path / "c.jsonl")
    key = cl.init(**paths)["key"]
    recorder = cl.Recorder(clock=Clock(), **paths)
    for number in range(30):
        recorder.add("exec", pid=3000 + number, uid=1000, program="/usr/bin/true", argv=["true", "x" * 80])
    recorder.flush()
    recorder.close()
    lines = [json.loads(line) for line in paths["log"].read_text().splitlines()]
    store = tmp_path / "data/machines/m1/shipped"
    batch = dict(kind="commands", key_id=lines[0]["key_id"])
    assert shipping._take_commands(store, dict(batch, lines=lines[:5]), "t1", shipping._Usage(store))["ok"]
    room = filling(monkeypatch, "commands.jsonl", 3000)
    with pytest.raises(OSError):
        # The collector's disk fills part way: nothing of the batch is kept, so the machine sends it again.
        shipping._take_commands(store, dict(batch, lines=lines[5:]), "t2", shipping._Usage(store))
    room[0] = None
    assert shipping._take_commands(store, dict(batch, lines=lines[5:]), "t3", shipping._Usage(store)) == \
        dict(ok=True, last=30)
    report = cl.verify(key, log=store / "commands" / lines[0]["key_id"] / "commands.jsonl")
    assert (report["lines"], report["verified"], report["unreadable"], report["findings"]) == (30, 30, 0, [])


def test_an_alert_after_a_line_a_full_disk_tore_is_still_shown(tmp_path, monkeypatch):
    data = tmp_path / "fleet"
    fleet._append(data, "m1", "alerts", dict(rule_id="FIRST", severity="HIGH"))
    room = filling(monkeypatch, "alerts.jsonl", 20)
    with pytest.raises(OSError):
        fleet._append(data, "m1", "alerts", dict(rule_id="CUT_SHORT", severity="HIGH", message="x" * 100))
    room[0] = None
    with open(data / "machines/m1/alerts.jsonl", "ab") as stream:
        stream.write(b'{"rule_id":"TORN_BY_A_CRASH"')
    fleet._append(data, "m1", "alerts", dict(rule_id="AFTER", severity="HIGH"))
    kept = []
    for line in fleet._lines(data, "m1", "alerts"):
        try:
            kept.append(json.loads(line)["rule_id"])
        except ValueError:
            continue
    assert kept == ["FIRST", "AFTER"]



def test_a_failed_append_never_takes_back_a_line_another_request_added(tmp_path, monkeypatch):
    # The collector serves requests on threads: one alert's write fails on a full disk while another alert for the
    # same machine is added and acknowledged. Taking back the failed one must not take the other with it.
    import errno
    import threading
    path, real = tmp_path / "alerts.jsonl", os.write
    shipping.append_whole(path, b'{"n":0}\n', sync=False)
    failing, added = threading.Event(), threading.Event()

    def write(fd, data):
        if threading.current_thread().name != "failing":
            return real(fd, data)
        real(fd, bytes(data[:3]))
        failing.set()
        added.wait(1)                       # the other request, if it is not kept out, is added meanwhile
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(os, "write", write)

    def fail():
        with pytest.raises(OSError):
            shipping.append_whole(path, b'{"n":1}\n', sync=False)
    first = threading.Thread(target=fail, name="failing")
    first.start()
    assert failing.wait(5)

    def add():
        shipping.append_whole(path, b'{"n":2}\n', sync=False)
        added.set()
    second = threading.Thread(target=add)
    second.start()
    first.join(5)
    second.join(5)
    assert path.read_bytes() == b'{"n":0}\n{"n":2}\n', "the acknowledged line is kept, the failed one taken back"


def shipped_lines(tmp_path, count):
    paths = dict(state=tmp_path / "s.json", log=tmp_path / "c.jsonl")
    key = cl.init(**paths)["key"]
    recorder = cl.Recorder(clock=Clock(), **paths)
    for number in range(count):
        recorder.add("exec", pid=3000 + number, uid=1000, program="/usr/bin/true", argv=["true", "x" * 80])
    recorder.flush()
    recorder.close()
    return key, [json.loads(line) for line in paths["log"].read_text().splitlines()]


def failing_once(monkeypatch, name):
    """The collector's next private write of a file called `name` fails as on a full disk: a new file has no room."""
    import errno
    real, left = shipping._private_write, [1]

    def write(path, raw, **kw):
        if Path(path).name == name and left[0]:
            left[0] -= 1
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(path, raw, **kw)
    monkeypatch.setattr(shipping, "_private_write", write)


@pytest.mark.parametrize("record", ["received.json", "usage.json"])
def test_lines_kept_without_their_record_are_not_kept_twice(tmp_path, monkeypatch, record):
    # The lines fit in the copy's last block, but the record of them needs a new file and the disk is full: the
    # request fails, so the machine sends the lines again. They must not be in the copy twice, read as forged.
    key, lines = shipped_lines(tmp_path, 10)
    store = tmp_path / "data/machines/m1/shipped"
    batch = dict(kind="commands", key_id=lines[0]["key_id"])
    assert shipping._take_commands(store, dict(batch, lines=lines[:5]), "t1", shipping._Usage(store))["ok"]
    failing_once(monkeypatch, record)
    with pytest.raises(OSError):
        shipping._take_commands(store, dict(batch, lines=lines[5:]), "t2", shipping._Usage(store))
    assert shipping._take_commands(store, dict(batch, lines=lines[5:]), "t3", shipping._Usage(store)) == \
        dict(ok=True, last=10)
    copy = store / "commands" / lines[0]["key_id"] / "commands.jsonl"
    report = cl.verify(key, log=copy)
    assert (report["lines"], report["verified"], report["findings"]) == (10, 10, [])
    assert shipping._Usage(store).value["bytes"] == copy.stat().st_size


def test_a_rotation_not_recorded_never_overwrites_the_copy_it_made_first(tmp_path, monkeypatch):
    # The copy rotates as the machine's log does. A rotation whose record could not be written was made again later
    # under the first rotated file's name, over the lines that file held.
    key, lines = shipped_lines(tmp_path, 15)
    store = tmp_path / "data/machines/m1/shipped"
    batch = dict(kind="commands", key_id=lines[0]["key_id"])
    assert shipping._take_commands(store, dict(batch, lines=lines[:5]), "t1", shipping._Usage(store))["ok"]
    folder = store / "commands" / lines[0]["key_id"]
    monkeypatch.setattr(cl, "ROTATE_BYTES", (folder / "commands.jsonl").stat().st_size)
    failing_once(monkeypatch, "received.json")
    with pytest.raises(OSError):
        shipping._take_commands(store, dict(batch, lines=lines[5:10]), "t2", shipping._Usage(store))
    for number, part in enumerate((lines[5:10], lines[10:])):
        assert shipping._take_commands(store, dict(batch, lines=part), f"t{3 + number}", shipping._Usage(store))["ok"]
    assert sorted(p.name for p in folder.glob("commands.jsonl*")) == \
        ["commands.jsonl", "commands.jsonl.000000000001", "commands.jsonl.000000000006"]
    report = cl.verify(key, log=folder / "commands.jsonl")
    assert (report["lines"], report["verified"], report["findings"]) == (15, 15, [])
