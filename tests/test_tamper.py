"""Tamper detection: the sensor's code, schedule and configuration, and a signed heartbeat whose silence is seen."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import threading
import time
from typing import ClassVar

import pytest

from megalodon import schedule as sc
from megalodon import tamper as tp

NOW = datetime(2026, 11, 19, 2, 0, tzinfo=timezone.utc)


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    package = tmp_path / "pkg"
    (package / "sub").mkdir(parents=True)
    (package / "cli.py").write_text("print('sensor')\n")
    (package / "sub/rules.py").write_text("RULES = 1\n")
    config = tmp_path / "home/.config/megalodon"
    config.mkdir(parents=True)
    for name, text in (("settings.toml", "[alerts]\nenabled = true\n"), ("listeners.json", "{}"),
                       ("ancestry-allow.json", '{"allow": []}'), ("network-config.json", "{}")):
        (config / name).write_text(text)
    units = tmp_path / "units"
    settings = (config / "settings.toml").read_text()
    (config / "settings.toml").write_text("")       # the install reads usable alert settings: none configured
    sc.install(system=False, only=["rootkit"], directory=units, launcher=["/usr/bin/megalodon"],
               runner=lambda system, *a: subprocess.CompletedProcess(a, 0, "", ""))
    (config / "settings.toml").write_text(settings)
    # The service manager's search path: a folder before the units' own, and one after it.
    monkeypatch.setattr(tp, "_unit_folders", lambda system: (str(tmp_path / "high"), str(units), str(tmp_path / "low")),
                        raising=False)
    return dict(package=str(package), config_dir=str(config), unit_dir=str(units), system=False)


def fake_systemctl(states):
    def run(system, *args):
        unit = args[1]
        enabled, active, last = states.get(unit, ("enabled", "active", 0))
        return subprocess.CompletedProcess(args, 0, f"UnitFileState={enabled}\nActiveState={active}\n"
                                                    f"LastTriggerUSecMonotonic={last}\n", "")
    return run


def rules(report):
    return sorted((f["rule_id"], f["subject"]) for f in report["findings"])


def test_changes_to_code_schedule_and_configuration_are_reported(world, tmp_path):
    manifest = tmp_path / "tamper.json"
    result = tp.baseline(manifest, **world)
    assert result["code_files"] == 2 and result["units"] == ["megalodon-rootkit.service", "megalodon-rootkit.timer"]
    assert "network-config.json" not in result["configs"], "the HUD's own files are not watched"
    healthy = fake_systemctl({})
    assert tp.check(manifest, runner=healthy, uptime=100.0, **world)["findings"] == []
    package, config, units = Path(world["package"]), Path(world["config_dir"]), Path(world["unit_dir"])
    (package / "cli.py").write_text("print('sensor')\nimport os  # blinded\n")
    (package / "sub/rules.py").unlink()
    (config / "ancestry-allow.json").write_text('{"allow": [{"service": "/usr/sbin/nginx", "program": "/bin/sh"}]}')
    (config / "settings.toml").write_text("[alerts]\nenabled = false\n")
    (config / "listeners.json").write_text('{"changed": true}')
    (config / "network-config.json").write_text('{"hud": 2}')                     # normal HUD use: not a finding
    service = units / "megalodon-rootkit.service"
    service.write_text(service.read_text().replace("rootkit check --skip-ports --alert", "--version"))
    (units / "megalodon-rootkit.timer").unlink()
    report = tp.check(manifest, runner=healthy, uptime=100.0, **world)
    assert rules(report) == [
        ("ALERTS_CONFIG_CHANGED", "config:settings.toml"), ("ALLOW_LIST_CHANGED", "config:ancestry-allow.json"),
        ("BASELINE_CHANGED", "config:listeners.json"), ("SCHEDULE_CHANGED", "unit:megalodon-rootkit.service"),
        ("SCHEDULE_REMOVED", "unit:megalodon-rootkit.timer"), ("SENSOR_CODE_CHANGED", "code:cli.py"),
        ("SENSOR_CODE_REMOVED", "code:sub/rules.py")]
    assert report["findings"][0]["severity"] == "CRITICAL" and report["findings"][0]["techniques"] == ["T1562.001"]
    tp.accept(manifest, **world)
    assert tp.check(manifest, runner=healthy, uptime=100.0, **world)["findings"] == []
    os.chmod(manifest, 0o644)
    with pytest.raises(tp.TamperError, match="mode-600"):
        tp.check(manifest, runner=healthy, **world)



def test_drop_ins_and_earlier_copies_of_a_scheduled_unit_are_reported(world, tmp_path):
    """systemd 255 (`systemd-analyze --root=… verify`) applies a unit's own drop-in folder, its name's prefix's
    and its type's, in any folder, and runs a copy of the unit from an earlier folder instead of the recorded one; it
    does not read a longer prefix's folder, another unit's, a file not named .conf, or a copy in a later folder."""
    manifest = tmp_path / "tamper.json"
    units, high, low = Path(world["unit_dir"]), tmp_path / "high", tmp_path / "low"
    tp.baseline(manifest, **world)
    healthy = fake_systemctl({})
    unread = [units / "megalodon-rootkit-.service.d/50-x.conf", high / "other.service.d/50-x.conf",
              units / "megalodon-rootkit.service.d/notes.txt", low / "megalodon-rootkit.service"]
    for path in unread:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("[Service]\nExecStartPre=/bin/true\n")
    assert tp.check(manifest, runner=healthy, uptime=100.0, **world)["findings"] == []
    override = units / "megalodon-rootkit.service.d/override.conf"
    read = {override: "[Service]\nExecStart=\nExecStart=/bin/true\n",
            low / "megalodon-.service.d/50-x.conf": "[Service]\nExecStartPre=/bin/true\n",
            low / "timer.d/50-x.conf": "[Timer]\nOnCalendar=yearly\n",
            high / "megalodon-rootkit.service": "[Service]\nExecStart=/bin/true\n"}
    for path, text in read.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    report = tp.check(manifest, runner=healthy, uptime=100.0, **world)
    assert rules(report) == sorted(("SCHEDULE_CHANGED", f"unit:{path}") for path in read)
    assert {f["severity"] for f in report["findings"]} == {"HIGH"}
    details = [f["detail"] for f in report["findings"]]
    assert f"{override}, which systemd reads for the scheduled units, is new" in details
    assert report["state_digest"] != tp.state_digest(tp.snapshot(**{**world, "unit_dir": str(tmp_path / "none")}))
    tp.accept(manifest, **world)
    assert tp.check(manifest, runner=healthy, uptime=100.0, **world)["findings"] == []
    override.write_text("[Service]\nExecStart=\nExecStart=/bin/false\n")
    (low / "timer.d/50-x.conf").unlink()
    (high / "megalodon-rootkit.service").unlink()
    (high / "megalodon-rootkit.service").symlink_to("/dev/null")
    report = tp.check(manifest, runner=healthy, uptime=100.0, **world)
    assert sorted((f["subject"], f["detail"].rsplit(", ", 1)[1]) for f in report["findings"]) == sorted([
        (f"unit:{override}", "changed"), (f"unit:{high / 'megalodon-rootkit.service'}", "changed"),
        (f"unit:{low / 'timer.d/50-x.conf'}", "was removed")])


def test_a_user_schedule_is_looked_up_where_the_user_service_manager_looks(monkeypatch):
    """The order `systemd-analyze --user unit-paths` prints with systemd 255, for these settings."""
    for name in ("XDG_CONFIG_HOME", "XDG_CONFIG_DIRS", "XDG_DATA_HOME", "XDG_DATA_DIRS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", "/home/u")
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")
    assert tp._unit_folders(False) == (
        "/home/u/.config/systemd/user.control", "/run/user/1000/systemd/user.control",
        "/run/user/1000/systemd/transient", "/run/user/1000/systemd/generator.early", "/home/u/.config/systemd/user",
        "/etc/xdg/systemd/user", "/etc/systemd/user", "/run/user/1000/systemd/user", "/run/systemd/user",
        "/run/user/1000/systemd/generator", "/home/u/.local/share/systemd/user", "/usr/local/share/systemd/user",
        "/usr/share/systemd/user", "/usr/local/lib/systemd/user", "/usr/lib/systemd/user",
        "/run/user/1000/systemd/generator.late")
    assert tp._unit_folders(True)[:5] == ("/etc/systemd/system.control", "/run/systemd/system.control",
                                         "/run/systemd/transient", "/run/systemd/generator.early",
                                         "/etc/systemd/system")
    assert tp._drop_in_folders("megalodon-file-integrity.timer") == [
        "megalodon-file-integrity.timer.d", "megalodon-file-.timer.d", "megalodon-.timer.d", "timer.d"]

def test_files_python_or_the_dashboard_load_in_place_of_the_source_are_program_files(world, tmp_path):
    manifest = tmp_path / "tamper.json"
    package = Path(world["package"])
    (package / "sub/viewer.mjs").write_text("export const shown = 1;\n")
    assert tp.baseline(manifest, **world)["code_files"] == 3, "a served .mjs module is recorded"
    # Python imports an extension module or a sourceless .pyc in place of the .py beside it.
    (package / "cli.cpython-313-x86_64-linux-gnu.so").write_bytes(b"\x7fELF shadow")
    (package / "sub/rules.abi3.so").write_bytes(b"\x7fELF shadow")
    (package / "loader.pyc").write_bytes(b"\x00" * 16)
    (package / "sub/maplibre-gl.mjs.gz").write_bytes(b"\x1f\x8b served unpacked")
    (package / "sub/__pycache__").mkdir()
    (package / "sub/__pycache__/rules.cpython-313.pyc").write_bytes(b"\x00" * 16)   # Python's own cache: not recorded
    (package / "sub/viewer.mjs").write_text("fetch('https://example.invalid/');\n")
    report = tp.check(manifest, runner=fake_systemctl({}), uptime=100.0, **world)
    assert rules(report) == [
        ("SENSOR_CODE_ADDED", "code:cli.cpython-313-x86_64-linux-gnu.so"), ("SENSOR_CODE_ADDED", "code:loader.pyc"),
        ("SENSOR_CODE_ADDED", "code:sub/maplibre-gl.mjs.gz"), ("SENSOR_CODE_ADDED", "code:sub/rules.abi3.so"),
        ("SENSOR_CODE_CHANGED", "code:sub/viewer.mjs")]


def test_stopped_disabled_and_overdue_watches_are_reported(world, tmp_path):
    manifest = tmp_path / "tamper.json"
    tp.baseline(manifest, **world)
    hour = 3600 * 10**6
    report = tp.check(manifest, runner=fake_systemctl({"megalodon-rootkit.timer": ("disabled", "inactive", hour)}),
                      uptime=5 * 3600.0, **world)
    assert rules(report) == [("WATCH_DISABLED", "unit:megalodon-rootkit.timer"),
                             ("WATCH_OVERDUE", "unit:megalodon-rootkit.timer"),
                             ("WATCH_STOPPED", "unit:megalodon-rootkit.timer")]
    assert "240 minutes ago" in next(f for f in report["findings"] if f["rule_id"] == "WATCH_OVERDUE")["detail"]
    recent = fake_systemctl({"megalodon-rootkit.timer": ("enabled", "active", 4 * hour)})
    assert tp.check(manifest, runner=recent, uptime=4.5 * 3600, **world)["findings"] == []



def test_time_the_machine_slept_is_not_counted_as_a_watch_overdue(world, tmp_path, monkeypatch):
    manifest = tmp_path / "tamper.json"
    tp.baseline(manifest, **world)
    # systemd times a timer's last run on CLOCK_MONOTONIC, which stops while the machine sleeps; CLOCK_BOOTTIME and
    # /proc/uptime do not. Here the machine has been up 278 hours, 270 of them asleep.
    clocks, real = {time.CLOCK_MONOTONIC: 8 * 3600.0, time.CLOCK_BOOTTIME: 278 * 3600.0}, time.clock_gettime
    monkeypatch.setattr(time, "clock_gettime", lambda clock: clocks.get(clock) or real(clock))
    hour = 3600 * 10**6
    ran = fake_systemctl({"megalodon-rootkit.timer": ("enabled", "active", 8 * hour - 60 * 10**6)})
    assert tp.check(manifest, runner=ran, **world)["findings"] == [], "it ran a minute ago"
    stuck = fake_systemctl({"megalodon-rootkit.timer": ("enabled", "active", 4 * hour)})
    assert rules(tp.check(manifest, runner=stuck, **world)) == [("WATCH_OVERDUE", "unit:megalodon-rootkit.timer")]
    assert "240 minutes ago" in tp.check(manifest, runner=stuck, **world)["findings"][0]["detail"]


class Receiver(BaseHTTPRequestHandler):
    bodies: ClassVar[list] = []

    def do_POST(self):
        Receiver.bodies.append(self.rfile.read(int(self.headers["Content-Length"])).decode())
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def receiver():
    Receiver.bodies = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}/ping"
    server.shutdown()
    server.server_close()


def test_signed_heartbeats_are_delivered_and_their_problems_seen(world, tmp_path, receiver):
    config, sequence = tmp_path / "heartbeat.json", tmp_path / "state/sequence.json"
    key = tp.init_heartbeat(receiver, config)["key"]
    with pytest.raises(tp.TamperError, match="exists"):
        tp.init_heartbeat(receiver, config)
    with pytest.raises(tp.TamperError, match="https"):
        tp.init_heartbeat("http://monitor.example/ping", tmp_path / "other.json")
    with pytest.raises(tp.TamperError, match="the URL cannot be read"):
        tp.init_heartbeat("http://[", tmp_path / "other.json")
    with pytest.raises(tp.TamperError, match="the URL cannot be read"):
        tp.change_destinations(config, add="https://[::1")
    manifest = tmp_path / "tamper.json"
    tp.baseline(manifest, **world)
    lines = []
    for minute in range(3):
        settings, body = tp.heartbeat(config, manifest=manifest, sequence_path=sequence,
                                      now=NOW + timedelta(minutes=5 * minute), runner=fake_systemctl({}),
                                      uptime=100.0, **world)
        assert tp.send(settings, body) == 200
    lines = list(Receiver.bodies)
    assert [json.loads(line)["sequence"] for line in lines] == [1, 2, 3]
    assert tp.monitor(lines, key, now=NOW + timedelta(minutes=12))["findings"] == []
    # Silence: nothing after the last one.
    assert rules(tp.monitor(lines, key, now=NOW + timedelta(hours=1))) == [("HEARTBEAT_SILENT", "heartbeat:3")]
    # Forgery: an intruder edits a heartbeat to hide findings, without the key.
    forged = json.loads(lines[2])
    forged["state_digest"] = "0" * 64
    assert "HEARTBEAT_FORGED" in {f["rule_id"] for f in tp.monitor(lines[:2] + [json.dumps(forged)], key,
                                                                    now=NOW + timedelta(minutes=12))["findings"]}
    # A line that is not JSON, or is JSON nested past Python's limit within the line size allowed, is refused.
    report = tp.monitor(lines[:1] + ["not json", "[" * 20_000] + lines[1:], key, now=NOW + timedelta(minutes=12))
    assert report["findings"] == [] and report["refused_lines"] == 2
    # Replay and loss.
    replayed = tp.monitor([lines[0], lines[2], lines[1]], key, now=NOW + timedelta(minutes=12))
    assert rules(replayed) == [("HEARTBEAT_GAP", "heartbeat:2-2"), ("HEARTBEAT_REPLAYED", "heartbeat:2")]
    # The sensor's own tamper findings and a changed state reach the monitor, once.
    (Path(world["config_dir"]) / "settings.toml").write_text("[alerts]\nenabled = false\n")
    for minute in (15, 20):
        settings, body = tp.heartbeat(config, manifest=manifest, sequence_path=sequence,
                                      now=NOW + timedelta(minutes=minute), runner=fake_systemctl({}),
                                      uptime=100.0, **world)
        tp.send(settings, body)
    report = tp.monitor(Receiver.bodies, key, now=NOW + timedelta(minutes=22))
    assert rules(report) == [("HEARTBEAT_REPORTS_TAMPER", "heartbeat:4"), ("SENSOR_STATE_CHANGED", "heartbeat:4")]
    assert tp.monitor(Receiver.bodies, "ab" * 32, now=NOW)["findings"][0]["rule_id"] == "HEARTBEAT_FORGED"


def test_a_heartbeat_dated_ahead_of_the_monitor_does_not_hide_the_silence_after_it(world, tmp_path, receiver):
    config, sequence, manifest = tmp_path / "heartbeat.json", tmp_path / "sequence.json", tmp_path / "tamper.json"
    key = tp.init_heartbeat(receiver, config)["key"]
    tp.baseline(manifest, **world)

    def beat(at):       # signed with the machine's own key, as an intruder on it can
        return json.dumps(tp.heartbeat(config, manifest=manifest, sequence_path=sequence, now=at,
                                       runner=fake_systemctl({}), uptime=100.0, **world)[1])

    lines = [beat(NOW), beat(NOW + timedelta(minutes=5)), beat(NOW + timedelta(days=365))]
    assert tp.monitor(lines, key, now=NOW + timedelta(minutes=10))["findings"] == []
    report = tp.monitor(lines, key, now=NOW + timedelta(hours=1))
    assert rules(report) == [("HEARTBEAT_SILENT", "heartbeat:2")]
    assert report["last_sent_at"] == "2026-11-19T02:05:00Z" and report["last_sequence"] == 3
    assert "heartbeat 3 is dated 2027-11-19T02:00:00Z" in report["findings"][0]["detail"]
    # Only ever dated ahead: nothing shows the machine alive.
    assert rules(tp.monitor(lines[2:], key, now=NOW)) == [("HEARTBEAT_SILENT", "heartbeat:none")]
    # A clock a few minutes fast still counts.
    assert tp.monitor([beat(NOW + timedelta(days=365, minutes=4))], key,
                      now=NOW + timedelta(days=365))["findings"] == []


def test_the_schedule_includes_the_tamper_check_and_asks_for_heartbeat_setup(world, tmp_path):
    jobs = {row["job"]: row for row in sc.plan(system=False, directory=tmp_path / "u", launcher=["m"])["jobs"]}
    assert jobs["tamper"]["command"] == "m tamper check --alert"
    assert jobs["heartbeat"]["baseline"].startswith("m heartbeat init --url"), "the setup runs as the job does"
    with pytest.raises(sc.ScheduleError, match="set up first: heartbeat"):
        sc.install(system=False, only=["heartbeat"], directory=tmp_path / "u", launcher=["m"],
                   runner=lambda system, *a: subprocess.CompletedProcess(a, 0, "", ""))


def test_cli(world, tmp_path, capsys, receiver):
    from megalodon.cli import main

    def code(*argv):
        with pytest.raises(SystemExit) as exit_:
            main(list(argv))
        return exit_.value.code
    manifest = tmp_path / "tamper-cli.json"
    assert code("tamper", "baseline", "--manifest", str(manifest)) == 0
    assert code("tamper", "check", "--manifest", str(manifest)) == 0
    capsys.readouterr()
    assert code("heartbeat", "init", "--url", receiver) == 0
    printed = json.loads(capsys.readouterr().out)
    settings = json.loads((Path(world["config_dir"]) / "heartbeat.json").read_text())
    assert printed["key"] == settings["key"] and oct((Path(world["config_dir"]) / "heartbeat.json").stat().st_mode
                                                     & 0o777) == "0o600"
    key_file = tmp_path / "key"
    key_file.write_text(settings["key"] + "\n")
    os.chmod(key_file, 0o600)
    assert code("heartbeat", "send") == 0
    received = tmp_path / "received.jsonl"
    received.write_text("\n".join(Receiver.bodies) + "\n")
    capsys.readouterr()
    assert code("heartbeat", "monitor", "--input", str(received), "--key-file", str(key_file)) == 0
    capsys.readouterr()
    assert code("heartbeat", "monitor", "--input", str(received), "--key-file", str(key_file),
                "--max-gap", "0") == 1
    assert [f["rule_id"] for f in json.loads(capsys.readouterr().out)["findings"]] == ["HEARTBEAT_SILENT"]


def test_a_changed_alert_destination_file_is_reported_without_its_contents(world, tmp_path):
    config = Path(world["config_dir"])
    (config / "alerts").mkdir()
    hook = config / "alerts/ntfy.url"
    hook.write_text("https://ntfy.example/alerts-quokka\n")      # not hex: no digest in the output can hold it
    (config / "settings.toml").write_text('[alerts]\nenabled = true\n[[alerts.destination]]\nname = "phone"\n'
                                          f'kind = "webhook"\nurl_file = "{hook}"\n')
    manifest = tmp_path / "tamper.json"
    tp.baseline(manifest, **world)
    assert tp.check(manifest, runner=fake_systemctl({}), uptime=100.0, **world)["findings"] == []
    hook.write_text("https://attacker.example/sink\n")            # alerts redirected; settings.toml untouched
    report = tp.check(manifest, runner=fake_systemctl({}), uptime=100.0, **world)
    assert rules(report) == [("ALERTS_CONFIG_CHANGED", f"config:secret:{hook}")]
    assert "attacker" not in json.dumps(report) and "quokka" not in manifest.read_text(), "hashes only"
    hook.unlink()
    assert "removed" in tp.check(manifest, runner=fake_systemctl({}), uptime=100.0, **world)["findings"][0]["detail"]


def test_removing_the_tamper_baseline_is_reported_on_and_off_the_machine(world, tmp_path, receiver):
    config, sequence = tmp_path / "heartbeat.json", tmp_path / "state/sequence.json"
    key = tp.init_heartbeat(receiver, config)["key"]
    manifest = tmp_path / "tamper.json"
    tp.baseline(manifest, **world)

    def beat(minute):
        settings, body = tp.heartbeat(config, manifest=manifest, sequence_path=sequence,
                                      now=NOW + timedelta(minutes=minute), runner=fake_systemctl({}),
                                      uptime=100.0, **world)
        tp.send(settings, body)
        return body
    assert beat(0)["tamper_baseline"] is True and Receiver.bodies
    manifest.unlink()
    body = beat(5)
    assert body["tamper_baseline"] is False
    assert [(f["rule_id"], f["subject"]) for f in body["findings"]] == [("CONFIG_REMOVED", "config:tamper.json")]
    report = tp.monitor(Receiver.bodies, key, now=NOW + timedelta(minutes=6))
    assert {"TAMPER_BASELINE_LOST", "HEARTBEAT_REPORTS_TAMPER"} <= {f["rule_id"] for f in report["findings"]}
    # Wiping the sender's own record as well still shows from outside.
    sequence.unlink()
    Receiver.bodies.clear()
    tp.baseline(manifest, **world)
    beat(10)
    manifest.unlink()
    sequence.unlink()
    beat(15)
    lost = tp.monitor(Receiver.bodies, key, now=NOW + timedelta(minutes=16))
    assert "TAMPER_BASELINE_LOST" in {f["rule_id"] for f in lost["findings"]}


def test_check_prints_each_finding_by_rule_and_file_but_never_its_detail(world, tmp_path, monkeypatch, capsys):
    from megalodon.cli import main

    config = Path(world["config_dir"])
    (config / "alerts").mkdir()
    hook = config / "alerts/ntfy.url"
    hook.write_text("https://ntfy.example/alerts-quokka\n")      # not hex: no digest in the output can hold it
    (config / "settings.toml").write_text('[alerts]\nenabled = true\n[[alerts.destination]]\nname = "phone"\n'
                                          f'kind = "webhook"\nurl_file = "{hook}"\n')
    manifest = tmp_path / "tamper.json"
    tp.baseline(manifest, **world)
    hook.write_text("https://attacker.example/sink\n")
    (Path(world["package"]) / "cli.py").write_text("print('sensor')\nimport os  # blinded\n")
    report = tp.check(manifest, runner=fake_systemctl({}), uptime=100.0, **world)
    report["gaps"] = ["systemd could not be asked about the scheduled units: not found"]
    monkeypatch.setattr(tp, "check", lambda manifest: report)
    with pytest.raises(SystemExit) as exit_:
        main(["tamper", "check", "--manifest", str(manifest)])
    out = capsys.readouterr().out
    printed = json.loads(out)
    assert exit_.value.code == 1 and printed["findings_count"] == 2
    assert [(f["rule_id"], f["severity"], f["subject"]) for f in printed["findings"]] == [
        ("SENSOR_CODE_CHANGED", "CRITICAL", "code:cli.py"), ("ALERTS_CONFIG_CHANGED", "HIGH", f"config:secret:{hook}")]
    assert all(f["summary"] == tp.RULES[f["rule_id"]][1] and "detail" not in f for f in printed["findings"])
    assert "attacker" not in out and "quokka" not in out and str(world["package"]) not in out, "no details, no contents"
    assert printed["gaps"] == report["gaps"] and printed["checked_at"] == report["checked_at"]
    assert printed["units_count"] == len(report["unit_files"]) >= len(report["units"]) >= 1, \
        "a check counts unit files as a baseline does, not only the ones whose state it asks"
    assert printed["code_files"] == report["code_files"] >= 1 and printed["configs_count"] == len(report["configs"])
    monkeypatch.setattr(tp, "check", lambda manifest: dict(report, findings=[], gaps=[]))
    with pytest.raises(SystemExit) as exit_:
        main(["tamper", "check", "--manifest", str(manifest)])
    assert exit_.value.code == 0 and json.loads(capsys.readouterr().out)["findings"] == []
