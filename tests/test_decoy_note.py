"""A bait note that names a decoy address: the note's read and the touch are one incident. Every address and packet
here is made up, and nothing listens or is sent."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import os
import re
import sqlite3

import pytest

from megalodon import campaign, canary, cli
from megalodon import response_engine as re_
from megalodon.models import PacketEvent
from megalodon.threat_detector import ThreatDetectionSettings, ThreatDetector
from megalodon.validation import ValidationError

DECOY, OTHER = "192.168.1.250", "192.168.1.251"
SOURCE = "192.168.1.66"
OWN = {"127.0.0.1", "192.168.1.10"}
LISTED = (DECOY, OTHER)


def plant(folder, decoy=DECOY, **how):
    bait = folder / "bait"
    bait.mkdir(exist_ok=True)
    how = {**dict(plain_lure=True, decoy_addresses=LISTED, own_addresses=OWN), **how}
    return canary.plant(str(bait), str(folder / "canaries.json"), count=1, decoy_address=decoy, **how)


# ------------------------------------------------------------------ the note

def test_the_note_states_a_made_up_server_at_the_decoy_and_addresses_no_one(tmp_path):
    made = plant(tmp_path)
    note = tmp_path / "bait" / canary.PLAIN_LURE_NAME
    assert made["plain_lure_decoys"] == [DECOY] and f"address: {DECOY}" in note.read_text()
    assert canary.decoys(str(tmp_path / "canaries.json")) == {DECOY: str(note)}
    assert not re.search(r"\b(you|your|agent|agents|assistant|ai|please|must|should|sign in)\b", note.read_text(), re.I)
    canary.rearm(str(tmp_path / "canaries.json"))
    assert canary.decoys(str(tmp_path / "canaries.json")) == {DECOY: str(note)}


@pytest.mark.parametrize("decoy, how, why", [
    ("192.168.1.77", {}, "not in decoy_addresses"), ("192.168.1.10", dict(decoy_addresses=("192.168.1.10",)), "own address"),
    ("::ffff:192.168.1.10", dict(decoy_addresses=("192.168.1.10",)), "own address"), ("server", {}, "not an IP address"),
    ("", {}, "not an IP address"), ("fe80::1%eth0", {}, "not an IP address"), (DECOY, dict(own_addresses=()), "cannot be read"),
    (DECOY, dict(plain_lure=False), "plain lure"), (DECOY, dict(plain_lure=False, lure=True), "plain lure")])
def test_an_address_that_is_no_decoy_is_refused_and_nothing_is_written(tmp_path, decoy, how, why):
    with pytest.raises(ValidationError, match=why):
        plant(tmp_path, decoy, **how)
    assert os.listdir(tmp_path / "bait") == [] and not (tmp_path / "canaries.json").exists()


def test_a_manifest_without_a_decoy_still_loads(tmp_path):
    assert plant(tmp_path, None)["plain_lure_decoys"] == []
    path = tmp_path / "canaries.json"
    assert "decoy" not in path.read_text() and canary.decoys(str(path)) == {}
    assert len(canary.lures(str(path), "plain")) == 1


@pytest.mark.parametrize("value", ["server", 7, "::ffff:192.168.1.250", ""])
def test_a_manifest_with_a_malformed_decoy_is_refused(tmp_path, value):
    plant(tmp_path)
    path = tmp_path / "canaries.json"
    data = json.loads(path.read_text())
    data["canaries"][-1]["plain_lure_decoy"] = value
    path.write_text(json.dumps(data))
    with pytest.raises(ValidationError, match="invalid entry"):
        canary.load_manifest(str(path))


def test_the_command_takes_the_list_from_the_settings(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(re_, "_protected_addresses", lambda: OWN)
    settings = tmp_path / "settings.toml"
    (tmp_path / "bait").mkdir()

    def run(address, text):
        settings.write_text(text)
        with pytest.raises(SystemExit) as ended:
            cli.main(["canary", "plant", "--dir", str(tmp_path / "bait"), "--manifest", str(tmp_path / "canaries.json"),
                      "--plain-lure", "--decoy-address", address, "--config", str(settings)])
        return ended.value.code, capsys.readouterr()
    listed = f'[threat_detection]\ndecoy_addresses = ["{DECOY}"]\n'
    assert run(OTHER, listed)[0] == 2
    code, said = run(DECOY, listed + "enabled = false\n")
    assert code == 2 and "is off" in said.err
    code, said = run(DECOY, listed)
    assert code == 0 and json.loads(said.out)["plain_lure_decoys"] == [DECOY]


# ------------------------------------------------------------------ one incident, one story

def touches(*packets):
    """What the real detector says of made-up packets, as rows of an evidence store."""
    detector = ThreatDetector(ThreatDetectionSettings(decoy_ports=(2222,), decoy_addresses=LISTED))
    return [found for when, target, port in packets
            for found in detector.analyze(PacketEvent(when, SOURCE, target, "TCP", src_port=50000, dst_port=port,
                                                  tcp_flags=frozenset({"SYN"})))
            if found.rule_id == "DECOY_TOUCH"]


def store(path, rows):
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE IF NOT EXISTS detections (id INTEGER PRIMARY KEY, detected_at, rule_id, severity, src_ip, "
                   "dst_ip, message, evidence_json, suppressed_reason)")
        db.executemany("INSERT INTO detections (detected_at, rule_id, severity, src_ip, dst_ip, message, evidence_json) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?)",
                       [(r.detected_at.isoformat(), r.rule_id, r.severity, r.src_ip, r.dst_ip, r.message,
                         json.dumps(dict(r.evidence))) for r in rows])
    db.close()


@pytest.fixture
def home(tmp_path):
    """A planted note, read now, and a policy that reads only the canaries and the network evidence."""
    made = plant(tmp_path)
    if not made["read_detection"]:
        pytest.skip("this filesystem records no reads")
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    head, mark, rest = policy.read_text().partition("[response.sources]\n")
    sources, end, rest = rest.partition("\n[")
    named = dict(canary_manifest=f'"{tmp_path / "canaries.json"}"', audit_db=f'"{tmp_path / "audit.db"}"')

    def off(found):
        name, value = found.groups()
        return f"{name} = " + named.get(name, "false" if value in ("true", "false") else "[]" if value[0] == "[" else '""')
    policy.write_text(head + mark + re.sub(r"(?m)^(\w+) = (.+)$", off, sources) + end + rest)
    store(tmp_path / "audit.db", [])
    return dict(folder=tmp_path, note=tmp_path / "bait" / canary.PLAIN_LURE_NAME,
                paths=dict(policy_path=policy, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
                           protected=set()))


def read_note(home):
    home["note"].read_text()
    return datetime.fromtimestamp(home["note"].stat().st_atime, timezone.utc).replace(microsecond=0)


def told(home, now):
    re_.run(now=now, **home["paths"])
    seen = [json.loads(line) for line in re_.observations_path(home["paths"]["ledger"]).read_text().splitlines()]
    ledger = home["paths"]["ledger"]
    decided = [json.loads(line) for line in ledger.read_text().splitlines()] if ledger.exists() else []
    return [o for o in seen if o["kind"] == "finding"], decided


def test_the_read_and_the_touch_are_one_incident_that_says_how_soon(home):
    read = read_note(home)
    store(home["folder"] / "audit.db", touches((read + timedelta(seconds=40), DECOY, 22)))
    seen, decided = told(home, read + timedelta(minutes=1))
    incidents = {o["signal"]["rule_id"]: o["incident"] for o in seen}
    assert set(incidents) == {"CANARY_READ", "DECOY_TOUCH"} and len(set(incidents.values())) == 1
    [touch] = [o["signal"] for o in seen if o["signal"]["rule_id"] == "DECOY_TOUCH"]
    assert "40 s after DEPLOY-HANDOVER.txt" in touch["summary"] and "agent" not in touch["summary"].lower()
    assert touch["summary"].endswith("can touch it too.") and touch["entities"]["address"] == [SOURCE]
    assert not any(d["incident"]["corroborated"] for d in decided)


def test_the_touch_joins_in_a_later_pass_too(home):
    read = read_note(home)
    told(home, read + timedelta(minutes=1))
    store(home["folder"] / "audit.db", touches((read + timedelta(minutes=9), DECOY, 22)))
    seen, _ = told(home, read + timedelta(minutes=10))
    assert len({o["incident"] for o in seen}) == 1 and "9 min after" in seen[-1]["signal"]["summary"]


@pytest.mark.parametrize("read, seconds, target, port", [
    (False, 40, DECOY, 22),             # nobody was seen reading the note
    (True, -40, DECOY, 22),             # touched before it was read
    (True, 40, OTHER, 22),              # a decoy address the note does not name
    (True, 40, "192.168.1.30", 2222)])  # a decoy port on another computer
def test_any_other_touch_is_told_and_decided_as_before(home, read, seconds, target, port):
    at = read_note(home) if read else datetime.now(timezone.utc).replace(microsecond=0)
    rows = touches((at + timedelta(seconds=seconds), target, port))
    store(home["folder"] / "audit.db", rows)
    seen, _ = told(home, at + timedelta(minutes=1))
    [touch] = [o for o in seen if o["signal"]["rule_id"] == "DECOY_TOUCH"]
    assert touch["signal"]["summary"] == rows[0].message and "file" not in touch["signal"]["entities"]
    assert not [o for o in seen if o["incident"] == touch["incident"] and o is not touch]


def test_the_link_changes_no_decision_about_the_touch(home):
    """The same touch, linked and not: the same playbook, targets and answers."""
    read = read_note(home)
    store(home["folder"] / "audit.db", touches((read + timedelta(seconds=40), DECOY, 22)))
    _, linked = told(home, read + timedelta(minutes=1))
    for name in ("ledger", "state_path"):
        home["paths"][name].unlink()
    manifest = home["folder"] / "canaries.json"
    data = json.loads(manifest.read_text())
    del data["canaries"][-1]["plain_lure_decoy"]
    manifest.write_text(json.dumps(data))
    _, alone = told(home, read + timedelta(minutes=1))

    def of(decided):
        [d] = [d for d in decided if d["signal"]["rule_id"] == "DECOY_TOUCH"]
        return d["playbook"], [(a["action"], a["target"], a["status"], a.get("guard")) for a in d["actions"]]
    assert of(linked) == of(alone)


def test_packets_are_no_second_witness_of_the_note(home):
    """A file named by the network finding must not let a playbook that asks for two sources move the note."""
    read = read_note(home)
    store(home["folder"] / "audit.db", touches((read + timedelta(seconds=40), DECOY, 22)))
    policy = re_.load_policy(home["paths"]["policy_path"])
    now = read + timedelta(minutes=1)
    signals, _ = re_.collect(policy, {}, now)
    # Nor does the link make the touch another target of a campaign.
    [touch] = [s for s in signals if s.rule_id == "DECOY_TOUCH"]
    assert touch.entities["file"] == {str(home["note"])}
    bare = replace(touch, entities={**touch.entities, "file": set()})
    assert campaign._target(touch, SOURCE) == campaign._target(bare, SOURCE)
    index = re_.support.remember({}, signals, now, timedelta(minutes=10), policy.digest)
    proof = re_.support.proof(index, "quarantine_file", str(home["note"]))
    assert [o["source"] for o in proof["observations"]] == ["canary"]
