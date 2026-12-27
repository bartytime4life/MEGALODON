"""The red-team catalog and scorecard: knowledge and bookkeeping, no attack, no network."""
from __future__ import annotations

import json
from pathlib import Path
import socket
import sys

import pytest

from megalodon import redteam


@pytest.fixture
def catalog(tmp_path):
    db = tmp_path / "catalog.sqlite3"
    redteam.build_catalog(db)
    return db


def test_the_catalog_joins_every_rule_to_attack(catalog):
    import sqlite3
    from megalodon.rule_catalog import RULES
    from megalodon import attack_table
    connection = sqlite3.connect(catalog)
    try:
        rules = {r[0] for r in connection.execute("SELECT DISTINCT rule_id FROM technique")}
        schema = connection.execute("SELECT value FROM meta WHERE key='schema'").fetchone()[0]
        rows = connection.execute("SELECT rule_id, attack_id, attack_name, simulation_status FROM technique").fetchall()
    finally:
        connection.close()
    assert schema == redteam.CATALOG_SCHEMA
    assert rules == {r.rule_id for r in RULES}
    table = attack_table.load()[1]
    for _rule_id, attack_id, attack_name, status in rows:
        assert status in ("ready", "planned")
        if attack_id:
            assert attack_name == table[attack_id.split(".")[0]][0]       # titled from the offline ATT&CK table
    # Every "ready" rule is one tools/lab_runner.py can actually produce (the rehearsal scenario sends it).
    assert {r for r, (s, _) in redteam.SIMULATIONS.items() if s == "ready"} == {
        "SYN_FLOOD", "PORT_SCAN", "DNS_TUNNELING", "HOST_SWEEP", "BRUTE_FORCE", "DATA_EXFILTRATION", "BEACONING",
        "ICMP_TUNNEL", "DISTRIBUTED_SYN_FLOOD", "UDP_REFLECTION", "UDP_FLOOD", "SHARED_PORT_SCAN",
        "DISTRIBUTED_BRUTE_FORCE"}
    # The many-source attacks are ready but need a lab that owns dozens of addresses.
    assert redteam.MANY_SOURCE <= {r for r, (s, _) in redteam.SIMULATIONS.items() if s == "ready"}


def test_building_twice_needs_overwrite(catalog):
    with pytest.raises(redteam.RedteamError, match="already exists"):
        redteam.build_catalog(catalog)
    assert redteam.build_catalog(catalog, overwrite=True)["rules"] > 0
    assert Path(str(catalog) + ".old").exists()


def test_score_only_counts_built_simulations(catalog):
    result = redteam.score(catalog, ["PORT_SCAN", "DNS_TUNNELING", "SOMETHING_ELSE"])
    assert result["detected"] == ["DNS_TUNNELING", "PORT_SCAN"]
    assert "SYN_FLOOD" in result["missed"] and "SOMETHING_ELSE" not in result["missed"]
    assert set(result["detected"]) & set(result["missed"]) == set()
    assert set(result["simulated"]) == set(result["detected"]) | set(result["missed"])
    assert "not real-world accuracy" in result["note"]
    assert redteam.score(catalog, [])["detected"] == []


def test_targets_need_an_authorized_lab_config(catalog):
    good = dict(lab_id="lab1", map={"192.0.2.5": "10.10.0.5", "198.51.100.53": "10.10.0.53"},
                authorization=dict(by="Andy", date="2026-12-25", statement="I own this lab"))
    assert redteam.declare_targets(catalog, good) == 2
    with pytest.raises(redteam.RedteamError, match="no owner authorization"):
        redteam.declare_targets(catalog, dict(lab_id="x", map={}, authorization=None))


def test_a_non_catalog_database_is_refused(tmp_path):
    import sqlite3
    other = tmp_path / "other.sqlite3"
    sqlite3.connect(other).close()
    with pytest.raises(redteam.RedteamError, match="not a red-team catalog"):
        redteam.score(other, [])


def test_nothing_here_opens_a_socket(catalog, monkeypatch):
    def forbid(*_a, **_k):
        raise AssertionError("the red-team catalog tools must not open a socket")
    monkeypatch.setattr(socket, "socket", forbid)
    redteam.build_catalog(catalog, overwrite=True)
    redteam.coverage()
    redteam.score(catalog, ["PORT_SCAN"])


def test_the_command(tmp_path, capsys):
    sys.path.insert(0, str(Path(redteam.__file__).resolve().parents[1] / "tools"))
    import importlib
    cli = importlib.import_module("redteam")
    db = tmp_path / "c.sqlite3"
    assert cli.main(["build", "--catalog", str(db)]) == 0
    assert "technique rows" in capsys.readouterr().out
    assert cli.main(["coverage", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["rule_id"]
    (tmp_path / "obs.json").write_text(json.dumps(["PORT_SCAN"]))
    assert cli.main(["score", "--catalog", str(db), "--observed", str(tmp_path / "obs.json")]) == 1  # SYN_FLOOD missed
    assert "Missed:" in capsys.readouterr().out
    (tmp_path / "bad.json").write_text(json.dumps({"not": "a list"}))
    assert cli.main(["score", "--catalog", str(db), "--observed", str(tmp_path / "bad.json")]) == 2
    # Declaring targets needs an authorized lab config; the example ships one.
    example = Path(redteam.__file__).resolve().parents[1] / "docs/examples/redteam-lab.json"
    assert cli.main(["targets", "--catalog", str(db), "--config", str(example)]) == 0
    assert "limited to these" in capsys.readouterr().out
    assert cli.main(["targets", "--catalog", str(db), "--show"]) == 0
    assert "my-isolated-lab" in capsys.readouterr().out
    # A config without owner authorization is refused by the lab gate before anything is declared.
    (tmp_path / "noauth.json").write_text(json.dumps(dict(json.loads(example.read_text()), owner_authorization=None)))
    assert cli.main(["targets", "--catalog", str(db), "--config", str(tmp_path / "noauth.json")]) == 2


# --- The exercise driver: plan, record, history. Anchored to this test file (the checkout / unpacked sdist). ---
_ROOT = Path(__file__).resolve().parents[1]
_EXAMPLE_LAB = _ROOT / "docs/examples/redteam-lab.json"


def _declared(catalog):
    """A catalog with the shipped example lab declared, so an exercise can be recorded against it."""
    import sys as _sys
    _sys.path.insert(0, str(_ROOT / "tools"))
    import lab_runner
    config = lab_runner.load_config(_EXAMPLE_LAB.read_bytes(), require_authorization=True)
    redteam.declare_targets(catalog, config)
    return config["lab_id"]


def test_an_exercise_needs_a_declared_lab_and_built_rules(catalog):
    with pytest.raises(redteam.RedteamError, match="no targets are declared"):
        redteam.start_exercise(catalog, "a-lab-nobody-declared", ["SYN_FLOOD"])
    lab_id = _declared(catalog)
    exercise_id = redteam.start_exercise(catalog, lab_id, ["SYN_FLOOD"], note="cases: x")
    assert exercise_id.startswith(lab_id)
    with pytest.raises(redteam.RedteamError, match="no built simulation"):
        redteam.start_exercise(catalog, lab_id, ["IOC_MATCH"])        # a catalog rule with no simulation


def test_recording_results_scores_the_exercise_rules(catalog):
    lab_id = _declared(catalog)
    exercise_id = redteam.start_exercise(catalog, lab_id, ["SYN_FLOOD", "PORT_SCAN", "DNS_TUNNELING"])
    result = redteam.record_results(catalog, exercise_id, ["PORT_SCAN", "SYN_FLOOD", "NOT_A_RULE"],
                                    blocked=["SYN_FLOOD"])
    assert result["detected"] == ["PORT_SCAN", "SYN_FLOOD"]
    assert result["missed"] == ["DNS_TUNNELING"]
    assert result["blocked"] == ["SYN_FLOOD"]
    assert result["simulated"] == ["DNS_TUNNELING", "PORT_SCAN", "SYN_FLOOD"]
    assert result["exercise_id"] == exercise_id
    # The result is persisted and re-recording overwrites it.
    history = redteam.exercises(catalog)
    assert len(history) == 1 and history[0]["id"] == exercise_id and history[0]["scored"]
    assert {r["rule_id"] for r in history[0]["results"]} == set(result["simulated"])
    redteam.record_results(catalog, exercise_id, [])
    assert all(not r["detected"] for r in redteam.exercises(catalog)[0]["results"])
    with pytest.raises(redteam.RedteamError, match="no exercise"):
        redteam.record_results(catalog, "no-such-exercise", [])


def test_a_subset_exercise_is_scored_only_on_its_own_rules(catalog):
    # Regression: a --case subset must not count the rules it never ran as misses.
    lab_id = _declared(catalog)
    exercise_id = redteam.start_exercise(catalog, lab_id, ["PORT_SCAN"])
    result = redteam.record_results(catalog, exercise_id, ["PORT_SCAN"])
    assert result["simulated"] == ["PORT_SCAN"]
    assert result["detected"] == ["PORT_SCAN"]
    assert result["missed"] == []                                     # SYN_FLOOD / DNS_TUNNELING were not run
    assert {r["rule_id"] for r in redteam.exercises(catalog)[0]["results"]} == {"PORT_SCAN"}


def test_the_default_suite_covers_every_built_simulation():
    import importlib
    import sys as _sys
    _sys.path.insert(0, str(_ROOT / "tools"))
    driver = importlib.import_module("redteam_exercise")
    positives = driver._positive_rules(Path(driver.DEFAULT_SCENARIO).read_bytes(), driver.DEFAULT_CASES)
    assert positives == ["BEACONING", "BRUTE_FORCE", "DATA_EXFILTRATION", "DNS_TUNNELING", "HOST_SWEEP",
                         "ICMP_TUNNEL", "PORT_SCAN", "SYN_FLOOD", "UDP_FLOOD"]
    # Every rule the default suite exercises has a built simulation, so a clean run (live plus replay) shows them all.
    ready = {r for r, (s, _) in redteam.SIMULATIONS.items() if s == "ready"}
    assert set(positives) <= ready
    # Only rules a live private-address sensor can raise are scored live; the outside-view rules are proven by replay.
    live = [r for r in positives if r not in driver.LAB_VIEW_ONLY]
    assert live == ["BRUTE_FORCE", "DNS_TUNNELING", "HOST_SWEEP", "PORT_SCAN", "SYN_FLOOD"]
    assert {"DATA_EXFILTRATION", "BEACONING", "UDP_FLOOD", "ICMP_TUNNEL"} <= driver.LAB_VIEW_ONLY


def test_the_exercise_driver_plans_without_a_socket(catalog, tmp_path, capsys, monkeypatch):
    import importlib
    import sys as _sys
    _sys.path.insert(0, str(_ROOT / "tools"))
    driver = importlib.import_module("redteam_exercise")
    _declared(catalog)

    def forbid(*_a, **_k):
        raise AssertionError("planning an exercise must not open a socket")
    monkeypatch.setattr(socket, "socket", forbid)

    run_root = tmp_path / "runs"
    assert driver.main(["plan", "--catalog", str(catalog), "--lab", str(_EXAMPLE_LAB),
                        "--run-root", str(run_root)]) == 0
    out = capsys.readouterr().out
    assert "No packet was sent." in out
    assert "--i-own-this-lab" in out                               # the live send stays the owner's own step
    assert "START MEGALODON capture" in out                        # capture must run before the send, not after
    # Only the live-detectable rules are scored against the sensor; the outside-view rules are captured for replay.
    assert "This suite should trip the live sensor: BRUTE_FORCE, DNS_TUNNELING, HOST_SWEEP, PORT_SCAN, SYN_FLOOD." in out
    assert "Captured but NOT scored live" in out
    assert "DATA_EXFILTRATION" in out and "BEACONING" in out and "ICMP_TUNNEL" in out and "UDP_FLOOD" in out
    # Each default case produced a frozen plan and labels on disk, and nothing was sent.
    exercise_id = redteam.exercises(catalog)[0]["id"]
    for case in driver.DEFAULT_CASES:
        case_dir = run_root / exercise_id / case
        assert (case_dir / "labels.json").exists() and (case_dir / "plan.jsonl").exists()
        assert not list(case_dir.glob("sent-*.jsonl"))

    # Then scoring MEGALODON's observed findings is recorded and reported.
    observed = tmp_path / "obs.json"
    observed.write_text(json.dumps(["PORT_SCAN"]))
    assert driver.main(["score", "--catalog", str(catalog), "--exercise", exercise_id,
                        "--observed", str(observed)]) == 1            # the other live rules are missed
    assert "Missed:" in capsys.readouterr().out
    assert driver.main(["history", "--catalog", str(catalog)]) == 0
    assert exercise_id in capsys.readouterr().out
