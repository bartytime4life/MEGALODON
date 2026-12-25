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
    # Every "ready" rule is one tools/lab_runner.py can actually produce.
    assert {r for r, (s, _) in redteam.SIMULATIONS.items() if s == "ready"} == {"SYN_FLOOD", "PORT_SCAN", "DNS_TUNNELING"}


def test_building_twice_needs_overwrite(catalog):
    with pytest.raises(redteam.RedteamError, match="already exists"):
        redteam.build_catalog(catalog)
    assert redteam.build_catalog(catalog, overwrite=True)["rules"] > 0
    assert Path(str(catalog) + ".old").exists()


def test_score_only_counts_built_simulations(catalog):
    result = redteam.score(catalog, ["PORT_SCAN", "DNS_TUNNELING", "SOMETHING_ELSE"])
    assert result["detected"] == ["DNS_TUNNELING", "PORT_SCAN"]
    assert result["missed"] == ["SYN_FLOOD"]
    assert set(result["simulated"]) == {"SYN_FLOOD", "PORT_SCAN", "DNS_TUNNELING"}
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
