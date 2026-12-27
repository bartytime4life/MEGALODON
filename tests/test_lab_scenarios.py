import json
from pathlib import Path
import subprocess
import sys

import pytest

from megalodon.accuracy_receipt import build_receipt

ROOT = Path(__file__).resolve().parents[1]
SCENARIO = ROOT / "contracts" / "lab-scenarios" / "v1" / "edge-sweep.json"
CORPUS = ROOT / "contracts" / "lab-scenarios" / "v1" / "edge-sweep"
TOOL = ROOT / "tools" / "lab_scenarios.py"


def _run(*args):
    return subprocess.run([sys.executable, str(TOOL), *map(str, args)], capture_output=True, text=True)


def test_checked_in_corpus_matches_its_scenario_file():
    assert _run("check", SCENARIO, CORPUS).returncode == 0


def test_labels_come_only_from_the_scenario_file():
    scenarios = {s["id"]: s["labels"] for s in json.loads(SCENARIO.read_text())["scenarios"]}
    manifest = json.loads((CORPUS / "manifest.json").read_text())
    assert manifest["origin"] == "synthetic"
    assert {case["id"]: case["labels"] for case in manifest["cases"]} == scenarios


def test_tool_never_imports_a_detector():
    imported = {line.split()[1].split(".")[0] for line in TOOL.read_text().splitlines()
                if line.startswith(("import ", "from "))}
    assert not imported & {"megalodon", "socket", "subprocess", "urllib", "http", "requests"}


def test_edge_sweep_receipt_counts():
    receipt = build_receipt(source_commit="a" * 40, source_tree="b" * 40, corpus=CORPUS)
    rules = receipt["results"]["rules"]
    assert rules["SYN_FLOOD"]["matrix"] == {
        "true_positive": 5, "false_positive": 1, "false_negative": 4, "true_negative": 18}
    assert rules["PORT_SCAN"]["matrix"] == {
        "true_positive": 3, "false_positive": 0, "false_negative": 5, "true_negative": 19}
    assert rules["DNS_TUNNELING"]["matrix"] == {
        "true_positive": 4, "false_positive": 1, "false_negative": 1, "true_negative": 22}
    assert rules["SYN_FLOOD"]["cases_misclassified"] == [
        "single-client-burst-completed", "syn-distributed-25x6", "syn-low-and-slow-10min",
        "syn-rate-040-per-10s", "syn-rate-080-per-10s"]
    assert rules["PORT_SCAN"]["cases_misclassified"] == [
        "scan-19-ports-fast", "scan-30-ports-every-1s", "scan-30-ports-every-30s",
        "scan-30-ports-every-5s", "scan-distributed-10x3"]
    assert rules["DNS_TUNNELING"]["cases_misclassified"] == ["dns-cdn-long-names", "dns-tunnel-length-45"]
    assert receipt["results"]["loss"]["rows_refused_by_admission"] == 0


def _scenario(tmp_path, pattern):
    doc = {"schema": "megalodon-lab-scenarios-v1", "corpus_id": "t", "population": "test",
           "scenarios": [{"id": "c", "note": "n", "labels": {"SYN_FLOOD": "positive"}, "patterns": [pattern]}]}
    path = tmp_path / "s.json"
    path.write_text(json.dumps(doc))
    return path


@pytest.mark.parametrize("address", ["10.0.0.5", "8.8.8.8", "192.168.1.1", "not-an-ip", "2001:db8::1"])
def test_refuses_addresses_outside_documentation_ranges(tmp_path, address):
    path = _scenario(tmp_path, {"kind": "syn", "src": address, "dst": "198.51.100.1", "dst_port": 80,
                                "count": 1, "interval_ms": 0})
    result = _run("compile", path, tmp_path / "out")
    assert result.returncode == 2
    assert "ADDRESS_NOT_DOCUMENTATION_RANGE" in result.stderr
    assert not (tmp_path / "out").exists()


def test_refuses_unknown_fields_and_floats(tmp_path):
    bad = _scenario(tmp_path, {"kind": "syn", "src": "192.0.2.1", "dst": "198.51.100.1", "dst_port": 80,
                               "count": 1, "interval_ms": 0, "send": True})
    assert "INVALID_PATTERN" in _run("compile", bad, tmp_path / "o").stderr
    flt = _scenario(tmp_path, {"kind": "syn", "src": "192.0.2.1", "dst": "198.51.100.1", "dst_port": 80,
                               "count": 1, "interval_ms": 0.5})
    assert "INVALID_NUMBER" in _run("compile", flt, tmp_path / "o").stderr


def test_refuses_a_corpus_id_longer_than_the_interface_limit(tmp_path):
    path = _scenario(tmp_path, {"kind": "syn", "src": "192.0.2.1", "dst": "198.51.100.1", "dst_port": 80,
                                "count": 1, "interval_ms": 0})
    doc = json.loads(path.read_text())
    doc["corpus_id"] = "a" * 65
    path.write_text(json.dumps(doc))
    assert "INVALID_CORPUS_ID" in _run("compile", path, tmp_path / "o").stderr
    doc["corpus_id"] = "a" * 64
    path.write_text(json.dumps(doc))
    assert _run("compile", path, tmp_path / "o").returncode == 0


def test_refuses_an_oversized_case_before_building_rows(tmp_path):
    pattern = {"kind": "handshake", "src": [f"192.0.2.{i}" for i in range(1, 201)], "dst": "198.51.100.1",
               "dst_port": 80, "count": 20000, "interval_ms": 0}
    path = _scenario(tmp_path, pattern)
    result = _run("compile", path, tmp_path / "o")
    assert result.returncode == 2 and "CASE_TOO_LARGE" in result.stderr


REHEARSAL = ROOT / "contracts" / "lab-scenarios" / "v1" / "attack-rehearsal.json"


def test_rehearsal_scenario_compiles_and_checks_against_itself(tmp_path):
    # The rehearsal corpus is large (floods and 120 MiB uploads), so it is not checked in;
    # it is compiled from the scenario file on demand. Compiling then checking proves they agree.
    out = tmp_path / "rehearsal"
    assert _run("compile", REHEARSAL, out).returncode == 0
    assert _run("check", REHEARSAL, out).returncode == 0


def test_rehearsal_declares_the_lab_only_outside_view_and_leaves_impossible_cases_to_a_real_lab(tmp_path):
    out = tmp_path / "rehearsal"
    assert _run("compile", REHEARSAL, out).returncode == 0
    manifest = json.loads((out / "manifest.json").read_text())
    # The lab-only "outside" network is recorded in the compiled corpus and carries forward into every receipt.
    assert manifest["lab_view"] == {"inside": ["192.0.2.0/24", "198.51.100.0/24"], "outside": "203.0.113.0/24"}
    # The 64-network case cannot be written with three documentation networks, so it is named, not compiled as a miss.
    scenario_ids = {s["id"] for s in json.loads(REHEARSAL.read_text())["scenarios"]}
    compiled_ids = {case["id"] for case in manifest["cases"]}
    assert "shared-guessing-64-networks" in scenario_ids and "shared-guessing-64-networks" not in compiled_ids
    assert any("shared-guessing-64-networks runs only on a lab" in line for line in manifest["limitations"])


def test_every_built_attack_fires_and_its_honest_twins_show_as_misses_or_false_alarms(tmp_path):
    out = tmp_path / "rehearsal"
    assert _run("compile", REHEARSAL, out).returncode == 0
    receipt = build_receipt(source_commit="a" * 40, source_tree="b" * 40, corpus=out)
    rules = receipt["results"]["rules"]
    # Every rule the rehearsal exercises as a lab can (the 64-network one is left out) catches its own attack.
    for rule in ("SYN_FLOOD", "PORT_SCAN", "DNS_TUNNELING", "HOST_SWEEP", "BRUTE_FORCE", "DATA_EXFILTRATION",
                 "BEACONING", "ICMP_TUNNEL", "DISTRIBUTED_SYN_FLOOD", "UDP_REFLECTION", "UDP_FLOOD",
                 "SHARED_PORT_SCAN"):
        assert rules[rule]["matrix"]["true_positive"] == 1, rule
    # The twins that are the attack's own traffic with an honest purpose show up as false alarms, not a clean score.
    assert rules["BRUTE_FORCE"]["cases_misclassified"] == ["twin-deploy-tool-20-sessions"]
    assert rules["DATA_EXFILTRATION"]["cases_misclassified"] == ["twin-backup-120-mib-outside"]
    assert rules["BEACONING"]["cases_misclassified"] == ["twin-update-check-every-45s"]
    assert receipt["lab_view"]["outside"] == "203.0.113.0/24"
    assert "No setting of a running MEGALODON does this" in receipt["lab_view"]["meaning"]


def test_a_running_detector_can_never_be_told_a_private_network_is_public():
    # The lab view is built only from a corpus by the accuracy receipt; the detector settings expose no such key.
    from megalodon.threat_detector import ThreatDetectionSettings
    assert not any("outside" in f.name for f in __import__("dataclasses").fields(ThreatDetectionSettings))
