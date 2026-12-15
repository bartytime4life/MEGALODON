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
