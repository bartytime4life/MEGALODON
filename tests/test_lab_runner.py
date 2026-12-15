import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import lab_runner  # noqa: E402

SCENARIO = ROOT / "contracts" / "lab-scenarios" / "v1" / "edge-sweep.json"
EXAMPLE = ROOT / "contracts" / "lab-scenarios" / "v1" / "lab-config.example.json"
AUTH = {"by": "owner", "date": "2026-12-15", "statement": "My own isolated lab network."}


def _config(tmp_path, **change):
    raw = json.loads(EXAMPLE.read_text())
    raw.update(change)
    path = tmp_path / "lab.json"
    path.write_text(json.dumps(raw))
    return path.read_bytes()


def _plan(tmp_path, config, case="scan-30-ports-every-1s"):
    run = tmp_path / "run"
    lab_runner.plan(SCENARIO.read_bytes(), SCENARIO.name, config, case, run)
    return run


def test_plan_writes_labels_from_the_scenario_and_sends_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(lab_runner.socket, "socket", lambda *a, **k: pytest.fail("plan opened a socket"))
    run = _plan(tmp_path, _config(tmp_path))
    labels = json.loads((run / "labels.json").read_text())
    assert labels["labels"] == {"SYN_FLOOD": "negative", "PORT_SCAN": "positive", "DNS_TUNNELING": "negative"}
    actions = [json.loads(line) for line in (run / "plan.jsonl").read_text().splitlines()]
    assert len(actions) == 30 and {a["kind"] for a in actions} == {"syn"}
    assert {a["dst"] for a in actions} == {"10.77.0.20"} and actions[-1]["at_ms"] == 29_000


def test_completed_handshakes_become_connects(tmp_path):
    run = _plan(tmp_path, _config(tmp_path), "single-client-burst-completed")
    kinds = {json.loads(line)["kind"] for line in (run / "plan.jsonl").read_text().splitlines()}
    assert kinds == {"connect"}


@pytest.mark.parametrize("subnets,code", [
    (["8.8.8.0/24"], "LAB_SUBNET_NOT_PRIVATE"),
    (["10.0.0.0/8"], "LAB_SUBNET_NOT_PRIVATE"),
    (["127.0.0.0/24"], "LAB_SUBNET_NOT_PRIVATE"),
    (["192.0.2.0/24"], "LAB_SUBNET_NOT_PRIVATE"),
    (["nonsense"], "INVALID_LAB_SUBNET"),
])
def test_refuses_lab_subnets_that_are_not_small_private_ranges(tmp_path, subnets, code):
    with pytest.raises(lab_runner.LabRunError, match=code):
        _plan(tmp_path, _config(tmp_path, lab_subnets=subnets))
    assert not (tmp_path / "run").exists()


def test_refuses_a_mapped_address_outside_the_lab(tmp_path):
    with pytest.raises(lab_runner.LabRunError, match="LAB_ADDRESS_OUTSIDE_SUBNET"):
        _plan(tmp_path, _config(tmp_path, resolver="192.168.1.1"))


def test_refuses_unmapped_scenario_addresses(tmp_path):
    with pytest.raises(lab_runner.LabRunError, match="ADDRESS_NOT_MAPPED"):
        _plan(tmp_path, _config(tmp_path), "syn-distributed-25x6")
    assert not (tmp_path / "run").exists()


def test_refuses_to_reuse_a_run_directory(tmp_path):
    config = _config(tmp_path)
    _plan(tmp_path, config)
    with pytest.raises(lab_runner.LabRunError, match="RUN_DIR_EXISTS"):
        _plan(tmp_path, config)


NOW = 1_800_000_000.0
START = "2027-01-15T08:00:10Z"  # NOW + 10 s


def _digest(run):
    return lab_runner._sha256((run / "labels.json").read_bytes())


def _execute(run, config, labels_sha256=None, start_at=START, **kwargs):
    sent, slept = [], []
    defaults = dict(route_source=lambda dst: "10.77.0.10", send=lambda a, i: sent.append(a) or "sent",
                    sleep=slept.append, clock=lambda: NOW)
    defaults.update(kwargs)
    result = lab_runner.execute(run, config, "10.77.0.10", True, labels_sha256 or _digest(run), start_at, **defaults)
    return result, sent, slept


@pytest.fixture
def authorized(tmp_path, monkeypatch):
    monkeypatch.setattr(lab_runner.shutil, "which", lambda name: "/usr/sbin/hping3")
    config = _config(tmp_path, owner_authorization=AUTH)
    return _plan(tmp_path, config), config


def test_execute_needs_explicit_ownership_and_recorded_authorization(tmp_path):
    config = _config(tmp_path)
    run = _plan(tmp_path, config)
    with pytest.raises(lab_runner.LabRunError, match="OWNERSHIP_NOT_CONFIRMED"):
        lab_runner.execute(run, config, "10.77.0.10", False, _digest(run), START)
    with pytest.raises(lab_runner.LabRunError, match="OWNER_AUTHORIZATION_NOT_RECORDED"):
        _execute(run, config)


def test_execute_sends_the_plan_once_and_logs_it(authorized):
    run, config = authorized
    result, sent, slept = _execute(run, config)
    assert result["actions"] == 30 and len(sent) == 30
    assert slept[0] == 10 and slept[-1] == 10 + 29  # timed from the shared start, not from the first send
    assert len((run / "sent-10.77.0.10.jsonl").read_text().splitlines()) == 30
    with pytest.raises(lab_runner.LabRunError, match="ALREADY_EXECUTED"):
        _execute(run, config)


def test_execute_refuses_a_route_that_leaves_by_another_interface(authorized):
    run, config = authorized
    with pytest.raises(lab_runner.LabRunError, match="ROUTE_NOT_FROM_LAB_SOURCE"):
        _execute(run, config, route_source=lambda dst: "192.168.1.50")
    assert not (run / "sent-10.77.0.10.jsonl").exists()


def test_execute_refuses_an_edited_plan_or_config(authorized, tmp_path):
    run, config = authorized
    with pytest.raises(lab_runner.LabRunError, match="LAB_CONFIG_CHANGED"):
        _execute(run, config.replace(b"example-isolated-lab", b"other-lab-name-here!"))
    (run / "plan.jsonl").write_text((run / "plan.jsonl").read_text().replace("10.77.0.20", "10.77.0.21"))
    with pytest.raises(lab_runner.LabRunError, match="PLAN_DIGEST_MISMATCH"):
        _execute(run, config)


@pytest.mark.parametrize("length", [10, 45, 72, 73, 74, 110, 136, 200, 253])
def test_dns_query_has_the_planned_name_length(length):
    query = lab_runner._dns_query(length, 7)
    name = query[12:-4]
    labels, i = [], 0
    while name[i]:
        labels.append(name[i + 1:i + 1 + name[i]].decode())
        i += 1 + name[i]
    assert len(".".join(labels)) == length and labels[-2:] == ["lab", "test"]


def test_execute_refuses_edited_labels(authorized):
    run, config = authorized
    digest = _digest(run)
    (run / "labels.json").write_text((run / "labels.json").read_text().replace('"PORT_SCAN":"positive"',
                                                                               '"PORT_SCAN":"negative"'))
    with pytest.raises(lab_runner.LabRunError, match="LABELS_DIGEST_MISMATCH"):
        _execute(run, config, labels_sha256=digest)


@pytest.mark.parametrize("start_at", ["2027-01-15T07:59:00Z", "2027-01-17T08:00:00Z", "2027-01-15T08:00:10",
                                      "soon"])
def test_execute_refuses_a_start_outside_the_next_day(authorized, start_at):
    run, config = authorized
    with pytest.raises(lab_runner.LabRunError, match="START_AT"):
        _execute(run, config, start_at=start_at)


def test_later_sources_keep_their_offset_from_the_shared_start(tmp_path, monkeypatch):
    monkeypatch.setattr(lab_runner.shutil, "which", lambda name: "/usr/sbin/hping3")
    raw = json.loads(EXAMPLE.read_text())
    raw["address_map"].update({f"203.0.113.{60 + s}": f"10.77.0.{60 + s}" for s in range(10)})
    raw["address_map"]["198.51.100.22"] = "10.77.0.20"
    raw["owner_authorization"] = AUTH
    (tmp_path / "lab.json").write_text(json.dumps(raw))
    config = (tmp_path / "lab.json").read_bytes()
    run = _plan(tmp_path, config, "scan-distributed-10x3")
    sent, slept = [], []
    lab_runner.execute(run, config, "10.77.0.69", True, _digest(run), START, route_source=lambda d: "10.77.0.69",
                       send=lambda a, i: sent.append(a) or "sent", sleep=slept.append, clock=lambda: NOW)
    assert len(sent) == 3 and slept[0] == pytest.approx(10 + 0.27)


def test_refuses_two_hosts_of_one_case_mapped_to_one_lab_address(tmp_path):
    raw = json.loads(EXAMPLE.read_text())
    raw["address_map"]["198.51.100.21"] = "10.77.0.10"  # the scanner's own address
    (tmp_path / "lab.json").write_text(json.dumps(raw))
    with pytest.raises(lab_runner.LabRunError, match="ADDRESS_COLLISION_IN_CASE"):
        _plan(tmp_path, (tmp_path / "lab.json").read_bytes())
    assert not (tmp_path / "run").exists()


def test_aliases_used_only_in_separate_cases_are_allowed(tmp_path):
    # 203.0.113.50 and .51 share 10.77.0.10 in the example but never meet in one case.
    _plan(tmp_path, _config(tmp_path), "scan-30-ports-every-1s")


def test_refuses_dns_names_shorter_than_the_lab_suffix_allows(tmp_path):
    doc = {"schema": "megalodon-lab-scenarios-v1", "corpus_id": "t", "population": "test",
           "scenarios": [{"id": "short", "note": "n", "labels": {"DNS_TUNNELING": "negative"},
                          "patterns": [{"kind": "dns", "src": "192.0.2.21", "count": 1, "interval_ms": 0,
                                        "length": 9}]}]}
    scenario = json.dumps(doc).encode()
    with pytest.raises(lab_runner.LabRunError, match="DNS_LENGTH_TOO_SHORT"):
        lab_runner.plan(scenario, "s.json", _config(tmp_path), "short", tmp_path / "run")
