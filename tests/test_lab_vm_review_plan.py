"""Independent static graph/arithmetic oracles and refusal/no-effect controls."""
import builtins
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading

import pytest

from tools import check_lab_vm_review_plan as review


ROOT = Path(__file__).resolve().parents[1]
PLAN_PATH = ROOT / "docs/plans/m06-isolated-vm-20261220.json"
RAW = PLAN_PATH.read_bytes()


def plan():
    return json.loads(RAW)


def encoded(value):
    return json.dumps(value).encode("utf-8")


def changed(path, value):
    document = plan()
    target = document
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return encoded(document)


def test_retained_packet_has_independent_graph_and_budget_expectations():
    result = review.check(RAW)
    assert result["result"] == "CONSISTENT_PAPER_REVIEW_HOLD"
    assert (result["components"], result["guests"], result["interfaces"]) == (6, 3, 4)
    assert result["phase_seconds"] == 300 + 120 + 120 + 120 + 120 == 780
    assert result["proposed_wall_seconds"] == 900
    assert result["missing_evidence_groups"] == 8
    assert result["plan_sha256"] == hashlib.sha256(RAW).hexdigest()
    assert result["validation_scope"] == "declared_metadata_only"
    assert result["artifact_verification"] == "not_performed"
    assert result["native_isolation"] == "not_tested"
    assert result["budget_enforcement"] == "not_implemented"
    assert result["independent_review"] == result["owner_authorization"] == "not_supplied"
    assert result["execution_ready"] is result["authority_granted"] is False
    assert result["external_actions"] == 0


@pytest.mark.parametrize("name", """vm_create vm_start image_download package_install sensor_execute
capture replay guest_forwarding guest_prevention host_network_change host_firewall_change
host_mutation owner_runtime_update models release deployment""".split())
@pytest.mark.parametrize("value", [True, 0, None])
def test_every_authority_is_exactly_false(name, value):
    with pytest.raises(review.PlanError):
        review.check(changed(("authority", name), value))


@pytest.mark.parametrize("name", """independent_review synthetic_owner_disposition predecessor_dispositions
complete_plan_owner_authorization passive_alert_only_acceptance bounded_prevention_authorization""".split())
def test_paper_checker_never_authenticates_a_supplied_decision(name):
    with pytest.raises(review.PlanError):
        review.check(changed(("decisions", name), "approved"))


@pytest.mark.parametrize("path,value", [
    (("status",), "APPROVED"),
    (("requested_action",), "start"),
    (("authority", "new_authority"), False),
    (("decisions", "unknown_decision"), None),
    (("prior_plan", "approval_carried_forward"), True),
    (("recovery_proposal", "implemented"), True),
    (("proposed_limits", "enforcement"), "ENFORCED"),
    (("proposed_limits", "host_network_mutations_max"), 1),
    (("proposed_limits", "guest_prevention_actions_max"), False),
    (("proposed_limits", "native_supervisor_identity"), "present"),
    (("proposed_limits", "total_guest_ram_mib"), 4095),
    (("proposed_limits", "total_guest_vcpus"), 5),
    (("proposed_limits", "guests_max"), 4),
    (("proposed_limits", "total_overlay_virtual_gib"), 33),
    (("proposed_limits", "host_charged_memory_mib_max"), 4095),
    (("proposed_limits", "workspace_physical_gib_max"), 31),
    (("proposed_limits", "wall_seconds_total"), 779),
    (("proposed_limits", "boot_seconds_total"), 0),
    (("proposed_limits", "boot_seconds_total"), True),
    (("proposed_limits", "packets_total_max"), 22),
    (("proposed_limits", "packets_total_max"), 30_000.0),
    (("proposed_limits", "packets_total_max"), "30000"),
    (("topology_proposal", "host_bridges"), ["br0"]),
    (("topology_proposal", "clipboard"), True),
    (("topology_proposal", "unknown_network"), []),
    (("topology_proposal", "segments", 0, "endpoints"), ["source", "destination"]),
    (("topology_proposal", "segments", 0, "socket_binding"), "../../outside.sock"),
    (("topology_proposal", "segments", 1, "id"), "left"),
    (("topology_proposal", "guests", 0, "id"), "gateway"),
    (("topology_proposal", "guests", 0, "vcpus"), False),
    (("topology_proposal", "guests", 0, "nics"), []),
    (("topology_proposal", "guests", 0, "nics", 0, "segment"), "right"),
    (("topology_proposal", "guests", 0, "nics", 0, "ipv4"), "203.0.113.10/24"),
    (("topology_proposal", "guests", 0, "nics", 0, "ipv4"), "192.0.2.10/16"),
    (("topology_proposal", "guests", 0, "nics", 0, "ipv4"), "192.0.2.10"),
    (("topology_proposal", "guests", 0, "nics", 0, "ipv4"), "192.0.2.0/24"),
    (("topology_proposal", "guests", 0, "nics", 0, "ipv4"), "192.0.2.255/24"),
    (("topology_proposal", "guests", 0, "nics", 0, "ipv4"), "192.0.2.1/24"),
    (("topology_proposal", "guests", 0, "nics", 0, "ipv4"), "::1/128"),
    (("topology_proposal", "guests", 0, "nics", 0, "mac"), "00:54:00:06:01:10"),
    (("topology_proposal", "guests", 0, "nics", 0, "mac"), "53:54:00:06:01:10"),
    (("topology_proposal", "guests", 0, "nics", 0, "mac"), "52:54:00:06:01:01"),
    (("components", 1, "id"), "application"),
    (("components", 0, "artifact", "sha256"), "not-a-digest"),
    (("components", 0, "artifact", "stable_read"), 1),
    (("components", 0, "artifact", "observed_at_utc"), "2026-12-21T01:00:00"),
    (("components", 0, "artifact", "bytes"), -1),
    (("components", 0, "artifact", "extra"), "ignored"),
    (("components", 0, "source_tree"), "0" * 40),
    (("components", 0, "maintenance_support", "state"), "supported"),
    (("components", 0, "fallback"), "automatically replace"),
    (("components", 4, "provenance"), "ACCEPTED"),
    (("components", 4, "guest_binary_sha256"), "0" * 64),
    (("components", 5, "derived_views_are_independent_trials"), True),
    (("components", 5, "files", 0), "../ordinary-tcp.pcap"),
    (("components", 5, "files", 0), "syn-fanout.pcap"),
    (("observed_changes_since_prior_plan", 0, "after"), "unbound"),
    (("observed_changes_since_prior_plan", 0, "field"), "arbitrary"),
    (("predecessor_decisions", 0, "required"), []),
    (("predecessor_decisions", 0, "required", 0, "decision"), "ACCEPTED"),
    (("predecessor_decisions", 0, "required", 0, "reference"), "https://example.invalid/445"),
    (("predecessor_decisions", 4, "milestone"), 5),
    (("missing_before_owner_execution_decision", 1), plan()["missing_before_owner_execution_decision"][0]),
    (("prepared_date_ct",), "2026-12-21"),
    (("proposal_id",), "m06-vm-20261220-b\nprivate"),
])
def test_inconsistent_or_out_of_scope_metadata_is_refused(path, value):
    with pytest.raises(review.PlanError):
        review.check(changed(path, value))


@pytest.mark.parametrize("raw,code", [
    (b"", "BYTE_BOUND"), (b" " * (review.MAX_BYTES + 1), "BYTE_BOUND"),
    (b"\xff", "JSON"), (b"{", "JSON"), (b"null", "OBJECT"),
    (b'{"a":1,"a":2}', "DUPLICATE_KEY"),
    (b'{"outer":{"a":1,"a":2}}', "DUPLICATE_KEY"),
    (b'{"x":NaN}', "NON_INTEGER_NUMBER"),
    (b'{"x":Infinity}', "NON_INTEGER_NUMBER"),
    (b'{"x":1e309}', "NON_INTEGER_NUMBER"),
    (b'{"x":1.0}', "NON_INTEGER_NUMBER"),
    (b'{"x":9223372036854775808}', "SCALAR"),
    (b"[" * 20 + b"0" + b"]" * 20, "STRUCTURE_BOUND"),
    (encoded({"x": [[True] * 64 for _ in range(64)]}), "STRUCTURE_BOUND"),
])
def test_parser_refusals_have_bounded_fixed_codes(raw, code):
    with pytest.raises(review.PlanError) as error:
        review.check(raw)
    assert error.value.code == code


def test_boundaries_reordering_and_metadata_changes_keep_hold():
    padded = RAW + b" " * (review.MAX_BYTES - len(RAW))
    assert review.check(padded)["authority_granted"] is False
    document = plan()
    document["proposed_limits"]["wall_seconds_total"] = 780
    document["components"][0]["origin"] = "x" * 1024
    for key in ["components", "predecessor_decisions"]:
        document[key].reverse()
    document["topology_proposal"]["guests"].reverse()
    result = review.check(encoded(document))
    assert result["phase_seconds"] == result["proposed_wall_seconds"] == 780
    assert result["execution_ready"] is False
    assert result["plan_sha256"] != hashlib.sha256(RAW).hexdigest()
    document["components"][-1]["origin"] = "x" * 1025
    with pytest.raises(review.PlanError, match="TEXT_BOUND"):
        review.check(encoded(document))


def test_pure_checker_opens_no_files_database_network_process_or_threads(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("external effect attempted")

    for owner, name in [(builtins, "open"), (Path, "open"), (os, "open"), (socket, "socket"),
                        (sqlite3, "connect"), (subprocess, "Popen"), (threading.Thread, "start")]:
        monkeypatch.setattr(owner, name, forbidden)
    assert review.check(RAW)["external_actions"] == 0


def test_cli_reads_only_selected_json_and_does_not_echo_notes(tmp_path, monkeypatch, capsys):
    document = plan()
    document["components"][0]["origin"] = str(tmp_path / "unread-owner-path")
    selected = tmp_path / "review.json"
    selected.write_bytes(encoded(document))
    opened = []
    original = os.open

    def tracked(path, *args, **kwargs):
        opened.append(Path(path))
        return original(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", tracked)
    assert review.main(["--plan", str(selected)]) == 0
    output = capsys.readouterr().out
    assert json.loads(output)["result"] == "CONSISTENT_PAPER_REVIEW_HOLD"
    assert opened == [selected]
    assert "unread-owner-path" not in output
    assert len(output) < 2048


@pytest.mark.parametrize("kind", ["missing", "directory", "empty", "oversized", "malformed"])
def test_cli_input_refusals_are_json_and_omit_paths(tmp_path, capsys, kind):
    selected = tmp_path / "private-input"
    if kind == "directory":
        selected.mkdir()
    elif kind == "empty":
        selected.touch()
    elif kind == "oversized":
        selected.write_bytes(b" " * (review.MAX_BYTES + 1))
    elif kind == "malformed":
        selected.write_bytes(b'{"private_note":')
    assert review.main(["--plan", str(selected)]) == 1
    output = capsys.readouterr().out
    report = json.loads(output)
    assert report["result"] == "REFUSED"
    assert report["execution_ready"] is report["authority_granted"] is False
    assert str(selected) not in output and "private_note" not in output


def test_cli_argument_errors_are_fixed_json(capsys):
    assert review.main(["--unknown", "private-argument"]) == 1
    output = capsys.readouterr()
    assert json.loads(output.out)["reason"] == "ARGUMENTS"
    assert "private-argument" not in output.out + output.err


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="last-component no-follow flag unavailable")
def test_cli_refuses_last_component_symlink(tmp_path, capsys):
    selected = tmp_path / "linked.json"
    target = tmp_path / "target.json"
    target.write_bytes(RAW)
    selected.symlink_to(target)
    assert review.main(["--plan", str(selected)]) == 1
    assert json.loads(capsys.readouterr().out)["reason"] == "INPUT_FILE"


@pytest.mark.skipif(not hasattr(os, "mkfifo") or not hasattr(os, "O_NONBLOCK"), reason="nonblocking FIFO check unavailable")
def test_cli_refuses_fifo_before_reading(tmp_path, capsys):
    selected = tmp_path / "input.fifo"
    os.mkfifo(selected)
    assert review.main(["--plan", str(selected)]) == 1
    assert json.loads(capsys.readouterr().out)["reason"] == "INPUT_FILE"


def test_cli_refuses_a_changed_open_file_snapshot(tmp_path, capsys, monkeypatch):
    from types import SimpleNamespace

    selected = tmp_path / "review.json"
    selected.write_bytes(RAW)
    original = os.fstat
    count = 0

    def changed_stat(fd):
        nonlocal count
        result = original(fd)
        count += 1
        if count == 1:
            return result
        return SimpleNamespace(st_dev=result.st_dev, st_ino=result.st_ino,
                               st_size=result.st_size, st_mtime_ns=result.st_mtime_ns,
                               st_ctime_ns=result.st_ctime_ns + 1)

    monkeypatch.setattr(os, "fstat", changed_stat)
    assert review.main(["--plan", str(selected)]) == 1
    assert json.loads(capsys.readouterr().out)["reason"] == "INPUT_CHANGED"


def test_copied_tool_runs_without_the_application_and_creates_no_files(tmp_path):
    tool = tmp_path / "tools/check_lab_vm_review_plan.py"
    target = tmp_path / "docs/plans/m06-isolated-vm-20261220.json"
    tool.parent.mkdir()
    target.parent.mkdir(parents=True)
    shutil.copyfile(ROOT / "tools/check_lab_vm_review_plan.py", tool)
    target.write_bytes(RAW)
    before = set(tmp_path.rglob("*"))
    result = subprocess.run([sys.executable, "-I", "-B", str(tool)], cwd=tmp_path,
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["execution_ready"] is False
    assert result.stderr == "" and set(tmp_path.rglob("*")) == before
