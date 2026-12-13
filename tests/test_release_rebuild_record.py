from __future__ import annotations

from copy import deepcopy
import hashlib
import importlib.util
import inspect
import json
from pathlib import Path
import stat

import pytest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("release_rebuild_record", ROOT / "tools/release_rebuild_record.py")
record = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(record)
GENERATED_AT = "2026-12-12T21:00:00Z"
WHEEL = "sha256:" + "a" * 64
SDIST = "sha256:" + "b" * 64
OTHER = "sha256:" + "c" * 64


def packet(wheel: str = WHEEL) -> bytes:
    """The fields of a release-evidence packet.json that a rebuild record binds to."""
    value = {
        "schema_version": "megalodon-release-evidence-packet-v2",
        "status": "generated_unreviewed",
        "repository": "bartytime4life/MEGALODON",
        "source": {"commit": "1" * 40, "tree": "2" * 40},
        "artifacts": [
            {"id": "wheel", "name": "megalodon_defense-0.1.0-py3-none-any.whl", "sha256": wheel,
             "size_bytes": 10, "published": False},
            {"id": "sdist", "name": "megalodon_defense-0.1.0.tar.gz", "sha256": SDIST,
             "size_bytes": 20, "published": False},
        ],
        "generated_at": "2026-12-12T19:00:00Z",
    }
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def claim(**changes) -> dict:
    value = {
        "claimant": "Release maintainer",
        "claimed_at": "2026-12-12T19:30:00Z",
        "artifacts": ["wheel", "sdist"],
        "source_date_epoch": 1765497600,
        "toolchain": [{"name": "CPython", "version": "3.12.3"}, {"name": "setuptools", "version": "80.9.0"}],
        "constraint_files": [{"path": "constraints/build-linux-cp312.txt", "sha256": "sha256:" + "d" * 64}],
    }
    value.update(changes)
    return {key: item for key, item in value.items() if item is not None}


def rebuild(**changes) -> dict:
    value = {
        "builder": "Independent reviewer",
        "environment": "Ubuntu 24.04 container, CPython 3.12.3, network off after dependency download",
        "performed_at": "2026-12-12T20:00:00Z",
        "attempts": 2,
        "artifacts": {"wheel": WHEEL, "sdist": SDIST},
    }
    value.update(changes)
    return {key: item for key, item in value.items() if item is not None}


def inputs(rebuilds=None, claim_value=None) -> bytes:
    return record.canonical({
        "schema": record.INPUT_SCHEMA,
        "claim": claim() if claim_value is None else claim_value,
        "rebuilds": [] if rebuilds is None else rebuilds,
    })


def build(rebuilds=None, claim_value=None, packet_raw=None) -> dict:
    return record.build(packet() if packet_raw is None else packet_raw, inputs(rebuilds, claim_value), GENERATED_AT)


def test_a_matching_independent_rebuild_reproduces_the_claim():
    value = build([rebuild()])
    assert value["status"] == "reproduced"
    assert value["counts"] == {"rebuilds": 1, "matching": 1, "mismatching": 0}
    assert value["candidate"] == {
        "packet_sha256": "sha256:" + hashlib.sha256(packet()).hexdigest(),
        "source": {"commit": "1" * 40, "tree": "2" * 40},
        "artifacts": [{"id": "wheel", "name": "megalodon_defense-0.1.0-py3-none-any.whl", "sha256": WHEEL},
                      {"id": "sdist", "name": "megalodon_defense-0.1.0.tar.gz", "sha256": SDIST}],
    }
    assert value["claim"] == claim()
    [entry] = value["rebuilds"]
    assert entry["result"] == "match"
    assert entry["attempts"] == 2
    assert entry["comparison"] == [
        {"id": "wheel", "candidate_sha256": WHEEL, "rebuilt_sha256": WHEEL, "result": "match"},
        {"id": "sdist", "candidate_sha256": SDIST, "rebuilt_sha256": SDIST, "result": "match"},
    ]


def test_a_mismatching_rebuild_stays_a_mismatch_with_the_differing_digest():
    value = build([rebuild(artifacts={"wheel": OTHER, "sdist": SDIST})])
    assert value["status"] == "mismatch"
    [entry] = value["rebuilds"]
    assert entry["result"] == "mismatch"
    assert entry["comparison"][0] == {"id": "wheel", "candidate_sha256": WHEEL, "rebuilt_sha256": OTHER,
                                      "result": "mismatch"}
    assert entry["comparison"][1]["result"] == "match"


def test_one_mismatch_is_never_averaged_into_a_pass_by_other_matches():
    value = build([rebuild(), rebuild(builder="Second reviewer", artifacts={"wheel": WHEEL, "sdist": OTHER}),
                   rebuild(builder="Third reviewer")])
    assert value["status"] == "mismatch"
    assert value["counts"] == {"rebuilds": 3, "matching": 2, "mismatching": 1}
    assert [entry["result"] for entry in value["rebuilds"]] == ["match", "mismatch", "match"]


def test_no_rebuild_leaves_the_claim_unverified_not_failed():
    value = build([])
    assert value["status"] == "unverified"
    assert value["counts"] == {"rebuilds": 0, "matching": 0, "mismatching": 0}
    assert value["rebuilds"] == []


def test_a_claim_may_cover_one_artifact_and_rebuilds_compare_only_that_one():
    value = build([rebuild(artifacts={"wheel": WHEEL})], claim(artifacts=["wheel"]))
    assert value["status"] == "reproduced"
    assert [row["id"] for row in value["candidate"]["artifacts"]] == ["wheel"]
    assert [row["id"] for row in value["rebuilds"][0]["comparison"]] == ["wheel"]


@pytest.mark.parametrize("changes", [
    {"claimant": None}, {"claimant": " "}, {"claimed_at": None}, {"claimed_at": "2026-12-12"},
    {"claimed_at": "2026-12-13T00:00:00Z"},
    {"artifacts": []}, {"artifacts": ["wheel", "wheel"]}, {"artifacts": ["installer"]},
    {"source_date_epoch": None}, {"source_date_epoch": "1765497600"}, {"source_date_epoch": -1},
    {"source_date_epoch": True},
    {"toolchain": []}, {"toolchain": [{"name": "CPython"}]},
    {"constraint_files": []}, {"constraint_files": [{"path": "constraints/build-linux-cp312.txt", "sha256": "d" * 64}]},
    {"constraint_files": [{"path": "/etc/private/constraints.txt", "sha256": "sha256:" + "d" * 64}]},
    {"constraint_files": [{"path": "../outside.txt", "sha256": "sha256:" + "d" * 64}]},
    {"unreviewed": True},
])
def test_claim_without_its_conditions_is_refused(changes):
    with pytest.raises(record.RecordError, match="CLAIM_INVALID"):
        build([], claim(**changes))


@pytest.mark.parametrize("changes,reason", [
    ({"artifacts": {"wheel": WHEEL}}, "REBUILD_INCOMPLETE"),
    ({"artifacts": {"wheel": WHEEL, "sdist": SDIST, "installer": OTHER}}, "REBUILD_INVALID"),
    ({"artifacts": {"wheel": "a" * 64, "sdist": SDIST}}, "REBUILD_INVALID"),
    ({"attempts": 0}, "REBUILD_INVALID"),
    ({"attempts": "2"}, "REBUILD_INVALID"),
    ({"builder": None}, "REBUILD_INVALID"),
    ({"environment": ""}, "REBUILD_INVALID"),
    ({"performed_at": "2026-12-13T00:00:00Z"}, "REBUILD_INVALID"),
    ({"builder": "release MAINTAINER"}, "REBUILD_NOT_INDEPENDENT"),
    ({"result": "match"}, "REBUILD_INVALID"),
])
def test_rebuild_without_its_builder_environment_attempts_or_digests_is_refused(changes, reason):
    with pytest.raises(record.RecordError, match=reason):
        build([rebuild(**changes)])


def test_packet_without_the_claimed_artifacts_is_refused():
    value = json.loads(packet())
    value["artifacts"] = value["artifacts"][:1]
    with pytest.raises(record.RecordError, match="CLAIM_INVALID"):
        build([], packet_raw=record.canonical(value))
    with pytest.raises(record.RecordError, match="PACKET_INVALID"):
        build([], packet_raw=b"not json")


def test_verifier_accepts_the_record_and_refuses_a_different_packet():
    raw = record.canonical(build([rebuild()]))
    receipt = record.verify(raw, packet())
    assert receipt["status"] == "reproduced"
    assert receipt["authentication"] == "not_performed"
    with pytest.raises(record.RecordError, match="PACKET_MISMATCH"):
        record.verify(raw, packet(wheel=OTHER))


@pytest.mark.parametrize("other", [
    # A packet for another candidate that has no artifact the claim names.
    lambda value: value.update(artifacts=[row for row in value["artifacts"] if row["id"] == "sdist"]),
    lambda value: value.update(artifacts=[]),
    lambda value: value["source"].update(commit="3" * 40),
])
def test_verifier_names_a_different_packet_before_reading_the_claim_against_it(other):
    raw = record.canonical(build([rebuild()]))
    value = json.loads(packet())
    other(value)
    with pytest.raises(record.RecordError, match="PACKET_MISMATCH"):
        record.verify(raw, record.canonical(value))


@pytest.mark.parametrize("change", [
    lambda r: r.update(status="reproduced"),
    lambda r: r["counts"].update(mismatching=0, matching=1),
    lambda r: r["rebuilds"][0].update(result="match"),
    lambda r: r["rebuilds"][0]["comparison"][0].update(result="match"),
    lambda r: r["rebuilds"][0]["comparison"][0].update(candidate_sha256=OTHER),
    lambda r: r["candidate"]["artifacts"][0].update(sha256=OTHER),
    lambda r: r["limitations"].pop(),
])
def test_verifier_refuses_a_record_whose_outcome_was_edited(change):
    value = build([rebuild(artifacts={"wheel": OTHER, "sdist": SDIST})])
    assert value["status"] == "mismatch"
    changed = deepcopy(value)
    change(changed)
    with pytest.raises(record.RecordError, match="RECORD_INVALID"):
        record.verify(record.canonical(changed), packet())


def test_verifier_refuses_noncanonical_bytes():
    raw = record.canonical(build([rebuild()]))
    with pytest.raises(record.RecordError, match="NONCANONICAL_JSON"):
        record.verify(raw.replace(b"\n", b" \n"), packet())


def test_cli_writes_a_new_private_record_verifies_it_and_never_overwrites(tmp_path, capsys):
    (tmp_path / "packet.json").write_bytes(packet())
    (tmp_path / "input.json").write_bytes(inputs([rebuild()]))
    output = tmp_path / "reproducibility.json"
    args = ["generate", "--packet", str(tmp_path / "packet.json"), "--input", str(tmp_path / "input.json"),
            "--generated-at", GENERATED_AT, "--output", str(output)]
    assert record.main(args) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "reproduced"
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    first = output.read_bytes()
    assert record.main(args) == 2
    assert json.loads(capsys.readouterr().err) == {"reason": "OUTPUT_EXISTS", "status": "refused"}
    assert output.read_bytes() == first
    assert record.main(["verify", str(output), "--packet", str(tmp_path / "packet.json")]) == 0
    assert json.loads(capsys.readouterr().out)["operation"] == "verified"


@pytest.mark.parametrize("error", [28, 5])  # ENOSPC, EIO
def test_cli_write_failure_is_refused_and_leaves_no_partial_file(tmp_path, capsys, monkeypatch, error):
    (tmp_path / "packet.json").write_bytes(packet())
    (tmp_path / "input.json").write_bytes(inputs([rebuild()]))
    output = tmp_path / "reproducibility.json"
    args = ["generate", "--packet", str(tmp_path / "packet.json"), "--input", str(tmp_path / "input.json"),
            "--generated-at", GENERATED_AT, "--output", str(output)]
    real_write = record.os.write

    def failing_write(descriptor, data):
        if descriptor > 2 and len(data) > 64:
            real_write(descriptor, bytes(data[:64]))  # part of it reaches the disk first
            raise OSError(error, "write failed")
        return real_write(descriptor, data)

    monkeypatch.setattr(record.os, "write", failing_write)
    assert record.main(args) == 2
    assert json.loads(capsys.readouterr().err) == {"reason": "OUTPUT_INVALID", "status": "refused"}
    assert not output.exists() and not output.is_symlink()
    monkeypatch.setattr(record.os, "write", real_write)
    assert record.main(args) == 0


def test_cli_refusal_does_not_echo_private_paths(tmp_path, capsys):
    private = tmp_path / "private-user-sentinel"
    private.mkdir()
    assert record.main(["verify", str(private / "missing.json"), "--packet", str(private / "packet.json")]) == 2
    captured = capsys.readouterr()
    assert "private-user-sentinel" not in captured.out + captured.err


def test_tool_records_claims_and_never_builds_or_reaches_the_network():
    source = inspect.getsource(record)
    for name in ("subprocess", "socket", "urllib", "http.client", "os.system", "build_meta"):
        assert name not in source


def test_generation_never_writes_a_record_its_verifier_would_not_read(tmp_path, capsys):
    # The record adds candidate digests and per-rebuild comparisons, so an input under the read limit
    # can produce a record over it.
    def toolchain(count: int) -> list:
        return [{"name": f"tool-{index:06d}", "version": "v" * 200} for index in range(count)]

    def raw_for(count: int) -> bytes:
        return inputs([rebuild() for _ in range(8)], claim(toolchain=toolchain(count)))

    count = 1
    while len(raw_for(count * 2)) <= record.MAX_INPUT_BYTES - 1500:
        count *= 2
    step = count
    while step := step // 2:
        if len(raw_for(count + step)) <= record.MAX_INPUT_BYTES - 1500:
            count += step
    raw = raw_for(count)
    assert record.MAX_INPUT_BYTES - 2000 < len(raw) <= record.MAX_INPUT_BYTES
    (tmp_path / "packet.json").write_bytes(packet())
    (tmp_path / "input.json").write_bytes(raw)
    output = tmp_path / "reproducibility.json"
    args = ["generate", "--packet", str(tmp_path / "packet.json"), "--input", str(tmp_path / "input.json"),
            "--generated-at", GENERATED_AT, "--output", str(output)]
    assert record.main(args) == 2
    assert json.loads(capsys.readouterr().err) == {"reason": "OUTPUT_TOO_LARGE", "status": "refused"}
    assert not output.exists()
    # A smaller claim fits, and what is written verifies unchanged.
    (tmp_path / "input.json").unlink()
    (tmp_path / "input.json").write_bytes(inputs([rebuild() for _ in range(8)], claim(toolchain=toolchain(count // 2))))
    assert record.main(args) == 0
    capsys.readouterr()
    assert output.stat().st_size <= record.MAX_INPUT_BYTES
    assert record.main(["verify", str(output), "--packet", str(tmp_path / "packet.json")]) == 0
