from __future__ import annotations

from copy import deepcopy
import hashlib
import importlib.util
import inspect
import json
from pathlib import Path
import stat

from jsonschema import Draft202012Validator
import pytest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("release_vex", ROOT / "tools/release_vex.py")
vex = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(vex)
SCHEMA = Draft202012Validator(json.loads((ROOT / "contracts/release-vex/v1/schema.json").read_text()))
GENERATED_AT = "2026-12-12T20:00:00Z"
ROOT_REF = "pkg:pypi/megalodon-defense@0.1.0"


def sbom(serial: str = "urn:uuid:3c6b1f0e-1d2a-5b3c-8d4e-5f6a7b8c9d0e") -> bytes:
    """A release-packet-shaped SBOM: the package, two built files and one bundled library with a nested file."""
    value = {
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.7", "serialNumber": serial, "version": 1,
        "metadata": {"timestamp": "2026-12-12T19:00:00Z",
                     "component": {"type": "application", "bom-ref": ROOT_REF, "name": "megalodon-defense",
                                   "version": "0.1.0", "purl": ROOT_REF}},
        "components": [
            {"type": "file", "bom-ref": "artifact:wheel:sha256:" + "a" * 64,
             "name": "megalodon_defense-0.1.0-py3-none-any.whl"},
            {"type": "library", "bom-ref": "bundled:maplibre-gl", "name": "maplibre-gl", "version": "6.15.0",
             "components": [{"type": "file", "bom-ref": "bundled-file:megalodon/assets/address-map/maplibre-gl.mjs.gz",
                             "name": "megalodon/assets/address-map/maplibre-gl.mjs.gz"}]},
        ],
        "dependencies": [{"ref": ROOT_REF, "dependsOn": []}],
    }
    return vex.canonical(value)


def statement(**changes) -> dict:
    row = {
        "vulnerability": "CVE-2026-0001",
        "source": {"name": "NVD", "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-0001"},
        "affects": ["bundled:maplibre-gl"],
        "status": "not_affected",
        "justification": "code_not_reachable",
        "detail": "The affected tile decoder is never loaded; the map uses local GeoJSON only.",
        "author": "Release reviewer",
        "first_issued": "2026-12-10T12:00:00Z",
        "last_updated": "2026-12-11T12:00:00Z",
        "revision": 2,
    }
    row.update(changes)
    return {key: value for key, value in row.items() if value is not None}


def search(**changes) -> dict:
    row = {"component": "bundled:maplibre-gl", "sources": ["OSV", "GitHub Advisory Database"],
           "searched_at": "2026-12-12T18:00:00Z", "author": "Release reviewer"}
    row.update(changes)
    return row


def statements(rows=None, searches=None, revision=1) -> bytes:
    return vex.canonical({
        "schema": vex.INPUT_SCHEMA, "revision": revision,
        "statements": [statement()] if rows is None else rows,
        "advisory_searches": [] if searches is None else searches,
    })


def generate(rows=None, searches=None, sbom_raw=None) -> tuple[bytes, bytes]:
    sbom_raw = sbom() if sbom_raw is None else sbom_raw
    return vex.canonical(vex.build(sbom_raw, statements(rows, searches), GENERATED_AT)), sbom_raw


def test_each_status_becomes_a_bound_statement_with_author_time_rationale_and_revision():
    rows = [
        statement(),
        statement(vulnerability="CVE-2026-0002", status="affected", justification=None, response=["update"],
                  affects=[ROOT_REF]),
        statement(vulnerability="GHSA-2c3m-4p5q-6r7v", status="fixed", justification=None),
        statement(vulnerability="PYSEC-2026-7", status="under_investigation", justification=None),
    ]
    raw, sbom_raw = generate(rows)
    document = json.loads(raw)
    assert list(SCHEMA.iter_errors(document)) == []
    serial = json.loads(sbom_raw)["serialNumber"].removeprefix("urn:uuid:")
    assert document["externalReferences"] == [{
        "type": "bom", "url": f"urn:cdx:{serial}/1", "comment": "The SBOM these statements are about.",
        "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(sbom_raw).hexdigest()}],
    }]
    by_id = {row["id"]: row for row in document["vulnerabilities"]}
    assert {key: row["analysis"]["state"] for key, row in by_id.items()} == {
        "CVE-2026-0001": "not_affected", "CVE-2026-0002": "exploitable",
        "GHSA-2c3m-4p5q-6r7v": "resolved", "PYSEC-2026-7": "in_triage",
    }
    first = by_id["CVE-2026-0001"]
    assert first["analysis"]["justification"] == "code_not_reachable"
    assert first["analysis"]["firstIssued"] == "2026-12-10T12:00:00Z"
    assert first["analysis"]["lastUpdated"] == "2026-12-11T12:00:00Z"
    assert first["affects"] == [{"ref": f"urn:cdx:{serial}/1#bundled:maplibre-gl"}]
    assert {p["name"]: p["value"] for p in first["properties"]} == {
        "megalodon:vex:author": "Release reviewer", "megalodon:vex:revision": "2",
        "megalodon:vex:status": "not_affected",
    }
    assert by_id["CVE-2026-0002"]["analysis"]["response"] == ["update"]
    receipt = vex.verify(raw, sbom_raw)
    assert receipt["status"] == "binding_verified"
    assert receipt["authentication"] == "not_performed"
    assert receipt["statements"] == {"not_affected": 1, "affected": 1, "fixed": 1, "under_investigation": 1}


def test_no_matching_advisory_is_recorded_as_that_and_never_as_not_affected():
    raw, sbom_raw = generate(rows=[], searches=[search()])
    document = json.loads(raw)
    assert list(SCHEMA.iter_errors(document)) == []
    assert document["vulnerabilities"] == []
    serial = json.loads(sbom_raw)["serialNumber"].removeprefix("urn:uuid:")
    assert document["annotations"] == [{
        "subjects": [f"urn:cdx:{serial}/1#bundled:maplibre-gl"],
        "annotator": {"individual": {"name": "Release reviewer"}},
        "timestamp": "2026-12-12T18:00:00Z",
        "text": "No matching advisory found in GitHub Advisory Database, OSV as of 2026-12-12T18:00:00Z.",
    }]
    receipt = vex.verify(raw, sbom_raw)
    assert receipt["statements"]["not_affected"] == 0
    assert receipt["no_matching_advisory_records"] == 1


@pytest.mark.parametrize("changes,reason", [
    ({"status": "no_matching_advisory", "justification": None}, "STATUS_INVALID"),
    ({"justification": None}, "JUSTIFICATION_REQUIRED"),
    ({"justification": "no_matching_advisory"}, "JUSTIFICATION_REQUIRED"),
    ({"justification": "vulnerable_code_not_present"}, "JUSTIFICATION_REQUIRED"),
    ({"status": "fixed"}, "JUSTIFICATION_INVALID"),
    ({"status": "affected", "justification": None}, "RESPONSE_REQUIRED"),
    ({"author": None}, "STATEMENT_INVALID"),
    ({"author": "  "}, "STATEMENT_INVALID"),
    ({"revision": None}, "STATEMENT_INVALID"),
    ({"revision": 0}, "STATEMENT_INVALID"),
    ({"revision": True}, "STATEMENT_INVALID"),
    ({"first_issued": None}, "STATEMENT_INVALID"),
    ({"last_updated": "2026-12-09T12:00:00Z"}, "STATEMENT_INVALID"),
    ({"last_updated": "2026-12-13T12:00:00Z"}, "STATEMENT_INVALID"),
    ({"detail": ""}, "STATEMENT_INVALID"),
    ({"vulnerability": "not-an-advisory"}, "STATEMENT_INVALID"),
    ({"source": {"name": "NVD", "url": "http://nvd.example/plain-http"}}, "STATEMENT_INVALID"),
    ({"affects": ["bundled:not-in-this-sbom"]}, "COMPONENT_UNKNOWN"),
    ({"affects": []}, "STATEMENT_INVALID"),
    ({"unreviewed": True}, "STATEMENT_INVALID"),
])
def test_statement_without_a_required_field_or_with_an_open_value_is_refused(changes, reason):
    with pytest.raises(vex.VexError, match=reason):
        generate([statement(**changes)])


@pytest.mark.parametrize("changes,reason", [
    ({"component": "bundled:not-in-this-sbom"}, "COMPONENT_UNKNOWN"),
    ({"sources": []}, "SEARCH_INVALID"),
    ({"sources": ["OSV, GHSA"]}, "SEARCH_INVALID"),
    ({"searched_at": "2026-12-12"}, "SEARCH_INVALID"),
    ({"searched_at": "2026-12-13T00:00:00Z"}, "SEARCH_INVALID"),
    ({"author": ""}, "SEARCH_INVALID"),
])
def test_advisory_search_without_sources_time_or_author_is_refused(changes, reason):
    with pytest.raises(vex.VexError, match=reason):
        generate(rows=[], searches=[search(**changes)])


def test_duplicate_vulnerability_statements_are_refused():
    with pytest.raises(vex.VexError, match="STATEMENT_DUPLICATE"):
        generate([statement(), statement(detail="A second, different answer.")])


def test_document_is_refused_against_a_different_sbom():
    raw, _ = generate()
    other = sbom("urn:uuid:3c6b1f0e-1d2a-5b3c-8d4e-5f6a7b8c9d0f")
    with pytest.raises(vex.VexError, match="SBOM_MISMATCH"):
        vex.verify(raw, other)
    changed = json.loads(sbom())
    changed["components"][0]["name"] = "changed.whl"
    with pytest.raises(vex.VexError, match="SBOM_MISMATCH"):
        vex.verify(raw, vex.canonical(changed))


def test_schema_rejects_a_statement_bound_to_a_different_sbom_shape_or_without_its_fields():
    raw, _ = generate()
    document = json.loads(raw)
    for change in (
        lambda d: d["externalReferences"][0]["hashes"][0].update(alg="MD5"),
        lambda d: d["externalReferences"].append(deepcopy(d["externalReferences"][0])),
        lambda d: d["vulnerabilities"][0]["analysis"].pop("justification"),
        lambda d: d["vulnerabilities"][0]["analysis"].update(justification="no_matching_advisory"),
        lambda d: d["vulnerabilities"][0]["properties"].pop(0),
        lambda d: d["vulnerabilities"][0]["affects"][0].update(ref="bundled:maplibre-gl"),
        lambda d: d.update(unreviewed=True),
    ):
        changed = deepcopy(document)
        change(changed)
        assert list(SCHEMA.iter_errors(changed)), change


@pytest.mark.parametrize("change", [
    lambda d: d["vulnerabilities"][0]["analysis"].update(state="exploitable"),
    lambda d: d["vulnerabilities"][0]["properties"][1].update(value="02"),
    lambda d: d["vulnerabilities"][0].update(id="CVE-2026-9999"),
    lambda d: d.update(serialNumber="urn:uuid:00000000-0000-5000-8000-000000000000"),
    lambda d: d["metadata"]["properties"].pop(),
])
def test_verifier_refuses_a_document_whose_parts_disagree(change):
    # Not a signature: a consistent edit is a different document, which the receipt's vex_sha256 tells apart.
    raw, sbom_raw = generate()
    document = json.loads(raw)
    change(document)
    with pytest.raises(vex.VexError, match="VEX_INVALID"):
        vex.verify(vex.canonical(document), sbom_raw)


def test_verifier_refuses_noncanonical_bytes():
    raw, sbom_raw = generate()
    with pytest.raises(vex.VexError, match="NONCANONICAL_JSON"):
        vex.verify(raw + b" ", sbom_raw)


def test_generation_is_deterministic_and_the_revision_changes_the_serial():
    first, sbom_raw = generate()
    again, _ = generate()
    assert first == again
    later = vex.canonical(vex.build(sbom_raw, statements(revision=2), GENERATED_AT))
    assert json.loads(later)["version"] == 2
    assert json.loads(later)["serialNumber"] != json.loads(first)["serialNumber"]


def test_cli_writes_a_new_private_file_verifies_it_and_never_overwrites(tmp_path, capsys):
    (tmp_path / "sbom.json").write_bytes(sbom())
    (tmp_path / "statements.json").write_bytes(statements(searches=[search()]))
    output = tmp_path / "megalodon.vex.cdx.json"
    args = ["generate", "--sbom", str(tmp_path / "sbom.json"), "--statements", str(tmp_path / "statements.json"),
            "--generated-at", GENERATED_AT, "--output", str(output)]
    assert vex.main(args) == 0
    assert json.loads(capsys.readouterr().out)["operation"] == "generated"
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    first = output.read_bytes()
    assert vex.main(args) == 2
    assert json.loads(capsys.readouterr().err) == {"reason": "OUTPUT_EXISTS", "status": "refused"}
    assert output.read_bytes() == first
    assert vex.main(["verify", str(output), "--sbom", str(tmp_path / "sbom.json")]) == 0
    assert json.loads(capsys.readouterr().out)["operation"] == "verified"


@pytest.mark.parametrize("error", [28, 5])  # ENOSPC, EIO
def test_cli_write_failure_is_refused_and_leaves_no_partial_file(tmp_path, capsys, monkeypatch, error):
    (tmp_path / "sbom.json").write_bytes(sbom())
    (tmp_path / "statements.json").write_bytes(statements(searches=[search()]))
    output = tmp_path / "megalodon.vex.cdx.json"
    args = ["generate", "--sbom", str(tmp_path / "sbom.json"), "--statements", str(tmp_path / "statements.json"),
            "--generated-at", GENERATED_AT, "--output", str(output)]
    real_write = vex.os.write

    def failing_write(descriptor, data):
        if descriptor > 2 and len(data) > 64:
            real_write(descriptor, bytes(data[:64]))  # part of it reaches the disk first
            raise OSError(error, "write failed")
        return real_write(descriptor, data)

    monkeypatch.setattr(vex.os, "write", failing_write)
    assert vex.main(args) == 2
    assert json.loads(capsys.readouterr().err) == {"reason": "OUTPUT_INVALID", "status": "refused"}
    assert not output.exists() and not output.is_symlink()
    monkeypatch.setattr(vex.os, "write", real_write)
    assert vex.main(args) == 0


def test_cli_refusal_does_not_echo_private_paths(tmp_path, capsys):
    private = tmp_path / "private-user-sentinel"
    private.mkdir()
    assert vex.main(["verify", str(private / "missing.json"), "--sbom", str(private / "missing-sbom.json")]) == 2
    captured = capsys.readouterr()
    assert "private-user-sentinel" not in captured.out + captured.err


def test_tool_is_offline_and_runs_no_host_command():
    source = inspect.getsource(vex)
    for name in ("subprocess", "socket", "urllib", "http.client", "os.system"):
        assert name not in source


@pytest.mark.parametrize("changes,reason", [
    ({"status": []}, "STATUS_INVALID"),
    ({"status": {}}, "STATUS_INVALID"),
    ({"justification": []}, "JUSTIFICATION_REQUIRED"),
    ({"justification": {}}, "JUSTIFICATION_REQUIRED"),
    ({"status": "affected", "justification": None, "response": [{}]}, "STATEMENT_INVALID"),
    ({"status": "affected", "justification": None, "response": [[]]}, "STATEMENT_INVALID"),
])
def test_statement_with_an_array_or_object_for_a_closed_value_is_refused_not_raised(tmp_path, capsys, changes,
                                                                                     reason):
    (tmp_path / "sbom.json").write_bytes(sbom())
    (tmp_path / "statements.json").write_bytes(statements([statement(**changes)]))
    output = tmp_path / "megalodon.vex.cdx.json"
    assert vex.main(["generate", "--sbom", str(tmp_path / "sbom.json"),
                     "--statements", str(tmp_path / "statements.json"),
                     "--generated-at", GENERATED_AT, "--output", str(output)]) == 2
    assert json.loads(capsys.readouterr().err) == {"reason": reason, "status": "refused"}
    assert not output.exists()


@pytest.mark.parametrize("key", ["vulnerabilities", "annotations"])
@pytest.mark.parametrize("value", [5, None, True])
def test_verifier_refuses_a_document_whose_lists_are_not_lists(tmp_path, capsys, key, value):
    raw, sbom_raw = generate(searches=[search()])
    document = json.loads(raw)
    document[key] = value
    (tmp_path / "sbom.json").write_bytes(sbom_raw)
    (tmp_path / "vex.json").write_bytes(vex.canonical(document))
    assert vex.main(["verify", str(tmp_path / "vex.json"), "--sbom", str(tmp_path / "sbom.json")]) == 2
    assert json.loads(capsys.readouterr().err) == {"reason": "VEX_INVALID", "status": "refused"}


def test_generation_never_writes_a_document_its_verifier_would_not_read(tmp_path, capsys):
    # Each statement grows when written out, so an input under the read limit can produce an output over it.
    rows = [statement(vulnerability=f"CVE-2026-{index:05d}", detail="r" * 1600) for index in range(1, 513)]
    raw = statements(rows)
    assert len(raw) <= vex.MAX_INPUT_BYTES
    (tmp_path / "sbom.json").write_bytes(sbom())
    (tmp_path / "statements.json").write_bytes(raw)
    output = tmp_path / "megalodon.vex.cdx.json"
    args = ["generate", "--sbom", str(tmp_path / "sbom.json"), "--statements", str(tmp_path / "statements.json"),
            "--generated-at", GENERATED_AT, "--output", str(output)]
    assert vex.main(args) == 2
    assert json.loads(capsys.readouterr().err) == {"reason": "OUTPUT_TOO_LARGE", "status": "refused"}
    assert not output.exists()
    # Fewer statements fit, and what is written verifies unchanged.
    (tmp_path / "statements.json").unlink()
    (tmp_path / "statements.json").write_bytes(statements(rows[:400]))
    assert vex.main(args) == 0
    capsys.readouterr()
    assert output.stat().st_size <= vex.MAX_INPUT_BYTES
    assert vex.main(["verify", str(output), "--sbom", str(tmp_path / "sbom.json")]) == 0
