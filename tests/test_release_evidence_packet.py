from __future__ import annotations

from copy import deepcopy
import base64
import bz2
import functools
import gzip
import hashlib
import importlib.util
import inspect
import io
import json
from pathlib import Path
import stat
import tomllib
import zipfile

import pytest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "release_evidence_packet", ROOT / "tools/release_evidence_packet.py",
)
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)
FIXTURE = json.loads(
    (ROOT / "contracts/release-evidence/v1/fixtures/accepted/synthetic-incomplete.json").read_text()
)
VERSION = "0.1.0"
GENERATED_AT = "2026-09-20T23:59:59Z"


def _json_bytes(value):
    return tool.identity.canonical(value) + b"\n"


def producer():
    return {"basis": "github_actions", "authentication": "not_performed",
        "repository": tool.REPOSITORY, "workflow": tool.subjects.WORKFLOW,
        "workflow_ref": tool.REPOSITORY + "/" + tool.subjects.WORKFLOW + "@refs/pull/396/merge",
        "workflow_commit": "c" * 40, "job": "build-subjects", "run_id": "12345", "run_attempt": "2"}


def origin_inputs(wheel):
    return {"subjects_directory": wheel.parent,
        "expected_subjects_sha256": tool._sha256((wheel.parent / "subjects.json").read_bytes())}


def generate_packet(*args, **kwargs):
    return tool.generate_packet(*args, **origin_inputs(args[1]), **kwargs)


def verify_packet_directory(*args, **kwargs):
    return tool.verify_packet_directory(*args,
        expected_subjects_sha256=origin_inputs(args[1])["expected_subjects_sha256"], **kwargs)


def packaged_data_files() -> dict[str, Path]:
    """Every file pyproject's package-data puts under megalodon/assets and megalodon/reference."""
    package_data = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["setuptools"]["package-data"]
    files = {}
    for package in ("megalodon.assets", "megalodon.reference"):
        base = ROOT / package.replace(".", "/")
        for pattern in package_data[package]:
            for path in base.glob(pattern):
                if path.is_file():
                    files[path.relative_to(ROOT).as_posix()] = path
    return dict(sorted(files.items()))


def wheel_bytes(extra: dict[str, bytes] | None = None, *, omit: tuple[str, ...] = ()) -> bytes:
    members = {name: path.read_bytes() for name, path in packaged_data_files().items() if name not in omit}
    members["megalodon/__init__.py"] = (ROOT / "megalodon/__init__.py").read_bytes()
    members.update(extra or {})
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_STORED) as archive:
        for name in sorted(members):
            archive.writestr(zipfile.ZipInfo(name, (2026, 9, 20, 0, 0, 0)), members[name])
    return stream.getvalue()


@functools.cache
def synthetic_wheel() -> bytes:
    return wheel_bytes()


def make_inputs(tmp_path: Path, wheel_raw: bytes | None = None):
    subject_dir = tmp_path / "subjects"
    subject_dir.mkdir()
    wheel = subject_dir / f"megalodon_defense-{VERSION}-py3-none-any.whl"
    sdist = subject_dir / f"megalodon_defense-{VERSION}.tar.gz"
    wheel.write_bytes(synthetic_wheel() if wheel_raw is None else wheel_raw)
    sdist.write_bytes(b"bounded synthetic sdist subject\n")

    manifest = deepcopy(FIXTURE)
    manifest["basis"] = "github_actions"
    manifest["status"] = "candidate_evidence"
    manifest["generated_at"] = "2026-09-20T23:58:00Z"
    for index, check in enumerate(manifest["checks"]):
        check.update(
            status="passed",
            output_bytes=index + 1,
            result_sha256="sha256:" + f"{index + 1:064x}",
            notes="Bounded retained result.",
        )
    for row, path in zip(manifest["artifacts"], (wheel, sdist), strict=True):
        raw = path.read_bytes()
        row.update(
            status="built_ephemeral",
            sha256=tool._sha256(raw),
            size_bytes=len(raw),
            published=False,
        )
    wrapper = {
        "schema_version": "ubuntu-24.04-evidence-validation-v1",
        "status": "validated",
        "manifest_sha256": tool.identity.digest(manifest),
        "manifest": manifest,
    }
    subjects = {"schema": tool.subjects.CI_SCHEMA, "status": "built_unreviewed",
        "source": {"commit": manifest["source"]["observed_commit"], "tree": manifest["source"]["observed_tree"]},
        "package_version": VERSION, "artifacts": [tool.subjects._artifact(wheel, "wheel", wheel.name),
            tool.subjects._artifact(sdist, "sdist", sdist.name)], "published": False,
        "limitations": list(tool.subjects.LIMITATIONS), "producer": producer()}
    (subject_dir / "subjects.json").write_bytes(_json_bytes(subjects))
    candidate = tmp_path / "candidate.json"
    candidate.write_bytes(_json_bytes(wrapper))
    return candidate, wheel, sdist, wrapper


def generate(tmp_path: Path, wheel_raw: bytes | None = None):
    candidate, wheel, sdist, wrapper = make_inputs(tmp_path, wheel_raw)
    output = tmp_path / "packet"
    receipt = generate_packet(
        candidate, wheel, sdist, output, VERSION, GENERATED_AT,
        wrapper["manifest"]["source"]["observed_commit"],
        wrapper["manifest"]["source"]["observed_tree"],
    )
    return output, candidate, wheel, sdist, wrapper, receipt


def test_generator_emits_canonical_bound_packet_and_privacy_minimized_receipt(tmp_path):
    private_root = tmp_path / "private-user-and-host-sentinel"
    private_root.mkdir()
    output, _candidate, wheel, sdist, wrapper, receipt = generate(private_root)

    assert set(path.name for path in output.iterdir()) == set(tool.ORIGIN_PACKET_FILES)
    assert stat.S_IMODE(output.stat().st_mode) == 0o700
    assert all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in output.iterdir())
    assert receipt["status"] == "binding_verified"
    assert receipt["operation"] == "generated"
    assert receipt["authentication"] == "not_performed"
    assert receipt["effects"] == tool.EFFECTS
    assert str(private_root) not in json.dumps(receipt)

    for path in output.iterdir():
        value = json.loads(path.read_text())
        assert path.read_bytes() == _json_bytes(value)
        assert str(private_root) not in path.read_text()

    sbom = json.loads((output / "megalodon.cdx.json").read_text())
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.7"
    assert sbom["metadata"]["component"]["purl"] == "pkg:pypi/megalodon-defense@0.1.0"
    assert sbom["metadata"]["component"]["licenses"] == [{"expression": tool.DISTRIBUTION_LICENSE}]
    assert [row["name"] for row in sbom["components"][:2]] == [wheel.name, sdist.name]

    provenance = json.loads((output / "provenance.intoto.json").read_text())
    assert provenance["_type"] == "https://in-toto.io/Statement/v1"
    assert provenance["predicateType"] == "https://slsa.dev/provenance/v1"
    assert provenance["predicate"]["runDetails"] == {
        "builder": {"id": tool.REPOSITORY_URL + "/" + tool.subjects.WORKFLOW + "@" + producer()["workflow_commit"]},
        "metadata": {"invocationId": tool.REPOSITORY_URL + "/actions/runs/12345/attempts/2"},
    }
    assert provenance["predicate"]["buildDefinition"]["externalParameters"]["workflow"] == tool.subjects.WORKFLOW
    assert provenance["predicate"]["buildDefinition"]["externalParameters"]["job"] == "build-subjects"
    assert [subject["name"] for subject in provenance["subject"]] == [wheel.name, sdist.name]

    packet = json.loads((output / "packet.json").read_text())
    assert packet["status"] == "generated_unreviewed"
    assert packet["candidate_evidence"]["manifest_sha256"] == wrapper["manifest_sha256"]
    assert packet["effects"] == tool.EFFECTS
    assert "unselected_environment_variables" in packet["privacy"]["excluded"]
    assert "environment_dumps" in packet["privacy"]["excluded"]
    assert packet["producer_declaration"]["authentication"] == "not_performed"
    assert receipt["origin_binding"] == "declared_origin_bound"
    assert packet["package"]["runtime_dependencies"] == []


def test_generation_is_deterministic_for_the_same_explicit_inputs(tmp_path):
    candidate, wheel, sdist, wrapper = make_inputs(tmp_path)
    commit = wrapper["manifest"]["source"]["observed_commit"]
    tree = wrapper["manifest"]["source"]["observed_tree"]
    outputs = []
    for name in ("first", "second"):
        output = tmp_path / name
        generate_packet(
            candidate, wheel, sdist, output, VERSION, GENERATED_AT, commit, tree,
        )
        outputs.append(output)
    for filename in tool.ORIGIN_PACKET_FILES:
        assert (outputs[0] / filename).read_bytes() == (outputs[1] / filename).read_bytes()


def test_legacy_packet_verification_preserves_historical_bytes_and_origin_limit(tmp_path):
    fixture = json.loads((ROOT / "tests/fixtures/release-packet-v1.json").read_text())
    output = tmp_path / "legacy"
    output.mkdir()
    for name, raw in fixture["files"].items():
        (output / name).write_text(raw)
    wheel = tmp_path / f"megalodon_defense-{VERSION}-py3-none-any.whl"
    sdist = tmp_path / f"megalodon_defense-{VERSION}.tar.gz"
    wheel.write_text(fixture["wheel"])
    sdist.write_text(fixture["sdist"])
    receipt = tool.verify_packet_directory(output, wheel, sdist,
        fixture["source"]["commit"], fixture["source"]["tree"])
    assert receipt["origin_binding"] == "legacy_origin_unbound"
    assert receipt["authentication"] == "not_performed"
    assert {p.name: p.read_text() for p in output.iterdir()} == fixture["files"]
    with pytest.raises(tool.PacketError, match="PRODUCER_REQUIRED"):
        tool.generate_packet(output / "candidate-evidence.json", wheel, sdist,
            tmp_path / "new", VERSION, GENERATED_AT,
            fixture["source"]["commit"], fixture["source"]["tree"])
    assert not (tmp_path / "new").exists()


@pytest.mark.parametrize("fault,reason", [
    ("missing", "PRODUCER_REQUIRED"), ("legacy", "PRODUCER_REQUIRED"),
    ("local", "PRODUCER_INVALID"), ("wrong_source", "PRODUCER_INVALID"),
    ("wrong_version", "PRODUCER_INVALID"), ("wrong_workflow", "PRODUCER_INVALID"),
    ("wrong_job", "PRODUCER_INVALID"), ("extra_url", "PRODUCER_INVALID"),
    ("changed_origin_with_stale_pin", "PRODUCER_DIGEST_MISMATCH"),
    ("wrong_digest", "PRODUCER_DIGEST_MISMATCH"),
    ("extra_file", "PRODUCER_INVALID"),
])
def test_generation_requires_exact_closed_externally_pinned_producer(tmp_path, fault, reason):
    candidate, wheel, sdist, wrapper = make_inputs(tmp_path)
    pins = origin_inputs(wheel)
    path = wheel.parent / "subjects.json"
    manifest = json.loads(path.read_bytes())
    if fault == "missing":
        pins = {}
    elif fault == "legacy":
        manifest["schema"] = tool.subjects.SCHEMA
        del manifest["producer"]
    elif fault == "local":
        manifest["producer"]["basis"] = "local_checkout"
    elif fault == "wrong_source":
        manifest["source"]["commit"] = "e" * 40
    elif fault == "wrong_version":
        manifest["package_version"] = "9.9.9"
    elif fault == "wrong_workflow":
        manifest["producer"]["workflow"] = ".github/workflows/ci.yml"
    elif fault == "wrong_job":
        manifest["producer"]["job"] = "wheel-smoke"
    elif fault == "extra_url":
        manifest["producer"]["builder_url"] = "https://evil.invalid"
    elif fault == "changed_origin_with_stale_pin":
        manifest["producer"]["run_id"] = "54321"
    elif fault == "wrong_digest":
        pins["expected_subjects_sha256"] = "sha256:" + "0" * 64
    else:
        (wheel.parent / "unexpected").write_text("not a subject")
    path.write_bytes(_json_bytes(manifest))
    if fault not in {"missing", "wrong_digest", "changed_origin_with_stale_pin"}:
        pins = origin_inputs(wheel)
    output = tmp_path / "rejected"
    with pytest.raises(tool.PacketError, match=reason):
        tool.generate_packet(candidate, wheel, sdist, output, VERSION, GENERATED_AT,
            wrapper["manifest"]["source"]["observed_commit"],
            wrapper["manifest"]["source"]["observed_tree"], **pins)
    assert not output.exists()
    assert not list(tmp_path.glob(".megalodon-release-evidence-*"))


def test_new_verification_requires_external_subject_digest_and_refuses_origin_tampering(tmp_path):
    output, _candidate, wheel, sdist, wrapper, _receipt = generate(tmp_path)
    commit = wrapper["manifest"]["source"]["observed_commit"]
    tree = wrapper["manifest"]["source"]["observed_tree"]
    with pytest.raises(tool.PacketError, match="PRODUCER_DIGEST_MISMATCH"):
        tool.verify_packet_directory(output, wheel, sdist, commit, tree)
    path = output / "subjects.json"
    value = json.loads(path.read_bytes())
    value["producer"]["workflow_commit"] = "f" * 40
    path.write_bytes(_json_bytes(value))
    with pytest.raises(tool.PacketError, match="PRODUCER_DIGEST_MISMATCH"):
        verify_packet_directory(output, wheel, sdist, commit, tree)


def test_arbitrary_candidate_bytes_cannot_borrow_a_different_subject_declaration(tmp_path):
    candidate, wheel, sdist, wrapper = make_inputs(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    _, other_wheel, _other_sdist, _ = make_inputs(other)
    other_wheel.write_bytes(b"different retained wheel")
    subject_file = other_wheel.parent / "subjects.json"
    value = json.loads(subject_file.read_bytes())
    value["artifacts"][0] = tool.subjects._artifact(other_wheel, "wheel", other_wheel.name)
    subject_file.write_bytes(_json_bytes(value))
    with pytest.raises(tool.PacketError, match="PRODUCER_SUBJECT_MISMATCH"):
        tool.generate_packet(candidate, wheel, sdist, tmp_path / "packet", VERSION, GENERATED_AT,
            wrapper["manifest"]["source"]["observed_commit"],
            wrapper["manifest"]["source"]["observed_tree"], **origin_inputs(other_wheel))


def test_verifier_is_offline_read_only_and_recomputes_artifacts(monkeypatch, tmp_path):
    output, _candidate, wheel, sdist, wrapper, _receipt = generate(tmp_path)
    original = {path.name: path.read_bytes() for path in output.iterdir()}

    def forbidden(*_args, **_kwargs):
        pytest.fail("offline verification must not execute host commands")

    monkeypatch.setattr(tool.identity, "_run_fixed", forbidden)
    monkeypatch.setattr(tool.identity, "collect", forbidden)
    receipt = verify_packet_directory(
        output, wheel, sdist,
        wrapper["manifest"]["source"]["observed_commit"],
        wrapper["manifest"]["source"]["observed_tree"],
    )
    assert receipt["operation"] == "verified"
    assert {path.name: path.read_bytes() for path in output.iterdir()} == original
    source = inspect.getsource(tool)
    for forbidden_name in ("subprocess", "socket", "urllib", "requests", "pip install", "python -m build"):
        assert forbidden_name not in source


@pytest.mark.parametrize("filename,reason", [
    ("megalodon.cdx.json", "SBOM_MISMATCH"),
    ("provenance.intoto.json", "PROVENANCE_MISMATCH"),
    ("packet.json", "BINDING_MISMATCH"),
])
def test_verifier_rejects_canonical_document_tampering(tmp_path, filename, reason):
    output, _candidate, wheel, sdist, wrapper, _receipt = generate(tmp_path)
    value = json.loads((output / filename).read_text())
    if filename == "megalodon.cdx.json":
        value["metadata"]["component"]["version"] = "9.9.9"
    elif filename == "provenance.intoto.json":
        value["predicate"]["runDetails"]["builder"]["id"] = "https://example.invalid/builder"
    else:
        value["documents"][0]["sha256"] = "sha256:" + "0" * 64
    (output / filename).write_bytes(_json_bytes(value))
    with pytest.raises(tool.PacketError, match=reason):
        verify_packet_directory(
            output, wheel, sdist,
            wrapper["manifest"]["source"]["observed_commit"],
            wrapper["manifest"]["source"]["observed_tree"],
        )


def test_verifier_rejects_noncanonical_json_and_wrong_file_set(tmp_path):
    output, _candidate, wheel, sdist, wrapper, _receipt = generate(tmp_path)
    commit = wrapper["manifest"]["source"]["observed_commit"]
    tree = wrapper["manifest"]["source"]["observed_tree"]
    with (output / "packet.json").open("ab") as stream:
        stream.write(b" ")
    with pytest.raises(tool.PacketError, match="NONCANONICAL_JSON"):
        verify_packet_directory(output, wheel, sdist, commit, tree)
    (output / "packet.json").write_bytes(_json_bytes(json.loads((output / "packet.json").read_text())))
    (output / "unexpected-private-file").write_text("do not read")
    with pytest.raises(tool.PacketError, match="FILE_SET"):
        verify_packet_directory(output, wheel, sdist, commit, tree)


def test_artifact_bytes_names_and_candidate_digests_are_fail_closed(tmp_path):
    candidate, wheel, sdist, wrapper = make_inputs(tmp_path)
    commit = wrapper["manifest"]["source"]["observed_commit"]
    tree = wrapper["manifest"]["source"]["observed_tree"]

    wheel.write_bytes(wheel.read_bytes() + b"changed")
    with pytest.raises(tool.PacketError, match="ARTIFACT_MISMATCH"):
        generate_packet(
            candidate, wheel, sdist, tmp_path / "changed", VERSION, GENERATED_AT, commit, tree,
        )
    wheel.rename(wheel.parent / "unexpected.whl")
    with pytest.raises(tool.PacketError, match="ARTIFACT_INVALID"):
        generate_packet(
            candidate, wheel.parent / "unexpected.whl", sdist, tmp_path / "wrong-name",
            VERSION, GENERATED_AT, commit, tree,
        )


def test_incomplete_candidate_and_external_source_mismatch_are_refused(tmp_path):
    candidate, wheel, sdist, wrapper = make_inputs(tmp_path)
    wrapper["manifest"]["status"] = "incomplete"
    wrapper["manifest"]["checks"][0].update(status="not_run", result_sha256=None)
    wrapper["manifest_sha256"] = tool.identity.digest(wrapper["manifest"])
    candidate.write_bytes(_json_bytes(wrapper))
    commit = wrapper["manifest"]["source"]["observed_commit"]
    tree = wrapper["manifest"]["source"]["observed_tree"]
    with pytest.raises(tool.PacketError, match="CANDIDATE_INCOMPLETE"):
        generate_packet(
            candidate, wheel, sdist, tmp_path / "incomplete", VERSION, GENERATED_AT, commit, tree,
        )
    with pytest.raises(tool.PacketError, match="SOURCE_MISMATCH"):
        generate_packet(
            candidate, wheel, sdist, tmp_path / "wrong-source", VERSION, GENERATED_AT,
            "f" * 40, tree,
        )


def test_noncanonical_candidate_is_refused_instead_of_normalized(tmp_path):
    candidate, wheel, sdist, wrapper = make_inputs(tmp_path)
    candidate.write_bytes(candidate.read_bytes() + b" ")
    with pytest.raises(tool.PacketError, match="NONCANONICAL_JSON"):
        generate_packet(
            candidate, wheel, sdist, tmp_path / "noncanonical", VERSION, GENERATED_AT,
            wrapper["manifest"]["source"]["observed_commit"],
            wrapper["manifest"]["source"]["observed_tree"],
        )


def test_generator_never_overwrites_an_existing_output(tmp_path):
    candidate, wheel, sdist, wrapper = make_inputs(tmp_path)
    output = tmp_path / "packet"
    output.mkdir()
    marker = output / "private-marker"
    marker.write_text("preserve")
    with pytest.raises(tool.PacketError, match="OUTPUT_EXISTS"):
        generate_packet(
            candidate, wheel, sdist, output, VERSION, GENERATED_AT,
            wrapper["manifest"]["source"]["observed_commit"],
            wrapper["manifest"]["source"]["observed_tree"],
        )
    assert marker.read_text() == "preserve"


def test_atomic_publish_refuses_a_target_created_at_the_rename_boundary(tmp_path):
    staging = tmp_path / "staging"
    target = tmp_path / "target"
    staging.mkdir()
    target.mkdir()
    source_marker = staging / "source-marker"
    target_marker = target / "target-marker"
    source_marker.write_text("source")
    target_marker.write_text("preserve")

    with pytest.raises(tool.PacketError, match="OUTPUT_EXISTS"):
        tool._rename_noreplace(staging, target)

    assert source_marker.read_text() == "source"
    assert target_marker.read_text() == "preserve"


def test_cli_refusal_is_bounded_and_does_not_echo_private_paths(tmp_path, capsys):
    private = tmp_path / "private-user-host-sentinel.json"
    private.write_text("not-json")
    assert tool.main([
        "generate",
        "--candidate", str(private),
        "--wheel", str(private),
        "--sdist", str(private),
        "--output", str(tmp_path / "output"),
        "--package-version", VERSION,
        "--generated-at", GENERATED_AT,
        "--expected-commit", "a" * 40,
        "--expected-tree", "b" * 40,
        "--subjects-directory", str(tmp_path),
        "--expected-subjects-sha256", "sha256:" + "0" * 64,
    ]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert json.loads(captured.err) == {
        "schema_version": "megalodon-release-evidence-verification-v1",
        "status": "blocked",
        "reason": "CANDIDATE_INVALID",
    }
    assert "private-user-host-sentinel" not in captured.err


def test_canonical_sbom_profile_matches_current_package_metadata():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    namespace = {}
    exec((ROOT / "megalodon/__init__.py").read_text(), namespace)
    assert project["name"] == tool.PACKAGE_NAME
    assert project["license"] == tool.DISTRIBUTION_LICENSE
    assert project["dependencies"] == []
    # The packet fixtures stay at the 0.1.0 they were recorded with; the package itself has moved on.
    assert tool.VERSION.fullmatch(namespace["__version__"]) and tool.VERSION.fullmatch(VERSION)
    assert tuple(map(int, namespace["__version__"].split("."))) >= tuple(map(int, VERSION.split(".")))


def test_unrecognized_license_profiles_are_refused(tmp_path):
    output, *_ = generate(tmp_path)
    packet = json.loads((output / 'packet.json').read_text())
    for value in ('MIT', 'Apache-2.0 OR MPL-2.0', None, [], {}):
        changed = deepcopy(packet)
        changed['package']['license_expression'] = value
        with pytest.raises(tool.PacketError, match='PACKET_INVALID'):
            tool._validate_packet_header(changed)


@pytest.mark.parametrize("value", ["\u0662\u0660\u0660\u0660-01-01T00:00:00Z", "2026-09-2\u0661T00:00:00Z"],
                         ids=["arabic-indic-year", "arabic-indic-day"])
def test_generated_at_accepts_only_ascii_digits(value):
    # Unicode digits pass \d and strptime but sort after every ASCII date.
    with pytest.raises(tool.PacketError, match="INPUT_INVALID"):
        tool._timestamp(value)


def _bundled(sbom: dict) -> dict[str, dict]:
    return {row["bom-ref"]: row for row in sbom["components"] if row["bom-ref"].startswith("bundled:")}


def _files(component: dict) -> dict[str, str]:
    """Wheel path -> SHA-256 of every file a bundled component lists, nested data sources included."""
    rows = {}
    for child in component.get("components", []):
        if child["type"] == "file":
            assert [h["alg"] for h in child["hashes"]] == ["SHA-256"]
            rows[child["name"]] = child["hashes"][0]["content"]
        rows.update(_files(child))
    return rows


def _license(component: dict) -> list:
    return component["licenses"]


def test_sbom_lists_each_bundled_component_with_version_license_and_recorded_hashes(tmp_path):
    output, *_ = generate(tmp_path)
    packet = json.loads((output / "packet.json").read_text())
    sbom = json.loads((output / "megalodon.cdx.json").read_text())
    assert packet["schema_version"] == tool.PRODUCER_SCHEMA
    assert sbom["metadata"]["tools"]["components"] == [{
        "type": "application", "name": "MEGALODON release-evidence packet generator", "version": "3",
    }]
    bundled = _bundled(sbom)
    assert sorted(bundled) == ["bundled:attack-v1", "bundled:iana-v1", "bundled:maplibre-gl",
                               "bundled:nasa-black-marble", "bundled:natural-earth",
                               "bundled:psl-v1", "bundled:security-v1", "bundled:web-attack-v1"]
    attack = bundled["bundled:attack-v1"]
    assert (attack["name"], attack["version"]) == ("MITRE ATT&CK Enterprise technique table", "20.1")

    address = json.loads((ROOT / "megalodon/assets/address-map/manifest.json").read_text())
    maplibre = bundled["bundled:maplibre-gl"]
    assert (maplibre["type"], maplibre["name"], maplibre["version"]) == ("library", "maplibre-gl", "6.15.0")
    assert maplibre["purl"] == "pkg:npm/maplibre-gl@6.15.0"
    assert _license(maplibre) == [{"license": {"id": "BSD-3-Clause"}}]
    integrity = base64.b64decode(address["package_integrity"].removeprefix("sha512-")).hex()
    assert maplibre["hashes"] == [{"alg": "SHA-512", "content": integrity}]
    assert {"type": "distribution", "url": address["package_url"]} in maplibre["externalReferences"]
    expected = {"megalodon/assets/address-map/" + row.get("storage", name): row.get("compressed_sha256", row["sha256"])
                for name, row in address["files"].items()}
    assert _files(maplibre) == expected

    earth = bundled["bundled:natural-earth"]
    assert earth["type"] == "data"
    assert _license(earth) == [{"license": {"name": "Public domain"}}]
    assert earth["version"] == "ca96624a56bd078437bca8184e78163e5039ad19"
    expected = {"megalodon/assets/address-map/" + address["land"]["storage"]: address["land"]["compressed_sha256"]}
    expected.update({"megalodon/assets/address-map/" + row["storage"]: row["compressed_sha256"]
                     for row in address["boundaries"].values()})
    assert _files(earth) == expected

    marble = bundled["bundled:nasa-black-marble"]
    assert (marble["type"], marble["version"]) == ("data", "2016")
    assert _license(marble) == [{"license": {"name": "NASA Images and Media Usage Guidelines"}}]
    assert _files(marble) == {"megalodon/assets/black-marble-2016.jpg":
                              "d87de751a264e4f8ff69c68de5dab9606daee87a6f15ae743c93200743bd7ec1"}
    assert marble["externalReferences"][0]["url"].endswith("/BlackMarble_2016_01deg.jpg")

    psl = json.loads((ROOT / "megalodon/reference/psl-v1/metadata.json").read_text())
    suffixes = bundled["bundled:psl-v1"]
    assert (suffixes["name"], suffixes["version"]) == ("Public Suffix List", psl["version"])
    assert _license(suffixes) == [{"license": {"id": "MPL-2.0"}}]
    assert _files(suffixes)["megalodon/reference/psl-v1/public_suffix_list.dat"] == psl["sha256"]
    assert set(_files(suffixes)) == {f"megalodon/reference/psl-v1/{name}" for name in (
        "public_suffix_list.dat", "LICENSE-MPL-2.0.txt", "NOTICE.txt", "metadata.json")}

    iana = json.loads((ROOT / "megalodon/reference/iana-v1/manifest.json").read_text())
    registry = bundled["bundled:iana-v1"]
    assert (registry["type"], registry["version"]) == ("data", iana["bundle_id"])
    assert _license(registry) == [{"license": {"id": "CC0-1.0"}}]
    stored = {item["name"]: item for item in registry["components"] if item["type"] == "file"}
    for row in iana["artifacts"]:
        path = "megalodon/reference/iana-v1/" + row["path"] + ".bz2"
        packed = (ROOT / path).read_bytes()
        assert _files(registry)[path] == hashlib.sha256(packed).hexdigest()
        assert hashlib.sha256(bz2.decompress(packed)).hexdigest() == row["sha256"]
        assert stored[path]["properties"] == [
            {"name": "megalodon:bundled:encoding", "value": "bzip2"},
            {"name": "megalodon:bundled:decoded-sha256", "value": row["sha256"]},
        ]
    assert set(_files(registry)) == {"megalodon/reference/iana-v1/manifest.json",
        *("megalodon/reference/iana-v1/" + row["path"] + ".bz2" for row in iana["artifacts"])}

    starter = json.loads((ROOT / "megalodon/reference/security-v1/starter.json").read_text())
    security = bundled["bundled:security-v1"]
    sources = {row["bom-ref"]: row for row in security["components"] if row["type"] == "data"}
    assert sorted(sources) == sorted("bundled:security-v1:" + key for key in starter["sources"])
    for key, source in starter["sources"].items():
        row = sources["bundled:security-v1:" + key]
        assert (row["name"], row["version"]) == (source["name"], source["edition"])
        spdx = source["license"] in {"Apache-2.0", "CC0-1.0", "CC-BY-SA-4.0"}
        assert _license(row) == [{"license": {"id" if spdx else "name": source["license"]}}]
    digest = (ROOT / "megalodon/reference/security-v1/starter.sha256").read_text().split()[0]
    assert _files(security)["megalodon/reference/security-v1/starter.json"] == digest


def test_prior_v3_wheel_without_horizon_image_has_no_phantom_component(tmp_path):
    output, _candidate, wheel, sdist, wrapper, _receipt = generate(tmp_path, wheel_bytes(omit=(tool.BLACK_MARBLE_PATH,)))
    sbom = json.loads((output / "megalodon.cdx.json").read_text())
    assert "bundled:nasa-black-marble" not in _bundled(sbom)
    source = wrapper["manifest"]["source"]
    result = verify_packet_directory(output, wheel, sdist, source["observed_commit"], source["observed_tree"])
    assert result["operation"] == "verified"


def test_every_packaged_data_file_belongs_to_an_sbom_component_or_is_first_party(tmp_path):
    output, *_ = generate(tmp_path)
    sbom = json.loads((output / "megalodon.cdx.json").read_text())
    listed = {}
    for component in _bundled(sbom).values():
        listed.update(_files(component))
    packaged = packaged_data_files()
    unclaimed = sorted(name for name in packaged if name not in listed and not tool._first_party_data(name))
    assert unclaimed == []
    for name, digest in listed.items():
        assert hashlib.sha256(packaged[name].read_bytes()).hexdigest() == digest, name
    assert not any(tool._first_party_data(name) for name in listed)


@pytest.mark.parametrize("extra", [
    "megalodon/reference/psl-v1/unlisted.txt",
    "megalodon/assets/address-map/extra.mjs",
    "megalodon/reference/new-dataset-v1/data.json",
    "megalodon/assets/font.woff2",
])
def test_packaged_data_file_that_belongs_to_no_component_is_refused(tmp_path, extra):
    with pytest.raises(tool.PacketError, match="BUNDLED_UNCLASSIFIED"):
        generate(tmp_path, wheel_bytes({extra: b"unreviewed third-party bytes\n"}))
    assert not (tmp_path / "packet").exists()


@pytest.mark.parametrize("member", [
    "megalodon/assets/black-marble-2016.jpg",
    "megalodon/assets/address-map/maplibre-gl.mjs.gz",
    "megalodon/assets/address-map/land.geojson.gz",
    "megalodon/reference/psl-v1/public_suffix_list.dat",
    "megalodon/reference/iana-v1/protocol-numbers.part-001.jsonl.bz2",
    "megalodon/reference/security-v1/starter.json",
])
def test_bundled_file_that_differs_from_its_recorded_hash_is_refused(tmp_path, member):
    raw = (ROOT / member).read_bytes()
    if member.endswith(".gz"):
        changed = gzip.compress(gzip.decompress(raw) + b" ", mtime=0)
    elif member.endswith(".bz2"):
        changed = bz2.compress(bz2.decompress(raw) + b"\n", compresslevel=1)
    else:
        changed = raw + b"\n"
    with pytest.raises(tool.PacketError, match="BUNDLED_MISMATCH"):
        generate(tmp_path, wheel_bytes({member: changed}))


@pytest.mark.parametrize("member", [
    "megalodon/assets/address-map/manifest.json",
    "megalodon/reference/psl-v1/metadata.json",
    "megalodon/reference/iana-v1/manifest.json",
    "megalodon/reference/security-v1/starter.sha256",
])
def test_wheel_without_a_bundled_manifest_is_refused(tmp_path, member):
    with pytest.raises(tool.PacketError, match="BUNDLED_INVALID"):
        generate(tmp_path, wheel_bytes(omit=(member,)))


def test_wheel_that_is_not_a_zip_archive_is_refused(tmp_path):
    with pytest.raises(tool.PacketError, match="BUNDLED_INVALID"):
        generate(tmp_path, b"bounded synthetic wheel subject\n")


def test_origin_packet_from_before_bundled_data_still_verifies_byte_for_byte(tmp_path):
    fixture = json.loads((ROOT / "tests/fixtures/release-packet-v2.json").read_text())
    output = tmp_path / "origin"
    output.mkdir()
    for name, raw in fixture["files"].items():
        (output / name).write_text(raw)
    wheel = tmp_path / f"megalodon_defense-{VERSION}-py3-none-any.whl"
    sdist = tmp_path / f"megalodon_defense-{VERSION}.tar.gz"
    wheel.write_text(fixture["wheel"])
    sdist.write_text(fixture["sdist"])
    packet = json.loads(fixture["files"]["packet.json"])
    assert packet["schema_version"] == tool.ORIGIN_SCHEMA
    receipt = tool.verify_packet_directory(output, wheel, sdist, fixture["source"]["commit"],
        fixture["source"]["tree"], expected_subjects_sha256=fixture["subjects_sha256"])
    assert receipt["origin_binding"] == "declared_origin_bound"
    with pytest.raises(tool.PacketError, match="INCOMPARABLE_SCOPE"):
        tool._verify_with_sbom(output, wheel, sdist, fixture["source"]["commit"], fixture["source"]["tree"],
            operation="verified", expected_subjects_sha256=fixture["subjects_sha256"], require_bundled=True)
    assert {p.name: p.read_text() for p in output.iterdir()} == fixture["files"]


def as_v3(output):
    """The same packet as the generator wrote it before it named producers."""
    sbom = json.loads((output / "megalodon.cdx.json").read_text())
    del sbom["metadata"]["manufacturer"], sbom["metadata"]["lifecycles"]
    sbom["metadata"]["tools"]["components"][0]["version"] = "2"
    for component in (sbom["metadata"]["component"], *sbom["components"]):
        del component["manufacturer"]
    sbom["properties"].pop()
    (output / "megalodon.cdx.json").write_bytes(tool._canonical(sbom))
    packet = json.loads((output / "packet.json").read_text())
    packet["schema_version"] = tool.BUNDLED_SCHEMA
    packet["documents"][0]["sha256"] = tool._sha256((output / "megalodon.cdx.json").read_bytes())
    (output / "packet.json").write_bytes(tool._canonical(packet))


def test_every_part_names_who_made_it_and_no_person(tmp_path):
    output, *_ = generate(tmp_path)
    sbom = json.loads((output / "megalodon.cdx.json").read_text())
    project = {"name": "MEGALODON project", "url": [tool.REPOSITORY_URL]}
    assert sbom["metadata"]["manufacturer"] == sbom["metadata"]["component"]["manufacturer"] == project
    assert sbom["metadata"]["lifecycles"] == [{"phase": "post-build"}]
    assert {"name": "megalodon:evidence:signature", "value": "unsigned"} in sbom["properties"]
    makers = {ref: row["manufacturer"]["name"] for ref, row in _bundled(sbom).items()}
    assert makers == {
        "bundled:attack-v1": "The MITRE Corporation",
        "bundled:iana-v1": "Internet Assigned Numbers Authority (IANA)",
        "bundled:maplibre-gl": "MapLibre", "bundled:nasa-black-marble": "NASA Earth Observatory",
        "bundled:natural-earth": "Natural Earth", "bundled:psl-v1": "Public Suffix List maintainers",
        "bundled:security-v1": "MEGALODON project", "bundled:web-attack-v1": "Cantic Ltd"}
    assert all(row["manufacturer"] == project for row in sbom["components"] if row["type"] == "file")
    assert "@" not in json.dumps([row["manufacturer"] for row in sbom["components"]] + [project])


def test_a_part_without_a_known_producer_is_refused(tmp_path, monkeypatch):
    monkeypatch.delitem(tool.BUNDLED_PRODUCERS, "bundled:psl-v1")
    with pytest.raises(tool.PacketError, match="BUNDLED_UNCLASSIFIED"):
        generate(tmp_path)


def test_packet_from_before_producers_were_named_still_verifies(tmp_path):
    output, _candidate, wheel, sdist, wrapper, _receipt = generate(tmp_path)
    source = wrapper["manifest"]["source"]
    as_v3(output)
    receipt = verify_packet_directory(output, wheel, sdist, source["observed_commit"], source["observed_tree"])
    assert receipt["origin_binding"] == "declared_origin_bound"
    # Calling it v4 does not add what it never said.
    packet = json.loads((output / "packet.json").read_text())
    packet["schema_version"] = tool.PRODUCER_SCHEMA
    (output / "packet.json").write_bytes(tool._canonical(packet))
    with pytest.raises(tool.PacketError, match="SBOM_MISMATCH"):
        verify_packet_directory(output, wheel, sdist, source["observed_commit"], source["observed_tree"])


def test_bundled_packet_relabelled_as_an_older_schema_is_refused(tmp_path):
    output, _candidate, wheel, sdist, wrapper, _receipt = generate(tmp_path)
    packet = json.loads((output / "packet.json").read_text())
    packet["schema_version"] = tool.ORIGIN_SCHEMA
    (output / "packet.json").write_bytes(_json_bytes(packet))
    with pytest.raises(tool.PacketError, match="SBOM_MISMATCH"):
        verify_packet_directory(output, wheel, sdist,
            wrapper["manifest"]["source"]["observed_commit"], wrapper["manifest"]["source"]["observed_tree"])


def test_notice_names_each_bundled_component_and_its_license_file():
    notice = (ROOT / "NOTICE").read_text()
    assert "NASA Earth Observatory" in notice and tool.BLACK_MARBLE_PATH in notice
    assert "No third-party source, model weights, font, or media file is currently" not in notice
    for name, path in (
        ("MapLibre GL JS", "megalodon/assets/address-map/LICENSE.txt"),
        ("Natural Earth", "megalodon/assets/address-map/manifest.json"),
        ("Public Suffix List", "megalodon/reference/psl-v1/LICENSE-MPL-2.0.txt"),
        ("Public Suffix List", "megalodon/reference/psl-v1/NOTICE.txt"),
        ("IANA", "megalodon/reference/iana-v1/manifest.json"),
        ("MITRE ATT&CK", "megalodon/reference/security-v1/starter.json"),
        ("MITRE ATLAS", "megalodon/reference/security-v1/starter.json"),
        ("MITRE D3FEND", "megalodon/reference/security-v1/starter.json"),
        ("OWASP GenAI", "megalodon/reference/security-v1/starter.json"),
        ("CISA KEV", "megalodon/reference/security-v1/starter.json"),
    ):
        assert name in notice and path in notice, name
        assert (ROOT / path).is_file(), path


def comparison_args(side, fixture):
    packet, _, wheel, sdist, wrapper, _ = fixture
    source = wrapper["manifest"]["source"]
    values = {
        "packet": str(packet), "wheel": str(wheel), "sdist": str(sdist),
        "expected-commit": source["observed_commit"], "expected-tree": source["observed_tree"],
        "expected-subjects-sha256": origin_inputs(wheel)["expected_subjects_sha256"],
    }
    return [item for key, value in values.items() for item in (f"--{side}-{key}", value)]


def test_compare_pinned_inventory_in_both_directions(tmp_path, capsys):
    full = generate(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    small = generate(other, wheel_bytes(omit=(tool.BLACK_MARBLE_PATH,)))

    def run(a, b):
        assert tool.main(["compare", *comparison_args("before", a), *comparison_args("after", b)]) == 0
        output = capsys.readouterr()
        assert not output.err and str(tmp_path) not in output.out
        assert output.out.encode() == tool._canonical(json.loads(output.out))
        return json.loads(output.out)

    same = run(full, full)
    assert same["before"] == same["after"] and not same["sbom_changed"]
    for row in same["changes"].values():
        assert not (row["added"] or row["removed"] or row["changed"])
    report = run(full, small)
    assert report == run(full, small)
    assert report["sbom_changed"] and report["vex"] == "not_evaluated"
    assert report["authentication"] == "not_performed"
    for side in ("before", "after"):
        assert report[side]["generated_at"] == GENERATED_AT
        assert report[side]["runtime_entries"] == 0
    assert report["before"]["packet_manifest_sha256"] == full[-1]["packet_manifest_sha256"]
    assert report["after"]["sbom_sha256"] == tool._sha256((small[0] / "megalodon.cdx.json").read_bytes())
    for kind, ref, count in (("groups", "bundled:nasa-black-marble", 7),
                             ("files", "bundled-file:" + tool.BLACK_MARBLE_PATH, 94)):
        assert report["changes"][kind] == {
            "added": [], "removed": [ref], "changed": {}, "unchanged_count": count,
        }
        assert report["before"]["counts"][kind] == count + 1
        assert report["after"]["counts"][kind] == count
    reverse = run(small, full)
    assert reverse["changes"]["groups"]["added"] == ["bundled:nasa-black-marble"]
    assert reverse["changes"]["files"]["added"] == ["bundled-file:" + tool.BLACK_MARBLE_PATH]


def test_compare_same_scope_different_artifact_keeps_sbom_distinct(tmp_path, capsys):
    first = generate(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    second = generate(other, wheel_bytes({"megalodon/__init__.py": b"# alternate build\n"}))
    args = ["compare", *comparison_args("before", first), *comparison_args("after", second)]
    assert tool.main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["sbom_changed"] and result["vex"] == "not_evaluated"
    for kind, row in result["changes"].items():
        assert row["unchanged_count"] == result["before"]["counts"][kind]
        assert not (row["added"] or row["removed"] or row["changed"])


@pytest.mark.parametrize("side", ["before", "after"])
def test_compare_pin_mismatch_has_no_partial_output(tmp_path, capsys, side):
    fixture = generate(tmp_path)
    args = ["compare", *comparison_args("before", fixture), *comparison_args("after", fixture)]
    args[args.index(f"--{side}-expected-subjects-sha256") + 1] = "sha256:" + "0" * 64
    assert tool.main(args) == 2
    result = capsys.readouterr()
    assert not result.out and str(tmp_path) not in result.err
    assert json.loads(result.err)["reason"] == "PRODUCER_DIGEST_MISMATCH"


def test_compare_tracks_member_hash_notice_and_revision(tmp_path):
    packet = generate(tmp_path)[0]
    sbom = json.loads((packet / "megalodon.cdx.json").read_bytes())
    before = tool._inventory(deepcopy(sbom))
    group = next(row for row in sbom["components"] if row["bom-ref"] == "bundled:nasa-black-marble")
    group["version"] = "next"
    group["licenses"] = []
    child = group["components"][0]
    child["hashes"][0]["content"] = "0" * 64
    after = tool._inventory(sbom)
    assert tool._delta(before["files"], after["files"])["changed"] == {child["bom-ref"]: ["hashes"]}
    assert tool._delta(before["groups"], after["groups"])["changed"] == {
        group["bom-ref"]: ["licenses", "version"],
    }
    for bad in (None, "bundled-file:", group["bom-ref"]):
        child["bom-ref"] = bad
        with pytest.raises(tool.PacketError, match="AMBIGUOUS_REFERENCE"):
            tool._inventory(sbom)
    child["bom-ref"] = "bundled-file:duplicate"
    group["components"].append(deepcopy(child))
    with pytest.raises(tool.PacketError, match="AMBIGUOUS_REFERENCE"):
        tool._inventory(sbom)


def test_compare_refuses_tampered_second_sbom(tmp_path, capsys):
    first = generate(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    second = generate(other)
    path = second[0] / "megalodon.cdx.json"
    sbom = json.loads(path.read_bytes())
    sbom["components"].pop()
    path.write_bytes(tool._canonical(sbom))
    assert tool.main(["compare", *comparison_args("before", first), *comparison_args("after", second)]) == 2
    result = capsys.readouterr()
    assert not result.out and str(tmp_path) not in result.err
    assert json.loads(result.err)["reason"] == "SBOM_MISMATCH"


def test_hud_reads_real_comparison_without_packet_access(tmp_path, capsys):
    import shutil
    import subprocess
    from megalodon.dashboard_release_review import RELEASE_REVIEW_JS

    node = shutil.which("node")
    if not node:
        pytest.skip("Node unavailable")
    first = generate(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    second = generate(other, wheel_bytes(omit=(tool.BLACK_MARBLE_PATH,)))
    assert tool.main(["compare", *comparison_args("before", first), *comparison_args("after", second)]) == 0
    output = capsys.readouterr().out
    result = subprocess.run(
        [node, str(Path(__file__).with_name("release_review_browser.cjs"))],
        input=json.dumps({"code": RELEASE_REVIEW_JS, "output": output}),
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stderr
