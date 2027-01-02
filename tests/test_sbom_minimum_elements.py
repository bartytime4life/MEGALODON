import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


checker = _load("sbom_minimum_elements", ROOT / "tools" / "sbom_minimum_elements.py")


def _status(report):
    return {row["element"]: row["status"] for row in report["elements"]}


def test_a_complete_document_has_all_seventeen_elements():
    component = {"bom-ref": "a", "name": "a", "version": "1", "purl": "pkg:pypi/a@1",
                 "licenses": [{"license": {"id": "MIT"}}], "supplier": {"name": "A"},
                 "hashes": [{"alg": "SHA-256", "content": "00"}]}
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1, "signature": {"algorithm": "ES256"},
           "metadata": {"timestamp": "2026-12-15T00:00:00Z", "authors": [{"name": "A"}],
                        "lifecycles": [{"phase": "build"}],
                        "tools": {"components": [{"name": "gen", "version": "1"}]}, "component": component},
           "dependencies": [{"ref": "a", "dependsOn": []}]}
    report = checker.check(bom)
    assert len(report["elements"]) == 17
    assert report["counts"] == {"present": 17, "partial": 0, "absent": 0}


def test_missing_and_partial_elements_are_named():
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1, "metadata": {},
           "components": [{"bom-ref": "a", "name": "a", "hashes": [{"alg": "SHA-256", "content": "00"}]},
                          {"bom-ref": "b", "name": "b"}]}
    status = _status(checker.check(bom))
    assert status["Component Hash Value"] == "partial"
    assert status["Component Name"] == "present"
    assert status["SBOM Author"] == "absent"
    assert status["Component Dependency Relationship"] == "absent"


def test_a_non_cyclonedx_document_is_refused(tmp_path, capsys):
    path = tmp_path / "x.json"
    path.write_text(json.dumps({"spdxVersion": "SPDX-2.3"}))
    assert checker.main([str(path)]) == 2


def test_current_release_sbom_gaps_are_recorded(tmp_path):
    """The release packet's SBOM as generated today. Update this when the generator gains a field."""
    packets = _load("release_packet_tests", ROOT / "tests" / "test_release_evidence_packet.py")
    if not hasattr(packets, "generate"):
        pytest.skip("release packet test helper unavailable")
    root = tmp_path / "private"
    root.mkdir()
    output = packets.generate(root)[0]
    status = _status(checker.check(json.loads((output / "megalodon.cdx.json").read_text())))
    assert [element for element, state in status.items() if state == "absent"] == ["SBOM Author Signature"]
    for element in ("SBOM Data Format Name", "SBOM Data Format Version", "SBOM Timestamp", "SBOM Tool Name",
                    "SBOM Tool Version", "SBOM Version", "Component Name", "Component Version",
                    "Component Producer", "SBOM Author", "SBOM Generation Context"):
        assert status[element] == "present", element
    assert sum(state == "partial" for state in status.values()) == 5
