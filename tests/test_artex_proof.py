"""ARTEX 0.7.3 proof files and replay results. Every file here is made up; the layout is from published facts."""
from __future__ import annotations

import ast
import io
import json
from pathlib import Path
import subprocess
import sys
import zipfile

import pytest

from megalodon import artex_findings as artex, artex_proof as proof
from megalodon.evaluation import main as evaluate

ROOT = Path(__file__).resolve().parents[1]
SECRET = "made-up-private-marker"


def step(**fields):
    return {"index": 1, "binding_id": 3, "role": "proof", "method": "GET", "scheme": "https", "host": "shop.example",
            "port": 443, "path": f"/{SECRET}", "raw_target": f"/{SECRET}?q={SECRET}", "mutating": False,
            "headers": [{"name": "Cookie", "value": SECRET}], "body_text": SECRET, "expected": {"markers": [SECRET]},
            **fields}


def bundle(**fields):
    return {"schema": "artex.poc_bundle.v1", "finding_id": 41, "title": "Order list open to anyone",
            "vuln_class": "idor", "severity": "high", "proof_basis": SECRET, "generated_at": "2027-01-01T09:30:12.5Z",
            "completeness": "executable", "target_origin": "https://shop.example:8443", "warnings": [SECRET],
            "parameters": [{"name": SECRET, "required": True}, {"name": "b", "required": False}],
            "steps": [step(), step(method="POST", mutating=True)], **fields}


def download(**fields):
    return {"bundle": bundle(**fields), "repro_py": f"print('{SECRET}')", "repro_sh": f"echo {SECRET}"}


def result(verdict="not_reproduced", **fields):
    return {"finding_id": 41, "verdict": verdict, "summary": SECRET, "verified_at": "2027-01-02T01:05:00+01:00",
            "duration_ms": 5, "steps": [{"index": 1, "method": "GET", "path": f"/{SECRET}", "passed": False,
                                         "failure_reasons": [SECRET]}], **fields}


def raw(document):
    return json.dumps(document).encode()


def packed(files, **options):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, **options) as archive:
        for name, data in files:
            archive.writestr(name, data)
    return out.getvalue()


def one(document):
    return proof.review(raw(document))["proofs"][0]


def refused(data):
    with pytest.raises(artex.ArtexInputError) as error:
        proof.review(data)
    assert SECRET not in str(error.value)
    return error.value.code


@pytest.mark.parametrize("data", [
    raw(download()), raw(bundle()), packed([("finding.md", SECRET), ("poc.json", raw(bundle())), ("repro.py", SECRET)]),
])
def test_a_proof_reads_the_same_alone_or_in_its_zip(data):
    report = proof.review(data)
    item = report["proofs"][0]
    assert (item["finding_id"], item["title"], item["severity"]) == (41, "Order list open to anyone", "high")
    assert item["proof"].startswith("Complete") and item["class"] != "unclassified"
    assert (item["requests"], item["requests_that_could_change_data"]) == (2, 1)
    assert item["values_you_would_have_to_supply"] == 1
    assert (item["written_at"], item["written_for"]) == ("2027-01-01 09:30 UTC", "https://shop.example:8443")
    assert any("like a password" in text for text in report["warnings"])
    assert report["requests_sent"] == report["scripts_run"] == report["files_written"] == 0
    assert SECRET not in json.dumps(report) and SECRET not in proof.html(report)


@pytest.mark.parametrize("fields", [
    {"steps": []}, {"steps": None}, {"completeness": "narrative_only"}, {"completeness": "narrative_only", "steps": []},
])
def test_a_proof_without_requests_proves_nothing(fields):
    assert one(download(**fields))["proof"] == "No replayable proof"


def test_partial_and_unstated_proofs_say_so():
    partial = one(bundle(completeness="partial", steps=[step(non_replayable=True), step(body_truncated=True), step()]))
    assert partial["proof"].startswith("Partial") and partial["requests_not_repeatable_as_saved"] == 2
    assert one(bundle(completeness="something else"))["proof"].startswith("Not known")


@pytest.mark.parametrize("fields,count", [
    ({"method": "GET"}, 0), ({"method": "head"}, 0), ({"method": "GET", "mutating": True}, 1),
    ({"method": "DELETE", "mutating": False}, 1), ({"method": None}, 1),
])
def test_the_method_counts_even_when_the_file_says_it_is_harmless(fields, count):
    assert one(bundle(steps=[step(**fields)]))["requests_that_could_change_data"] == count


@pytest.mark.parametrize("title", [
    "Open https://user:hunter2@shop.example/", "Open /reset?code=hunter2", "Leak: token=hunter2",
    "Leak password: hunter2", "Leak hunter2" + "a" * 30, "Open /x#hunter2",
])
def test_a_title_loses_what_an_address_can_hide(title):
    assert "hunter2" not in one(bundle(title=title))["title"]


@pytest.mark.parametrize("origin", ["https://user:pw@shop.example", "https://shop.example/private", "x", None, 5])
def test_an_address_with_more_than_a_host_is_left_out(origin):
    assert one(bundle(target_origin=origin))["written_for"] == "Not given"


@pytest.mark.parametrize("verdict,words", [
    ("reproduced", "Still open when it was tested"),
    ("not_reproduced", "These exact requests no longer work. The flaw may still be there another way"),
    ("inconclusive", "Not tested. This is not a pass"),
])
def test_a_result_is_said_in_plain_words(verdict, words):
    report = proof.review(raw(result(verdict)))
    item = report["replay_results"][0]
    assert item["result"] == words and item["tested_at"] == "2027-01-02 00:05 UTC"
    assert item["tested_address"].startswith("Not given")
    assert proof.TEST_COPY in report["warnings"] and proof.SEPARATE in report["warnings"]
    assert "fixed" not in item["result"].lower()
    assert SECRET not in json.dumps(report) and SECRET not in proof.html(report)


@pytest.mark.parametrize("fields,words", [
    ({"steps": []}, "no requests behind"),
    ({"steps": [{"passed": False, "error": "timeout"}]}, "no usable answer"),
    ({"verdict": "reproduced", "steps": [{"passed": True, "weak_assertion": True}]}, "weak one"),
    ({"verdict": "inconclusive", "partial_traffic_sent": True}, "sent before the test stopped"),
])
def test_a_result_says_when_it_is_thin(fields, words):
    assert words in " ".join(proof.review(raw(result(**fields)))["replay_results"][0]["notes"])


def test_a_solid_result_has_no_notes_and_an_unset_time_is_not_given():
    solid = result("reproduced", steps=[{"passed": True}, {"passed": True, "weak_assertion": True}])
    assert proof.review(raw(solid))["replay_results"][0]["notes"] == []
    for value in ("0001-01-01T00:00:00Z", "2027-99-01T00:00:00Z", None, 3):
        assert proof.review(raw(result(verified_at=value)))["replay_results"][0]["tested_at"] == "Not given"


def test_a_findings_zip_gives_each_proof():
    data = packed([(f"poc/{n}/poc.json", raw(bundle(finding_id=n))) for n in (4, 9)] + [("index.md", SECRET)])
    assert [item["finding_id"] for item in proof.review(data)["proofs"]] == [4, 9]


def test_it_says_when_scripts_lie_beside_the_proof():
    assert one(download())["holds_attack_scripts"] is True and one(bundle())["holds_attack_scripts"] is False
    data = packed([("poc/4/poc.json", raw(bundle())), ("poc/4/repro.sh", SECRET), ("poc/9/poc.json", raw(bundle()))])
    assert [item["holds_attack_scripts"] for item in proof.review(data)["proofs"]] == [True, False]
    data = packed([("poc.json", raw(bundle())), ("repro.py", SECRET)])
    assert proof.review(data)["proofs"][0]["holds_attack_scripts"] is True


def locked():
    data = bytearray(packed([("poc.json", raw(bundle()))]))
    data[6] |= 1                                            # the "encrypted" bit, in both of its headers
    data[data.index(b"PK\x01\x02") + 8] |= 1
    return bytes(data)


def damaged():
    data = bytearray(packed([("poc.json", raw(bundle()))]))
    data[60:90] = bytes(30)
    return bytes(data)


def twice():
    with pytest.warns(UserWarning):
        return packed([("poc.json", raw(bundle())), ("poc.json", raw(bundle(finding_id=2)))])


@pytest.mark.parametrize("make,code", [
    (lambda: packed([("poc.json", b" " * (proof.MAX_PROOF_BYTES + 1))]), "PROOF_ZIP_TOO_LARGE"),
    (lambda: packed([(f"poc/{n}/poc.json", b"{}") for n in range(proof.MAX_PROOFS + 1)]), "PROOF_ZIP_TOO_LARGE"),
    (lambda: packed([("poc.json", raw(bundle())), ("more.zip", packed([("poc.json", b"{}")]))]), "PROOF_ZIP_NESTED"),
    (lambda: packed([(f"{SECRET}.txt", SECRET)]), "PROOF_NOT_IN_ZIP"),
    (locked, "PROOF_ZIP_ENCRYPTED"), (damaged, "PROOF_ZIP_INVALID"), (twice, "PROOF_ZIP_INVALID"),
    (lambda: packed([("poc.json", raw(bundle()))])[:-30], "PROOF_ZIP_INVALID"),
    (lambda: b"PK", "PROOF_ZIP_INVALID"),
    (lambda: packed([("poc.json", raw(result()))]), "PROOF_SHAPE"),
    (lambda: b"{" + SECRET.encode(), "PROOF_JSON_INVALID"),
    (lambda: raw(bundle(schema="artex.poc_bundle.v2")), "PROOF_VERSION_UNKNOWN"),
    (lambda: raw({"bundle": None}), "PROOF_SHAPE"),
    (lambda: raw(bundle(steps=["x"])), "PROOF_SHAPE"),
    (lambda: raw(bundle(steps=[{}] * (proof.MAX_REQUESTS + 1))), "PROOF_TOO_MANY_REQUESTS"),
    (lambda: raw(result("fixed")), "REPLAY_VERDICT_UNKNOWN"),
])
def test_what_cannot_be_read_safely_is_refused(make, code):
    assert refused(make()) == code


def test_all_the_proofs_in_one_zip_share_one_limit(monkeypatch):
    monkeypatch.setattr(proof, "MAX_ZIP_BYTES", 1500)
    assert refused(packed([(f"poc/{n}/poc.json", raw(bundle())) for n in range(3)])) == "PROOF_ZIP_TOO_LARGE"


def test_only_the_proof_is_opened(monkeypatch):
    opened, real = [], zipfile.ZipFile.open
    monkeypatch.setattr(zipfile.ZipFile, "open",
                        lambda self, item, *rest, **more: opened.append(item.filename) or real(self, item, *rest, **more))
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        for name in ("finding.md", "repro.py", "evidence/41/3/request.txt", "poc.json"):
            archive.writestr(name, raw(bundle()))
    opened.clear()
    proof.review(data.getvalue())
    assert opened == ["poc.json"]


def test_the_command_writes_nothing_and_keeps_it_from_a_model(tmp_path, capsys):
    path = tmp_path / "finding.zip"
    path.write_bytes(packed([("../../escape.txt", "x"), ("poc.json", raw(bundle()))]))
    run = subprocess.run([sys.executable, "-m", "megalodon.evaluation", "artex-triage", str(path)], cwd=ROOT,
                         capture_output=True, text=True, timeout=60, check=False)
    assert run.returncode == 0, run.stderr
    report = json.loads(run.stdout)
    assert report["schema"] == proof.REPORT_SCHEMA and "process_confinement" in report
    assert [item.name for item in tmp_path.iterdir()] == ["finding.zip"]
    assert evaluate(["artex-triage", str(path), "--view", "html"]) == 0
    assert "No request was sent" in capsys.readouterr().out
    for command in (["artex-triage", str(path), "--view", "prompt"], ["artex-check-answer", str(path), str(path)],
                    ["artex-triage", str(path), "--view", "model-context"]):
        assert evaluate(command) == 2
        out = capsys.readouterr().out
        assert "PROOF_NOT_FOR_A_MODEL" in out and "Order list" not in out


def test_the_page_escapes_the_title():
    page = proof.html(proof.review(raw(bundle(title="<script>alert(1)</script>"))))
    assert "<script" not in page and "&lt;script&gt;" in page


def test_an_export_is_still_an_export():
    for name in ("findings-sample.json", "findings-sample.csv"):
        assert proof.review((ROOT / "examples/artex" / name).read_bytes()) is None


def test_the_reader_cannot_reach_a_network_or_start_a_program():
    tree = ast.parse((ROOT / "megalodon/artex_proof.py").read_text(encoding="utf-8"))
    names = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    names |= {(node.module or "").split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert names <= {"__future__", "artex_findings", "datetime", "hashlib", "html", "io", "json", "re", "zipfile", "zlib"}
    assert not {"extract", "extractall", "exec", "eval"} & {
        getattr(node.func, "attr", getattr(node.func, "id", "")) for node in ast.walk(tree) if isinstance(node, ast.Call)}
