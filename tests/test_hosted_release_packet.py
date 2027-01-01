"""The hosted release packet: a failed, missing, cut-off or repeated check can never leave a complete packet."""

from __future__ import annotations

from copy import deepcopy
import importlib.util
import io
import json
from pathlib import Path
import re
import sys
import tarfile
import zipfile

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/release-packet.yml"
SCRIPT = ROOT / "tools/release_checks.sh"
SPEC = importlib.util.spec_from_file_location("hosted_release_packet", ROOT / "tools/hosted_release_packet.py")
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)
IDENTITY = json.loads((ROOT / "contracts/release-evidence/v1/fixtures/accepted/synthetic-incomplete.json").read_text())
COMMIT, TREE = IDENTITY["source"]["observed_commit"], IDENTITY["source"]["observed_tree"]
VERSION = "0.1.0"
NOTICES = ("LICENSE", "LICENSES/CC0-1.0.txt")
DATA = [path for folder in ("assets", "reference") for path in sorted((ROOT / "megalodon" / folder).rglob("*"))
        if path.is_file() and "__pycache__" not in path.parts]

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the packet is built on Ubuntu only")


@pytest.fixture(autouse=True)
def hosted(monkeypatch):
    path = tool.subjects.REPOSITORY + "/.github/workflows/release-packet.yml"
    for key, value in {
        "GITHUB_ACTIONS": "true", "GITHUB_SERVER_URL": "https://github.com", "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REPOSITORY": tool.subjects.REPOSITORY, "GITHUB_JOB": "build-packet", "GITHUB_REF": "refs/heads/main",
        "GITHUB_WORKFLOW_REF": path + "@refs/heads/main", "GITHUB_WORKFLOW_SHA": "c" * 40, "GITHUB_RUN_ID": "12345",
        "GITHUB_RUN_ATTEMPT": "1",
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(tool.identity, "collect", lambda *_: deepcopy(IDENTITY))


def python(code: str) -> list[str]:
    return [sys.executable, "-I", "-c", code]


def run_checks(out: Path, **commands) -> dict[str, int]:
    """Run all nine through the real runner; a command of None leaves that check out."""
    return {check_id: tool.check(check_id, out, command, 1) for check_id in tool.identity.CHECK_IDS
            if (command := commands.get(check_id, python("print('made-up result')"))) is not None}


def build(out: Path, *, sdist_notice: bytes | None = None) -> str:
    folder = out / "subjects"
    folder.mkdir(parents=True)
    wheel, sdist = (folder / name for name in tool.subjects._names(VERSION))
    with zipfile.ZipFile(wheel, "w") as archive:
        for path in DATA:
            archive.writestr(path.relative_to(ROOT).as_posix(), path.read_bytes())
        for name in NOTICES:
            archive.writestr(f"megalodon_defense-{VERSION}.dist-info/licenses/{name}", (ROOT / name).read_bytes())
    with tarfile.open(sdist, "w:gz") as archive:
        for name in NOTICES:
            raw = sdist_notice or (ROOT / name).read_bytes()
            info = tarfile.TarInfo(f"megalodon_defense-{VERSION}/{name}")
            info.size = len(raw)
            archive.addfile(info, io.BytesIO(raw))
    raw = tool.subjects._canonical({
        "schema": tool.subjects.CI_SCHEMA, "status": "built_unreviewed", "source": {"commit": COMMIT, "tree": TREE},
        "package_version": VERSION, "published": False, "limitations": list(tool.subjects.LIMITATIONS),
        "artifacts": [tool.subjects._artifact(wheel, "wheel", wheel.name),
                      tool.subjects._artifact(sdist, "sdist", sdist.name)],
        "producer": tool.subjects.github_actions_producer()})
    (folder / "subjects.json").write_bytes(raw)
    return tool.packets._sha256(raw)


def assemble(out: Path, digest: str) -> str:
    return tool.assemble(out, ROOT, COMMIT, TREE, digest)


def evidence(out: Path) -> dict:
    return tool.identity.verify_packet(json.loads((out / "candidate-evidence.json").read_text()), COMMIT, TREE)


def assert_incomplete(out: Path, problem: str) -> dict:
    """The folder says so in words and in the record, and the packet tool refuses to build from it."""
    readme = (out / "README.md").read_text()
    assert readme.startswith(f"# Release packet for {COMMIT}: INCOMPLETE\n")
    assert "Do not use this as release evidence" in readme and problem in readme
    assert not (out / "packet").exists()
    manifest = evidence(out)
    assert manifest["status"] == "incomplete"
    assert any(problem in item for item in manifest["limitations"])
    with pytest.raises(tool.packets.PacketError, match="CANDIDATE_INCOMPLETE"):
        tool.packets._candidate(out / "candidate-evidence.json", COMMIT, TREE)
    return manifest


def test_nine_passed_checks_leave_one_verified_packet_with_everything_beside_it(tmp_path):
    out = tmp_path / "out"
    digest = build(out)
    assert set(run_checks(out).values()) == {0}
    assert assemble(out, digest) == "candidate_evidence"
    wheel, sdist = (out / "subjects" / name for name in tool.subjects._names(VERSION))
    receipt = tool.packets.verify_packet_directory(out / "packet", wheel, sdist, COMMIT, TREE,
                                                   expected_subjects_sha256=digest)
    assert receipt["origin_binding"] == "declared_origin_bound" and receipt["authentication"] == "not_performed"
    assert (out / "megalodon.cdx.json").read_bytes() == (out / "packet/megalodon.cdx.json").read_bytes()
    provenance = json.loads((out / "packet/provenance.intoto.json").read_text())
    assert "/release-packet.yml@" in provenance["predicate"]["runDetails"]["builder"]["id"]
    assert all((out / "notices" / name).read_bytes() == (ROOT / name).read_bytes() for name in NOTICES)
    for row in evidence(out)["checks"]:
        raw = (out / "logs" / f"{row['id']}.log").read_bytes()
        assert row["status"] == "passed" and row["result_sha256"] == tool.packets._sha256(raw)
        assert row["output_bytes"] == len(raw) and b"made-up result" in raw
    readme = (out / "README.md").read_text()
    assert "complete, not reviewed" in readme and "not an accepted release" in readme


@pytest.mark.parametrize("broken", tool.identity.CHECK_IDS)
def test_a_check_that_fails_on_purpose_leaves_an_incomplete_packet_that_says_so(tmp_path, broken):
    out = tmp_path / "out"
    digest = build(out)
    codes = run_checks(out, **{broken: python("print('broken on purpose'); raise SystemExit(3)")})
    assert codes == {check_id: int(check_id == broken) for check_id in tool.identity.CHECK_IDS}
    assert assemble(out, digest) == "incomplete"
    rows = {row["id"]: row for row in assert_incomplete(out, f"{broken} failed")["checks"]}
    assert rows[broken]["status"] == "failed" and rows[broken]["result_sha256"] is None
    assert "exit: 3" in rows[broken]["notes"]
    assert {row["status"] for check_id, row in rows.items() if check_id != broken} == {"passed"}
    assert b"broken on purpose" in (out / "logs" / f"{broken}.log").read_bytes()
    assert f"| {broken} | failed |" in (out / "README.md").read_text()
    # The rest is still there for the person who has to find out why.
    assert (out / "megalodon.cdx.json").is_file() and (out / "notices/LICENSE").is_file()


def test_the_command_line_reports_failure_for_a_failed_check_and_for_the_folder(tmp_path, capfd):
    out = tmp_path / "out"
    digest = build(out)
    for check_id in tool.identity.CHECK_IDS:
        code = tool.main(["check", check_id, "--out", str(out), "--minutes", "1", "--",
                          *python(f"raise SystemExit({int(check_id == 'compile')})")])
        assert code == int(check_id == "compile")
    assert tool.main(["assemble", "--out", str(out), "--checkout", str(ROOT), "--expected-commit", COMMIT,
                      "--expected-tree", TREE, "--expected-subjects-sha256", digest]) == 1
    assert "release packet: incomplete" in capfd.readouterr().out


def test_a_check_that_never_ran_was_cut_off_or_could_not_start_is_not_a_pass(tmp_path):
    out = tmp_path / "out"
    digest = build(out)
    run_checks(out, compile=None, cli_smoke=None, sample_jsonl=["/nonexistent/command"])
    (out / "logs/cli_smoke.log").write_bytes(b"check: cli_smoke\nstarted: now\nexit: 0 was never reached")
    assert assemble(out, digest) == "incomplete"
    rows = {row["id"]: row["status"] for row in assert_incomplete(out, "compile did not run")["checks"]}
    assert (rows["compile"], rows["cli_smoke"], rows["sample_jsonl"]) == ("not_run", "not_run", "failed")


def test_a_check_over_its_time_limit_is_stopped_with_its_children_and_fails(tmp_path):
    sleeper = f"import subprocess; print('started', flush=True); subprocess.run({python('import time; time.sleep(60)')!r})"
    assert tool.check("compile", tmp_path, python(sleeper), 0.02) == 1
    raw = (tmp_path / "logs/compile.log").read_bytes()
    assert b"started" in raw and raw.endswith(b"\nexit: stopped after 0.02 minutes\n")
    assert tool._check_rows(tmp_path)[0]["status"] == "failed"


def test_a_check_cannot_be_repeated_until_it_passes(tmp_path):
    assert tool.check("compile", tmp_path, python("raise SystemExit(1)"), 1) == 1
    with pytest.raises(tool.RunError, match="CHECK_ALREADY_RUN"):
        tool.check("compile", tmp_path, python("pass"), 1)
    assert tool._check_rows(tmp_path)[0]["status"] == "failed"


def test_long_output_keeps_its_start_and_end_and_says_how_much_is_missing(tmp_path):
    noisy = "print('FIRST'); print('x' * 3_000_000); print('LAST')"
    assert tool.check("compile", tmp_path, python(noisy), 1) == 0
    raw = (tmp_path / "logs/compile.log").read_bytes()
    assert len(raw) <= 1_048_576 and b"FIRST" in raw and b"LAST" in raw
    assert re.search(rb"\[[0-9]+ bytes of output left out here\]", raw)
    assert tool._check_rows(tmp_path)[0]["status"] == "passed"


@pytest.mark.parametrize("fault,reason", [
    ("missing", "FILE_INVALID"), ("digest", "PRODUCER_MISMATCH"), ("other_run", "PRODUCER_MISMATCH"),
    ("changed_wheel", "ARTIFACT_MISMATCH"), ("notice", "NOTICES_MISMATCH"),
])
def test_missing_or_changed_packages_and_notices_leave_an_incomplete_packet(tmp_path, monkeypatch, fault, reason):
    out = tmp_path / "out"
    digest = "sha256:" if fault == "missing" else build(out, sdist_notice=b"other" if fault == "notice" else None)
    run_checks(out)
    if fault == "digest":
        digest = "sha256:" + "0" * 64
    elif fault == "other_run":
        monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    elif fault == "changed_wheel":
        with (out / "subjects" / tool.subjects._names(VERSION)[0]).open("ab") as stream:
            stream.write(b"x")
    assert assemble(out, digest) == "incomplete"
    manifest = assert_incomplete(out, f"packages, SBOM or notices: {reason}")
    assert {row["status"] for row in manifest["artifacts"]} == {"built_ephemeral" if fault == "notice" else "not_run"}


def test_a_checkout_that_changed_gets_a_readme_but_no_evidence_file(tmp_path, monkeypatch):
    out = tmp_path / "out"
    digest = build(out)
    run_checks(out)
    monkeypatch.setattr(tool.identity, "collect", lambda *_: tool.identity._fail("SOURCE_DIRTY"))
    assert assemble(out, digest) == "incomplete"
    assert not (out / "candidate-evidence.json").exists() and not (out / "packet").exists()
    assert "INCOMPLETE" in (out / "README.md").read_text() and "identity: SOURCE_DIRTY" in (out / "README.md").read_text()


@pytest.mark.parametrize("event", ["pull_request", "push", "schedule", ""])
def test_nothing_runs_outside_the_workflow_started_by_hand(tmp_path, monkeypatch, event):
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    if event == "pull_request":  # a correct context of the other listed workflow is not enough here
        monkeypatch.setenv("GITHUB_JOB", "build-subjects")
        monkeypatch.setenv("GITHUB_REF", "refs/pull/1/merge")
        monkeypatch.setenv("GITHUB_WORKFLOW_REF",
                           f"{tool.subjects.REPOSITORY}/{tool.subjects.WORKFLOW}@refs/pull/1/merge")
        assert tool.subjects.github_actions_producer()
    with pytest.raises(tool.RunError, match="PRODUCER_CONTEXT"):
        tool.check("compile", tmp_path / "out", python("pass"), 1)
    with pytest.raises(tool.RunError, match="PRODUCER_CONTEXT"):
        assemble(tmp_path / "out", "sha256:")
    assert not (tmp_path / "out").exists()


def check_workflow(text: str) -> None:
    workflow = yaml.load(text, Loader=yaml.BaseLoader)
    assert set(workflow["on"]) == {"workflow_dispatch"}, "only a person starts it"
    assert set(workflow["on"]["workflow_dispatch"]["inputs"]) == {"commit"}
    assert workflow["permissions"] == {"contents": "read"}
    assert list(workflow["jobs"]) == ["build-packet"]
    job = workflow["jobs"]["build-packet"]
    assert "permissions" not in job and job["if"] == "github.ref == 'refs/heads/main'"
    steps = job["steps"]
    uses = [step["uses"] for step in steps if "uses" in step]
    assert all(re.fullmatch(r"actions/(checkout|setup-python|upload-artifact)@[0-9a-f]{40}", item) for item in uses)
    checkout = next(step for step in steps if step.get("uses", "").startswith("actions/checkout@"))
    assert checkout["with"]["ref"] == "${{ inputs.commit }}" and checkout["with"]["persist-credentials"] == "false"
    run = "\n".join(step.get("run", "") for step in steps)
    assert "${{" not in run, "values reach the shell through the environment only"
    assert "^[0-9a-f]{40}$" in run and 'merge-base --is-ancestor "$COMMIT" "$GITHUB_SHA"' in run
    assert "fonts-dejavu" in run and "fonts-noto-color-emoji" in run
    assert sorted(re.findall(r"release_checks\.sh run (\w+)", run)) == sorted(tool.identity.CHECK_IDS)
    for step in steps:
        if "release_checks.sh run" in step.get("run", ""):
            assert step["if"] == "${{ !cancelled() && steps.source.outcome == 'success' }}"
            assert "continue-on-error" not in step
    for step in steps[-2:]:
        assert step["if"] == "${{ always() && steps.source.outcome == 'success' }}"
    assert "secrets." not in text and "GITHUB_TOKEN" not in text and "id-token" not in text
    for word in ("gh release", "git tag", "git push", "twine", "curl ", "softprops", "pypi-publish"):
        assert word not in text


def test_the_workflow_starts_by_hand_reads_only_and_keeps_going_after_a_failed_check():
    check_workflow(WORKFLOW.read_text(encoding="utf-8"))


@pytest.mark.parametrize("damage", [
    ("on:\n", "on:\n  pull_request:\n"), ("on:\n", "on:\n  push:\n    branches: [main]\n"),
    ("  contents: read\n", "  contents: write\n"), ("    if: github.ref == 'refs/heads/main'\n", ""),
    ("run: bash tools/release_checks.sh run compile 5", "run: 'true'"),
    (" fonts-noto-color-emoji", ""), ("ref: ${{ inputs.commit }}", "ref: main"),
    ("          persist-credentials: false\n", ""), ('echo "WORK=', 'git tag v1; echo "WORK='),
])
def test_a_widened_or_weakened_copy_of_the_workflow_is_refused(damage):
    text = WORKFLOW.read_text(encoding="utf-8")
    assert damage[0] in text
    with pytest.raises((AssertionError, KeyError, StopIteration)):
        check_workflow(text.replace(damage[0], damage[1], 1))


def test_the_check_script_covers_the_nine_checks_and_ships_in_the_source_package():
    text = SCRIPT.read_text(encoding="utf-8")
    for check_id in tool.identity.CHECK_IDS:
        assert re.search(rf"^{check_id}\(\) ", text, re.MULTILINE), check_id
    assert "include tools/release_checks.sh" in (ROOT / "MANIFEST.in").read_text().splitlines()
