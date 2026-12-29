"""Each macOS version, architecture and Python minor stays its own row, on four Macs instead of twenty."""
from __future__ import annotations

import copy
from pathlib import Path
import re

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
PYTHONS = ("3.11", "3.12", "3.13", "3.14", "3.15")
MACHINES = {("macos-15", "15", "arm64"), ("macos-15-intel", "15", "x86_64"),
            ("macos-26", "26", "arm64"), ("macos-26-intel", "26", "x86_64")}
CASES = (("macos-m1-synthetic.yml", "macos-m1-sample", "macos-m1-row"),
         ("macos-readiness-evaluation.yml", "macos-readiness", "macos-readiness-row"),
         ("macos-source-launcher-evidence.yml", "mac-source-launcher", "macos-source-launcher-row"))
WITH = {"macos": "${{ matrix.macos }}", "architecture": "${{ matrix.architecture }}",
        "commit": "${{ github.event.pull_request.head.sha }}"}


def load(path):
    return yaml.safe_load((ROOT / ".github" / path).read_text(encoding="utf-8"))


def assert_every_row_runs(job, action):
    machines = job["strategy"]["matrix"]["include"]
    assert len(machines) == len(MACHINES)
    assert {(m["runner"], m["macos"], m["architecture"]) for m in machines} == MACHINES
    assert job["strategy"]["fail-fast"] is False and "continue-on-error" not in job and "if" not in job
    head, rows, *rest = job["steps"]
    assert head["with"] == {"persist-credentials": False, "ref": "${{ github.event.pull_request.head.sha }}"}
    assert rows["id"] == "rows" and rows["with"] == {
        "persist-credentials": False, "path": ".workflow-rows", "sparse-checkout": ".github/actions"}
    assert not any("continue-on-error" in step for step in job["steps"])
    assert len(rest) == 2 * len(PYTHONS)
    for python, setup, row in zip(PYTHONS, rest[::2], rest[1::2], strict=True):
        # A failed row must not hide the next one, and a row never runs under an earlier row's Python.
        assert setup["uses"].startswith("actions/setup-python@") and setup["with"] == {"python-version": python}
        assert setup["if"] == "${{ !cancelled() && steps.rows.outcome == 'success' }}"
        assert row["uses"] == f"./.workflow-rows/.github/actions/{action}"
        assert row["if"] == f"${{{{ !cancelled() && steps.{setup['id']}.outcome == 'success' }}}}"
        assert row["with"] == {"python": python, **WITH}


@pytest.mark.parametrize("workflow,job,action", CASES)
def test_every_mac_and_python_row_runs(workflow, job, action):
    assert_every_row_runs(load(f"workflows/{workflow}")["jobs"][job], action)


def _drop_python(job):
    del job["steps"][-2:]


def _drop_machine(job):
    job["strategy"]["matrix"]["include"].pop()


def _stop_after_a_failure(job):
    del job["steps"][-1]["if"]


def _hide_a_failure(job):
    job["steps"][3]["continue-on-error"] = True


def _wrong_python(job):
    job["steps"][4]["with"]["python-version"] = "3.11"


@pytest.mark.parametrize("damage", [_drop_python, _drop_machine, _stop_after_a_failure, _hide_a_failure, _wrong_python])
def test_a_lost_or_hidden_row_is_noticed(damage):
    workflow, name, action = CASES[0]
    job = copy.deepcopy(load(f"workflows/{workflow}")["jobs"][name])
    damage(job)
    with pytest.raises((AssertionError, KeyError)):
        assert_every_row_runs(job, action)


@pytest.mark.parametrize("action", [case[2] for case in CASES])
def test_a_row_checks_its_own_place_and_keeps_its_files_apart(action):
    row = load(f"actions/{action}/action.yml")
    steps = row["runs"]["steps"]
    assert set(row["inputs"]) == {"python", *WITH} and all(given["required"] for given in row["inputs"].values())
    # Dependabot and the pin check read workflows only, so a row calls no other action.
    assert all("uses" not in step and "continue-on-error" not in step and step["shell"] == "bash" for step in steps)
    assert steps[0]["run"] == 'mkdir -m 700 "$ROW_TEMP"'
    for step in steps:
        assert "RUNNER_TEMP" not in step["run"] and "${{" not in step["run"]
        if "ROW_TEMP" in step["run"]:
            assert step["env"]["ROW_TEMP"] == "${{ runner.temp }}/row-${{ inputs.python }}"
    # Nothing is installed or built before the row has checked where it is.
    place = next(step for step in steps if "EXPECTED_COMMIT" in step.get("env", {}))
    assert not any("install" in step["run"] for step in steps[:steps.index(place)])
    assert {name: value for name, value in place["env"].items()} == {
        "EXPECTED_COMMIT": "${{ inputs.commit }}", "EXPECTED_MACOS": "${{ inputs.macos }}",
        "EXPECTED_ARCH": "${{ inputs.architecture }}", "EXPECTED_PYTHON": "${{ inputs.python }}"}
    for name in place["env"]:
        assert re.search(rf'\${name}"|"{name}"', place["run"])


def test_each_launcher_row_works_in_its_own_checkout():
    """The launcher keeps .venv and MEGALODON.app in its checkout and refuses one that already has them."""
    _, clone, *work = load("actions/macos-source-launcher-row/action.yml")["runs"]["steps"]
    assert clone["run"] == 'git clone --quiet . "$ROW_TEMP/checkout"' and "working-directory" not in clone
    assert len(work) == 5
    for step in work:
        assert step["working-directory"] == "${{ runner.temp }}/row-${{ inputs.python }}/checkout"
    assert [step.get("if") for step in work] == [None, None, "inputs.python == '3.14'", None, None]
    watched = load("workflows/macos-source-launcher-evidence.yml")[True]["pull_request"]["paths"]
    assert ".github/actions/macos-source-launcher-row/action.yml" in watched
