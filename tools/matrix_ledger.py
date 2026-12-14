"""Run the Defense Matrix examples in a reviewed source checkout, outside the HUD."""

import argparse
from contextlib import redirect_stderr, redirect_stdout
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "megalodon-matrix-synthetic-v1"
LIMIT = 64 * 1024


def revision():
    def git(*args):
        return subprocess.run(
            ["git", "--no-optional-locks", *args], cwd=ROOT, check=True,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20,
        ).stdout.strip()

    if any(os.environ.get(k) for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")):
        raise ValueError("Use the checkout's own Git metadata")
    sha = git("rev-parse", "--verify", "HEAD").decode("ascii")
    if not re.fullmatch("[0-9a-f]{40}", sha) or git("status", "--porcelain", "--untracked-files=normal"):
        raise ValueError("A clean Git checkout is required")
    return sha


def locations():
    from megalodon.dashboard_defense_matrix import CASES
    from megalodon.rule_catalog import RULES

    if not RULES or set(CASES) != {rule.rule_id for rule in RULES}:
        raise ValueError("Incomplete case map")
    nodes = {key: "tests/test_" + value for key, value in sorted(CASES.items())}
    if len(set(nodes.values())) != len(RULES) or any(
        not re.fullmatch(r"tests/test_\w+\.py(?:::\w+)?::test_\w+", node) for node in nodes.values()
    ):
        raise ValueError("Invalid case map")
    return nodes


class Results:
    def __init__(self, nodes):
        self.reports = {node: [] for node in nodes}
        self.unexpected = False

    def pytest_runtest_logreport(self, report):
        if report.nodeid not in self.reports:
            self.unexpected = True
            return
        outcome = "x-marked" if hasattr(report, "wasxfail") else report.outcome
        self.reports[report.nodeid].append((report.when, outcome))

    def status(self, node):
        phases = self.reports[node]
        if not phases:
            return "missing"
        if any(outcome == "failed" for _, outcome in phases):
            return "failed"
        if any(outcome in ("skipped", "x-marked") for _, outcome in phases):
            return "skipped-or-xmarked"
        if phases == [("setup", "passed"), ("call", "passed"), ("teardown", "passed")]:
            return "passed"
        return "incomplete"


def run():
    import pytest

    if not __debug__:
        raise ValueError("Test assertions must be enabled")
    sha = revision()
    nodes = locations()
    results = Results(nodes.values())
    for name in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS"):
        os.environ.pop(name, None)
    os.environ["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    with open(os.devnull, "w") as sink, redirect_stdout(sink), redirect_stderr(sink):
        code = pytest.main(["-p", "no:cacheprovider", "-o", "addopts=", *nodes.values()],
                           plugins=[results])
    if revision() != sha:
        raise ValueError("Checkout changed during testing")
    rows = [{"rule": rule, "case": node, "result": results.status(node)}
            for rule, node in nodes.items()]
    complete = code == 0 and not results.unexpected and all(r["result"] == "passed" for r in rows)
    return dict(schema=SCHEMA, revision=sha, scope="synthetic examples only",
                independent_review="unassessed", all_examples_passed=complete, rows=rows)


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def compare(raw, current):
    """A match requires a fresh run. Never select tests from the supplied document."""
    if len(raw) > LIMIT:
        raise ValueError("Oversized ledger")
    previous = json.loads(raw)
    if not isinstance(previous, dict) or previous.get("schema") != SCHEMA:
        raise ValueError("Invalid ledger")
    if not re.fullmatch("[0-9a-f]{40}", str(previous.get("revision"))):
        raise ValueError("Invalid revision")
    if previous["revision"] != current["revision"]:
        return "STALE"
    return "MATCH" if raw == encode(current) else "DIFFERENT"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", action="store_true", help="rerun and compare with stdin")
    args = parser.parse_args()
    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT))
    try:
        prior = sys.stdin.buffer.read(LIMIT + 1) if args.compare else None
        ledger = run()
        if prior is not None:
            state = compare(prior, ledger)
            print(state, file=sys.stderr)
            if state != "MATCH":
                return 2
        sys.stdout.buffer.write(encode(ledger))
        return 0 if ledger["all_examples_passed"] else 1
    except (OSError, ValueError, subprocess.SubprocessError, RecursionError, ImportError):
        print("Ledger unavailable. Check the clean checkout, test dependencies and input.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
