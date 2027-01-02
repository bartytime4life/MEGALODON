"""Run the whole test suite in parts, side by side, and prove that no test was left out.

    python tools/run_tests_in_parts.py              one part per processor at a time, at most four
    python tools/run_tests_in_parts.py --workers 2

One `pytest` run uses one processor. Most tests are short, so running groups of test files at the same time takes a
fraction of the time and tests the same things. Each group is its own `python -m pytest -ra` with its own temporary
folder. Its full output is printed when it ends, with the reason for each skipped test.

It passes only if every part ended with pytest's own 0 and every file ran as many tests as a separate listing of the
whole suite (`pytest --collect-only`) has for it. A part that fails, is stopped or writes no result fails the run.
Needs Linux or macOS. Nothing here uses the network.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ElementTree

ROOT = Path(__file__).resolve().parents[1]
# The same three settings as the workflow: no plugin and no option from outside reaches a part.
POLICY = {"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "PYTEST_PLUGINS": "", "PYTEST_ADDOPTS": ""}
FILES_PER_PART = 10
# Started first and alone: each takes over 20 seconds, and one started last would hold up the end.
SLOW = ("tests/test_shared_network_attacks.py", "tests/test_open_doors.py", "tests/test_detector_model.py",
        "tests/test_evidence_shipping.py", "tests/test_web_load.py")
LISTED = re.compile(r"^(\S.*\.py): (\d+)$")


def find_files(root: Path) -> list[str]:
    """Every file that pytest looks in by default."""
    found = {path for pattern in ("test_*.py", "*_test.py") for path in (root / "tests").rglob(pattern)}
    return sorted(path.relative_to(root).as_posix() for path in found)


def split(files: list[str], size: int = FILES_PER_PART) -> list[list[str]]:
    """The slow files one by one, then the rest dealt out evenly. Every file is in exactly one part."""
    slow = [name for name in SLOW if name in files]
    rest = [name for name in files if name not in slow]
    count = -(-len(rest) // size)
    return [[name] for name in slow] + [rest[index::count] for index in range(count)]


def environment() -> dict[str, str]:
    clean = {name: value for name, value in os.environ.items() if not name.startswith("PYTEST_")}
    return {**clean, **POLICY}


def list_tests(root: Path) -> tuple[int, str, Counter[str]]:
    """How many tests pytest finds in each file of the whole suite."""
    result = subprocess.run([sys.executable, "-m", "pytest", "-o", "addopts=", "-p", "no:cacheprovider",
                             "--collect-only", "-qq"], cwd=root, env=environment(), capture_output=True, text=True)
    listed: Counter[str] = Counter()
    for line in result.stdout.splitlines():
        if match := LISTED.match(line):
            listed[match[1]] += int(match[2])
    return result.returncode, result.stdout + result.stderr, listed


def read_results(path: Path) -> tuple[Counter[str], Counter[str]]:
    """Tests per file and per outcome, from the record that pytest wrote."""
    per_file: Counter[str] = Counter()
    outcomes: Counter[str] = Counter()
    for case in ElementTree.parse(path).iter("testcase"):
        if not case.get("classname") and any(child.get("message") == "collection skipped" for child in case):
            # A file that skips itself while it is read, such as a Linux-only one on a Mac. The listing has no
            # tests for it either, so it is not a test that ran. It is counted on its own.
            outcomes["left out"] += 1
            continue
        per_file[case.get("file", "")] += 1
        kinds = {child.tag for child in case}
        outcomes["failed" if kinds & {"failure", "error"} else "skipped" if "skipped" in kinds else "passed"] += 1
    return per_file, outcomes


def run_part(root: Path, folder: Path, files: list[str]) -> tuple[int, str, Counter[str], Counter[str]]:
    record = folder / "result.xml"
    folder.mkdir(mode=0o700)
    result = subprocess.run([sys.executable, "-m", "pytest", "-ra", "-p", "no:cacheprovider", "-o",
                             "junit_family=xunit1", f"--junitxml={record}", f"--basetemp={folder / 't'}", *files],
                            cwd=root, env=environment(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            errors="replace")
    try:
        per_file, outcomes = read_results(record)
    except (OSError, ElementTree.ParseError):
        per_file, outcomes = Counter(), Counter()
    if result.returncode == 0:
        remove(folder)
    return result.returncode, result.stdout, per_file, outcomes


def remove(folder: Path) -> None:
    """Remove a folder of ours, also where a test left a subfolder that cannot be opened."""
    for path, folders, _ in os.walk(folder):
        for name in folders:
            inner = os.path.join(path, name)
            if not os.path.islink(inner):
                os.chmod(inner, stat.S_IRWXU)
    shutil.rmtree(folder, ignore_errors=True)


def compare(listed: Counter[str], ran: Counter[str]) -> list[str]:
    return [f"{name}: {listed[name]} tests listed, {ran[name]} ran"
            for name in sorted(set(listed) | set(ran)) if listed[name] != ran[name]]


def main(argv: list[str] | None = None, *, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--workers", type=int, default=min(4, os.cpu_count() or 1))
    workers = parser.parse_args(argv).workers
    if not 1 <= workers <= 64:
        parser.error("--workers takes a number from 1 to 64")
    started = time.monotonic()
    parts = split(find_files(root))
    problems: list[str] = []
    ran: Counter[str] = Counter()
    outcomes: Counter[str] = Counter()
    top = Path(tempfile.mkdtemp(prefix="parts-"))
    try:
        with ThreadPoolExecutor(workers) as pool:
            listing = pool.submit(list_tests, root)
            running = {pool.submit(run_part, root, top / str(number), files): number
                       for number, files in enumerate(parts, 1)}
            for done in as_completed(running):
                number = running[done]
                code, output, per_file, kinds = done.result()
                print(f"=== part {number} of {len(parts)}: exit {code} ===\n{output}", flush=True)
                if code:
                    problems.append(f"part {number} ended with exit {code}: {' '.join(parts[number - 1])}")
                ran += per_file
                outcomes += kinds
            code, output, listed = listing.result()
    finally:
        remove(top)
    if code or not listed:
        problems.append(f"the listing of all tests ended with exit {code}:\n{output[-4000:]}")
    problems += compare(listed, ran)
    print(f"=== {sum(ran.values())} of {sum(listed.values())} listed tests ran in {len(parts)} parts, {workers} at a "
          f"time, in {time.monotonic() - started:.0f} s: " +
          ", ".join(f"{outcomes[kind]} {kind}" for kind in ("passed", "failed", "skipped")) +
          (f"; {outcomes['left out']} whole files skipped themselves, reasons above" if outcomes["left out"] else "") +
          " ===")
    for problem in problems:
        print(f"PROBLEM: {problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
