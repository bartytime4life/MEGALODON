"""Owned-Windows W1 receipt: the native Windows core checks for one exact commit.

Run from a clean reviewed checkout on your own Windows 11 x64 PC, in an
ordinary (not administrator) window, with standard CPython 3.13:

    py -3.13 -I -B tools\\windows_owned_receipt.py --output RECEIPT.json

It copies the exact commit into a private temporary folder, installs the core
and its test tools there from PyPI, and runs the checks named by
contracts/platform/windows-core-v1/acceptance.json: the selected tests, the
three sample runs, an access-list review of the folder and of the database with
its -wal and -shm files, a lock conflict and reopen check, the refusals for
unsupported operations, and the dashboard on 127.0.0.1 with one page load in
headless Microsoft Edge. The temporary folder is removed afterwards. Nothing is
installed for the account, captured, blocked or scheduled.

The receipt records no computer name, account name, account SID or folder path,
and no event content. It is evidence for one PC, not platform acceptance. A
person still has to use the dashboard's controls in a real browser window.
"""
from __future__ import annotations

import argparse
import ctypes
import http.client
import json
import os
from pathlib import Path
import platform
import re
import socket
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ElementTree
import zipfile


def _load_setup():
    # Isolated Python leaves this script's folder off sys.path. Share the guided setup checks.
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "megalodon_source_evaluation_setup", Path(__file__).resolve().parent / "source_evaluation_setup.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_setup = _load_setup()

CHECKOUT = Path(__file__).resolve().parent.parent
MATRIX = Path("contracts/platform/windows-core-v1/acceptance.json")
SCHEMA = "megalodon.windows-owned-w1-receipt/v1"
CASES = (
    ("sample-13", "sample", ("--max-events", "14"), 13),
    ("demo-threat-149", "sample", ("--demo-threat", "--max-events", "150"), 149),
    ("jsonl-replay-3", "jsonl", ("--input", "{replay}", "--max-events", "4"), 3),
)
EVENTS = sum(expected for *_, expected in CASES)
EVENT_FIELDS = {"detected_at", "message", "rule_id", "severity", "src_ip"}
NOT_RUN = ("dashboard controls, filters, keyboard and recovery used by a person in a browser window",
           "access review of the checkout and of folders above the temporary one", "guided setup launcher",
           "Windows desktop monitor", "offline adapters", "capture", "firewall backend",
           "same-commit Linux test job", "independent review")
SELECTOR = re.compile(r"tests/[A-Za-z0-9_./]+(?:::[A-Za-z_][A-Za-z0-9_]*)*")

# Run by the installed core. The database is held open so its -wal and -shm files exist.
HOLD = """
import sqlite3, sys
held = sqlite3.connect('data/megalodon.db', isolation_level=None)
mode = held.execute('PRAGMA journal_mode').fetchone()[0]
held.execute('BEGIN IMMEDIATE')
print(mode, flush=True)
sys.stdin.readline()
held.execute('ROLLBACK')
held.close()
"""
CONFLICT = """
import sqlite3
second = sqlite3.connect('data/megalodon.db', timeout=0.2, isolation_level=None)
try:
    second.execute('BEGIN IMMEDIATE')
except sqlite3.OperationalError as error:
    print('locked' if 'locked' in str(error) else 'other')
else:
    print('not refused')
"""
REOPEN = """
import json, sqlite3
c = sqlite3.connect('data/megalodon.db')
print(json.dumps([c.execute('PRAGMA integrity_check').fetchone()[0],
                  len(c.execute('PRAGMA foreign_key_check').fetchall()),
                  c.execute('SELECT count(*) FROM events').fetchone()[0]]))
c.close()
"""
REFUSALS = """
import json
from megalodon import capture, firewall, offline_projection
from megalodon.offline import common
backend = firewall.NftablesFirewall(public_only=False)
calls = {
    'offline-analysis': common.require_unprivileged_linux,
    'offline-dashboard-projection': lambda: offline_projection.load_offline_projection('not-read'),
    'live-scapy-capture': lambda: next(capture.iter_scapy('not-opened')),
    'nftables': lambda: backend.plan_block('8.8.8.8', 'synthetic'),
    'nftables-live-apply': lambda: backend.install(apply=True, confirm='WRONG'),
}
said = {}
for name, call in calls.items():
    try:
        call()
    except (common.OfflineError, capture.CaptureError, firewall.FirewallError) as error:
        said[name] = str(error)
    except Exception as error:
        said[name] = 'unexpected ' + type(error).__name__
    else:
        said[name] = 'not refused'
print(json.dumps(said))
"""

# SDDL names for well-known accounts, and the ones a private folder may name.
KNOWN_SIDS = {"SY": "SYSTEM", "S-1-5-18": "SYSTEM", "BA": "Administrators", "S-1-5-32-544": "Administrators",
              "OW": "owner rights", "S-1-3-4": "owner rights", "CO": "creator owner", "S-1-3-0": "creator owner",
              "WD": "Everyone", "S-1-1-0": "Everyone", "BU": "Users", "S-1-5-32-545": "Users",
              "AU": "Authenticated Users", "S-1-5-11": "Authenticated Users", "IU": "Interactive",
              "S-1-5-4": "Interactive", "BG": "Guests", "S-1-5-32-546": "Guests",
              "AN": "Anonymous", "S-1-5-7": "Anonymous", "AC": "all app packages", "S-1-15-2-1": "all app packages"}
PRIVATE = {"you", "SYSTEM", "Administrators", "owner rights", "creator owner"}


def review_sddl(sddl: str, user_sid: str) -> dict:
    """Name who owns a file and who its access list admits, without recording any account."""
    def who(sid: str) -> str:
        return "you" if sid == user_sid else KNOWN_SIDS.get(sid, "another account")

    owner = re.match(r"O:(S-[0-9-]+|[A-Z]{2})", sddl)
    # A missing or NULL list admits everyone; it is never read as an empty, private one.
    dacl = re.search(r"D:([A-Z]*)((?:\([^()]*\))*)(?=S:|$)", sddl)
    if owner is None or dacl is None or "NO_ACCESS_CONTROL" in dacl[1]:
        return {"status": "failed", "reason": "no readable owner and access list"}
    allowed, denied = set(), set()
    for entry in re.findall(r"\(([^()]*)\)", dacl[2]):
        fields = entry.split(";")
        if len(fields) != 6 or fields[0] not in {"A", "D"}:
            return {"status": "failed", "reason": "an access entry of an unreviewed kind"}
        (allowed if fields[0] == "A" else denied).add(who(fields[5]))
    private = bool(allowed) and allowed <= PRIVATE and who(owner[1]) in {"you", "Administrators"}
    return {"status": "passed" if private else "failed", "owner": who(owner[1]), "allowed": sorted(allowed),
            **({"denied": sorted(denied)} if denied else {})}


def count_tests(report: Path) -> dict:
    """Counts and failing test names from a JUnit file; never the failure text, which can hold paths."""
    counts = {"passed": 0, "failed": 0, "skipped": 0}
    failing = []
    for case in ElementTree.parse(report).iter("testcase"):
        kinds = {child.tag for child in case}
        kind = "failed" if kinds & {"failure", "error"} else "skipped" if "skipped" in kinds else "passed"
        counts[kind] += 1
        if kind == "failed":
            failing.append(re.sub(r"\[.*", "", f"{case.get('classname', '')}::{case.get('name', '')}", flags=re.S))
    return {**counts, **({"failing": sorted(set(failing))[:50]} if failing else {})}


def failure_details(report: Path) -> list[str]:
    """Each failing test with the end of its failure text. It can hold paths, so it is only for a hosted rehearsal's
    log and never goes in a receipt."""
    try:
        cases = list(ElementTree.parse(report).iter("testcase"))
    except (OSError, ElementTree.ParseError):
        return ["the test run left no readable report"]
    return [f"{case.get('name', '')}\n{(child.text or '')[-3000:]}"
            for case in cases for child in case if child.tag in ("failure", "error")]


def selected_tests(matrix: dict) -> dict[str, list[str]]:
    if matrix.get("schema") != "windows-core-acceptance-v1":
        raise ValueError("the acceptance contract is not the version this tool reads")
    chosen = {feature["id"]: feature["tests"] for feature in matrix["features"] if feature["tests"]}
    if any(SELECTOR.fullmatch(test) is None for tests in chosen.values() for test in tests):
        raise ValueError("the acceptance contract names an invalid test")
    return chosen


def _run(command: list[str], cwd: Path, timeout: int) -> subprocess.CompletedProcess | None:
    """None when it did not finish. No PIP_* or PYTHON* settings reach any step."""
    try:
        return subprocess.run(command, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, check=False, stdin=subprocess.DEVNULL, env=_setup._environment())
    except subprocess.TimeoutExpired:
        return None


def _outcome(completed: subprocess.CompletedProcess | None) -> dict:
    if completed is None:
        return {"status": "timeout"}
    return {"status": "passed"} if completed.returncode == 0 else {
        "status": "failed", "exit_code": completed.returncode}


def _json(completed: subprocess.CompletedProcess | None):
    try:
        return json.loads(completed.stdout) if completed is not None and completed.returncode == 0 else None
    except ValueError:
        return None


def _powershell(script: str, *values: str) -> str:
    system = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    environment = {key: value for key, value in os.environ.items() if key.upper() != "PSMODULEPATH"}
    environment.update({f"MEGALODON_VALUE_{number}": value for number, value in enumerate(values)})
    completed = subprocess.run(
        [str(system / "System32/WindowsPowerShell/v1.0/powershell.exe"), "-NoProfile", "-NonInteractive",
         "-Command", "$ErrorActionPreference='Stop'; " + script],
        capture_output=True, text=True, errors="replace", timeout=60, check=False, stdin=subprocess.DEVNULL,
        env=environment)
    if completed.returncode != 0:
        raise ValueError("a Windows query did not answer")
    return completed.stdout.strip()


def access_review(paths: dict[str, Path]) -> list[dict]:
    try:
        user = _powershell("[Security.Principal.WindowsIdentity]::GetCurrent().User.Value")
    except (OSError, ValueError, subprocess.SubprocessError):
        return [{"case": f"access-{name}", "status": "failed", "reason": "account not readable"} for name in paths]
    results = []
    for name, path in paths.items():
        try:
            found = review_sddl(_powershell("(Get-Acl -LiteralPath $env:MEGALODON_VALUE_0).Sddl", str(path)), user)
        except (OSError, ValueError, subprocess.SubprocessError):
            found = {"status": "failed", "reason": "access list not readable"}
        results.append({"case": f"access-{name}", **found})
    return results


def database_checks(python: str, work: Path) -> list[dict]:
    """Review the live database files, then a refused second writer, then a clean reopen."""
    database = work / "data" / "megalodon.db"
    files = {"database": database, "wal": Path(f"{database}-wal"), "shm": Path(f"{database}-shm")}
    holder = subprocess.Popen([python, "-I", "-c", HOLD], cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True, env=_setup._environment())
    try:
        mode = holder.stdout.readline().strip()
        results = [{"case": "write-ahead-log", "status": "passed" if mode == "wal" else "failed"}]
        results += access_review(files)
        conflict = _run([python, "-I", "-c", CONFLICT], work, 60)
        results.append({"case": "second-writer-refused", "status": "passed" if conflict is not None
                        and conflict.stdout.strip() == "locked" else "failed"})
        holder.communicate("\n", timeout=30)
    finally:
        if holder.poll() is None:
            holder.kill()
            holder.wait(timeout=30)
    reopened = _json(_run([python, "-I", "-c", REOPEN], work, 60))
    results.append({"case": "reopen-integrity", "status": "passed" if reopened == ["ok", 0, EVENTS] else "failed"})
    results.append({"case": "log-files-removed-on-close", "status": "passed"
                    if not files["wal"].exists() and not files["shm"].exists() else "failed"})
    return results


def refusal_checks(matrix: dict, said: dict | None) -> list[dict]:
    said = said if isinstance(said, dict) else {}
    return [{"case": f"refused-{item['id']}",
             "status": "passed" if said.get(item["id"]) == item["diagnostic"] else "failed"}
            for item in matrix["unsupported_operations"]]


def _request(port: int, path: str, method: str = "GET", host: str | None = None) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request(method, path, headers={"Host": host} if host else {})
        response = connection.getresponse()
        return response.status, response.read(1 << 20)
    finally:
        connection.close()


def api_checks(port: int) -> list[dict]:
    def check(name: str, test) -> dict:
        try:
            passed = test()
        except (OSError, ValueError, http.client.HTTPException):
            passed = False
        return {"case": name, "status": "passed" if passed else "failed"}

    def events() -> bool:
        status, body = _request(port, "/api/events?limit=2")
        rows = json.loads(body)
        return status == 200 and len(rows) == 2 and all(set(row) == EVENT_FIELDS for row in rows)

    def summary() -> bool:
        status, body = _request(port, "/api/summary")
        return status == 200 and json.loads(body).get("events") == EVENTS

    return [check("api-summary", summary), check("api-event-fields", events),
            check("api-write-refused", lambda: _request(port, "/api/events", "POST")[0] == 405),
            check("api-foreign-host-refused", lambda: _request(port, "/api/summary", host="example.invalid")[0] == 400)]


def listener_addresses(port: int) -> list[str]:
    return _powershell("Get-NetTCPConnection -State Listen -LocalPort ([int]$env:MEGALODON_VALUE_0) | "
                       "ForEach-Object LocalAddress", str(port)).split()


def edge() -> str | None:
    for name in ("ProgramFiles(x86)", "ProgramFiles"):
        candidate = Path(os.environ.get(name, "")) / "Microsoft/Edge/Application/msedge.exe"
        if candidate.is_absolute() and candidate.is_file():
            return str(candidate)
    return None


def page_shows_events(page: str) -> bool:
    """The script ran in the browser and drew the stored count; the served page alone has no number."""
    return re.search(rf'class="metric-value">\s*{EVENTS}\s*<', page) is not None


def browser_check(port: int, workspace: Path) -> dict:
    browser = edge()
    if browser is None:
        return {"case": "browser-page-load", "status": "not_run", "reason": "Microsoft Edge was not found"}
    completed = _run([browser, "--headless=new", "--disable-gpu", "--no-first-run", "--disable-extensions",
                      "--disable-background-networking", "--disable-sync", f"--user-data-dir={workspace / 'edge'}",
                      "--virtual-time-budget=10000", "--dump-dom", f"http://127.0.0.1:{port}/"], workspace, 120)
    if completed is None:
        return {"case": "browser-page-load", "status": "timeout"}
    return {"case": "browser-page-load", "status": "passed" if page_shows_events(completed.stdout) else "failed"}


def _open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def dashboard_checks(python: str, work: Path, workspace: Path) -> list[dict]:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = subprocess.Popen([python, "-I", "-m", "megalodon", "dashboard", "--no-auto-companions", "--port",
                               str(port)], cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, env=_setup._environment())
    try:
        deadline = time.monotonic() + 60
        while not _open(port):
            if server.poll() is not None or time.monotonic() > deadline:
                return [{"case": "dashboard-start", "status": "failed"}]
            time.sleep(0.5)
        results = [{"case": "dashboard-start", "status": "passed"}]
        try:
            local = listener_addresses(port) == ["127.0.0.1"]
        except (OSError, ValueError, subprocess.SubprocessError):
            local = False
        results.append({"case": "listener-loopback-only", "status": "passed" if local else "failed"})
        results += api_checks(port)
        results.append(browser_check(port, workspace))
    finally:
        # The venv's python.exe starts the real interpreter as a child; both must end.
        server.terminate()
        server.wait(timeout=30)
    deadline = time.monotonic() + 15
    while _open(port) and time.monotonic() < deadline:
        time.sleep(0.5)
    results.append({"case": "server-process-ended", "status": "failed" if _open(port) else "passed"})
    return results


def sample_checks(python: str, work: Path, source: Path) -> list[dict]:
    results = []
    for name, kind, template, expected in CASES:
        options = [option.format(replay=source / "examples" / "events.jsonl") for option in template]
        completed = _run([python, "-I", "-m", "megalodon", "run", "--source", kind, *options], work, 180)
        found = _json(completed)
        passed = (isinstance(found, dict) and found.get("status") == "completed"
                  and found.get("termination_reason") == "source_exhausted" and found.get("processed") == expected)
        results.append({"case": name, "status": "timeout" if completed is None else "passed" if passed else "failed"})
    return results


def selected_test_checks(python: str, source: Path, workspace: Path, matrix: dict, explain=None) -> list[dict]:
    results = []
    for feature, tests in selected_tests(matrix).items():
        report = workspace / f"{feature}.xml"
        # -P keeps the copied source off the path, so the tests use the installed core.
        completed = _run([python, "-P", "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={report}",
                          *tests], source, 1200)
        try:
            counts = count_tests(report)
        except (OSError, ElementTree.ParseError):
            counts = {}
        passed = completed is not None and completed.returncode == 0 and counts.get("passed", 0) > 0
        if explain and not passed:
            for detail in failure_details(report):
                explain(detail)
        results.append({"case": f"tests-{feature}", **counts,
                        "status": "timeout" if completed is None else "passed" if passed else "failed"})
    return results


def run_checks(source: Path, workspace: Path, matrix: dict, say=lambda text: None, explain=None) -> list[dict]:
    environment = workspace / "venv"
    python = str(environment / "Scripts" / "python.exe")
    pip = [python, "-I", "-m", "pip"]
    say("installing into a temporary folder")
    results: list[dict] = []
    for name, command, timeout in (
        ("create-environment", [sys.executable, "-I", "-m", "venv", str(environment)], 180),
        ("install-core", [*pip, "install", "--quiet", "--index-url", "https://pypi.org/simple", "-c",
                          str(source / "constraints" / "ci.txt"), f"{source}[test]"], 900),
        ("dependency-check", [*pip, "check"], 60),
    ):
        results.append({"case": name, **_outcome(_run(command, workspace, timeout))})
        if results[-1]["status"] != "passed":
            return results
    work = workspace / "work"
    work.mkdir(mode=0o700)
    results += access_review({"folder": work})
    say("running the sample data")
    samples = sample_checks(python, work, source)
    results += samples
    if all(result["status"] == "passed" for result in samples):
        say("checking the database files")
        results += database_checks(python, work)
        say("checking the dashboard")
        results += dashboard_checks(python, work, workspace)
    results += refusal_checks(matrix, _json(_run([python, "-I", "-c", REFUSALS], work, 120)))
    say("running the selected tests; this is the longest part")
    return results + selected_test_checks(python, source, workspace, matrix, explain)


def _git(*args: str) -> str:
    completed = subprocess.run(["git", "-C", str(CHECKOUT), *args], capture_output=True, text=True,
                               timeout=60, check=False)
    if completed.returncode != 0:
        raise ValueError("this is not a readable git checkout")
    return completed.stdout.strip()


def export_commit(workspace: Path, commit: str) -> Path:
    """Copy the exact committed bytes, whatever line-ending setting this Git has."""
    archive, source = workspace / "source.zip", workspace / "source"
    _git("-c", "core.autocrlf=false", "-c", "core.eol=lf", "archive", "--format=zip", f"--output={archive}", commit)
    with zipfile.ZipFile(archive) as bundle:
        bundle.extractall(source)
    archive.unlink()
    return source


def local_ntfs(path: Path) -> bool:
    kernel = ctypes.windll.kernel32
    root = path.resolve().anchor
    name = ctypes.create_unicode_buffer(64)
    return bool(kernel.GetDriveTypeW(ctypes.c_wchar_p(root)) == 3
                and kernel.GetVolumeInformationW(ctypes.c_wchar_p(root), None, 0, None, None, None, name, 64)
                and name.value == "NTFS")


def windows_identity() -> dict:
    version = sys.getwindowsversion()
    return {"build": version.build, "edition": platform.win32_edition() or "not_recorded",
            "workstation": version.product_type == 1, "architecture": platform.machine()}


def refusal(windows: dict, elevated: bool, hosted: bool) -> str | None:
    """Why this is not a W1 machine and window. A hosted rehearsal may differ, and says so."""
    if hosted:
        return None
    if not windows["workstation"] or windows["build"] < 22000:
        return "use Windows 11"
    if elevated:
        return "open an ordinary window, not an administrator one"
    return None


def verdict(results: list[dict]) -> str:
    statuses = {result["status"] for result in results}
    return "passed" if statuses == {"passed"} else "incomplete" if statuses == {"passed", "not_run"} else "failed"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--output", type=Path, required=True, help="write the receipt to this new file")
    parser.add_argument("--hosted-rehearsal", action="store_true",
                        help="CI only: allow an elevated Windows Server runner and mark the receipt as a rehearsal")
    args = parser.parse_args(argv)
    if sys.platform != "win32":
        print("windows_owned_receipt: run on Windows 11 x64.", file=sys.stderr)
        return 2
    try:
        if (platform.python_implementation() != "CPython"
                or not _setup.supported_profile(sys.platform, platform.machine(), sys.version_info[:2])):
            raise ValueError("use standard 64-bit Python 3.13")
        windows, elevated = windows_identity(), _setup.elevated(sys.platform)
        if reason := refusal(windows, elevated, args.hosted_rehearsal):
            raise ValueError(reason)
        if args.output.exists() or args.output.is_symlink():
            raise ValueError("--output already exists; choose a new file name")
        if _git("status", "--porcelain", "--untracked-files=no"):
            raise ValueError("this checkout has changed files; a receipt names one exact commit")
        commit = _git("rev-parse", "--verify", "HEAD")
        with tempfile.TemporaryDirectory(prefix="megalodon-w1-", ignore_cleanup_errors=True) as directory:
            workspace = Path(directory).resolve()
            if not local_ntfs(workspace):
                raise ValueError("the temporary folder is not on a local NTFS drive")
            source = export_commit(workspace, commit)
            matrix = json.loads((source / MATRIX).read_text(encoding="utf-8"))
            results = run_checks(source, workspace, matrix, lambda text: print(f">> {text}", file=sys.stderr),
                                 (lambda text: print(text, file=sys.stderr)) if args.hosted_rehearsal else None)
        receipt = {
            "schema": SCHEMA, "commit": commit, "tree": _git("rev-parse", "--verify", "HEAD^{tree}"),
            "kind": "hosted rehearsal, not an owned PC" if args.hosted_rehearsal else "owned PC",
            "windows": windows, "elevated": elevated, "python": platform.python_version(),
            "temporary_folder_removed": not Path(directory).exists(),
            "result": verdict(results), "checks": results, "not_run": list(NOT_RUN),
            "scope": "Windows core receipt for one commit; not platform acceptance or a catalog change",
        }
        with args.output.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    except (OSError, ValueError, AttributeError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        # Only this tool's own messages are safe to show whole; an OSError can name a private path.
        message = str(exc) if type(exc) is ValueError else type(exc).__name__
        print(f"RESULT: STOPPED\nwindows_owned_receipt: {message}", file=sys.stderr)
        return 2
    print(f"RESULT: {receipt['result'].upper()}")
    for result in results:
        if result["status"] != "passed":
            print(f"  {result['case']}: {result['status']}")
    return 0 if receipt["result"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
