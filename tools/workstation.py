"""Local workstation validation. Run with the installed Python -IB."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from html.parser import HTMLParser
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import statistics
import subprocess
import sys
import tempfile
import time

if __name__ == "__main__":
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        sys.exit("Use python -IB tools/workstation.py")
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import megalodon_tester as tester
else:
    from tools import megalodon_tester as tester

BASE = "4a6a038b1308356edc96422aa53ff63d598f1a98"
DURATIONS = dict(recovery=3, smoke=300, quick=900, standard=3600, extended=14400,
                 workday=28800, overnight=43200, daily=86400, weekend=259200, weekly=604800)
PROFILES = ("check", "desktop", "ai", "scale", *DURATIONS)


class Controls(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = Counter()
        self.items = []

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if fields.get("id"):
            self.ids[fields["id"]] += 1
        if tag in ("button", "input", "select", "textarea", "a"):
            self.items.append({"tag": tag, "id": fields.get("id"), "disabled": "disabled" in fields})


def markup(directory):
    from megalodon.dashboard import INDEX_HTML
    parser = Controls()
    parser.feed(INDEX_HTML)
    parser.close()
    (directory / "controls.json").write_text(json.dumps(parser.items, indent=2), encoding="utf-8")
    duplicates = sum(n > 1 for n in parser.ids.values())
    missing = {"ingestion-runs-panel", "ingestion-runs-retry", "analysis-summary"} - parser.ids.keys()
    return dict(check="Installed HUD markup", state="FAIL" if duplicates or missing or not parser.items else "PASS",
                detail="Static control inventory and three required IDs only. Browser interactions untested.",
                metrics=dict(controls=len(parser.items), duplicate_ids=duplicates, missing_ids=len(missing)))


def startup(directory):
    samples = []
    for _ in range(5):
        start = time.monotonic()
        proc = subprocess.run([sys.executable, "-IB", "-m", "megalodon", "--help"],
                              cwd=directory, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        if proc.returncode or b"usage:" not in proc.stdout.lower():
            return dict(check="CLI startup", state="FAIL", detail="Installed CLI did not return usage.")
        samples.append(round((time.monotonic() - start) * 1000, 2))
    return dict(check="CLI startup", state="PASS", detail="Five fresh processes. OS caches retained. No GUI launch.",
                metrics=dict(first_ms=samples[0], min_ms=min(samples), max_ms=max(samples),
                             median_ms=statistics.median(samples), mean_ms=round(statistics.mean(samples), 2)))


def eligible(report, expected):
    return (bool(re.fullmatch("[a-f0-9]{64}", report.get("package_sha256", "")))
            and (expected is None or expected == report["package_sha256"])
            and all(any(c["check"] == name and c["state"] == "PASS" for c in report["checks"])
                    for name in ("Installed wheel", "AI release policy"))
            and not any(c["state"] == "FAIL" and c["check"] == "Build comparison" for c in report["checks"]))


def snapshot(directory, report):
    temp = directory / "pending.json"
    temp.write_text(json.dumps(report, indent=2, allow_nan=False), encoding="utf-8")
    temp.replace(directory / "receipt.json")


def main():
    import workstation_hardware
    import workstation_report
    import workstation_soak
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("profile", choices=PROFILES, nargs="?", default="check")
    parser.add_argument("--expect-package", type=str)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--previous", type=Path)
    args = parser.parse_args()
    if sys.version_info < (3, 11):
        parser.error("Use Python 3.11 or newer.")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        parser.error("Run as a regular user.")
    if args.expect_package is not None and not re.fullmatch("[0-9a-f]{64}", args.expect_package):
        parser.error("Expected 64 lowercase hex digits.")
    if (args.profile == "scale" or args.profile in DURATIONS) and args.output is None:
        parser.error("Use --output to choose a trusted test volume.")
    root = (args.output or Path.cwd()).resolve(strict=True)
    if not root.is_dir():
        parser.error("Select an existing output directory.")
    if os.name == "posix":
        os.umask(0o077)
    directory = Path(tempfile.mkdtemp(prefix="MEGALODON-validation-", dir=root))
    print("Results", directory, flush=True)
    start = time.monotonic()
    profile = args.profile
    report = dict(schema="workstation-v1", started_utc=datetime.now(timezone.utc).isoformat(),
                  source_sha=BASE, platform=platform.platform(), python=platform.python_version(),
                  profile=profile, acceptance_authority=False, checks=[], result="INCOMPLETE")
    report["tool_sha256"] = {Path(f.__file__).name: hashlib.sha256(Path(f.__file__).read_bytes()).hexdigest()
                             for f in (sys.modules[__name__], tester, workstation_hardware,
                                       workstation_report, workstation_soak)}
    rows = report["checks"]
    previous = None

    def step(label, action):
        print("•", label, flush=True)
        before = time.monotonic()
        try:
            data = action()
            if isinstance(data, dict):
                data = [data]
            if not data or any(not r.get("check") or not r.get("state") for r in data):
                raise ValueError
            rows.extend(data)
        except Exception as exc:
            rows.append(dict(check=label, state="ERROR", detail=f"{type(exc).__name__}. Review prerequisites."))
        report.setdefault("stage_ms", {})[label] = round(1000 * (time.monotonic() - before))
        snapshot(directory, report)

    def package():
        result = tester.run(fixtures=True, desktop=profile in ("desktop", "ai"),
                            test_ollama=profile == "ai", expect_package=args.expect_package)
        for key in ("version", "package_sha256"):
            if key in result:
                report[key] = result[key]
        checks = result["checks"]
        if profile in ("desktop", "ai"):
            for label in ("Running HUD", "Audit read", "Saved Ollama profile"):
                if not any(item["check"] == label or (label == "Audit read" and
                           item["check"].startswith("Audit ")) for item in checks):
                    checks.append(dict(check=label, state="BLOCKED", detail="Desktop prerequisite unavailable."))
        return checks

    snapshot(directory, report)
    tempfile.tempdir = str(directory)
    try:
        if args.previous:
            try:
                if not args.previous.is_file() or args.previous.stat().st_size > 1024**2:
                    raise ValueError
                old = json.loads(args.previous.read_text(encoding="utf-8"))
                if (old["schema"] != report["schema"] or old["result"] not in ("REVIEW", "COMPLETE")
                        or not isinstance(old["checks"], list) or not old["checks"]
                        or not all(isinstance(r["check"], str) and isinstance(r["state"], str)
                                   for r in old["checks"])):
                    raise ValueError
                previous = old
            except (KeyError, OSError, ValueError, TypeError, RecursionError):
                rows.append(dict(check="History", state="ERROR", detail="Cannot compare incomplete or invalid receipt."))
        step("Hardware baseline", lambda: workstation_hardware.run(directory))
        if sys.platform == "linux":
            step("Installed checks", package)
            if eligible(report, args.expect_package):
                step("Installed HUD markup", lambda: markup(directory))
                step("CLI startup", lambda: startup(directory))
                if profile in DURATIONS or profile == "scale":
                    step("SQLite control", lambda: workstation_soak.sqlite_control(directory, profile == "scale"))
                if profile in DURATIONS:
                    step("Synthetic endurance", lambda: workstation_soak.run(directory, DURATIONS[profile]))
            else:
                rows.append(dict(check="Extended checks", state="BLOCKED", detail="Verify installed wheel and UNBOUND policy."))
        else:
            rows.append(dict(check="Installed checks", state="BLOCKED", detail="Linux installed tester required. Inventory only."))
        report["result"] = "REVIEW" if any(c["state"] not in ("PASS", "SKIP") for c in rows) else "COMPLETE"
    except KeyboardInterrupt:
        rows.append(dict(check="Execution", state="CANCELLED", detail="Operator interrupted run. Partial results only."))
        report["result"] = "CANCELLED"
    report["elapsed_ms"] = round(1000 * (time.monotonic() - start))
    snapshot(directory, report)
    workstation_report.export(directory, report, previous)
    print(report["result"], dict(Counter(r["state"] for r in rows)), directory / "index.html")
    return 0 if report["result"] == "COMPLETE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
