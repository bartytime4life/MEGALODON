"""Operator-only local evidence. Never invoked by the dashboard or a scheduler."""

import argparse
from datetime import datetime, timezone
import json
import re
import subprocess
import sys

from . import execution_boundary


def _release():
    with open("/etc/os-release", "rb") as stream:
        raw = stream.read(8193)
    if len(raw) > 8192:
        return None
    fields = {}
    for line in raw.decode("utf-8").splitlines():
        key, _, value = line.partition("=")
        if key in ("ID", "VERSION_CODENAME"):
            if key in fields or not re.fullmatch(r'[a-z]+|"[a-z]+"', value):
                return None
            fields[key] = value.strip('"')
    return fields.get("VERSION_CODENAME") if fields.get("ID") == "ubuntu" else None


def _installed(binary, arch):
    from .ubuntu_checks import _read

    columns = "${Package}\t${Architecture}\t${Status}\t${source:Package}\t${source:Version}\t${Version}\n"
    argv = ["/usr/bin/dpkg-query", "--show", "--showformat=" + columns, "--", binary + ":" + arch]
    with subprocess.Popen(argv, cwd="/", env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        try:
            return _read(process)
        finally:
            if process.poll() is None:
                process.kill()


def ubuntu(release, binary, arch, source, version):
    """Compare one installed binary's source identity against an operator-reviewed row."""
    if not (re.fullmatch("[a-z]{1,24}", release) and re.fullmatch("[a-z0-9][a-z0-9-]{0,23}", arch)
            and all(re.fullmatch(r"[a-z0-9][a-z0-9+.\-]{0,95}", name) for name in (binary, source))
            and re.fullmatch(r"[A-Za-z0-9.+:~_-]{1,120}", version)):
        return {"state": "UNKNOWN", "reason": "Invalid package identity or version"}
    execution_boundary.require_effects_allowed()
    if sys.platform != "linux" or _release() != release:
        return {"state": "UNKNOWN", "reason": "Ubuntu release not confirmed"}
    value = _installed(binary, arch)
    if not value or not value.endswith("\n") or value.count("\n") != 1:
        return {"state": "UNKNOWN", "reason": "One installed package record required"}
    fields = value[:-1].split("\t")
    if (len(fields) != 6 or fields[:4] != [binary, arch, "install ok installed", source]
            or not all(re.fullmatch(r"[A-Za-z0-9.+:~_-]{1,120}", v) for v in fields[4:])):
        return {"state": "UNKNOWN", "reason": "Installation, architecture or source not confirmed"}
    return {"state": "VERIFIED" if fields[4] == version else "REVIEW_REQUIRED",
            "scope": "Exact installed source version for one binary only",
            "evidence": "dpkg-query", "release": release, "binary": binary, "architecture": arch,
            "source": source, "expected_source_version": version, "observed_source_version": fields[4],
            "binary_version": fields[5]}


def windows(kb=None, replacement=None, expected_build=None):
    """Compare the running build with read-only Windows version metadata."""
    execution_boundary.require_effects_allowed()
    if sys.platform != "win32":
        return {"state": "UNKNOWN", "reason": "Windows required"}
    import winreg

    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                        0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        build, kind = winreg.QueryValueEx(key, "CurrentBuildNumber")
        revision, revision_kind = winreg.QueryValueEx(key, "UBR")
    if (kind != winreg.REG_SZ or revision_kind != winreg.REG_DWORD or type(revision) is not int
            or not 0 <= revision <= 4294967295 or build != str(sys.getwindowsversion().build)):
        return {"state": "UNKNOWN", "reason": "Build or revision not confirmed"}
    if any(value is not None for value in (kb, replacement, expected_build)):
        if kb is None:
            return {"state": "UNKNOWN", "reason": "Specify the original KB"}
        from .windows_history import review

        return review(f"{build}.{revision}", kb, replacement, expected_build)
    return {"state": "REVIEW_REQUIRED", "evidence": "Windows CurrentVersion",
            "scope": "OS build only, no KB or servicing conclusion", "build": f"{build}.{revision}"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="platform", required=True)
    check = commands.add_parser("ubuntu", help="Check one binary against a reviewed Ubuntu source row")
    for key in ("release", "binary", "arch", "source", "version"):
        check.add_argument(key)
    win = commands.add_parser("windows", allow_abbrev=False, help="Read OS build and optionally inspect local update history")
    mode = win.add_mutually_exclusive_group()
    mode.add_argument("--defender", action="store_true", help="Read security intelligence version and time")
    mode.add_argument("--store", action="store_true", help="List up to 128 current-user Store-signed packages")
    mode.add_argument("--board", action="store_true", help="Read board maker, model and revision")
    mode.add_argument("--compare-board", nargs=4, metavar=("MAKER", "MODEL", "REVISION", "REF"),
                      help="Compare board identity with a manually reviewed supplier record")
    mode.add_argument("--kb", help="Exact KB label to look for in recent history")
    win.add_argument("--replacement", help="Supplier-documented cumulative replacement KB to compare")
    win.add_argument("--expected-build", help="Exact build.revision for the proposed replacement")
    args = parser.parse_args(argv)
    try:
        if args.platform == "ubuntu":
            result = ubuntu(args.release, args.binary, args.arch, args.source, args.version)
        elif args.defender or args.store or args.board or args.compare_board:
            if args.replacement is not None or args.expected_build is not None:
                parser.error("replacement options require --kb")
            from .windows_inventory import collect

            channel = "defender" if args.defender else "store" if args.store else "board"
            result = collect(channel, args.compare_board)
        else:
            result = windows(args.kb, args.replacement, args.expected_build)
    except execution_boundary.Stage0Denied:
        result = {"state": "DENY", "reason": "Stage 0 prohibits local collection"}
    except (OSError, UnicodeError, subprocess.SubprocessError, ImportError):
        result = {"state": "UNKNOWN", "reason": "Local evidence unavailable"}
    result.update(observed_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  restart="UNKNOWN", remediation="UNKNOWN")
    print(json.dumps(result, sort_keys=True))
    return 0 if result["state"] in ("VERIFIED", "REVIEW_REQUIRED") else 1


if __name__ == "__main__":
    raise SystemExit(main())
