"""Single-pass Windows workstation observation. No writes except explicit report output."""

import argparse
from datetime import datetime, timezone
import json
import platform
import re
import subprocess
import sys

from . import execution_boundary, maintenance_check, windows_components, windows_history, windows_inventory


def _stamp():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _machine():
    record = maintenance_check.windows()
    if "build" not in record:
        return None
    return [record["build"], platform.win32_edition() or "Unknown", platform.machine(),
            platform.python_version()]


def _registry(path, names):
    import winreg

    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        rows = [winreg.QueryValueEx(key, name) for name in names]
    if any(kind != winreg.REG_SZ for _, kind in rows):
        return None
    return [value.strip() for value, _ in rows]


def _restart():
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
                            0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY):
            return ["PRESENT"]
    except FileNotFoundError:
        return ["NOT_SEEN"]


def _display():
    # Installed class registrations can outlive the physical adapter.
    import winreg

    path = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ) as key:
        count = winreg.QueryInfoKey(key)[0]
        if count > 32:
            return None
        names = [winreg.EnumKey(key, i) for i in range(count)]
    rows = []
    for name in names:
        if re.fullmatch("[0-9]{4}", name):
            pair = _registry(path + "\\" + name, ["DriverDesc", "DriverVersion"])
            if not pair or len(rows) >= 8:
                return None
            rows.append(pair)
    return rows or None


def _history():
    total, events = windows_history._parse(windows_history._read())
    return [total, [[e["date"], e["kb"], e["operation"], e["result"]] for e in events]]


def _inventory(channel):
    record = windows_inventory.collect(channel)
    if record["state"] != "REVIEW_REQUIRED":
        return None
    if channel == "store":
        rows = [[p["family"], p["version"]] for p in record["packages"]]
        if len({tuple(row) for row in rows}) != len(rows):
            return None
        return [record["truncated"], rows]
    if channel == "defender":
        return [record["intelligence_version"], record["last_updated_utc"]]
    return [record["manufacturer"], record["model"], record["revision"], record["comparison"]]


def _bounded(value, extended=False):
    if isinstance(value, str):
        if extended:
            return value == "?" or bool(windows_components._safe(value, 80))
        return bool(re.fullmatch(r"[A-Za-z0-9 ._+()/:?-]{1,96}", value))
    if isinstance(value, list):
        return len(value) <= (512 if extended else 128) and all(_bounded(item, extended) for item in value)
    return type(value) in (bool, int)


def _observe(read, extended=False):
    try:
        value = read()
        return ["PASS", value] if value is not None and _bounded(value, extended) else ["UNKNOWN", None]
    except execution_boundary.Stage0Denied:
        raise
    except (OSError, ImportError, subprocess.TimeoutExpired):
        return ["UNAVAILABLE", None]
    except (ValueError, subprocess.SubprocessError, OverflowError):
        return ["FAIL", None]


def snapshot(device, *, basic=False):
    if not re.fullmatch("[A-Za-z][A-Za-z0-9_-]{0,31}", device):
        raise ValueError("Use a short device alias")
    execution_boundary.require_effects_allowed()
    if sys.platform != "win32" or sys.getwindowsversion().product_type != 1 or sys.getwindowsversion().build < 22000:
        raise ValueError("Windows 11 workstation required")
    checks = {
        "system": _machine,
        "cpu": lambda: _registry(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", ["ProcessorNameString"]),
        "display": _display,
        "board": lambda: _inventory("board"),
        "bios": lambda: _registry(r"HARDWARE\DESCRIPTION\System\BIOS", ["BIOSVersion"]),
        "defender": lambda: _inventory("defender"),
        "store": lambda: _inventory("store"),
        "history": _history,
        "restart": _restart,
    }
    if not basic:
        checks.update(memory=windows_components.memory, apps=windows_components.applications,
                      devices=windows_components.devices)
    observed = {name: _observe(read, name in ("apps", "devices")) for name, read in checks.items()}
    return dict(schema="megalodon-maintenance-1" if basic else "megalodon-maintenance-2", platform="windows", device=device, observed=_stamp(), checks=observed)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--device", required=True, help="Short alias, never a hostname or serial")
    parser.add_argument("--save", action="store_true", help="Create one new timestamped report in the current folder")
    parser.add_argument("--basic", action="store_true", help="Skip extended inventory and emit a legacy v1 report")
    args = parser.parse_args(argv)
    try:
        result = snapshot(args.device, basic=args.basic)
        data = json.dumps(result, separators=(",", ":"), allow_nan=False).encode("ascii")
        if len(data) > (32768 if args.basic else 262144):
            raise ValueError
        if args.save:
            name = "Maintenance-" + result["observed"].replace(":", "") + ".json"
            with open(name, "xb") as stream:
                stream.write(data)
            print("Saved", name)
            for key, (status, _) in result["checks"].items():
                print(key.ljust(12), status)
            print("PASS means data was read. Review the report locally. Patch status remains unknown.")
        else:
            print(data.decode("ascii"))
    except execution_boundary.Stage0Denied:
        parser.exit(1, "DENY: Stage 0 blocks collection.\n")
    except (OSError, ValueError):
        parser.exit(1, "No usable report. Check Windows 11, device alias and output folder. Existing files are preserved.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
