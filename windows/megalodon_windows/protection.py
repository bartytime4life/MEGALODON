"""Windows protection status and operator-initiated ET Open updates."""
from __future__ import annotations

from datetime import datetime
import json
import os
from pathlib import Path
import subprocess
import time

from megalodon.execution_boundary import require_effects_allowed

POWERSHELL = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
BOOT_STATUS = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "MEGALODON Boot Monitor" / "status.json"
UPDATE_STATUS = BOOT_STATUS.with_name("update.json")
REFRESH_SCRIPT = BOOT_STATUS.with_name("Refresh-BootRules.ps1")
# Only the fixed, administrator-installed updater runs elevated. No window
# inputs, arbitrary paths, or downloaded commands cross the UAC boundary.
RUN_UPDATE = r"""
$ErrorActionPreference = 'Stop'
try {
  $base = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'MEGALODON Boot Monitor'
  $scriptPath = Join-Path $base 'Refresh-BootRules.ps1'
  $arguments = '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File ' + [char]34 + $scriptPath + [char]34 + ' -Manual'
  $job = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $arguments -WorkingDirectory $base -Verb RunAs -WindowStyle Hidden -PassThru -Wait
  exit $job.ExitCode
} catch {
  if ($_.Exception.GetBaseException().NativeErrorCode -eq 1223) { exit 1223 }
  exit 1
}
"""
READ_DEFENDER = r"""
$ErrorActionPreference = 'Stop'
$prefs = Get-MpPreference
$status = Get-MpComputerStatus
$blocked = @()
$readable = $true
try {
  $blocked = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1126; StartTime=(Get-Date).AddDays(-1)} -MaxEvents 50 | ForEach-Object {
    [DateTimeOffset]::new($_.TimeCreated).ToUnixTimeSeconds()
  })
} catch {
  if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {$readable = $false}
}
@{
  mode = [int]$prefs.EnableNetworkProtection
  ready = [bool]($status.AMRunningMode -eq 'Normal' -and $status.RealTimeProtectionEnabled -and $status.BehaviorMonitorEnabled -and $prefs.MAPSReporting)
  readable = $readable
  blocked = $blocked
} | ConvertTo-Json -Compress
"""


def read_update():
    try:
        with UPDATE_STATUS.open("rb") as stream:
            data = stream.read(65537)
        if len(data) <= 65536:
            record = json.loads(data)
            if isinstance(record, dict):
                return record
    except (OSError, ValueError, RecursionError):
        pass
    return {}


class RuleUpdate:
    """Keep an approved refresh independent of window sampling and tab changes."""

    def __init__(self):
        self.process = None
        self.message = ""
        self.succeeded = False

    def start(self):
        require_effects_allowed()
        if self.process is not None:
            return
        self.succeeded = False
        if not REFRESH_SCRIPT.is_file():
            self.message = "Install MEGALODON with protection enabled to update ET Open."
            return
        self.previous = read_update().get("checkedUtc")
        try:
            self.process = subprocess.Popen(
                [str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command", RUN_UPDATE],
                cwd=POWERSHELL.parent, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
        except OSError:
            self.message = "Could not start the updater. Check the Windows protection installation."
            return
        self.message = "Updating ET Open rules and indicators… Approve the Windows prompt if shown."

    def poll(self):
        if self.process is None:
            return
        code = self.process.poll()
        if code is None:
            return
        self.process = None
        if code == 1223:
            self.message = "Update canceled. Administrator approval is required."
        elif code == 2:
            self.message = "Another rule update is running. Check the Update row for its result."
        elif code:
            self.message = "Update failed. Check the Update row and try again."
        else:
            record = read_update()
            self.message = "Could not verify a new ET Open check. Try again."
            if record.get("result") != "Validated" or record.get("checkedUtc") == self.previous:
                return
            try:
                stamp = datetime.fromisoformat(record["checkedUtc"]).astimezone().strftime("%H:%M:%S")
                rules, indicators = int(record["rules"]), int(record["indicators"])
            except (KeyError, ValueError, TypeError, OverflowError, OSError):
                return
            result = "already current" if record.get("changed") is False else "validated"
            self.message = f"ET Open {result} at {stamp}  ·  {rules:,} rules  ·  {indicators} indicators"
            self.succeeded = True


def recent_groups(items, updated):
    """Group only bounded boot receipts. Keep no network identifiers."""
    if not isinstance(items, list) or len(items) > 20:
        raise ValueError("Invalid recent alert window")
    groups = {}
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("Invalid alert")
        sid, stamp, level = (item.get(key) for key in ("sid", "time", "severity"))
        if (type(sid) is not int or not 1 <= sid <= 4294967295
                or type(stamp) is not int or not 0 < stamp <= updated
                or type(level) is not int or not 0 <= level <= 255):
            raise ValueError("Invalid alert fields")
        groups.setdefault(sid, []).append((stamp, level))
    return {sid: tuple(sorted(events)) for sid, events in groups.items()}


def alert_title(sid):
    return f"SID {sid}" + (" · Potential SSH scan" if sid == 2001219 else "")


def listener_context(snapshot):
    if snapshot is None:
        return "TCP 22 · snapshot unavailable"
    if any(row.state == "Listening" and row.port == 22 and row.proto in ("TCPv4", "TCPv6")
           for row in snapshot.endpoints):
        return "TCP 22 · listener observed"
    if any(gap.startswith("TCP") for gap in snapshot.gaps):
        return "TCP 22 · incomplete snapshot"
    return "TCP 22 · no listener observed"


def recurrence(events):
    """Ten equal time bins across the retained group, oldest first."""
    first, last = events[0][0], events[-1][0]
    if first == last:
        return (len(events),)
    counts = [0] * 10
    for stamp, _ in events:
        counts[min(9, (stamp - first) * 10 // (last - first))] += 1
    return tuple(counts)


class Protection:
    def __init__(self):
        self.process = None
        self.next = 0
        self.status = "Defender • checking"
        self.rows = []
        self.boot_rows = []
        self.alert_details = {}
        self.receipt_issue = False
        self.boot = self.update = self.defender = None

    def read_boot(self):
        self.boot_rows = []
        self.alert_details = {}
        self.receipt_issue = False
        self.boot = self.update = None
        try:
            update = read_update()
            if update:
                stamp = datetime.fromisoformat(update["attemptUtc"]).astimezone().strftime("%m-%d %H:%M")
                result = str(update["result"])
                summary = f"{result} · {int(update['rules']):,} rules · {int(update['indicators'])} destination indicators"
                self.boot_rows.append((stamp, "Update", "ET Open", summary, "—", "—"))
                if update.get("publishedUtc"):
                    published = datetime.fromisoformat(update["publishedUtc"]).astimezone().strftime("%Y-%m-%d %H:%M")
                    self.boot_rows.append((stamp, "Feed", "ET Open", f"Publisher timestamp {published}", "—", "—"))
                self.update = dict(result=result[:80], attempt=update["attemptUtc"], checked=update.get("checkedUtc"),
                                   published=update.get("publishedUtc"), rules=int(update["rules"]),
                                   indicators=int(update["indicators"]))
        except (OSError, ValueError, TypeError, KeyError, OverflowError):
            pass
        try:
            if BOOT_STATUS.stat().st_size > 65536:
                return
            state = json.loads(BOOT_STATUS.read_text(encoding="utf-8"))
            if not isinstance(state, dict):
                return
            updated = int(state["timestamp"])
            stamp = datetime.fromtimestamp(updated).strftime("%H:%M:%S")
            age = time.time() - updated
            if not 0 <= age < 45:
                self.boot_rows.insert(0, (stamp, "Unknown", "Boot monitor", "Status is stale", "—", "—"))
                self.boot = dict(fresh=False, at=updated)
                return
            summary = (f"{state['state']} · {int(state['packets']):,} packets · "
                       f"{int(state['alerts']):,} alerts · {int(state['active'])} active firewall rules")
            self.boot_rows[:0] = [(stamp, "Status", "Boot monitor", summary, "—", "—"),
                                 (stamp, "Policy", "Windows Firewall", str(state["policy"])[:150], "—", "—")]
            self.boot = dict(fresh=True, at=updated, state=str(state["state"])[:80], packets=int(state["packets"]),
                             alerts=int(state["alerts"]), active=int(state["active"]), policy=str(state["policy"])[:150])
            for key in ("blocks", "dropped"):
                value = state.get(key)
                if type(value) is int and 0 <= value <= 2**53 - 1:
                    self.boot[key] = value
            for item in state["last"][:20]:
                when = datetime.fromtimestamp(int(item["time"])).strftime("%H:%M:%S")
                self.boot_rows.append((when, "Rule applied", "Windows Firewall",
                    f"Temporary outbound rule · SID {int(item['sid'])}",
                    "—", f"{item['address']}:{int(item['port'])}"))
            try:
                receipts = state.get("recent_alerts", [])
                groups = recent_groups(receipts, updated)
                # The boot writer prepends each receipt. Sorting a reversed clock hides the gap.
                self.receipt_issue = any(a["time"] < b["time"] for a, b in zip(receipts, receipts[1:], strict=False))
            except ValueError:
                self.receipt_issue = True
                self.boot_rows.append((stamp, "Unknown", "Boot Suricata",
                                       "Recent alert data invalid", "—", "—"))
                return
            for sid, events in sorted(groups.items(), key=lambda pair: pair[1][-1][0], reverse=True):
                when = datetime.fromtimestamp(events[-1][0]).strftime("%H:%M:%S")
                levels = {level for _, level in events}
                level = str(events[-1][1]) if len(levels) == 1 else "mixed"
                row = (when, f"×{len(events)}", "Boot Suricata",
                       f"{alert_title(sid)} · sev {level}", "—", "—")
                self.boot_rows.append(row)
                self.alert_details[row] = (sid, events)
        except (OSError, ValueError, TypeError, KeyError, OverflowError):
            pass

    def close(self):
        if self.process:
            if self.process.poll() is None:
                self.process.terminate()
            self.process.communicate(timeout=4)
            self.process = None

    def result(self, state):
        mode = {0: "Off", 1: "Block", 2: "Audit", 6: "Warn"}.get(state["mode"], "Unknown")
        if mode == "Block" and state["ready"] is not True:
            mode = "Block • check prerequisites"
        self.status = "Defender • " + mode
        self.defender = dict(mode=mode, readable=state["readable"] is True, blocked=len(state["blocked"][:50]))
        stamp = datetime.now().strftime("%H:%M:%S")
        self.rows = [(stamp, "Policy", "Defender", "Network Protection • " + mode, "PC-wide", "All apps")]
        if not state["readable"]:
            self.rows.append((stamp, "Unknown", "Defender", "Event history unavailable", "—", "—"))
        for t in state["blocked"][:50]:
            self.rows.append((datetime.fromtimestamp(t).strftime("%H:%M:%S"), "Blocked",
                              "Defender", "Network Protection • event 1126", "—", "—"))

    def poll(self):
        require_effects_allowed()
        self.read_boot()
        now = time.monotonic()
        try:
            if self.process is None and now >= self.next:
                self.process = subprocess.Popen(
                    [str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command", READ_DEFENDER],
                    cwd=POWERSHELL.parent, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
                self.start = now
                self.next = now + 60
            if self.process:
                if self.process.poll() is None:
                    if now - self.start > 20:
                        raise ValueError("Defender status timeout")
                    return
                if self.process.returncode:
                    raise ValueError("Defender unavailable")
                raw = self.process.communicate()[0]
                self.process = None
                self.result(json.loads(raw))
        except (OSError, ValueError, KeyError, TypeError, OverflowError):
            self.close()
            self.status = "Defender • unverified"
            self.defender = None
            self.rows = []
            self.next = now + 60
