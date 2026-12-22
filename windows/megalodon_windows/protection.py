"""Read Defender policy and verified network block events without handling URLs."""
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


class Protection:
    def __init__(self):
        self.process = None
        self.next = 0
        self.status = "Defender • checking"
        self.rows = []
        self.boot_rows = []

    def read_boot(self):
        self.boot_rows = []
        try:
            if UPDATE_STATUS.stat().st_size <= 65536:
                update = json.loads(UPDATE_STATUS.read_text(encoding="utf-8"))
                stamp = datetime.fromisoformat(update["attemptUtc"]).astimezone().strftime("%m-%d %H:%M")
                result = str(update["result"])
                summary = f"{result} · {int(update['rules']):,} rules · {int(update['indicators'])} destination indicators"
                self.boot_rows.append((stamp, "Update", "ET Open", summary, "—", "—"))
                if update.get("publishedUtc"):
                    published = datetime.fromisoformat(update["publishedUtc"]).astimezone().strftime("%Y-%m-%d %H:%M")
                    self.boot_rows.append((stamp, "Feed", "ET Open", f"Publisher timestamp {published}", "—", "—"))
        except (OSError, ValueError, TypeError, KeyError, OverflowError):
            pass
        try:
            if BOOT_STATUS.stat().st_size > 65536:
                return
            state = json.loads(BOOT_STATUS.read_text(encoding="utf-8"))
            updated = int(state["timestamp"])
            stamp = datetime.fromtimestamp(updated).strftime("%H:%M:%S")
            age = time.time() - updated
            if not 0 <= age < 45:
                self.boot_rows.insert(0, (stamp, "Unknown", "Boot monitor", "Status is stale", "—", "—"))
                return
            summary = (f"{state['state']} · {int(state['packets']):,} packets · "
                       f"{int(state['alerts']):,} alerts · {int(state['active'])} active firewall rules")
            self.boot_rows[:0] = [(stamp, "Status", "Boot monitor", summary, "—", "—"),
                                 (stamp, "Policy", "Windows Firewall", str(state["policy"])[:150], "—", "—")]
            for item in state["last"][:20]:
                when = datetime.fromtimestamp(int(item["time"])).strftime("%H:%M:%S")
                self.boot_rows.append((when, "Rule applied", "Windows Firewall",
                    f"Temporary outbound rule · SID {int(item['sid'])}",
                    "—", f"{item['address']}:{int(item['port'])}"))
            for item in state.get("recent_alerts", [])[:20]:
                when = datetime.fromtimestamp(int(item["time"])).strftime("%H:%M:%S")
                self.boot_rows.append((when, "Alert", "Boot Suricata",
                    f"SID {int(item['sid'])} · severity {int(item['severity'])}", "—", "—"))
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
            self.rows = []
            self.next = now + 60
