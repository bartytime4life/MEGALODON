"""Bounded, one-shot Windows Update Agent history. No search, download or install."""

from datetime import datetime
from pathlib import Path
import re
import subprocess

from . import execution_boundary

# No operator values enter this program. Emit an ASCII projection, never event
# titles, URLs, users or descriptions. QueryHistory returns newest entries first.
_HISTORY = r"""
$ErrorActionPreference = 'Stop'
$session = [Activator]::CreateInstance([type]::GetTypeFromProgID('Microsoft.Update.Session'))
$reader = $session.CreateUpdateSearcher()
$reader.Online = $false
$total = $reader.GetTotalHistoryCount()
$count = [Math]::Min([int]$total, 64)
[Console]::WriteLine([string]$total)
if ($count -gt 0) {
    $rows = $reader.QueryHistory(0, $count)
    if ($rows.Count -ne $count) { exit 2 }
    foreach ($row in $rows) {
        $title = [string]$row.Title
        if ($title.Length -gt 1024) { exit 2 }
        $ids = [regex]::Matches($title.ToUpperInvariant(), '\bKB[0-9]{6,8}\b')
        $kb = '-'
        if ($ids.Count -eq 1) { $kb = $ids[0].Value }
        if ($ids.Count -gt 1) { $kb = '?' }
        $identity = $row.UpdateIdentity
        $guid = [guid]::Parse($identity.UpdateID).ToString('D')
        $when = $row.Date.ToString('yyyy-MM-ddTHH:mm:ss', [cultureinfo]::InvariantCulture)
        [Console]::WriteLine(('{0}|{1}|{2}|{3}|{4}|{5}' -f $when, $guid,
            [int]$identity.RevisionNumber, [int]$row.Operation, [int]$row.ResultCode, $kb))
    }
}
if ($reader.GetTotalHistoryCount() -ne $total) { exit 2 }
"""

_KB = r"KB[0-9]{6,8}"
_ROW = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})\|"
    r"([a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12})\|([0-9]{1,10})\|([12])\|([0-5])\|"
    r"(KB[0-9]{6,8}|-|\?)"
)
_RESULTS = ("NOT_STARTED", "IN_PROGRESS", "SUCCEEDED", "PARTIAL", "FAILED", "ABORTED")


def _system_directory():
    import ctypes

    buffer = ctypes.create_unicode_buffer(32768)
    size = ctypes.windll.kernel32.GetSystemDirectoryW(buffer, len(buffer))
    if not 0 < size < len(buffer):
        raise OSError("System directory unavailable")
    return Path(buffer.value)


def _read(channel="history"):
    execution_boundary.require_effects_allowed()
    script = _HISTORY
    if channel != "history":
        from .windows_inventory import _DEFENDER, _STORE

        from .windows_components import _HARDWARE

        script = {"defender": _DEFENDER, "store": _STORE, "hardware": _HARDWARE}[channel]
    system = _system_directory()
    program = system / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    result = subprocess.run(
        [str(program), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
        cwd=system, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=12, check=True, creationflags=subprocess.CREATE_NO_WINDOW,
    )
    return result.stdout


def _parse(raw):
    if len(raw) > 8192:
        raise ValueError
    header, *lines = raw.decode("ascii").splitlines()
    if not re.fullmatch(r"[0-9]{1,10}", header) or len(lines) != min(int(header), 64):
        raise ValueError
    events = []
    for line in lines:
        match = _ROW.fullmatch(line)
        if not match:
            raise ValueError
        date, guid, revision, operation, result, kb = match.groups()
        datetime.fromisoformat(date)
        if guid == "00000000-0000-0000-0000-000000000000" or int(revision) > 2147483647:
            raise ValueError
        if events and date > events[-1]["date"]:
            raise ValueError
        events.append(dict(date=date, update_id=guid, revision=int(revision),
                           operation="INSTALL" if operation == "1" else "UNINSTALL",
                           result=_RESULTS[int(result)], kb=kb))
    return int(header), events


def _event(events, kb):
    matches = [event for event in events if event["kb"] == kb]
    if not matches:
        return {"kb": kb, "finding": "NO_EXACT_LABEL_IN_WINDOW"}
    latest = matches[0]
    if (len({e["update_id"] for e in matches}) != 1
            or any(e["update_id"] == latest["update_id"] and e["kb"] != kb for e in events)
            or (len(matches) > 1 and matches[1]["date"] == latest["date"])):
        return {"kb": kb, "finding": "AMBIGUOUS"}
    return {**latest, "finding": "HISTORY_ONLY"}


def review(build, kb, replacement=None, expected_build=None):
    """A reviewed candidate relationship is an operator assertion, never inferred."""
    if (not re.fullmatch(_KB, kb) or (replacement is None) != (expected_build is None)
            or (replacement is not None and (
                not re.fullmatch(_KB, replacement) or replacement == kb
                or not re.fullmatch(r"[0-9]{4,6}\.[0-9]{1,10}", expected_build)))):
        return {"state": "UNKNOWN", "reason": "Invalid KB or incomplete replacement and build pair"}
    try:
        total, events = _parse(_read())
    except execution_boundary.Stage0Denied:
        raise
    except (ValueError, OSError, subprocess.SubprocessError):
        return {"state": "UNKNOWN", "build": build, "reason": "Local update history unavailable or inconsistent"}
    result = dict(state="REVIEW_REQUIRED", build=build, evidence="Windows Update Agent QueryHistory",
                  scope="Historical operations only. Current installation and supersedence unknown.",
                  examined=len(events), truncated=total > len(events),
                  unlabelled=sum(e["kb"] in ("-", "?") for e in events),
                  requested=_event(events, kb))
    requested = result["requested"]
    if requested["finding"] == "NO_EXACT_LABEL_IN_WINDOW":
        result["next"] = "Check older history and supplier replacements. Absence does not establish a missing update."
    elif requested["finding"] == "AMBIGUOUS":
        result["next"] = "Compare conflicting update identities and timestamps in Windows Update history."
    elif requested["operation"] == "UNINSTALL" or requested["result"] != "SUCCEEDED":
        result["next"] = "Review the latest removal or incomplete operation before planning further changes."
    else:
        result["next"] = "Check restart status and current servicing state. History alone cannot confirm a current fix."
    if replacement:
        candidate = _event(events, replacement)
        consistent = (requested["finding"] != "AMBIGUOUS"
                      and candidate.get("operation") == "INSTALL" and candidate.get("result") == "SUCCEEDED"
                      and build == expected_build and candidate["date"] > requested.get("date", "")
                      and not any(e["kb"] == "?" for e in events))
        result.update(replacement=candidate, expected_build=expected_build,
                      relationship="OPERATOR_SUPPLIED", supersedence="UNKNOWN",
                      comparison="BUILD_AND_INSTALL_HISTORY_MATCH" if consistent else "INCONCLUSIVE")
        result["next"] = ("Confirm supplier coverage for this edition and architecture, then check pending restarts."
                          if consistent else "Recheck both KB records and the exact target build with the supplier.")
    return result
