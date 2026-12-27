"""Exercise the real Windows PowerShell bridge with a synthetic local reader."""

import subprocess
import sys

import pytest

from megalodon import windows_history as history


# Replace only COM activation. The argument vector, timeout, offline switch,
# truncation, projections, count checks and Python parser stay on the real path.
_FIXTURE = r"""
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -ne 5) { exit 3 }
$reader = [pscustomobject]@{Online=$true}
$reader | Add-Member ScriptMethod GetTotalHistoryCount { return 70 }
$reader | Add-Member ScriptMethod QueryHistory {
    param($start, $count)
    if ($this.Online -or $start -ne 0 -or $count -ne 64) { throw 'unexpected query' }
    for ($i=0; $i -lt $count; $i++) {
        $title = 'Private fixture title'
        if ($i -eq 0) { $title += ' (kb2345678)' }
        if ($i -eq 1) { $title += ' KB1234567 KB2345678' }
        [pscustomobject]@{
            Title=$title
            UpdateIdentity=[pscustomobject]@{UpdateID='12345678-1234-1234-1234-123456789abc';RevisionNumber=4}
            Date=([datetime]'2026-01-10').AddMinutes(-$i)
            Operation=1
            ResultCode=2
        }
    }
}
"""


def _synthetic_program():
    prefix, marker, body = history._HISTORY.partition("$reader.Online = $false")
    assert marker and "Microsoft.Update.Session" in prefix and "QueryHistory" in body
    program = _FIXTURE + marker + body
    assert "Activator" not in program and "Microsoft.Update.Session" not in program
    return program


def test_projection_fixture_has_no_live_session():
    assert "GetTotalHistoryCount" in _synthetic_program()


@pytest.mark.skipif(sys.platform != "win32", reason="Requires Windows PowerShell 5.1")
def test_native_powershell_projection(monkeypatch):
    monkeypatch.setattr(history, "_HISTORY", _synthetic_program())
    raw = history._read()
    assert b"Private" not in raw and len(raw) <= 8192
    total, rows = history._parse(raw)
    assert total == 70 and len(rows) == 64
    assert [r["kb"] for r in rows[:3]] == ["KB2345678", "?", "-"]
    assert rows[0]["operation"] == "INSTALL" and rows[0]["result"] == "SUCCEEDED"
    assert rows[0]["date"] == "2026-01-10T00:00:00"
    assert rows[0]["revision"] == 4
    monkeypatch.setattr(history, "_HISTORY", history._HISTORY.replace(
        "if ($this.Online", "return @()\n    if ($this.Online"))
    with pytest.raises(subprocess.CalledProcessError) as failure:
        history._read()
    assert failure.value.returncode == 2
