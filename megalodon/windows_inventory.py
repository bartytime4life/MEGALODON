"""One optional Windows observation per invocation. No update or persistence path."""

from datetime import datetime, timezone
import re
import sys

from . import execution_boundary

# Only fixed local cmdlets. Do not render the full status or package objects.
_DEFENDER = r"""
$ErrorActionPreference = 'Stop'
$status = Defender\Get-MpComputerStatus
$stamp = $status.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
$version = [string]$status.AntivirusSignatureVersion
if ($version -notmatch '^[0-9.]{1,32}$') { exit 2 }
[Console]::WriteLine(('{0}|{1}' -f $version,$stamp))
"""

_STORE = r"""
$ErrorActionPreference = 'Stop'
$packages = @(Appx\Get-AppxPackage -PackageTypeFilter Main |
    Where-Object { [string]$_.SignatureKind -eq 'Store' } |
    Select-Object -First 129)
[Console]::WriteLine([string]$packages.Count)
foreach ($package in $packages) {
    $family = [string]$package.PackageFamilyName
    $version = [string]$package.Version
    if ($family -notmatch '^[A-Za-z0-9._-]{1,80}$' -or $version -notmatch '^[0-9.]{1,32}$') { exit 2 }
    [Console]::WriteLine(('{0}|{1}' -f $family,$version))
}
"""

_VERSION = r"[0-9]{1,5}(?:\.[0-9]{1,5}){3}"


def _defender(raw):
    if len(raw) > 80:
        raise ValueError
    version, stamp = raw.decode("ascii").rstrip("\r\n").split("|")
    if not re.fullmatch(_VERSION, version) or version == "0.0.0.0":
        raise ValueError
    updated = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    if updated.year < 2000 or updated > now:
        raise ValueError
    return dict(evidence="Get-MpComputerStatus", intelligence_version=version,
                last_updated_utc=stamp, age_hours=int((now - updated).total_seconds() // 3600),
                freshness="UNKNOWN", protection="UNKNOWN",
                next="Compare the timestamp with Protection updates. Check local policy before acting.")


def _store(raw):
    if len(raw) > 16384:
        raise ValueError
    header, *rows = raw.decode("ascii").splitlines()
    if header != str(len(rows)) or len(rows) > 129:
        raise ValueError
    packages = []
    for row in rows:
        family, version = row.split("|")
        if not re.fullmatch(r"[a-zA-Z0-9.-]{3,50}_[a-zA-Z0-9]{13}", family):
            raise ValueError
        if not re.fullmatch(_VERSION, version) or any(int(n) > 65535 for n in version.split(".")):
            raise ValueError
        packages.append(dict(family=family, version=version))
    return dict(evidence="Get-AppxPackage", scope="Current user, Store-signed main packages only",
                truncated=len(packages) > 128, packages=packages[:128],
                next="Match the app and publisher locally. Missing entries do not prove absence.")


def _identity(value):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 .(),+_/-]{0,79}", value) or value != value.strip():
        raise ValueError
    compact = re.sub("[^a-z0-9]", "", value.lower())
    if compact in {"unknown", "none", "na", "notapplicable", "defaultstring", "systemproductname",
                   "tobefilledbyoem", "unspecified", "notavailable", "oem", "default", "null"}:
        raise ValueError
    return value


def _board(reference):
    import winreg

    if reference is not None:
        maker, product, revision, ref = reference
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,47}", ref):
            raise ValueError
        expected = tuple(_identity(item) for item in (maker, product, revision))
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\BIOS",
                        0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        values = [winreg.QueryValueEx(key, name) for name in
                  ("BaseBoardManufacturer", "BaseBoardProduct", "BaseBoardVersion")]
    if any(kind != winreg.REG_SZ for _, kind in values):
        raise ValueError
    observed = tuple(_identity(value) for value, _ in values)
    record = dict(evidence="Windows BIOS registry", manufacturer=observed[0], model=observed[1],
                  revision=observed[2], compatibility="UNKNOWN", comparison="NOT_COMPARED",
                  next="Check the exact physical board revision and supplier documentation before maintenance.")
    uncertain = re.search(r"(?:[0-9.]x+|\bx+)$", observed[2], re.I)
    if uncertain:
        record.update(comparison="AMBIGUOUS", next="Stop. Confirm the board revision with the manufacturer.")
    if reference is not None:
        record.update(reference=ref, authority="OPERATOR_SUPPLIED", expected=dict(
            manufacturer=maker, model=product, revision=revision))
        if observed != expected or uncertain:
            record.update(comparison="MISMATCH" if observed != expected else "AMBIGUOUS",
                          next="Stop. Board identity or revision is unresolved.")
        else:
            record.update(comparison="EXACT_TEXT_MATCH")
    return record


def collect(channel, reference=None):
    execution_boundary.require_effects_allowed()
    if sys.platform != "win32":
        return {"state": "UNKNOWN", "reason": "Windows required"}
    from .windows_history import _read

    try:
        if channel == "board":
            record = _board(reference)
        elif channel == "defender":
            record = _defender(_read("defender"))
        elif channel == "store":
            record = _store(_read("store"))
        else:
            raise ValueError
    except execution_boundary.Stage0Denied:
        raise
    except (ValueError, OverflowError):
        return {"state": "UNKNOWN", "reason": "Incomplete or inconsistent local evidence"}
    return dict(state="REVIEW_REQUIRED", update_available="UNKNOWN", **record)
