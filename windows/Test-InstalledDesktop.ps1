# Windows PowerShell 5.1. Read existing metadata only, never execute a shortcut.
[CmdletBinding()]
param([switch]$Library, [string]$RunningRevision, [string]$OutputFolder = $PWD.Path)
$ErrorActionPreference = 'Stop'

function New-CheckResult($Name, $Status, $Expected, $Observed) {
    [pscustomobject]@{ name=$Name; status=$Status; expected=$Expected; observed=$Observed }
}

function Read-MonitorSummary($Path) {
    try {
        $file = Get-Item -LiteralPath $Path
        if ($file.Length -gt 65536 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Invalid input'
        }
        $s = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $summary = [ordered]@{}
        foreach ($key in 'timestamp','packets','alerts','blocks','dropped') {
            $v = $s.$key
            if ($key -eq 'dropped' -and $null -eq $v) { $summary[$key]=$null; continue }
            if (($v -isnot [int] -and $v -isnot [long]) -or $v -lt 0) { throw 'Invalid count' }
            $summary[$key] = $v
        }
        if ($s.recent_alerts -isnot [array] -or $s.recent_alerts.Count -gt 20) { throw 'Invalid history' }
        $summary.retained = $s.recent_alerts.Count
        if ($s.generation -isnot [string] -or $s.generation -cnotmatch '^[0-9a-f]{32}$') {
            throw 'Invalid generation'
        }
        $summary.generation = $s.generation
        return [pscustomobject]$summary
    } catch [System.UnauthorizedAccessException] { return 'Denied' }
      catch [System.Management.Automation.ItemNotFoundException] { return 'Absent' }
      catch { return 'Unreadable or malformed' }
}

function Compare-MonitorSummary($First, $Second, $Now) {
    $expect = 'Two increasing timestamps less than 45 seconds old in one generation'
    $state = 'Pass'
    $reason = 'Comparable'
    if ($First -is [string] -or $Second -is [string]) { $state='Blocked'; $reason='Unavailable' }
    elseif ($First.generation -cne $Second.generation) { $state='Review'; $reason='Generation changed' }
    elseif ($First.timestamp -le ($Now-45) -or $Second.timestamp -gt $Now) { $state='Review'; $reason='Stale or future timestamp' }
    elseif ($Second.timestamp -le $First.timestamp) { $state='Review'; $reason='Timestamp did not advance' }
    $samples = foreach ($reading in $First,$Second) {
        if ($reading -is [string]) { $reading }
        else { $reading | Select-Object timestamp,packets,alerts,blocks,dropped,retained }
    }
    New-CheckResult 'Monitor samples' $state $expect @($samples)
    foreach ($key in 'packets','alerts','blocks','dropped') {
        $label = @{packets='Packets';alerts='Alerts';blocks='Rule additions';dropped='Kernel drops'}[$key]
        if ($state -ne 'Pass' -or $null -eq $First.$key -or $null -eq $Second.$key) {
            $why = if ($state -eq 'Pass') { 'Counter unavailable' } else { $reason }
            New-CheckResult $label 'Blocked' 'Comparable counts' $why
        } elseif ($Second.$key -lt $First.$key) {
            New-CheckResult $label 'Review' 'Nondecreasing counter' 'Possible counter reset'
        } else {
            $delta = $Second.$key - $First.$key
            $result = if ($key -eq 'dropped' -and $delta -gt 0) { 'Review' } else { 'Pass' }
            New-CheckResult $label $result 'Nonnegative change, review observed loss' $delta
        }
    }
}

function Get-DesktopChecks($Root, $Programs, $Running) {
    $selected = @()
    foreach ($name in 'MEGALODON','MEGALODON - Inspect packets') {
        $expected = if ($name -eq 'MEGALODON') { '( --live)?' } else { ' --inspect' }
        try {
            $path = Join-Path $Programs "$name.lnk"
            if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw 'Missing' }
            $link = (New-Object -ComObject WScript.Shell).CreateShortcut($path)
            $target = $link.TargetPath
            $pattern = '^' + [regex]::Escape($Root) + '\\(windows-core\.[a-f0-9]{32})\\\.venv\\Scripts\\pythonw\.exe$'
            if ($target -notmatch $pattern -or
                $link.Arguments -cnotmatch ('^-I -B -m megalodon_windows' + $expected + '$')) {
                New-CheckResult $name 'Fail' 'Installer target and mode' 'Unexpected shortcut'
                continue
            }
            if (!(Test-Path -LiteralPath $target -PathType Leaf)) { throw 'Missing' }
            $selected += $target
            New-CheckResult $name 'Pass' 'Installer target and mode' $link.Arguments
        } catch { New-CheckResult $name 'Blocked' 'Readable shortcut and executable' 'Missing or inaccessible' }
    }
    try {
        $folders = @(Get-ChildItem -LiteralPath $Root -Directory)
        $copies = @($folders | Where-Object Name -Like 'windows-core.*').Count
        $backups = @($folders | Where-Object Name -Like 'desktop-backup.*').Count
        $state = if ($copies -eq 1 -and !$backups) { 'Pass' } else { 'Review' }
        New-CheckResult 'Local copies' $state 'Identify other copies and rollback references' "copies=$copies backups=$backups"
    } catch { New-CheckResult 'Local copies' 'Blocked' 'Readable folder' 'Unavailable' }
    $revision = $null
    if ($selected.Count -eq 2 -and $selected[0] -eq $selected[1]) {
        try {
            $envDir = Split-Path (Split-Path $selected[0])
            $file = Join-Path $envDir 'Lib\site-packages\megalodon_windows\desktop-revision.txt'
            $value = (Get-Content -LiteralPath $file -Raw).Trim()
            if ($value -cnotmatch '^[a-f0-9]{40}$') { throw 'Invalid' }
            $revision = $value
            New-CheckResult 'Selected build' 'Pass' 'Shared target and revision receipt' $revision
        } catch { New-CheckResult 'Selected build' 'Blocked' 'Revision receipt' 'Missing or invalid' }
    } else { New-CheckResult 'Selected build' 'Review' 'Two matching targets' 'Incomplete or different' }
    if (!$revision -or $Running -cnotmatch '^[a-f0-9]{40}$') {
        New-CheckResult 'Running build' 'Blocked' 'Full revision observed in app' 'Unconfirmed'
    } else {
        $state = if ($revision -ceq $Running) { 'Pass' } else { 'Fail' }
        New-CheckResult 'Running build (operator supplied)' $state $revision $Running
    }
}

function Save-DesktopReport($Folder, $Rows) {
    $id = 'MEGALODON-' + [guid]::NewGuid().ToString('N')
    $report = [ordered]@{ utc=[DateTimeOffset]::UtcNow.ToString('o'); os=[Environment]::OSVersion.VersionString
        powershell=$PSVersionTable.PSVersion.ToString(); checks=$Rows }
    $json = $report | ConvertTo-Json -Depth 7
    $lines = foreach ($row in $Rows) {
        "$($row.status) | $($row.name) | Expected $($row.expected) | Observed $(ConvertTo-Json -InputObject $row.observed -Compress -Depth 4)"
    }
    $summary = "$($report.utc) $($report.os) PowerShell $($report.powershell)" + [Environment]::NewLine + ($lines -join [Environment]::NewLine)
    foreach ($ext in 'json','txt') {
        $path = Join-Path $Folder "$id.$ext"
        $content = if ($ext -eq 'json') { $json } else { $summary }
        $content | Out-File -LiteralPath $path -Encoding UTF8 -NoNewline -NoClobber
        $read = Get-Content -LiteralPath $path -Raw -Encoding UTF8
        if ($read -cne $content) { throw 'Report mismatch' }
        if ($ext -eq 'json') { $null = ConvertFrom-Json -InputObject $read }
        $path
    }
}

if ($Library) { return }
$root = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'MEGALODON'
$rows = @(Get-DesktopChecks $root ([Environment]::GetFolderPath('Programs')) $RunningRevision)
$statusFile = Join-Path $env:ProgramFiles 'MEGALODON Boot Monitor\status.json'
$first = Read-MonitorSummary $statusFile
# Boot-Monitor normally publishes every ten seconds.
Start-Sleep -Seconds 12
$second = Read-MonitorSummary $statusFile
$rows += Compare-MonitorSummary $first $second ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
foreach ($item in 'UI actions','Recovery drill') {
    $rows += New-CheckResult $item 'Not run' 'Separate observation' 'Outside this check'
}
Save-DesktopReport $OutputFolder $rows
