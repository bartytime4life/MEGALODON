$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\Test-InstalledDesktop.ps1') -Library
# Keep the synthetic shortcut target under the runner's dedicated work volume.
# A user TEMP path can contain an 8.3 alias that the shell expands on readback.
$fixtureRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }
$folder = Join-Path $fixtureRoot ('desktop checks ' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $folder | Out-Null
$file = Join-Path $folder 'status.json'
if ((Read-MonitorSummary $file) -ne 'Absent') { throw 'Absent' }
Set-Content -LiteralPath $file -Value '{"timestamp":1}'
if ((Read-MonitorSummary $file) -ne 'Unreadable or malformed') { throw 'Malformed' }
function Test-Denial {
    function Get-Item { throw [System.UnauthorizedAccessException]::new() }
    if ((Read-MonitorSummary $file) -ne 'Denied') { throw 'Denied' }
}
Test-Denial
Set-Content -LiteralPath $file -Value '{"timestamp":100,"packets":100,"alerts":30,"blocks":0,"dropped":0,"recent_alerts":[{"private":"omit"}],"generation":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'
$a = Read-MonitorSummary $file
$b = Read-MonitorSummary $file
$b.timestamp=105
$b.packets=1
$b.dropped=3
$b.alerts=31
$rows = @(Compare-MonitorSummary $a $b 106)
if (($rows.status -join ',') -ne 'Pass,Review,Pass,Pass,Review' -or $rows[2].observed -ne 1) { throw 'Deltas' }
if ((Compare-MonitorSummary $a $b 151)[0].status -ne 'Review') { throw 'Stale' }
if ((Compare-MonitorSummary 'Denied' $b 106)[1].status -ne 'Blocked') { throw 'Unknown' }
if ((Compare-MonitorSummary $a $a 106)[1].observed -ne 'Timestamp did not advance') { throw 'Repeated time' }
$b.generation = 'b' * 32
$changed = @(Compare-MonitorSummary $a $b 106)
if (($changed.status -join ',') -ne 'Review,Blocked,Blocked,Blocked,Blocked') { throw 'Mixed generation' }
if (($changed | ConvertTo-Json -Depth 6) -match 'aaaaaaaa|bbbbbbbb') { throw 'Generation leaked' }
# A ten-second publication interval can leave a five-second sample unchanged.
# Exercise the next publication without reading the installed monitor.
$b.generation = $a.generation
$b.timestamp = 110
$b.packets = 123
$b.dropped = $null
$next = @(Compare-MonitorSummary $a $b 112)
if ($next[1].observed -ne 23 -or $next[4].status -ne 'Blocked') { throw 'Missing drops must stay unknown' }
if ((Compare-MonitorSummary $a $b 109)[1].status -ne 'Blocked') { throw 'Future publication' }
if ((Compare-MonitorSummary $a $b 145)[1].status -ne 'Blocked') { throw 'Exact freshness boundary' }
$rows += Get-DesktopChecks $folder $folder ''
if ($rows[-1].status -ne 'Blocked') { throw 'Unobserved build' }
$venv = Join-Path $folder ('windows-core.' + ('a' * 32) + '\.venv')
$package = Join-Path $venv 'Lib\site-packages\megalodon_windows'
$scripts = Join-Path $venv 'Scripts'
New-Item -ItemType Directory -Path $package,$scripts | Out-Null
$target = Join-Path $scripts 'pythonw.exe'
New-Item -ItemType File -Path $target | Out-Null
$revision = 'b' * 40
Set-Content -LiteralPath (Join-Path $package 'desktop-revision.txt') -Value $revision
$shell = New-Object -ComObject WScript.Shell
foreach ($name in 'MEGALODON','MEGALODON - Inspect packets') {
    $link = $shell.CreateShortcut((Join-Path $folder "$name.lnk"))
    $link.TargetPath = $target
    $mode = if ($name -eq 'MEGALODON') { '--live' } else { '--inspect' }
    $link.Arguments = "-I -B -m megalodon_windows $mode"
    $link.Save()
}
$checks = @(Get-DesktopChecks $folder $folder $revision)
if (($checks.status -join ',') -ne 'Pass,Pass,Pass,Pass,Pass') {
    foreach ($check in $checks) {
        Write-Host "$($check.name) = $($check.status)"
    }
    foreach ($name in 'MEGALODON','MEGALODON - Inspect packets') {
        $saved = $shell.CreateShortcut((Join-Path $folder "$name.lnk"))
        Write-Host "$name target matches = $($saved.TargetPath -eq $target)"
    }
    throw 'Matching targets'
}
if ((Get-DesktopChecks $folder $folder ('c'*40))[-1].status -ne 'Fail') { throw 'Build mismatch' }
$secondScripts = Join-Path $folder ('windows-core.' + ('c' * 32) + '\.venv\Scripts')
New-Item -ItemType Directory -Path $secondScripts | Out-Null
$link.TargetPath = Join-Path $secondScripts 'pythonw.exe'
New-Item -ItemType File -Path $link.TargetPath | Out-Null
$link.Save()
$mixed = @(Get-DesktopChecks $folder $folder $revision)
if (($mixed.status -join ',') -ne 'Pass,Pass,Review,Review,Blocked') { throw 'Split shortcut selection' }
$link.TargetPath = $target
$link.Arguments = '-I -B -m megalodon_windows --live'
$link.Save()
if ((Get-DesktopChecks $folder $folder '')[1].status -ne 'Fail') { throw 'Wrong mode' }
$paths = @(Save-DesktopReport $folder $rows)
if ($paths.Count -ne 2 -or (Select-String -LiteralPath $paths -Pattern 'private')) { throw 'Outputs' }
$report = Get-Content -LiteralPath $paths[0] -Raw | ConvertFrom-Json
if ($report.checks[0].observed[0].retained -ne 1) { throw 'Retention' }
Write-Output 'PASS synthetic monitor, missing shortcuts and reopened reports'
