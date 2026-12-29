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
foreach ($launchMode in 'Demo','Live') {
    $menu=Join-Path $folder $launchMode
    New-Item -ItemType Directory -Path $menu | Out-Null
    $main=$shell.CreateShortcut((Join-Path $menu 'MEGALODON.lnk'))
    $main.TargetPath=$target
    $main.Arguments=if ($launchMode -eq 'Demo') { '-I -B -m megalodon_windows' } else { '-I -B -m megalodon_windows --live' }
    $main.Save()
    $view=@{}
    $single=@(Get-DesktopChecks $folder $menu $revision $view)
    $history=Get-CopyLedger $folder $menu $view
    if ($launchMode -eq 'Demo') {
        if (($single.status -join ',') -ne 'Pass,Optional,Pass,Pass,Pass' -or $view.linkCount -ne 1 -or
            $history.unresolved -or $history.copies[0].startLinks -ne 1) { throw 'Demo selection' }
        if ((Get-DesktopChecks $folder $menu ('c'*40))[-1].status -ne 'Fail') { throw 'Demo mismatch' }
        function Test-DeniedInspection {
            function Test-OrdinaryItem($Path,$Directory) {
                if ($Path -like '*Inspect packets.lnk') { throw [UnauthorizedAccessException]::new() }
            }
            $denied=@(Get-DesktopChecks $folder $menu $revision)
            if ($denied[1].status -ne 'Blocked' -or $denied[-1].status -ne 'Blocked') { throw 'Denied inspection' }
        }
        Test-DeniedInspection
        $bad=$shell.CreateShortcut((Join-Path $menu 'MEGALODON - Inspect packets.lnk'))
        $bad.TargetPath=$target
        $bad.Arguments='-I -B -m megalodon_windows --live'
        $bad.Save()
        $unexpected=@(Get-DesktopChecks $folder $menu $revision)
        if ($unexpected[1].status -ne 'Fail' -or $unexpected[-1].status -ne 'Blocked') { throw 'Invalid inspection mode' }
    } elseif ($single[1].status -ne 'Blocked' -or $single[-1].status -ne 'Blocked' -or $view.target -or
              $history.unresolved -ne 1) { throw 'Incomplete Live selection' }
    if ((@($single,$history) | ConvertTo-Json -Depth 6).Contains('windows-core.')) { throw 'Target leaked' }
}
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
$ledger = Get-CopyLedger $folder $folder
if ($ledger.copies.Count -ne 1 -or $ledger.copies[0].startLinks -ne 2 -or
    $ledger.copies[0].revision -ne $revision -or $ledger.unresolved) { throw 'Reference ledger' }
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

# Acceptance output is independent of a real installation and contains no process identities.
$visit = Invoke-WorkstationVisit $folder 'quick' '' $true
$record = Get-Content -LiteralPath "$visit/report.json" -Raw -Encoding UTF8 | ConvertFrom-Json
if ($record.components[0].meanCPU -ne 1.25 -or $record.components[0].changeMiB -ne 5) { throw 'Synthetic rates' }
$page=Get-Content -LiteralPath "$visit/index.html" -Raw -Encoding UTF8
if ($record.components[0].peakProcesses -ne 1 -or $record.components[0].multiProcessSamples -ne 0 -or
    $page -notmatch '6/6 readings' -or $page -notmatch '0/6 with multiple' -or $page -notmatch 'Start only') {
    throw 'Visit coverage or reference label'
}
if (@(Import-Csv -LiteralPath "$visit/samples.csv").Count -ne 6) { throw 'Sample count' }
foreach ($entry in (Get-Content -LiteralPath "$visit/SHA256SUMS.txt")) {
    $hash,$fileName = $entry -split '  '
    if ($hash -ne (Get-FileHash -LiteralPath (Join-Path $visit $fileName)).Hash) { throw 'Manifest' }
}
if ((Format-Cell '<bad>') -ne '&lt;bad&gt;') { throw 'Unescaped label' }
$proc = [pscustomobject]@{component='Desktop';cpu=2;rss=5;reads=20;writes=$null}
$prior = [pscustomobject]@{component='Desktop';cpu=1;rss=3;reads=30;writes=$null}
$frame = Measure-Frame @{a=$prior} @{a=$proc} 5 4 1
if ($frame.cpu -ne 5 -or $null -ne $frame.reads -or $null -ne $frame.writes) { throw 'Counter resets' }
if ($null -ne (Measure-Frame @{a=$prior} @{b=$proc} 5 4 1).cpu) { throw 'Process replaced' }
if ($null -ne (Measure-Frame @{a=$prior} @{a=$proc} 12 4 1).cpu) { throw 'Gap' }
function Test-TaskDenial {
    function Get-ScheduledTask { throw [UnauthorizedAccessException]::new() }
    if ((Get-TaskEvidence 'Fixture').observed -ne 'Access denied') { throw 'Task denied' }
}
Test-TaskDenial
. (Join-Path $PSScriptRoot '..\Start-MEGALODON.ps1') -Library
# A partial receipt must never establish a revision or prevent recovery.
$buildFile=Join-Path $folder 'fixture-build.txt'
if ((Read-LauncherRevision $buildFile) -cne '') { throw 'Missing build' }
foreach ($value in '',"  ",('a'*39),('G'*40),(('b'*40)+(' '*25)),(('c'*40)+"`nextra")) {
    [IO.File]::WriteAllText($buildFile,$value)
    if ((Read-LauncherRevision $buildFile) -cne '') { throw 'Invalid build accepted' }
}
[IO.File]::WriteAllText($buildFile,('a'*40)+"`r`n")
if ((Read-LauncherRevision $buildFile) -cne ('a'*40)) { throw 'Valid build unavailable' }
$locked=[IO.File]::Open($buildFile,'Open','ReadWrite','None')
try {
    try { $null=Read-LauncherRevision $buildFile; throw 'Locked receipt accepted' }
    catch { if ($_.Exception.Message -notlike 'Cannot read the installed build*') { throw } }
} finally { $locked.Dispose() }
Write-Output 'PASS partial, missing, oversized, valid and locked build receipts'

$receipt = [pscustomobject]@{Revision=('d'*40)}
if (!(Test-RepeatedSetup $receipt ('d'*40) $false)) { throw 'Same receipt missed' }
if ((Test-RepeatedSetup $receipt ('d'*40) $true) -or (Test-RepeatedSetup $receipt '' $false) -or
    (Test-RepeatedSetup $receipt ('c'*40) $false)) { throw 'Unexpected setup shortcut' }
Write-Output 'PASS acceptance, continuity, and repeated setup controls'

function Test-Attribution {
    function Get-CimInstance {
        param($ClassName,$Filter,$OperationTimeoutSec,$ErrorAction)
        foreach ($id in 90001,90002,90003,90004) {
            $cmd = switch ($id) {
                90001 { 'pythonw.exe -I -B -m megalodon_windows --live' }
                90002 { 'pythonw.exe other' }
                90003 { 'powershell.exe -File Boot-Monitor.ps1 -Cleanup' }
                90004 { 'powershell.exe -File Boot-Monitor.ps1' }
            }
            [pscustomobject]@{ ProcessId=$id; CreationDate=[datetime]::UtcNow
                Name=$cmd.Split(' ')[0]; CommandLine=$cmd; UserModeTime=2500000; KernelModeTime=0 }
        }
    }
    $mocked=Get-UsageFrame $folder
    if ($mocked.values.Count -ne 3 -or (($mocked.values.Values.component | Sort-Object) -join ',') -ne 'Boot,Desktop,Expiry') {
        throw 'Attribution'
    }
    if (($mocked | ConvertTo-Json -Depth 6) -match 'CommandLine|Boot-Monitor|pythonw') { throw 'Private arguments' }
}
Test-Attribution

# A receipt can outlive its interpreter. Only inspect synthetic files.
$partial=Join-Path $folder 'partial'
$bin=Join-Path $partial '.venv\Scripts'
$module=Join-Path $partial '.venv\Lib\site-packages\megalodon_windows'
New-Item -ItemType Directory -Path $bin,$module | Out-Null
Set-Content -LiteralPath (Join-Path $module 'desktop-revision.txt') -Value ('e'*40)
if ((Read-BuildReceipt $partial) -ne ('e'*40) -or (Get-EntryPointStatus $partial) -ne 'Missing file or folder') { throw 'Incomplete copy' }
foreach ($name in 'python.exe','pythonw.exe') { Set-Content -LiteralPath (Join-Path $bin $name) -Value 'fixture' }
$mainFile=Join-Path $module '__main__.py'
New-Item -ItemType File -Path $mainFile | Out-Null
if ((Get-EntryPointStatus $partial) -ne 'Empty desktop module') { throw 'Empty module' }
Add-Content -LiteralPath $mainFile -Value '# fixture'
if ((Get-EntryPointStatus $partial) -ne 'Present') { throw 'Entry point presence' }
$budget=@{clock=[Diagnostics.Stopwatch]::StartNew();left=1}
try { $null=Get-CopyBytes $partial $budget; throw 'Partial byte count accepted' }
catch { if ($_.Exception.Message -ne 'Inventory limit') { throw } }
$budget.left=50
$expectedSize=(Get-ChildItem -LiteralPath $partial -Force -Recurse -File | Measure-Object Length -Sum).Sum
if ((Get-CopyBytes $partial $budget) -ne $expectedSize) { throw 'Tree size' }

# Missing workers invalidate only that component's rates. Gauges remain usable.
$worker=[pscustomobject]@{component='Dashboard';rss=31;cpu=0.5;reads=80;writes=30}
$priorWorker=[pscustomobject]@{component='Dashboard';rss=30;cpu=0.2;reads=50;writes=10}
$firstFrame=@{a=$priorWorker;b=$priorWorker;c=$prior}
$nextFrame=@{a=$worker;b=$worker;c=$proc}
$multi=@(Measure-Frame $firstFrame $nextFrame 5 4 1)
if (($multi.component -join ',') -ne 'Dashboard,Desktop' -or $multi[0].cpu -ne 3 -or
    $multi[0].rss -ne 62 -or $multi[0].reads -ne 60 -or $multi[1].cpu -ne 5) { throw 'Component totals' }
$lostFrame=@(Measure-Frame $firstFrame @{a=$worker;c=$proc} 5 4 2)
if ($null -ne $lostFrame[0].cpu -or $lostFrame[0].rss -ne 31 -or $lostFrame[1].cpu -ne 5) { throw 'Worker exit' }
if (@(Measure-Frame $firstFrame @{} 5 4 3).Count) { throw 'Unobserved frame' }
Write-Output 'PASS partial copies, bounded bytes, component attribution and worker exit'

if ((Get-NextVisitSlot 1 5007 60) -ne 1) { throw 'Ordinary timer jitter' }
if ((Get-NextVisitSlot 1 10000 60) -ne 2) { throw 'Boundary on next interval' }
if ((Get-NextVisitSlot 1 67500 60) -ne 14) { throw 'Missed intervals must not be replayed' }
if ((Get-NextVisitSlot 1 900000 60) -ne 61) { throw 'Visit ended during suspension' }

# No Git, network, installer, environment changes or launch. Count requested operations.
function Test-SetupOffer {
    $git='Invoke-FixtureGit'
    $LASTEXITCODE=0
    $seen=@{queries=0;clones=0;prompts=0}
    $answer='N'
    $line=('d'*40)+"`trefs/heads/main"
    function Invoke-FixtureGit {
        if ($args[0] -eq 'ls-remote') { $seen.queries++; return $line }
        if ($args[0] -eq 'clone') { $seen.clones++; return }
        throw 'Unexpected Git call'
    }
    function Read-Choice { $seen.prompts++; return $answer }
    $offer=@{}
    $installed=[pscustomobject]@{Revision=('d'*40)}
    if ((Get-RemoteSetupSource $installed $false $offer) -or $seen.clones -or $seen.queries -ne 1 -or
        $seen.prompts -ne 1) { throw 'Declined repeat downloaded source' }
    $answer='Y'
    if (!(Get-RemoteSetupSource $installed $false $offer) -or $seen.clones -ne 1 -or
        !(Confirm-SetupSource $installed ('d'*40) $offer) -or $seen.prompts -ne 2) { throw 'Intentional rebuild' }
    try { $null=Confirm-SetupSource $installed ('e'*40) $offer; throw 'Drift accepted' }
    catch { if ($_.Exception.Message -notlike 'The downloaded revision*') { throw } }
    $line=('e'*40)+"`trefs/heads/main"
    $changed=@{}
    if (!(Get-RemoteSetupSource $installed $false $changed) -or $seen.clones -ne 2 -or
        !(Confirm-SetupSource $installed ('e'*40) $changed) -or $seen.prompts -ne 2) { throw 'Changed main' }
    $line='invalid'
    try { $null=Get-RemoteSetupSource $installed $false @{}; throw 'Malformed offer accepted' }
    catch { if ($_.Exception.Message -notlike 'Could not verify*') { throw } }
    if ($seen.clones -ne 2) { throw 'Clone after invalid offer' }
    $null=Get-RemoteSetupSource $installed $true @{}
    $null=Get-RemoteSetupSource $null $false @{}
    if ($seen.clones -ne 4 -or $seen.queries -ne 4 -or $seen.prompts -ne 2) { throw 'First or protection setup' }
    $answer='N'
    if (Confirm-SetupSource $installed ('d'*40) @{}) { throw 'Local repeat ignored' }
}
Test-SetupOffer
Write-Output 'PASS setup offer, repeat, repair, changed main and malformed response'

# Use the same bounded fields as Measure-Frame. A worker count cannot establish ownership.
$series=@(
    [pscustomobject]@{component='Suricata';sample=1;cpu=4.0;rss=1MB;processes=1}
    [pscustomobject]@{component='Suricata';sample=2;cpu=$null;rss=2MB;processes=2}
    [pscustomobject]@{component='Suricata';sample=4;cpu=0.0;rss=$null;processes=2}
    [pscustomobject]@{component='Boot';sample=1;cpu=$null;rss=$null;processes=1}
)
$summary=@(Get-UsageSummary $series)
if (($summary.component -join ',') -ne 'Boot,Suricata' -or $null -ne $summary[0].meanCPU -or
    $null -ne $summary[0].peakMiB -or $summary[0].residentSamples -ne 0) { throw 'Missing gauges or order' }
$s=$summary[1]
if ($s.peakProcesses -ne 2 -or $s.multiProcessSamples -ne 2 -or $s.samples -ne 3 -or
    $s.comparable -ne 2 -or $s.residentSamples -ne 2 -or $s.meanMiB -ne 1.5 -or $s.peakMiB -ne 2 -or
    $s.medianCPU -ne 2 -or $s.p95CPU -ne 4 -or $null -ne $s.changeMiB) { throw 'Partial worker history' }
if (@(Get-UsageSummary @()).Count) { throw 'Empty sample set' }
$series[1].cpu=1.5
$series[2].rss=3MB
$s=@(Get-UsageSummary $series)[1]
if ($null -ne $s.changeMiB -or $s.medianCPU -ne 1.5) { throw 'Noncontiguous samples' }
$series[2].sample=3
if (@(Get-UsageSummary $series)[1].changeMiB -ne 2) { throw 'Contiguous samples' }
if ((Get-CopyReference 1 1) -ne 'Start and backup' -or (Get-CopyReference 0 2) -ne 'Backup only' -or
    (Get-CopyReference 2 0) -ne 'Start only' -or (Get-CopyReference 0 0) -ne 'No matched link') {
    throw 'Installation references'
}
Write-Output 'PASS process overlap, incomplete samples and installation links'
