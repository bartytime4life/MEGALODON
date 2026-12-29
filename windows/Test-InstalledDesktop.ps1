# Windows PowerShell 5.1. Read existing metadata only, never execute a shortcut.
[CmdletBinding()]
param([switch]$Library, [switch]$Acceptance, [switch]$Synthetic,
    [ValidateSet('quick','idle','normal','active','endurance','overnight','visible','minimized','ai-off','ai-on','desktop','boot')]
    [string]$Workload='quick', [string]$RunningRevision, [string]$OutputFolder = $PWD.Path)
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
        foreach ($key in 'ruleCount','active') {
            $value=$s.$key
            if (($value -is [int] -or $value -is [long]) -and $value -ge 0) { $summary[$key]=$value }
        }
        if ($s.state -cin 'Starting','Monitoring','Stopped') { $summary.monitorState=$s.state }
        $summary.retained = $s.recent_alerts.Count
        if ($s.generation -isnot [string] -or $s.generation -cnotmatch '^[0-9a-f]{32}$') {
            throw 'Invalid generation'
        }
        foreach ($key in 'feedChecked','feedPublished') {
            $date = [DateTimeOffset]::MinValue
            if ($s.$key -is [string] -and $s.$key.Length -le 40 -and
                $s.$key -match '^\d{4}-\d{2}-\d{2}T.+(Z|[+-]\d{2}:\d{2})$' -and
                [DateTimeOffset]::TryParse($s.$key,[ref]$date)) {
                $summary[$key]=$date.UtcDateTime.ToString('o')
            }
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

function Get-DesktopChecks($Root, $Programs, $Running, $StartView=$null) {
    # A setup without protection can publish only the Demo shortcut.
    $demo=$false
    $optional=$false
    $selected = @()
    foreach ($name in 'MEGALODON','MEGALODON - Inspect packets') {
        $expected = if ($name -eq 'MEGALODON') { '( --live)?' } else { ' --inspect' }
        try {
            $path = Join-Path $Programs "$name.lnk"
            try { Test-OrdinaryItem $path $false }
            catch [System.Management.Automation.ItemNotFoundException] {
                if (!$demo -or $name -eq 'MEGALODON') { throw }
                $optional=$true
                New-CheckResult $name 'Optional' 'Demo shortcut only' 'Inspection shortcut absent. Coverage unverified.'
                continue
            }
            $link = (New-Object -ComObject WScript.Shell).CreateShortcut($path)
            $target = $link.TargetPath
            $pattern = '^' + [regex]::Escape($Root) + '\\(windows-core\.[a-f0-9]{32})\\\.venv\\Scripts\\pythonw\.exe$'
            if ($target -notmatch $pattern -or
                $link.Arguments -cnotmatch ('^-I -B -m megalodon_windows' + $expected + '$')) {
                New-CheckResult $name 'Fail' 'Installer target and mode' 'Unexpected shortcut'
                continue
            }
            if (!(Test-Path -LiteralPath $target -PathType Leaf)) { throw 'Missing' }
            if ($name -eq 'MEGALODON') { $demo=($link.Arguments -ceq '-I -B -m megalodon_windows') }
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
    if ($optional -or ($selected.Count -eq 2 -and $selected[0] -eq $selected[1])) {
        if ($null -ne $StartView) {
            # Local handoff only. Never serialize absolute shortcut paths.
            $StartView.target=$selected[0]
            $StartView.linkCount=$selected.Count
        }
        try {
            $envDir = Split-Path (Split-Path $selected[0])
            $revision = Read-BuildReceipt (Split-Path $envDir)
            $basis=if ($optional) { 'Demo target and revision receipt' } else { 'Shared target and revision receipt' }
            New-CheckResult 'Selected build' 'Pass' $basis $revision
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

# Acceptance extensions. Keep process identities, arguments and file paths out of all reports.
function Test-OrdinaryItem($Path, [bool]$Directory) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -ne $Directory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected filesystem entry'
    }
}

function Read-BuildReceipt($Folder) {
    Test-OrdinaryItem $Folder $true
    foreach ($part in '.venv','Lib','site-packages','megalodon_windows') {
        $Folder = Join-Path $Folder $part
        Test-OrdinaryItem $Folder $true
    }
    $path = Join-Path $Folder 'desktop-revision.txt'
    Test-OrdinaryItem $path $false
    if ((Get-Item -LiteralPath $path).Length -gt 100) { throw 'Large receipt' }
    $revision = (Get-Content -LiteralPath $path -Raw -Encoding ASCII).Trim()
    if ($revision -cnotmatch '^[0-9a-f]{40}$') { throw 'Invalid revision' }
    return $revision
}

function Get-CopyBytes($Folder, $Budget) {
    # Bound the whole walk across all copies. Never count a partial tree as complete.
    $queue = [Collections.Generic.Queue[string]]::new()
    $queue.Enqueue($Folder)
    $bytes = 0L
    while ($queue.Count) {
        $dir = $queue.Dequeue()
        Test-OrdinaryItem $dir $true
        foreach ($entry in [IO.DirectoryInfo]::new($dir).EnumerateFileSystemInfos()) {
            $Budget.left--
            if ($Budget.left -lt 0 -or $Budget.clock.Elapsed.TotalSeconds -gt 30) { throw 'Inventory limit' }
            $attributes = $entry.Attributes
            if ($attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected entry' }
            if ($attributes -band [IO.FileAttributes]::Directory) { $queue.Enqueue($entry.FullName) }
            else { $bytes += $entry.Length }
        }
    }
    return $bytes
}

function Get-EntryPointStatus($Folder) {
    # This is a presence check, never an import, launch or integrity attestation.
    try {
        Test-OrdinaryItem $Folder $true
        $venv=Join-Path $Folder '.venv'
        Test-OrdinaryItem $venv $true
        $scripts=Join-Path $venv 'Scripts'
        Test-OrdinaryItem $scripts $true
        foreach ($name in 'python.exe','pythonw.exe') {
            $path=Join-Path $scripts $name
            Test-OrdinaryItem $path $false
            if ((Get-Item -LiteralPath $path).Length -eq 0) { return 'Empty interpreter' }
        }
        $module=$venv
        foreach ($part in 'Lib','site-packages','megalodon_windows') {
            $module=Join-Path $module $part
            Test-OrdinaryItem $module $true
        }
        $path=Join-Path $module '__main__.py'
        Test-OrdinaryItem $path $false
        if ((Get-Item -LiteralPath $path).Length -eq 0) { return 'Empty desktop module' }
        return 'Present'
    } catch [System.Management.Automation.ItemNotFoundException] { return 'Missing file or folder' }
      catch { return 'Unknown' }
}

function Get-CopyLedger($Root, $Programs, $StartView=$null) {
    Test-OrdinaryItem $Root $true
    $folders = @(Get-ChildItem -LiteralPath $Root -Directory -Force |
        Where-Object Name -Match '^(windows-core|desktop-backup)\.[a-f0-9]{32}$' | Select-Object -First 129)
    if ($folders.Count -gt 128) { throw 'Inventory limit' }
    $links = @{}
    $unknown = 0
    $shell = New-Object -ComObject WScript.Shell
    $backup = @($folders | Where-Object Name -Like 'desktop-backup.*')
    $sources = @($backup | ForEach-Object { $_.FullName })
    if ($StartView -and $StartView.target) {
        $links[$StartView.target] = @('Start') * $StartView.linkCount
    } else {
        $sources = @($Programs) + $sources
    }
    foreach ($source in $sources) {
        foreach ($name in 'MEGALODON.lnk','MEGALODON - Inspect packets.lnk') {
            try {
                Test-OrdinaryItem $source $true
                $link = Join-Path $source $name
                if (!(Test-Path -LiteralPath $link)) {
                    $unknown++
                    continue
                }
                Test-OrdinaryItem $link $false
                $target = $shell.CreateShortcut($link).TargetPath
                if (!$target) { throw 'Unknown reference' }
                $kind = if ($source -eq $Programs) { 'Start' } else { 'Backup' }
                $links[$target] = @($links[$target]) + $kind
            } catch { $unknown++ }
        }
    }
    $budget = @{left=100000; clock=[Diagnostics.Stopwatch]::StartNew()}
    $copies = @()
    foreach ($dir in ($folders | Sort-Object Name)) {
        if ($dir.Name -notlike 'windows-core.*') { continue }
        $target = Join-Path $dir.FullName '.venv\Scripts\pythonw.exe'
        $refs = @($links[$target])
        $revision = try { Read-BuildReceipt $dir.FullName } catch { $null }
        $bytes = try { Get-CopyBytes $dir.FullName $budget } catch { $null }
        $version = $null
        if ($revision) {
            try {
                $packages = Join-Path $dir.FullName '.venv\Lib\site-packages'
                $metadata = @(Get-ChildItem -LiteralPath $packages -Directory -Filter 'megalodon_defense-*.dist-info' |
                    Select-Object -First 2)
                if ($metadata.Count -eq 1 -and $metadata[0].Name -match '^megalodon_defense-([0-9]+(?:\.[0-9]+){1,3})\.dist-info$') {
                    $version=$Matches[1]
                }
            } catch { $version=$null }
        }
        $copies += [pscustomobject]@{
            packageVersionHint=$version; entryPoints=(Get-EntryPointStatus $dir.FullName)
            copy=($copies.Count+1); revision=$revision; bytes=$bytes
            startLinks=@($refs -eq 'Start').Count; backupLinks=@($refs -eq 'Backup').Count
            duplicate=$false
        }
        $links.Remove($target)
    }
    foreach ($group in @($copies | Where-Object revision | Group-Object revision)) {
        if ($group.Count -gt 1) { foreach ($copy in $group.Group) { $copy.duplicate=$true } }
    }
    [pscustomobject]@{copies=$copies; backups=$backup.Count; unresolved=($unknown+$links.Count)}
}

function Get-TaskEvidence($Name) {
    $expected = 'Visible task and last result. Check task history separately.'
    try {
        $task = Get-ScheduledTask -TaskName $Name -TaskPath '\' -ErrorAction Stop
    } catch {
        $why = switch ($_.CategoryInfo.Category.ToString()) {
            'PermissionDenied' { 'Access denied' }
            'ObjectNotFound' { 'Not found in this account view' }
            default { 'Task visibility unknown' }
        }
        if ($_.Exception -is [UnauthorizedAccessException]) { $why='Access denied' }
        return New-CheckResult $Name 'Blocked' $expected $why
    }
    $state = [string]$task.State
    if ($state -notin 'Running','Ready','Queued','Disabled') { $state='Unknown' }
    $matchesSetup=$false
    try {
        $base=Join-Path $env:ProgramFiles 'MEGALODON Boot Monitor'
        $exe=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $file=if ($Name -eq 'MEGALODON Daily Rule Updates') { 'Refresh-BootRules.ps1' } else { 'Boot-Monitor.ps1' }
        $options=if ($Name -eq 'MEGALODON Firewall Expiry') { ' -Cleanup' } else { '' }
        $argsExpected='-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "' + (Join-Path $base $file) + '"' + $options
        $actions=@($task.Actions)
        $matchesSetup=($actions.Count -eq 1 -and $actions[0].Execute -eq $exe -and
            $actions[0].WorkingDirectory -eq $base -and ([string]$actions[0].Arguments).Trim() -eq $argsExpected)
    } catch { $matchesSetup=$false }
    $detail="Visible ($state), action matches installer: $matchesSetup"
    try {
        $info = Get-ScheduledTaskInfo -TaskName $Name -TaskPath '\' -ErrorAction Stop
        $last = if ($info.LastRunTime.Year -gt 2000) { $info.LastRunTime.ToUniversalTime().ToString('o') }
        $result = $info.LastTaskResult
        $status = if ($matchesSetup -and $last -and $null -ne $result -and $result -eq 0 -and $state -in 'Running','Ready') { 'Pass' } else { 'Review' }
        New-CheckResult $Name $status $expected "$detail, last UTC $last, scheduler result $result"
    } catch {
        New-CheckResult $Name 'Blocked' $expected "$detail, last result unavailable"
    }
}

function Get-UsageFrame($Root) {
    # One filtered query per sample. Classifications are local hints, never ownership proof.
    $query = "Name='pythonw.exe' OR Name='python.exe' OR Name='powershell.exe' OR Name='pwsh.exe' OR Name='suricata.exe' OR Name='osqueryd.exe' OR Name='ollama.exe' OR Name='ollama_llama_server.exe' OR Name='msedge.exe' OR Name='chrome.exe' OR Name='dumpcap.exe' OR Name='tshark.exe'"
    $profilePath = Join-Path $Root 'windows\window'
    $frame = @{}
    $hidden = 0
    $rows = @(Get-CimInstance Win32_Process -Filter $query -OperationTimeoutSec 5 -ErrorAction Stop |
        Select-Object -First 513)
    if ($rows.Count -gt 512) { throw 'Process limit' }
    foreach ($p in $rows) {
        if ($p.ProcessId -eq $PID) { continue }
        $cmd = [string]$p.CommandLine
        $name = switch -Regex ($p.Name) {
            '^pythonw?\.exe$' { if ($cmd -match '(?:^|\s)-m\s+megalodon_windows(?:\s|$)') { 'Desktop' } }
            '^(msedge|chrome)\.exe$' {
                if ($cmd.IndexOf($profilePath,[StringComparison]::OrdinalIgnoreCase) -ge 0) { 'Dashboard' }
            }
            '^(powershell|pwsh)\.exe$' {
                if ($cmd -match 'Boot-Monitor\.ps1') { if ($cmd -match '-Cleanup') { 'Expiry' } else { 'Boot' } }
                elseif ($cmd -match 'Refresh-BootRules\.ps1') { 'Rule update' }
            }
            '^ollama' { 'Ollama' }
            '^suricata' { 'Suricata' }
            '^osqueryd' { 'osquery' }
            '^(dumpcap|tshark)' { 'Capture tools' }
        }
        if (!$cmd) { $hidden++ }
        if (!$name) { continue }
        if (!$p.CreationDate) { $hidden++; continue }
        $key = "$($p.ProcessId):$($p.CreationDate.Ticks)"
        $cpu = if ($null -ne $p.UserModeTime -and $null -ne $p.KernelModeTime) {
            ([double]$p.UserModeTime + $p.KernelModeTime)/1e7
        }
        $frame[$key] = [pscustomobject]@{component=$name; cpu=$cpu; rss=$p.WorkingSetSize
            private=$p.PrivatePageCount; threads=$p.ThreadCount; handles=$p.HandleCount
            reads=$p.ReadTransferCount; writes=$p.WriteTransferCount}
    }
    [pscustomobject]@{values=$frame; hidden=$hidden}
}

function Measure-Frame($Before,$After,$Seconds,$Cores,$Tick) {
    # Index both snapshots once. Keep the previous sorted component order for CSV.
    $counts=@{}
    foreach ($prior in $Before.Values) { $counts[$prior.component]++ }
    $groups=@{}
    foreach ($key in $After.Keys) {
        $label=$After[$key].component
        if (!$groups.ContainsKey($label)) { $groups[$label]=[Collections.Generic.List[string]]::new() }
        $groups[$label].Add($key)
    }
    $labels=[string[]]@($groups.Keys)
    [array]::Sort($labels,[StringComparer]::CurrentCultureIgnoreCase)
    foreach ($label in $labels) {
        $ids=$groups[$label]
        $oldCount=$counts[$label]
        $row = [ordered]@{sample=$Tick; component=$label; processes=$ids.Count; seconds=$Seconds}
        foreach ($field in 'rss','private','threads','handles','cpu','reads','writes') {
            $delta = $field -in 'cpu','reads','writes'
            $sum = 0.0
            foreach ($key in $ids) {
                $v = $After[$key].$field
                if ($null -eq $v) { $sum=$null; break }
                if ($delta) {
                    $prior = $Before[$key]
                    if ($oldCount -ne $ids.Count -or !$prior -or $prior.component -ne $label -or
                        $null -eq $prior.$field -or $v -lt $prior.$field -or $Seconds -le 0 -or $Seconds -gt 10) {
                        $sum=$null; break
                    }
                    $v = [double]$v - $prior.$field
                }
                $sum += $v
            }
            if ($field -eq 'cpu' -and $null -ne $sum) { $sum=[math]::Round(100*$sum/$Seconds/$Cores,4) }
            $row[$field]=$sum
        }
        [pscustomobject]$row
    }
}

function Get-UsageSummary($Samples) {
    # Preserve per-component sample order and sort only the numeric CPU series.
    $groups=@{}
    foreach ($row in $Samples) {
        if (!$groups.ContainsKey($row.component)) { $groups[$row.component]=[Collections.Generic.List[object]]::new() }
        $groups[$row.component].Add($row)
    }
    foreach ($label in ($groups.Keys | Sort-Object)) {
        $rows=$groups[$label]
        $rates=[Collections.Generic.List[double]]::new()
        $resident=0
        $rssSum=0.0
        $rssPeak=0.0
        $peakProcesses=0
        $multi=0
        foreach ($row in $rows) {
            if ($null -ne $row.cpu) { $rates.Add($row.cpu) }
            if ($null -ne $row.rss) {
                $resident++
                $rssSum+=$row.rss
                if ($row.rss -gt $rssPeak) { $rssPeak=$row.rss }
            }
            if ($row.processes -gt $peakProcesses) { $peakProcesses=$row.processes }
            if ($row.processes -gt 1) { $multi++ }
        }
        $n=$rates.Count
        $stats=[ordered]@{component=$label; samples=$rows.Count; comparable=$n;
            meanCPU=$null; medianCPU=$null; p95CPU=$null; peakCPU=$null; meanMiB=$null; peakMiB=$null; changeMiB=$null;
            residentSamples=$resident; peakProcesses=$peakProcesses; multiProcessSamples=$multi}
        if ($n) {
            $rates.Sort()
            $sum=0.0
            foreach ($rate in $rates) { $sum+=$rate }
            $stats.meanCPU=[math]::Round($sum/$n,4)
            $stats.medianCPU=($rates[[math]::Floor(($n-1)/2)]+$rates[[math]::Floor($n/2)])/2
            $stats.p95CPU=$rates[[math]::Ceiling(0.95*$n)-1]
            $stats.peakCPU=$rates[$n-1]
        }
        if ($resident) {
            $stats.meanMiB=[math]::Round($rssSum/$resident/1MB,2)
            $stats.peakMiB=[math]::Round($rssPeak/1MB,2)
            if ($n -eq $rows.Count -and $n -eq $resident -and $n -gt 1 -and
                ($rows[$n-1].sample-$rows[0].sample) -eq ($n-1)) {
                $stats.changeMiB=[math]::Round(([double]$rows[$n-1].rss-$rows[0].rss)/1MB,2)
            }
        }
        [pscustomobject]$stats
    }
}

function Get-CopyReference($StartLinks,$BackupLinks) {
    if ($StartLinks -and $BackupLinks) { return 'Start and backup' }
    if ($StartLinks) { return 'Start only' }
    if ($BackupLinks) { return 'Backup only' }
    return 'No matched link'
}

function Get-DatabaseBytes($Root) {
    $folder = Join-Path $Root 'windows'
    try {
        Test-OrdinaryItem $folder $true
        $file = Join-Path $folder 'counts.sqlite3'
        Test-OrdinaryItem $file $false
        $db = (Get-Item -LiteralPath $file).Length
        $wal = if (Test-Path -LiteralPath "$file-wal") {
            Test-OrdinaryItem "$file-wal" $false
            (Get-Item -LiteralPath "$file-wal").Length
        }
        return [pscustomobject]@{databaseBytes=$db; walBytes=$wal}
    } catch { return $null }
}

function Get-MachineChecks {
    try {
        $os = Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 5
        $cpu = Get-CimInstance Win32_Processor -OperationTimeoutSec 5 | Select-Object -First 1
        $disk = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($env:LOCALAPPDATA))
        New-CheckResult 'Workstation' 'Review' 'Confirm the expected hardware and storage' ([ordered]@{
            windows=$os.Caption; build=$os.BuildNumber; cpu=$cpu.Name; logical=[Environment]::ProcessorCount
            ramKiB=$os.TotalVisibleMemorySize; availableKiB=$os.FreePhysicalMemory; freeBytes=$disk.AvailableFreeSpace; capacityBytes=$disk.TotalSize; physicalCores=$cpu.NumberOfCores
        })
    } catch { New-CheckResult 'Workstation' 'Blocked' 'Local hardware metadata' 'Unavailable' }
    try {
        $cards = @(Get-CimInstance Win32_VideoController -OperationTimeoutSec 5 | Select-Object -First 8 Name,DriverVersion)
        New-CheckResult 'Display adapters' 'Review' 'Confirm adapter and driver, VRAM capacity unknown' $cards
        $gpu = @(Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUAdapterMemory -OperationTimeoutSec 5 |
            Select-Object -First 8 DedicatedUsage,SharedUsage)
        if (!$gpu.Count) { throw 'Unknown' }
        New-CheckResult 'GPU snapshot' 'Review' 'System bytes only, attribution unknown' $gpu
    } catch { New-CheckResult 'GPU counters' 'Blocked' 'Driver counters' 'Unavailable' }
}

function Format-Cell($Value) {
    if ($null -eq $Value) { return 'Unknown' }
    if ($Value -isnot [string]) { $Value=ConvertTo-Json -InputObject $Value -Compress -Depth 5 }
    return [Net.WebUtility]::HtmlEncode($Value)
}

function Save-Acceptance($Parent,$Report,$Samples) {
    if ($env:OS -eq 'Windows_NT' -and ($Parent -notmatch '^[a-z]:[\\/]' -or
        [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Parent)).DriveType -ne 'Fixed')) {
        throw 'Use a private local fixed drive and absolute path.'
    }
    Test-OrdinaryItem $Parent $true
    $out = Join-Path $Parent ('MEGALODON-visit-'+[guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
    $rows = foreach ($r in $Report.checks) {
        "<tr><th>$(Format-Cell $r.name)</th><td>$(Format-Cell $r.status)</td><td>$(Format-Cell $r.expected)</td><td>$(Format-Cell $r.observed)</td></tr>"
    }
    $costs = foreach ($r in $Report.components) {
        $bar = if ($null -ne $r.peakMiB) {
            "<meter aria-label='Peak resident MiB' max='$([int][math]::Ceiling($Report.scale))' value='$([int][math]::Round($r.peakMiB))'></meter>"
        }
        "<tr><th>$(Format-Cell $r.component)</th><td>$($r.comparable)/$($Report.intervals)</td><td>$(Format-Cell $r.meanCPU) / $(Format-Cell $r.p95CPU)</td><td>$(Format-Cell $r.peakMiB) $bar<small>$($r.residentSamples)/$($Report.intervals) readings</small></td><td>$($r.peakProcesses) peak<br>$($r.multiProcessSamples)/$($r.samples) with multiple</td></tr>"
    }
    $builds = foreach ($r in $Report.inventory.copies) {
        "<tr><th>$($r.copy)<br>$(Get-CopyReference $r.startLinks $r.backupLinks)</th><td>$(Format-Cell $r.revision)<br>Package $(Format-Cell $r.packageVersionHint)</td><td>$(Format-Cell $r.entryPoints)</td><td>$($r.startLinks) / $($r.backupLinks)</td><td>$(Format-Cell $r.bytes)</td><td>$($r.duplicate)</td></tr>"
    }
    $html = @"
<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>MEGALODON | Workstation review</title>
<style>body{background:#071825;color:#e6f1fc;font:16px/1.5 system-ui;margin:auto;max-width:1120px;padding:3vw}
h2{color:#5de1ca}b{color:#ffcd86}section{background:#102a3a;padding:1rem;margin:1rem 0;border-radius:12px;overflow:auto}
table{width:100%;text-align:left;border-collapse:collapse;table-layout:fixed}
th,td{border-bottom:1px solid #375060;padding:.6rem;overflow-wrap:anywhere}meter{display:block;width:98%}
@media(max-width:650px){table{min-width:580px}}:focus-visible{outline:3px solid #ffcd86}</style>
<main><b>MEGALODON / $(Format-Cell $Report.mode)</b><h1>Workstation review</h1>
<p>$(Format-Cell $Report.utc) &middot; $(Format-Cell $Report.profile) &middot; $($Report.intervals) intervals</p>
<p>Check blocked or failed items first. An advancing heartbeat cannot establish full coverage.
Alerts can repeat without a response. Rule additions count separate actions. Check expiry and outcomes independently.</p>
<section tabindex="0"><h2>Observed components</h2>
<p>CPU share across logical cores. Memory may include shared pages. An absent component may be inaccessible.
Supporting tools can serve other applications. Process overlap counts observed intervals with multiple workers. Several workers can serve one application.
Multiple Suricata processes alone cannot establish duplicate coverage. Keep monitoring enabled.</p>
<table><tr><th>Component</th><th>CPU intervals</th><th>Mean / p95 CPU %</th><th>Peak MiB</th><th>Processes</th></tr>$costs</table></section>
<section tabindex="0"><h2>Installation history</h2>
<p>Backup folders $(Format-Cell $Report.inventory.backups) &middot; unresolved references $(Format-Cell $Report.inventory.unresolved).
Link labels describe matched shortcuts only. They cannot establish which copy is running or safe to remove. Check the required Start links and the interpreter and desktop entry points before a rebuild. Matching revision labels do not certify identical files. Keep all copies until recovery is proven.</p>
<table><tr><th>Copy</th><th>Revision</th><th>Entry points</th><th>Start / backup links</th><th>File bytes</th><th>Repeated revision</th></tr>$builds</table></section>
<section tabindex="0"><h2>Checks and evidence</h2><table><tr><th>Check</th><th>Status</th><th>Expected</th><th>Observed</th></tr>$rows</table></section></main></html>
"@
    $html | Out-File -LiteralPath "$out/index.html" -Encoding UTF8 -NoClobber -NoNewline
    $Report | ConvertTo-Json -Depth 9 | Out-File -LiteralPath "$out/report.json" -Encoding UTF8 -NoClobber
    if ($Samples.Count) { $Samples | Export-Csv -LiteralPath "$out/samples.csv" -Encoding UTF8 -NoTypeInformation -NoClobber }
    else { 'sample,component,processes,seconds,rss,private,threads,handles,cpu,reads,writes' | Out-File "$out/samples.csv" -Encoding UTF8 -NoClobber }
    $read = Get-Content -LiteralPath "$out/report.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($read.schema -ne $Report.schema -or $read.checks.Count -ne $Report.checks.Count -or
        (Get-Content -LiteralPath "$out/index.html" -Raw -Encoding UTF8) -cne $html -or
        (Import-Csv -LiteralPath "$out/samples.csv" | Measure-Object).Count -ne $Samples.Count) { throw 'Report readback failed' }
    $lines = foreach ($file in 'index.html','report.json','samples.csv') {
        (Get-FileHash -LiteralPath "$out/$file" -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + $file
    }
    $lines | Out-File -LiteralPath "$out/SHA256SUMS.txt" -Encoding ASCII -NoClobber
    return $out
}

function Get-NextVisitSlot($Slot, $ElapsedMs, $LastSlot) {
    # Ignore normal timer jitter. A missed interval cannot be sampled retroactively.
    if ($ElapsedMs -lt 5000*($Slot+1)) { return $Slot }
    return [int][math]::Min([double]($LastSlot+1), [math]::Ceiling($ElapsedMs/5000.0))
}

function Invoke-WorkstationVisit($Parent,$Profile,$Running,$Synthetic) {
    $intervals = @{quick=6; idle=60; normal=180; active=360; endurance=720; overnight=5760
        visible=60; minimized=60; 'ai-off'=60; 'ai-on'=60; desktop=60; boot=60}
    $checks=@()
    $skipped=0
    $inventory=$null
    $samples=[Collections.Generic.List[object]]::new()
    $started=[DateTimeOffset]::UtcNow.ToString('o')
    if ($Synthetic) {
        $mode='Synthetic example only'
        $Profile='quick'
        $started='Simulated clock'
        $inventory=[pscustomobject]@{copies=@([pscustomobject]@{copy=1; revision=('a'*40); startLinks=2; backupLinks=0; bytes=34000000; duplicate=$false});backups=0;unresolved=0}
        $checks+=New-CheckResult 'Example' 'Not run' 'Native visit' 'Invented counters. No device sampled.'
        $old=@{}
        foreach ($i in 0..6) {
            $frame=@{one=[pscustomobject]@{component='Desktop'; cpu=$i/4; rss=(40MB+$i*1MB);private=20MB;threads=3;handles=10;reads=$i*50;writes=$null}}
            if ($i) { $samples.Add((Measure-Frame $old $frame 5 4 $i)) }
            $old=$frame
        }
    } else {
        if ($env:OS -ne 'Windows_NT') { throw 'Windows is required for native measurements.' }
        $who=[Security.Principal.WindowsIdentity]::GetCurrent()
        if ([Security.Principal.WindowsPrincipal]::new($who).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Use an ordinary Windows account. Do not elevate.'
        }
        $mode='Local observation'
        $root=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'MEGALODON'
        $programs=[Environment]::GetFolderPath('Programs')
        $statusFile=Join-Path $env:ProgramFiles 'MEGALODON Boot Monitor\status.json'
        $startView=@{}
        $checks+=Get-DesktopChecks $root $programs $Running $startView
        try { $inventory=Get-CopyLedger $root $programs $startView }
        catch { $checks+=New-CheckResult 'Installation history' 'Blocked' 'Readable bounded folder' 'Inventory unavailable' }
        if ($inventory) {
            $selectedCopies=@()
            if ($startView.target) {
                $selectedCopies=@($inventory.copies | Where-Object startLinks -eq $startView.linkCount)
            }
            $entryStatus=if ($selectedCopies.Count -eq 1) { $selectedCopies[0].entryPoints } else { 'No shared Start target' }
            $entryResult=if ($entryStatus -eq 'Present') { 'Pass' } elseif ($entryStatus -eq 'Unknown') { 'Blocked' } else { 'Review' }
            $checks+=New-CheckResult 'Start target files' $entryResult 'Two interpreters and desktop module present. Check dependencies separately.' $entryStatus
        }
        $checks+=Get-MachineChecks
        foreach ($name in 'MEGALODON Boot Monitor','MEGALODON Firewall Expiry','MEGALODON Daily Rule Updates') {
            $checks+=Get-TaskEvidence $name
        }
        try {
            $services=@(Get-CimInstance Win32_Service -Filter "Name='osqueryd' OR Name='Suricata' OR Name='Ollama'" -OperationTimeoutSec 5 |
                Select-Object -First 3 Name,State,StartMode)
            $checks+=New-CheckResult 'Supporting services' 'Review' 'Named services only. Other launch methods are possible.' $services
        } catch { $checks+=New-CheckResult 'Supporting services' 'Blocked' 'Service metadata' 'Unavailable' }
        $db1=Get-DatabaseBytes $root
        $first=Read-MonitorSummary $statusFile
        $old=@{}
        $missing=0
        $hidden=0
        $clock=[Diagnostics.Stopwatch]::StartNew()
        $previous=0
        $cores=[Environment]::ProcessorCount
        $gaps=0
        $windows=0
        $unverified=0
        $dropWindows=0
        $lastSlot=$intervals[$Profile]
        for ($i=0; $i -le $lastSlot; $i++) {
            if ($i) {
                $delay=5000*$i-$clock.ElapsedMilliseconds
                if ($delay -gt 0) { Start-Sleep -Milliseconds ([int]$delay) }
                $next=Get-NextVisitSlot $i $clock.ElapsedMilliseconds $lastSlot
                if ($next -gt $i) {
                    $skipped+=($next-$i)
                    $old=@{}
                    $first='Missed interval'
                    $i=$next-1
                    continue
                }
            }
            try {
                $frame=Get-UsageFrame $root
                $current=$frame.values
                $hidden=[math]::Max($hidden,$frame.hidden)
            } catch { $current=@{}; $missing++ }
            $now=$clock.Elapsed.TotalSeconds
            if ($i) {
                $seconds=[math]::Round($now-$previous,4)
                if ($seconds -le 0 -or $seconds -gt 10) { $gaps++ }
                foreach ($row in (Measure-Frame $old $current $seconds $cores $i)) { $samples.Add($row) }
            }
            if ($i -and $i%3 -eq 0) {
                $second=Read-MonitorSummary $statusFile
                $pair=@(Compare-MonitorSummary $first $second ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()))
                if (!$windows) { $checks+=$pair }
                $windows++
                if (@($pair | Where-Object status -ne 'Pass').Count) { $unverified++ }
                if ($pair[4].status -eq 'Review' -and $pair[4].observed -isnot [string]) { $dropWindows++ }
                $first=$second
            }
            $old=$current
            $previous=$now
            if ($i%6 -eq 0) { Write-Host "Interval $i of $($intervals[$Profile])" }
        }
        $checks+=New-CheckResult 'Monitor continuity' 'Review' 'First pair detailed above. Review gaps, resets and drops.' "15s windows $windows, needing review $unverified, increased drops $dropWindows"
        if ($first -isnot [string]) {
            $checks+=New-CheckResult 'Rule feed UTC' 'Review' 'Confirm latest publication separately' ($first | Select-Object feedChecked,feedPublished,ruleCount,active,monitorState)
        }
        $checks+=New-CheckResult 'Sample coverage' 'Review' 'Check inaccessible processes and cadence' "Failed frames $missing, hidden command lines up to $hidden, timing gaps $gaps, skipped slots $skipped"
        $db2=Get-DatabaseBytes $root
        $checks+=New-CheckResult 'Database before and after' 'Review' 'Compare database and WAL separately' @($db1,$db2)
        $checks+=New-CheckResult 'Ollama and Qwen' 'Not run' 'Identity, completion and grounding require separate approval' 'Process counters only. No model invoked.'
    }
    $checks+=New-CheckResult 'UI and recovery' 'Not run' 'Observe reopening and rollback separately' 'No changes attempted'
    $summary=@(Get-UsageSummary $samples)
    if (!$Synthetic) {
        foreach ($label in 'Desktop','Dashboard','Boot','Suricata','osquery','Ollama') {
            if ($label -notin $summary.component) {
                $checks+=New-CheckResult $label 'Blocked' 'Confirm visibility and startup separately' 'No attributable samples. Cost unknown.'
            }
        }
    }
    $scale=($summary | Measure-Object peakMiB -Maximum).Maximum
    $report=[ordered]@{schema='megalodon-visit-v1'; utc=$started; mode=$mode; profile=$Profile; intervals=$intervals[$Profile]
        skippedSlots=$skipped; inventory=$inventory; components=$summary; scale=[math]::Max(1.0,[double]$scale); checks=$checks}
    Save-Acceptance $Parent $report $samples
}

if ($Library) { return }
if ($Acceptance -or $Synthetic) {
    if (!$Synthetic) {
        Write-Host "Read local installation metadata, tasks and process counters. Workload label: $Workload."
        if ((Read-Host 'Type MEASURE to authorize this visit') -cne 'MEASURE') { return }
    }
    $visit=Invoke-WorkstationVisit $OutputFolder $Workload $RunningRevision $Synthetic
    Write-Output "Open $visit/index.html"
    return
}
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
