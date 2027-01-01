[CmdletBinding()]
param([switch]$Cleanup, [switch]$Library)
$ErrorActionPreference = 'Stop'
$group = 'MEGALODON Automatic Containment'
$prefix = 'MEGALODON-Temporary-'

function Test-PublicIPv4([string]$Address) {
    $ip = $null
    if (![Net.IPAddress]::TryParse($Address, [ref]$ip) -or
        $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
        $ip.ToString() -cne $Address) { return $false }
    $b = $ip.GetAddressBytes()
    return ($b[0] -notin @(0,10,127) -and $b[0] -lt 224 -and
        !($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) -and
        !($b[0] -eq 169 -and $b[1] -eq 254) -and
        !($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -and
        !($b[0] -eq 192 -and ($b[1] -in @(0,168) -or ($b[1] -eq 88 -and $b[2] -eq 99))) -and
        !($b[0] -eq 198 -and ($b[1] -in @(18,19) -or ($b[1] -eq 51 -and $b[2] -eq 100))) -and
        !($b[0] -eq 203 -and $b[1] -eq 0 -and $b[2] -eq 113))
}

function Get-EligibleDestination($Event, $Indicators, $Local, $Protected, [DateTimeOffset]$Now) {
    if ($Event.event_type -cne 'alert' -or $Event.proto -cne 'TCP' -or
        $Event.alert.gid -ne 1 -or $Event.alert.action -cne 'allowed') { return }
    $stamp = [DateTimeOffset]::MinValue
    if (![DateTimeOffset]::TryParse([string]$Event.timestamp, [ref]$stamp)) { return }
    $age = ($Now - $stamp).TotalSeconds
    if ($age -lt -5 -or $age -gt 30) { return }
    $indicator = $Indicators[[string]$Event.alert.signature_id]
    $src = [string]$Event.src_ip
    $dst = [string]$Event.dest_ip
    if (!$indicator -or $indicator.rev -ne $Event.alert.rev -or
        $Local -cnotcontains $src -or $Protected -contains $dst -or
        !(Test-PublicIPv4 $dst) -or $indicator.address -cne $dst) { return }
    if ($Event.src_port -isnot [int] -or $Event.dest_port -isnot [int] -or
        $Event.src_port -lt 1 -or $Event.src_port -gt 65535 -or
        $Event.dest_port -lt 1 -or $Event.dest_port -gt 65535) { return }
    # Name/port inference is insufficient. Require a matching Windows socket.
    [pscustomobject]@{ Local=$src; LocalPort=$Event.src_port; Remote=$dst; Port=$Event.dest_port; Sid=$Event.alert.signature_id }
}

function Get-ManagedRules {
    @(Get-NetFirewallRule -PolicyStore PersistentStore -Group $group -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^MEGALODON-Temporary-\d{10}-[a-f0-9]{32}$' })
}

function Remove-ExpiredRules {
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    foreach ($rule in Get-ManagedRules) {
        $expiry = [long]($rule.Name.Split('-')[2])
        # A clock rollback must not extend a ten-minute rule indefinitely.
        if ($expiry -le $now -or $expiry -gt ($now + 600)) {
            Remove-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name -ErrorAction Stop
        }
    }
}

function Add-TemporaryContainment($Candidate) {
    $active = @(Get-ManagedRules)
    if ($active.Count -ge 8) { return $null }
    foreach ($rule in $active) {
        # Each rule covers one local address, remote address and remote port.
        $addresses = $rule | Get-NetFirewallAddressFilter
        $ports = $rule | Get-NetFirewallPortFilter
        if ($addresses.RemoteAddress -contains $Candidate.Remote -and
            $addresses.LocalAddress -contains $Candidate.Local -and
            $ports.RemotePort -contains [string]$Candidate.Port) { return $null }
    }
    $expiry = [DateTimeOffset]::UtcNow.AddMinutes(10).ToUnixTimeSeconds()
    $name = "$prefix$expiry-$([guid]::NewGuid().ToString('N'))"
    try {
        New-NetFirewallRule -Name $name -DisplayName 'MEGALODON temporary outbound containment' -Group $group `
            -Description ('Expires UTC ' + [DateTimeOffset]::FromUnixTimeSeconds($expiry).ToString('o')) `
            -PolicyStore PersistentStore -Direction Outbound -Action Block -Enabled True -Profile Any `
            -Protocol TCP -RemoteAddress $Candidate.Remote -RemotePort $Candidate.Port -LocalAddress $Candidate.Local | Out-Null
        $rule = Get-NetFirewallRule -PolicyStore ActiveStore -Name $name -ErrorAction Stop
        if ($rule.Action -ne 'Block' -or $rule.Enabled -ne 'True' -or $rule.Direction -ne 'Outbound') { throw 'Rule not active' }
        return $name
    } catch {
        Remove-NetFirewallRule -PolicyStore PersistentStore -Name $name -ErrorAction SilentlyContinue
        throw
    }
}

function Read-VerifiedSnapshot([string]$Base, [switch]$Previous) {
    $manifestPath = Join-Path $Base 'current.json'
    if ($Previous) { $manifestPath += '.previous' }
    if (!(Test-Path -LiteralPath $manifestPath)) { return $null }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    if ($manifest.generation -cnotmatch '^[a-f0-9]{32}$' -or
        $manifest.rulesHash -cnotmatch '^[A-F0-9]{64}$' -or
        $manifest.indicatorHash -cnotmatch '^[A-F0-9]{64}$') { throw 'Invalid snapshot manifest' }
    $directory = Join-Path (Join-Path $Base 'snapshots') $manifest.generation
    $ruleFile = Join-Path $directory 'active.rules'
    $indicatorFile = Join-Path $directory 'indicators.json'
    if ((Get-FileHash -LiteralPath $ruleFile).Hash -cne $manifest.rulesHash -or
        (Get-FileHash -LiteralPath $indicatorFile).Hash -cne $manifest.indicatorHash) { throw 'Snapshot verification failed' }
    $checked = [DateTimeOffset]::Parse([string]$manifest.checkedUtc)
    $published = [DateTimeOffset]::Parse([string]$manifest.publishedUtc)
    if ($published -gt $checked.AddMinutes(5)) {
        throw 'Unexpected snapshot dates'
    }
    $map = @{}
    $items = Get-Content -LiteralPath $indicatorFile -Raw | ConvertFrom-Json
    foreach ($item in $items) {
        if ($null -eq $item) { continue }
        if (!(Test-PublicIPv4 $item.address) -or $map.ContainsKey([string]$item.sid)) { throw 'Invalid indicator list' }
        $map[[string]$item.sid] = $item
    }
    if ($map.Count -gt 128 -or $map.Count -ne $manifest.indicatorCount) { throw 'Invalid indicator count' }
    [pscustomobject]@{ RuleFile=$ruleFile; Indicators=$map; Checked=$checked; Published=$published;
        Generation=$manifest.generation; RuleCount=$manifest.ruleCount;
        RulesHash=$manifest.rulesHash; IndicatorHash=$manifest.indicatorHash }
}

function Test-SnapshotDates($Snapshot, [DateTimeOffset]$Now) {
    return ($Snapshot.Checked -le $Now.AddMinutes(5) -and $Snapshot.Published -le $Now.AddMinutes(5) -and
        $Snapshot.Published -le $Snapshot.Checked.AddMinutes(5))
}

function Get-ValidatedSnapshot([string]$Base, [switch]$Previous) {
    $verified = Read-VerifiedSnapshot $Base -Previous:$Previous
    if ($verified -and !(Test-SnapshotDates $verified ([DateTimeOffset]::UtcNow))) { throw 'Unexpected snapshot dates' }
    return $verified
}

function Test-SnapshotFresh($Snapshot, [DateTimeOffset]$Now) {
    return ((Test-SnapshotDates $Snapshot $Now) -and
        $Now -le $Snapshot.Checked.AddDays(7) -and $Now -le $Snapshot.Published.AddDays(7))
}

function Test-SnapshotReplacement($Current, $Next, [DateTimeOffset]$Now) {
    # Only a future check time can relax the check-time ordering. The
    # publication watermark and strict candidate date checks still apply.
    return ($null -ne $Next -and (Test-SnapshotDates $Next $Now) -and $Next.Published -ge $Current.Published -and
        ($Next.Checked -ge $Current.Checked -or $Current.Checked -gt $Now.AddMinutes(5)))
}

function Get-IndicatorPolicy($Snapshot, [DateTimeOffset]$Now) {
    if (!(Test-SnapshotDates $Snapshot $Now)) { return 'Indicator snapshot time invalid; review only' }
    if (!(Test-SnapshotFresh $Snapshot $Now)) {
        return 'Indicator snapshot expired; review only'
    }
    if ($Snapshot.Indicators.Count -eq 0) { return 'No eligible destination signatures; review only' }
    return "$($Snapshot.Indicators.Count) verified destination signatures"
}

function Read-SensorLine([IO.Stream]$Stream, [byte[]]$Buffer) {
    # Scan bytes before decoding so split UTF-8 characters and the byte limit are exact.
    $start = $Stream.Position
    $used = 0
    while ($used -lt $Buffer.Length) {
        $count = $Stream.Read($Buffer, $used, [Math]::Min(4096, $Buffer.Length - $used))
        if (!$count) {
            # A writer may still be appending this record. Retry it on the next poll.
            $Stream.Position = $start
            return
        }
        $end = [Array]::IndexOf($Buffer, [byte]10, $used, $count)
        if ($end -ge 0) {
            # Return read-ahead bytes to the stream, even on the final record of a poll.
            if ($end + 1 -lt $used + $count) { $Stream.Position = $start + $end + 1 }
            return [Text.Encoding]::UTF8.GetString($Buffer, 0, $end)
        }
        $used += $count
    }
    throw 'Oversized sensor record'
}

function Get-ShortTasks($Records, [int]$Within = 60) {
    # Pair each created task with its own deletion. Windows logs 4698 when a task is made and 4699 when it is deleted.
    $open = @{}
    $found = @()
    foreach ($record in @($Records | Sort-Object Time, Number)) {
        $key = ([string]$record.Name).ToLowerInvariant()
        if ($record.Id -eq 4698) { $open[$key] = $record; continue }
        if ($record.Id -ne 4699 -or !$open.ContainsKey($key)) { continue }
        $seconds = ($record.Time - $open[$key].Time).TotalSeconds
        if ($seconds -ge 0 -and $seconds -le $Within) {
            $found += [pscustomobject]@{ time=([DateTimeOffset]$record.Time).ToUnixTimeSeconds(); seconds=[int][Math]::Floor($seconds)
                name=Get-Short $record.Name; program=Get-Short $open[$key].Program }
        }
        $open.Remove($key)
    }
    return ,@($found | Sort-Object time -Descending)
}

function Get-Short([string]$Text, [int]$Limit = 200) {
    $plain = $Text -replace '[\p{C}]', ' '
    return $plain.Substring(0, [Math]::Min($Limit, $plain.Length))
}

function Get-ProgramOnly([string]$Command) {
    # A command can carry its arguments in the same text. They can hold private data, so only the program is returned.
    $text = $Command.Trim()
    if ($text.StartsWith('"')) { return $text.Substring(1).Split('"')[0] }
    if ($text -match '^(.+?\.(?:exe|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|msi|scr|dll))(?=\s|$)') { return $Matches[1] }
    return ($text -split '\s', 2)[0]
}

function ConvertTo-TaskRecord([string]$EventXml) {
    # The program a task starts is kept. Its arguments and the rest of the task can hold private data and are not.
    $event = ([xml]$EventXml).Event
    $data = @{}
    foreach ($item in $event.EventData.Data) { $data[[string]$item.Name] = [string]$item.'#text' }
    $program = ''
    try {
        $command = ([xml]$data['TaskContent']).GetElementsByTagName('Command')
        if ($command.Count) { $program = Get-ProgramOnly $command.Item(0).InnerText }
        if ($command.Count -gt 1) { $program = "$(Get-Short $program 170) (and $($command.Count - 1) more)" }
    } catch { $program = '' }
    $id = $event.System.EventID
    if ($id -isnot [string]) { $id = $id.'#text' }
    [pscustomobject]@{ Id=[int]$id; Number=[long]$event.System.EventRecordID; Name=$data['TaskName']; Program=$program
        Time=[DateTimeOffset]::Parse(($event.System.TimeCreated.SystemTime -replace '(\.\d{7})\d+', '$1'), [Globalization.CultureInfo]::InvariantCulture) }
}

function Get-TaskAudit {
    # The switch for 'Audit Other Object Access Events', read as a number because its words are translated.
    if (!('MegalodonAudit' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class MegalodonAudit {
 [StructLayout(LayoutKind.Sequential)] struct Info { public Guid Sub; public uint Flags; public Guid Cat; }
 [DllImport("advapi32.dll", SetLastError=true)] static extern bool AuditQuerySystemPolicy(Guid[] sub,uint count,out IntPtr policy);
 [DllImport("advapi32.dll")] static extern void AuditFree(IntPtr buffer);
 public static uint Read(string sub) {
  IntPtr policy;
  if(!AuditQuerySystemPolicy(new Guid[]{new Guid(sub)},1,out policy)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
  try { return ((Info)Marshal.PtrToStructure(policy,typeof(Info))).Flags; } finally { AuditFree(policy); }
 }
}
'@
    }
    return [bool]([MegalodonAudit]::Read('0cce9227-69ae-11d9-bed3-505054503030') -band 1)
}

function Read-TaskLog($Before = $null) {
    # Reads the last day of the Security log. Changes no setting and no task.
    # An empty log says nothing about the time before recording was on, so 'seen' keeps when this monitor first saw it on.
    $now = [DateTimeOffset]::UtcNow
    $result = [ordered]@{ timestamp=$now.ToUnixTimeSeconds(); audit=$null; readable=$false; complete=$false; since=$null; seen=$null; short=@() }
    try { $result.audit = Get-TaskAudit } catch { $result.audit = $null }
    if ($result.audit -eq $true) {
        $result.seen = $result.timestamp
        if ($null -ne $Before -and $Before.audit -eq $true -and $Before.seen -gt 0 -and $Before.seen -le $result.seen) { $result.seen = [long]$Before.seen }
    }
    try {
        $start = $now.AddDays(-1)
        $oldest = Get-WinEvent -LogName Security -Oldest -MaxEvents 1 -ErrorAction Stop
        $since = [DateTimeOffset]$oldest.TimeCreated
        if ($since -lt $start) { $since = $start }
        $events = @()
        try {
            $events = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4698,4699; StartTime=$start.LocalDateTime} -MaxEvents 1000 -ErrorAction Stop)
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
        }
        $records = @($events | ForEach-Object { ConvertTo-TaskRecord $_.ToXml() })
        # Newest first. When there were too many, nothing before the oldest one read is known.
        if ($events.Count -ge 1000) { $since = $records[-1].Time }
        $found = Get-ShortTasks $records
        $result.short = @($found | Select-Object -First 20)
        $result.since = [Math]::Max($since.ToUnixTimeSeconds(), [long]$result.seen)
        $result.readable = $true
        $result.complete = $events.Count -lt 1000 -and $found.Count -le 20
    } catch {
        $result.readable = $false
        $result.short = @()
    }
    return $result
}

function Publish-TaskLog([string]$Folder) {
    # A trouble here must never stop the network monitor.
    try {
        $path = Join-Path $Folder 'tasks.json'
        $before = $null
        try { $before = [IO.File]::ReadAllText($path) | ConvertFrom-Json } catch { $before = $null }
        $temporary = Join-Path $Folder 'tasks.tmp'
        [IO.File]::WriteAllText($temporary, ((Read-TaskLog $before) | ConvertTo-Json -Depth 4 -Compress))
        Move-Item -LiteralPath $temporary -Destination $path -Force
    } catch { }
}

function Get-Operator([string]$Folder) {
    # Setup gave exactly one ordinary account the right to read this folder. Any other number is not guessed at.
    $found = @((Get-Acl -LiteralPath $Folder).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -match '^S-1-(5-21|12-1)-' } |
        ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique)
    if ($found.Count -eq 1) { return $found[0] }
}

function Get-TaskChoice([string]$Folder) {
    # The owner's own switch in Setup. Only one number is read, never a file of theirs. Signed out means unknown.
    try {
        $sid = Get-Operator $Folder
        if (!$sid) { return 'unknown' }
        $hive = [Microsoft.Win32.Registry]::Users.OpenSubKey($sid)
        if (!$hive) { return 'unknown' }
        try {
            $key = $hive.OpenSubKey('Software\MEGALODON')
            if (!$key) { return 'off' }
            try { if ($key.GetValue('ReadTaskLog') -is [int] -and $key.GetValue('ReadTaskLog') -eq 1) { return 'on' } else { return 'off' } } finally { $key.Close() }
        } finally { $hive.Close() }
    } catch { return 'unknown' }
}

$nextTaskLog = 0.0
function Update-TaskLog([string]$Folder, [double]$Elapsed) {
    # The Security log is read only while the switch is on. Turning it off also removes what was found.
    $choice = Get-TaskChoice $Folder
    if ($choice -eq 'off') {
        $script:nextTaskLog = 0.0
        foreach ($name in @('tasks.json', 'tasks.tmp')) {
            try { [IO.File]::Delete((Join-Path $Folder $name)) } catch { }
        }
        return
    }
    if ($choice -ne 'on' -or $Elapsed -lt $script:nextTaskLog) { return }
    $script:nextTaskLog = $Elapsed + 300
    Publish-TaskLog $Folder
}

if ($Library) { return }
$lineBuffer = [byte[]]::new(262144)
trap {
    [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'monitor-error.txt'),
        ('{0} | line {1} | {2}' -f $_.Exception.GetType().Name, $_.InvocationInfo.ScriptLineNumber, $_.FullyQualifiedErrorId))
    break
}
if ($Cleanup) { Remove-ExpiredRules; return }

$base = $PSScriptRoot
$engine = Join-Path $env:ProgramFiles 'Suricata\suricata.exe'
$expectedEngine = '0743BFBE436CB60EE183897C7649928DAA62E355AE718754A5D21A4A8ACAE47D'
if ((Get-FileHash -LiteralPath $engine).Hash -ne $expectedEngine) {
    throw 'Inspection engine has changed'
}
try { $snapshot = Get-ValidatedSnapshot $base } catch { $snapshot = $null }
if (!$snapshot) {
    try { $snapshot = Get-ValidatedSnapshot $base -Previous } catch { $snapshot = $null }
}
if (!$snapshot) { throw 'No validated rule generation. Run the rules refresh.' }
$status = [ordered]@{ timestamp=0; state='Starting'; packets=0; alerts=0; blocks=0; active=0; dropped=$null;
    policy='Checking indicators'; generation=$snapshot.Generation; ruleCount=$snapshot.RuleCount;
    feedChecked=$snapshot.Checked.ToString('o'); feedPublished=$snapshot.Published.ToString('o'); last=@(); recent_alerts=@() }
$loadedManifest = ''
function Refresh-LoadedSnapshot {
    $path = Join-Path $base 'current.json'
    if (!(Test-Path -LiteralPath $path)) { return }
    try {
        $fingerprint = (Get-FileHash -LiteralPath $path).Hash
        if ($fingerprint -eq $script:loadedManifest) { return }
        $next = Get-ValidatedSnapshot $base
        if (Test-SnapshotReplacement $script:snapshot $next ([DateTimeOffset]::UtcNow)) {
            $script:snapshot = $next
            $status.generation = $next.Generation
            $status.ruleCount = $next.RuleCount
            $status.feedChecked = $next.Checked.ToString('o')
            $status.feedPublished = $next.Published.ToString('o')
        }
        $script:loadedManifest = $fingerprint
    } catch {
        # Continue with the previously validated snapshot.
    }
}
function Publish-Status {
    $status.timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $status.active = @(Get-ManagedRules).Count
    $target = Join-Path $base 'status.json'
    $temporary = Join-Path $base 'status.tmp'
    [IO.File]::WriteAllText($temporary, ($status | ConvertTo-Json -Depth 4 -Compress))
    if ([IO.File]::Exists($target)) { Move-Item -LiteralPath $temporary -Destination $target -Force }
    else { [IO.File]::Move($temporary,$target) }
}

# Terminate the child if Task Scheduler stops the parent unexpectedly.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class MegalodonJob {
 [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr CreateJobObject(IntPtr a, IntPtr b);
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job,int cls,byte[] data,uint size);
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
 [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr job);
 public static IntPtr Attach(IntPtr process) {
  IntPtr job=CreateJobObject(IntPtr.Zero,IntPtr.Zero);
  if(job==IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
  byte[] limits=new byte[144]; BitConverter.GetBytes(0x2000).CopyTo(limits,16);
  if(!SetInformationJobObject(job,9,limits,(uint)limits.Length)||!AssignProcessToJobObject(job,process)) {
   int error=Marshal.GetLastWin32Error(); CloseHandle(job); throw new System.ComponentModel.Win32Exception(error);
  }
  return job;
 }
}
'@

$taskClock = [Diagnostics.Stopwatch]::StartNew()

while ($true) {
    Remove-ExpiredRules
    Update-TaskLog $base $taskClock.Elapsed.TotalSeconds
    Refresh-LoadedSnapshot
    $status.policy = Get-IndicatorPolicy $snapshot ([DateTimeOffset]::UtcNow)
    $status.state = 'Waiting for an active physical adapter'
    Publish-Status
    $adapter = Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | Sort-Object LinkSpeed -Descending | Select-Object -First 1
    if (!$adapter) { Start-Sleep -Seconds 15; continue }
    $local = @(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object AddressState -eq 'Preferred' | Select-Object -ExpandProperty IPAddress)
    if (!$local.Count) { Start-Sleep -Seconds 15; continue }
    $allHomes = @(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue |
        Where-Object AddressState -eq 'Preferred' | ForEach-Object {
            $parsed = $null
            if ([Net.IPAddress]::TryParse($_.IPAddress, [ref]$parsed)) { $parsed.ToString().Split('%')[0] }
        })
    $protected = @((Get-NetIPAddress -AddressFamily IPv4).IPAddress)
    $protected += @((Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses)
    $protected += @((Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).NextHop)
    $device = '\Device\NPF_' + ([guid]$adapter.InterfaceGuid).ToString('B').ToUpperInvariant()
    $config = Join-Path $base 'sensor.yaml'
    $log = Join-Path $base 'sensor.json'
    $template = Get-Content -LiteralPath "$base\sensor-template.yaml" -Raw
    [IO.File]::WriteAllText($config, $template.Replace('192.0.2.10', ($allHomes -join ',')))
    if (Test-Path -LiteralPath $log) { Remove-Item -LiteralPath $log -ErrorAction Stop }
    $proc = $null
    $job = [IntPtr]::Zero
    $reader = $null
    try {
        $status.state = 'Starting inspection'
        $status.packets = 0
        Publish-Status
        $runningGeneration = $snapshot.Generation
        $arguments = ('-c "{0}" -S "{1}" -l "{2}" --init-errors-fatal --runmode single -i "{3}"' -f $config,$snapshot.RuleFile,$base,$device)
        $proc = Start-Process -FilePath $engine -ArgumentList $arguments -WorkingDirectory (Split-Path -Parent $engine) -WindowStyle Hidden -PassThru
        $job = [MegalodonJob]::Attach($proc.Handle)
        $elapsedTime = [Diagnostics.Stopwatch]::StartNew()
        $heartbeat = 0.0
        $nextMaintenance = 0.0
        while (!$proc.HasExited) {
            $now = [DateTimeOffset]::UtcNow
            $elapsed = $elapsedTime.Elapsed.TotalSeconds
            if ($elapsed - $heartbeat -gt 40 -or $elapsed -gt 21600) { break }
            if ($elapsed -ge $nextMaintenance) {
                Remove-ExpiredRules
                Refresh-LoadedSnapshot
                if ($runningGeneration -ne $snapshot.Generation) { break }
                $status.policy = Get-IndicatorPolicy $snapshot $now
                Publish-Status
                Update-TaskLog $base $taskClock.Elapsed.TotalSeconds
                $nextMaintenance = $elapsed + 10
                $current = @(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                    Where-Object AddressState -eq 'Preferred' | Select-Object -ExpandProperty IPAddress)
                if (Compare-Object $local $current -ErrorAction SilentlyContinue) { break }
            }
            if (!$reader -and (Test-Path -LiteralPath $log)) {
                $reader = [IO.File]::Open($log, 'Open', 'Read', 'ReadWrite')
            }
            if ($reader) {
                if ($reader.Length -gt 67108864) { break }
                for ($i=0; $i -lt 256 -and $reader.Position -lt $reader.Length; $i++) {
                    $line = Read-SensorLine $reader $lineBuffer
                    if ($null -eq $line) { break }
                    $event = $line | ConvertFrom-Json
                    if ($event.event_type -eq 'stats') {
                        $heartbeat=$elapsedTime.Elapsed.TotalSeconds
                        $status.state='Monitoring'
                        $status.packets=[long]$event.stats.decoder.pkts
                        $status.dropped=$event.stats.capture.kernel_drops
                    } elseif ($event.event_type -eq 'alert') {
                        $status.alerts++
                        $status.recent_alerts = @(@{time=$now.ToUnixTimeSeconds(); sid=[int]$event.alert.signature_id;
                            severity=[int]$event.alert.severity}) + @($status.recent_alerts | Select-Object -First 19)
                        $candidate = $null
                        if (Test-SnapshotFresh $snapshot $now) {
                            $candidate = Get-EligibleDestination $event $snapshot.Indicators $local $protected $now
                        }
                        # Confirm the exact local/remote socket. No inference from SYNs, ports or IPs alone.
                        if ($candidate -and @(Get-NetTCPConnection -LocalAddress $candidate.Local -LocalPort $candidate.LocalPort `
                            -RemoteAddress $candidate.Remote -RemotePort $candidate.Port -State Established -ErrorAction SilentlyContinue).Count) {
                            if (Add-TemporaryContainment $candidate) {
                                $status.blocks++
                                $status.last = @(@{ time=$now.ToUnixTimeSeconds(); sid=$candidate.Sid; address=$candidate.Remote; port=$candidate.Port }) + @($status.last | Select-Object -First 19)
                            }
                        }
                    }
                }
            }
            Start-Sleep -Milliseconds 1000
        }
    } catch {
        $status.state = 'Inspection interrupted; restarting'
    } finally {
        if ($reader) { $reader.Dispose() }
        if ($job -ne [IntPtr]::Zero) { [MegalodonJob]::CloseHandle($job) | Out-Null }
        if ($proc -and !$proc.HasExited) { $proc.Kill(); $proc.WaitForExit(5000) | Out-Null }
        if ($proc) { $proc.Dispose() }
        if (Test-Path -LiteralPath $log) { Remove-Item -LiteralPath $log -ErrorAction SilentlyContinue }
    }
    $status.state='Restarting inspection'
    Publish-Status
    Start-Sleep -Seconds 10
}
