# Invoked by the explicit -EnableProtection installation option.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$OperatorSid,
      [Parameter(Mandatory=$true)][string]$Downloads)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (![Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Administrator consent is required.'
}
$operator = [Security.Principal.SecurityIdentifier]::new($OperatorSid)
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$base = Join-Path $env:ProgramFiles 'MEGALODON Boot Monitor'
if (!(Test-Path -LiteralPath $base)) {
    New-Item -ItemType Directory -Path $base | Out-Null
    $acl = Get-Acl -LiteralPath $base
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($entry in @($acl.Access)) { $acl.RemoveAccessRuleAll($entry) }
    $acl.SetOwner($admins)
    foreach ($sid in @($system,$admins)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($operator,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow'))
    Set-Acl -LiteralPath $base -AclObject $acl
}
$item = Get-Item -LiteralPath $base -Force
$acl = Get-Acl -LiteralPath $base
if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    !$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $admins.Value) { throw 'Boot monitor directory ownership or permissions are unsafe.' }
$allowedWriters = @($admins.Value,$system.Value)
$dangerousRights = [Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor
    [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership -bor
    [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles
foreach ($entry in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
    if ($entry.AccessControlType -eq 'Allow' -and $entry.IdentityReference.Value -notin $allowedWriters -and
        ($entry.FileSystemRights -band $dangerousRights)) { throw 'A lower-privilege principal can modify the boot installation.' }
}
function Assert-ProtectedChildren([string]$Directory) {
    foreach ($entry in Get-ChildItem -LiteralPath $Directory -Force) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point in protected installation.' }
        $entryAcl = Get-Acl -LiteralPath $entry.FullName
        if ($entryAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $allowedWriters) { throw 'Unexpected child ownership.' }
        foreach ($rule in $entryAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $allowedWriters -and
                ($rule.FileSystemRights -band $dangerousRights)) { throw 'Untrusted write permission in boot installation.' }
        }
        if ($entry.PSIsContainer) { Assert-ProtectedChildren $entry.FullName }
    }
}
Assert-ProtectedChildren $base

function Copy-VerifiedInstaller([string]$Name,[string]$Hash) {
    $candidate = Join-Path $Downloads $Name
    $file = Get-Item -LiteralPath $candidate -Force
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Installer path is not a regular file.' }
    $target = Join-Path $base ([guid]::NewGuid().ToString('N') + [IO.Path]::GetExtension($Name))
    Copy-Item -LiteralPath $candidate -Destination $target
    if ((Get-FileHash -LiteralPath $target).Hash -ne $Hash -or (Get-AuthenticodeSignature -LiteralPath $target).Status -ne 'Valid') {
        throw 'Protected copy failed publisher signature or hash verification.'
    }
    return $target
}

$engine = Join-Path $env:ProgramFiles 'Suricata\suricata.exe'
if (!(Test-Path -LiteralPath $engine)) {
    $msi = Copy-VerifiedInstaller 'Suricata.msi' '6A63F3B9E76B72EE62EEB14170214685ECC74EE475C016174B94F4699C1F9CB3'
    try {
        $process = Start-Process -FilePath (Join-Path $env:WINDIR 'System32\msiexec.exe') -ArgumentList ('/i "{0}" /qn /norestart' -f $msi) -WindowStyle Hidden -Wait -PassThru
        if ($process.ExitCode -ne 0) { throw "Suricata MSI returned $($process.ExitCode). Restart if Windows requires it, then rerun setup." }
    } finally { Remove-Item -LiteralPath $msi }
}
if ((Get-FileHash -LiteralPath $engine).Hash -ne '0743BFBE436CB60EE183897C7649928DAA62E355AE718754A5D21A4A8ACAE47D') { throw 'Expected reviewed Suricata 8.0.9 Windows engine.' }

if (!(Get-Service -Name npcap -ErrorAction SilentlyContinue)) {
    $npcap = Copy-VerifiedInstaller 'Npcap.exe' '682B57E1C05EF375931975C9D6DED40888F4BFDF9F4B11571E654F962F1199B6'
    try {
        Write-Host 'Review the Npcap license and keep administrator-only and WinPcap-compatible access selected. Leave raw Wi-Fi monitoring disabled.'
        $process = Start-Process -FilePath $npcap -ArgumentList '/admin_only=enforced /winpcap_mode=enforced /dot11_support=disabled' -Wait -PassThru
        if ($process.ExitCode -ne 0) { throw "Npcap setup returned $($process.ExitCode)." }
    } finally { Remove-Item -LiteralPath $npcap }
}
$driver = Get-Service -Name npcap
$driverConfig = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\npcap\Parameters'
if ($driver.Status -ne 'Running' -or $driverConfig.AdminOnly -ne 1 -or $driverConfig.WinPcapCompatible -ne 1) {
    throw 'Npcap must be running in administrator-only WinPcap-compatible mode.'
}
if (@(Get-NetFirewallProfile | Where-Object Enabled -ne 'True').Count) { throw 'Check the disabled or managed Windows Firewall profile before enabling containment.' }
$defender = Get-MpComputerStatus
$prefs = Get-MpPreference
if ($defender.AMRunningMode -ne 'Normal' -or !$defender.RealTimeProtectionEnabled -or !$defender.BehaviorMonitorEnabled -or !$prefs.MAPSReporting) {
    throw 'Microsoft Defender cloud Network Protection prerequisites are unavailable. Existing endpoint policy was preserved.'
}

# Existing background tasks must point to the expected protected installation.
$names = @('MEGALODON Boot Monitor','MEGALODON Firewall Expiry','MEGALODON Daily Rule Updates')
foreach ($name in $names) {
    $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if ($task -and ($task.Principal.UserId -notin @('SYSTEM','S-1-5-18') -or
        $task.Actions.Count -ne 1 -or $task.Actions.Arguments -notlike ('*' + $base + '\*.ps1*'))) {
        throw "Existing unrelated task: $name"
    }
}
$updaterTask = Get-ScheduledTask -TaskName $names[2] -ErrorAction SilentlyContinue
if ($updaterTask -and $updaterTask.State -eq 'Running') { throw 'Wait for the active rule update before upgrading.' }
foreach ($name in @('Boot-Monitor.ps1','Refresh-BootRules.ps1')) {
    $destination = Join-Path $base $name
    $staging = "$destination.new"
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $staging
    if ([IO.File]::Exists($destination)) { [IO.File]::Replace($staging,$destination,"$destination.previous") }
    else { [IO.File]::Move($staging,$destination) }
}

$vendor = [IO.File]::ReadAllText((Join-Path (Split-Path -Parent $engine) 'suricata.yaml')).Replace([string][char]13,'')
function Get-Section([string]$Name) {
    $part = $vendor -split ("(?m)^" + [regex]::Escape($Name) + ":\n"),2
    if ($part.Count -ne 2) { throw "Missing Suricata section $Name" }
    return $Name + ':' + [char]10 + ($part[1] -split '(?m)^[a-zA-Z0-9-]+:',2)[0]
}
$vars = (Get-Section 'vars') -replace '(?m)^    HOME_NET:.*$', '    HOME_NET: "[192.0.2.10]"'
$policy = @'
stats:
  enabled: yes
  interval: 5
heartbeat:
  output-flush-interval: 2
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: sensor.json
      buffer-size: 0
      metadata: no
      types:
        - alert:
            metadata: no
            payload: no
            payload-printable: no
            packet: no
            http-body: no
            tagged-packets: no
        - stats:
            totals: yes
            threads: no
logging:
  default-log-level: notice
  outputs:
  - console:
      enabled: yes
pcap:
  - interface: default
    promisc: no
    snaplen: 65535
    checksum-checks: auto
    threads: 1
unix-command:
  enabled: no
security:
  lua:
    allow-rules: false
stream:
  memcap: 64mb
  reassembly:
    memcap: 256mb
    depth: 1mb
detect:
  profile: medium
  sgh-mpm-context: auto
'@
$engineDir = (Split-Path -Parent $engine).Replace('\','/')
$template = (@('%YAML 1.1','---','suricata-version: "8.0"',$vars,$policy,(Get-Section 'app-layer'),
    ('classification-file: "{0}/classification.config"' -f $engineDir),
    ('reference-config-file: "{0}/reference.config"' -f $engineDir),'') -join [char]10)
[IO.File]::WriteAllText("$base\sensor-template.yaml",$template)

# Validate the initial publisher snapshot before starting tasks or enabling
# automatic enforcement. Existing running inspection remains available until then.
& "$base\Refresh-BootRules.ps1"
. "$base\Boot-Monitor.ps1" -Library
$snapshot = Get-ValidatedSnapshot $base
if (!$snapshot -or [DateTimeOffset]::UtcNow -gt $snapshot.Published.AddDays(7)) { throw 'No fresh validated ruleset.' }
Set-MpPreference -EnableNetworkProtection Enabled
if ((Get-MpPreference).EnableNetworkProtection -ne 1) { throw 'Defender did not accept Network Protection Block mode.' }

$ps = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$boot = New-ScheduledTaskTrigger -AtStartup
$everyMinute = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
$daily = New-ScheduledTaskTrigger -Daily -At '03:00'
$monitorSettings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
$expirySettings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 2) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
$updateSettings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 30) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
function Register-MonitorTask([string]$Name,[string]$Script,[string]$Extra,$Triggers,$Settings) {
    $arguments = ('-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "{0}\{1}" {2}' -f $base,$Script,$Extra)
    $action = New-ScheduledTaskAction -Execute $ps -Argument $arguments -WorkingDirectory $base
    $existing = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    if ($existing) {
        Stop-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
        Set-ScheduledTask -TaskName $Name -Action $action -Trigger $Triggers -Settings $Settings -Principal $principal | Out-Null
        Enable-ScheduledTask -TaskName $Name | Out-Null
    } else {
        Register-ScheduledTask -TaskName $Name -Action $action -Trigger $Triggers -Settings $Settings -Principal $principal | Out-Null
    }
}
Register-MonitorTask $names[1] 'Boot-Monitor.ps1' '-Cleanup' @($boot,$everyMinute) $expirySettings
Register-MonitorTask $names[2] 'Refresh-BootRules.ps1' '' @($daily,$boot) $updateSettings
Register-MonitorTask $names[0] 'Boot-Monitor.ps1' '' @($boot) $monitorSettings
Start-ScheduledTask -TaskName $names[1]
Start-ScheduledTask -TaskName $names[0]
Write-Host 'Background monitor, automatic expiry and daily rule updates registered.'
