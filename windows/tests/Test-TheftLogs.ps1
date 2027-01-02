# Pairs made-up task records. With -Native, also records one harmless task on a disposable GitHub machine.
param([switch]$Native)
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Boot-Monitor.ps1') -Library
function Assert-True([bool]$Value, [string]$What) { if (!$Value) { throw "Failed: $What" } }

$at = [DateTimeOffset]::Parse('2027-01-01T10:00:00Z')
function New-Record([int]$Id, [string]$Name, [int]$Second, [long]$Number) {
    [pscustomobject]@{ Id=$Id; Name=$Name; Time=$at.AddSeconds($Second); Number=$Number; Program='C:\made-up.exe' }
}
$short = Get-ShortTasks @(
    (New-Record 4699 '\Quick' 5 2), (New-Record 4698 '\quick' 0 1),      # out of order, other case: 5 seconds
    (New-Record 4698 '\Slow' 0 3), (New-Record 4699 '\Slow' 61 4),       # a minute and a second
    (New-Record 4699 '\Old' 1 5),                                       # made before the log begins
    (New-Record 4698 '\Kept' 2 6),                                      # never deleted
    (New-Record 4698 '\Same' 9 7), (New-Record 4699 '\Same' 9 8))        # within one second
Assert-True ($short.Count -eq 2) 'two short tasks'
Assert-True (($short | ForEach-Object name) -join ',' -ceq '\Same,\Quick') "names: $(($short | ForEach-Object name) -join ',')"
Assert-True (($short | ForEach-Object seconds) -join ',' -ceq '0,5') 'seconds'
Assert-True ((Get-ShortTasks @()).Count -eq 0) 'nothing recorded'
Assert-True ((Get-ShortTasks @(1..30 | ForEach-Object { New-Record 4698 "\T$_" $_ $_; New-Record 4699 "\T$_" ($_ + 1) ($_ + 50) })).Count -eq 30) 'thirty short tasks'

$task = '<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions><Exec><Command> C:\x\a.exe </Command><Arguments>--token hunter2</Arguments></Exec></Actions></Task>'
$xml = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4698</EventID><EventRecordID>7</EventRecordID><TimeCreated SystemTime="2027-01-01T10:00:00.500000000Z"/></System><EventData><Data Name="SubjectUserName">ana</Data><Data Name="TaskName">\Made up</Data><Data Name="TaskContent">{0}</Data></EventData></Event>'
$record = ConvertTo-TaskRecord ($xml -f [Security.SecurityElement]::Escape($task))
Assert-True ($record.Id -eq 4698 -and $record.Number -eq 7 -and $record.Name -ceq '\Made up' -and $record.Program -ceq 'C:\x\a.exe') 'event fields'
Assert-True ($record.Time.ToUnixTimeSeconds() -eq $at.ToUnixTimeSeconds()) 'event time'
Assert-True ((($record | ConvertTo-Json) -notmatch 'hunter2|ana')) 'arguments and account are not kept'
Assert-True ((ConvertTo-TaskRecord ($xml -f 'not xml')).Program -ceq '') 'damaged task text'
Assert-True ((Get-Short ("a`n" + 'b' * 300)).Length -eq 200) 'length'

foreach ($case in @(@('"C:\Program Files\a b.exe" --token hunter2', 'C:\Program Files\a b.exe'), @('C:\Program Files\a b.exe --token hunter2', 'C:\Program Files\a b.exe'),
    @('cmd /c hunter2', 'cmd'), @('%windir%\x.cmd', '%windir%\x.cmd'), @('', ''))) {
    Assert-True ((Get-ProgramOnly $case[0]) -ceq $case[1]) "program only: $($case[1])"
}
$two = $task -replace '</Exec>', '</Exec><Exec><Command>C:\x\b.exe</Command></Exec>'
Assert-True ((ConvertTo-TaskRecord ($xml -f [Security.SecurityElement]::Escape($two))).Program -ceq 'C:\x\a.exe (and 1 more)') 'a second program is said'

# What is not known must be said: recording that was only just turned on, and too much to read or show.
$script:oldest = [DateTimeOffset]::UtcNow.AddHours(-20)
$script:rows = @()
function Get-TaskAudit { $true }
function Get-WinEvent([switch]$Oldest, [int]$MaxEvents, [string]$LogName, $FilterHashtable, $ErrorAction) {
    if ($Oldest) { return [pscustomobject]@{ TimeCreated=$script:oldest.UtcDateTime } }
    return $script:rows
}
function New-Event([int]$Id, [string]$Name, [int]$SecondsAgo, [long]$Number) {
    $event = [pscustomobject]@{ Text=(($xml -f '') -replace '4698', $Id -replace '>7<', ">$Number<" -replace 'Made up', $Name -replace '2027-01-01T10:00:00.500000000Z', [DateTimeOffset]::UtcNow.AddSeconds(-$SecondsAgo).ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ')) }
    $event | Add-Member ScriptMethod ToXml { $this.Text } -PassThru
}
$first = Read-TaskLog
Assert-True ($first.complete -and $first.since -eq $first.timestamp -and $first.seen -eq $first.timestamp) 'nothing is known before recording was seen on'
$later = Read-TaskLog ([pscustomobject]@{ audit=$true; seen=$first.timestamp - 7200 })
Assert-True ($later.since -eq $first.timestamp - 7200) 'the first sight of it is kept'
$old = [pscustomobject]@{ audit=$true; seen=$first.timestamp - 999999 }
Assert-True ((Read-TaskLog $old).since -eq $script:oldest.ToUnixTimeSeconds()) 'the log begins later'
Assert-True ((Read-TaskLog ([pscustomobject]@{ audit=$false; seen=5 })).seen -ge $first.timestamp) 'turned off in between'
$script:rows = @(1..21 | ForEach-Object { New-Event 4699 "T$_" (100 + $_) (500 - $_); New-Event 4698 "T$_" (101 + $_) (400 - $_) })
$many = Read-TaskLog $old
Assert-True ($many.readable -and $many.short.Count -eq 20 -and !$many.complete) 'more than twenty are said'
$script:rows = @(1..1000 | ForEach-Object { New-Event 4698 "T$_" $_ (5000 - $_) })
$many = Read-TaskLog $old
Assert-True (!$many.complete -and [Math]::Abs($many.timestamp - 1000 - $many.since) -le 60) 'a cut list says where it begins'
$script:rows = @()

# The log is read only while the owner's switch is on, and turning it off removes what was found.
$folder = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $folder | Out-Null
try {
    $file = Join-Path $folder 'tasks.json'
    $script:choice = 'off'; $script:reads = 0
    function Get-TaskChoice { $script:choice }
    function Get-TaskAudit { $script:reads++; $true }
    Update-TaskLog $folder 0
    Assert-True (!(Test-Path -LiteralPath $file) -and $script:reads -eq 0) 'nothing is read while it is off'
    $script:choice = 'unknown'; Update-TaskLog $folder 5
    Assert-True ($script:reads -eq 0) 'nothing is read while it is unknown'
    $script:choice = 'on'; Update-TaskLog $folder 10; Update-TaskLog $folder 20
    Assert-True ((Test-Path -LiteralPath $file) -and $script:reads -eq 1) 'read once in five minutes'
    $script:choice = 'unknown'; Update-TaskLog $folder 400
    Assert-True ((Test-Path -LiteralPath $file) -and $script:reads -eq 1) 'signed out: kept, not read'
    $script:choice = 'off'; Update-TaskLog $folder 410
    Assert-True (!(Test-Path -LiteralPath $file) -and $script:reads -eq 1) 'turned off: removed'
    $script:choice = 'on'; Update-TaskLog $folder 420
    Assert-True ($script:reads -eq 2) 'turned on again: read at once'
} finally { Remove-Item -LiteralPath $folder -Recurse -Force }
Remove-Item Function:\Get-TaskChoice

# A failing log must be said, and must not raise.
function Get-TaskAudit { throw 'no' }
function Get-WinEvent { throw 'no' }
$failed = Read-TaskLog
Assert-True ($null -eq $failed.audit -and !$failed.readable -and !$failed.complete -and $failed.short.Count -eq 0) 'unreadable log'
$folder = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $folder | Out-Null
try {
    Publish-TaskLog $folder
    $json = Get-Content -LiteralPath (Join-Path $folder 'tasks.json') -Raw
    Assert-True ($json -match '"short":\[\]' -and $json -match '"readable":false') "written file: $json"
    [IO.File]::WriteAllText((Join-Path $folder 'tasks.json'), '{"audit":true,"seen":77}')
    function Get-TaskAudit { $true }
    Publish-TaskLog $folder
    Assert-True (([IO.File]::ReadAllText((Join-Path $folder 'tasks.json')) | ConvertFrom-Json).seen -eq 77) 'the last file is read first'
    Publish-TaskLog (Join-Path $folder 'missing')
} finally { Remove-Item -LiteralPath $folder -Recurse -Force }
'Task pairing checks passed'

if (!$Native) { return }
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'The native part changes an audit setting. It only runs on a disposable GitHub machine.' }
Remove-Item Function:\Get-TaskAudit, Function:\Get-WinEvent
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Boot-Monitor.ps1') -Library
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User
$folder = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $folder | Out-Null
try {
    # The same permissions as setup: SYSTEM and administrators, and one ordinary account that may read.
    $acl = Get-Acl -LiteralPath $folder
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    Set-Acl -LiteralPath $folder -AclObject $acl
    Assert-True ((Get-TaskChoice $folder) -ceq 'unknown') 'no owner'
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($me,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow'))
    Set-Acl -LiteralPath $folder -AclObject $acl
    Assert-True ((Get-Operator $folder) -ceq $me.Value) 'the owner is found'
    $key = 'HKCU:\Software\MEGALODON'
    if (!(Test-Path $key)) { New-Item -Path $key | Out-Null }
    foreach ($case in @(@(1,'on'), @(0,'off'))) {
        New-ItemProperty -Path $key -Name ReadTaskLog -PropertyType DWord -Value $case[0] -Force | Out-Null
        Assert-True ((Get-TaskChoice $folder) -ceq $case[1]) "switch: $($case[1])"
    }
    Remove-Item -Path $key -Recurse
    Assert-True ((Get-TaskChoice $folder) -ceq 'off') 'never turned on'
} finally { Remove-Item -LiteralPath $folder -Recurse -Force }
$setting = '{0CCE9227-69AE-11D9-BED3-505054503030}'
$before = Get-TaskAudit
"Recording of scheduled tasks on this machine before the test: $before"
auditpol.exe /set /subcategory:$setting /success:disable | Out-Null
Assert-True (!(Get-TaskAudit)) 'setting read as off'
auditpol.exe /set /subcategory:$setting /success:enable | Out-Null
try {
    Assert-True (Get-TaskAudit) 'setting read as on'
    $name = 'MEGALODON made-up ' + [guid]::NewGuid().ToString('N')
    $action = New-ScheduledTaskAction -Execute 'C:\megalodon-made-up.exe' -Argument '--token hunter2'
    Register-ScheduledTask -TaskName $name -Action $action | Out-Null
    Unregister-ScheduledTask -TaskName $name -Confirm:$false
    $found = $null
    for ($i = 0; $i -lt 10 -and !$found; $i++) {
        Start-Sleep -Seconds 1
        $log = Read-TaskLog
        $found = $log.short | Where-Object name -eq "\$name"
    }
    Assert-True ($log.readable -and $log.audit -eq $true) 'log read'
    Assert-True ($null -ne $found -and $found.program -ceq 'C:\megalodon-made-up.exe' -and $found.seconds -le 60) 'the made-up task was found'
    Assert-True (($log | ConvertTo-Json -Depth 4) -notmatch 'hunter2') 'arguments are not kept'
    "Found the made-up task. Short-lived tasks in this machine's last day: $(@($log.short).Count)"
} finally {
    if (!$before) { auditpol.exe /set /subcategory:$setting /success:disable | Out-Null }
}
