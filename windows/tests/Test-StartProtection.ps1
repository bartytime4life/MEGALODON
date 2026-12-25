# Disposable hosted runner only. A harmless task stands in for the boot monitor.
param([Parameter(Mandatory=$true)][string]$Python)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'This test registers a scheduled task. Use a disposable runner.' }
$name = 'MEGALODON Boot Monitor'
if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) { throw 'A real task is present.' }
$windows = Split-Path -Parent $PSScriptRoot
function Press-Start {
    $code = "import sys; sys.path.insert(0, sys.argv[1]); from megalodon_windows import startup as s; import subprocess; sys.exit(subprocess.run([str(s.POWERSHELL), '-NoProfile', '-NonInteractive', '-Command', s.ASK_WINDOWS]).returncode)"
    & $Python -I -B -c $code $windows | Out-Host
    return $LASTEXITCODE
}
$marker = Join-Path $env:RUNNER_TEMP 'monitor-started.txt'
try {
    if ((Press-Start) -ne 4) { throw 'A missing task was not reported.' }
    $action = New-ScheduledTaskAction -Execute "$env:WINDIR\System32\cmd.exe" -Argument ('/d /c echo started>"{0}"' -f $marker)
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount
    Register-ScheduledTask -TaskName $name -Action $action -Principal $principal | Out-Null
    Disable-ScheduledTask -TaskName $name | Out-Null
    if ((Press-Start) -ne 3) { throw 'A disabled task was not reported.' }
    Start-Sleep -Seconds 2
    if ((Test-Path -LiteralPath $marker) -or (Get-ScheduledTask -TaskName $name).State -ne 'Disabled') { throw 'A disabled task was started.' }
    Enable-ScheduledTask -TaskName $name | Out-Null
    if ((Press-Start) -ne 0) { throw 'The task did not start.' }
    $limit = (Get-Date).AddSeconds(30)
    while (!(Test-Path -LiteralPath $marker)) {
        if ((Get-Date) -gt $limit) { throw 'The task did not run.' }
        Start-Sleep -Milliseconds 300
    }
    Write-Host 'Protection start checks passed.'
} finally {
    Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
}
$global:LASTEXITCODE = 0
