# Run from administrator PowerShell to disable the candidate's background protection.
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (![Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Administrator consent is required.'
}
$base = Join-Path $env:ProgramFiles 'MEGALODON Boot Monitor'
foreach ($name in @('MEGALODON Boot Monitor','MEGALODON Firewall Expiry','MEGALODON Daily Rule Updates')) {
    $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if (!$task) { continue }
    if ($task.Principal.UserId -notin @('SYSTEM','S-1-5-18') -or
        $task.Actions.Count -ne 1 -or $task.Actions.Arguments -notlike ('*' + $base + '\*.ps1*')) { throw "Unrelated task: $name" }
    Disable-ScheduledTask -TaskName $name | Out-Null
    Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
}
Get-NetFirewallRule -PolicyStore PersistentStore -Group 'MEGALODON Automatic Containment' -ErrorAction SilentlyContinue |
    Where-Object Name -Match '^MEGALODON-Temporary-\d{10}-[a-f0-9]{32}$' | Remove-NetFirewallRule
Write-Host 'Background monitoring and rule updates are disabled. MEGALODON temporary firewall rules are cleared.'
Write-Host 'Windows Defender Network Protection is managed independently in Windows.'
