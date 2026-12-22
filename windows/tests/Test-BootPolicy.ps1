# Synthetic policy checks. These do not create rules or make network requests.
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Boot-Monitor.ps1') -Library
$now = [DateTimeOffset]::UtcNow
$synthetic = @{
    event_type='alert'; proto='TCP'; timestamp=$now.ToString('o')
    src_ip='192.168.1.10'; dest_ip='8.8.4.4'; src_port=51000; dest_port=443
    alert=@{gid=1;signature_id=123456;rev=2;action='allowed'}
}
$fixture = @{'123456'=@{rev=2;address='8.8.4.4'}}
function Assert-Result($event,$policy,$homes,$excluded,[bool]$expected) {
    $actual = $null -ne (Get-EligibleDestination $event $policy $homes $excluded $now)
    if ($actual -ne $expected) { throw 'Unexpected policy decision' }
}
$homes=@('192.168.1.10')
Assert-Result $synthetic $fixture $homes @() $true
Assert-Result $synthetic $fixture $homes @('8.8.4.4') $false
Assert-Result $synthetic @{} $homes @() $false
Assert-Result $synthetic $fixture @('192.168.1.11') @() $false
$synthetic.proto='UDP'
Assert-Result $synthetic $fixture $homes @() $false
$synthetic.proto='TCP'
$synthetic.timestamp=$now.AddMinutes(-2).ToString('o')
Assert-Result $synthetic $fixture $homes @() $false
$synthetic.timestamp=$now.ToString('o')
$synthetic.dest_ip='8.8.8.8'
Assert-Result $synthetic $fixture $homes @() $false
$synthetic.dest_ip='8.8.4.4'
$synthetic.alert.rev=3
Assert-Result $synthetic $fixture $homes @() $false
foreach ($address in @('127.0.0.1','192.168.1.1','10.0.0.1','169.254.1.1','100.64.0.1','192.0.2.1','198.51.100.1','203.0.113.1','224.0.0.1','::1','8.8.8','8.8.8.8/32')) {
    if (Test-PublicIPv4 $address) { throw 'Nonpublic or nonliteral address accepted' }
}
Write-Host 'All synthetic eligibility and exclusion checks passed.'
