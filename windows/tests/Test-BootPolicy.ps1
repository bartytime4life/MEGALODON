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
# Replace the firewall commands so containment coverage is checked without real rules.
$script:rules = @()
function Get-ManagedRules { $script:rules }
function Get-NetFirewallAddressFilter { process { $_.Addresses } }
function Get-NetFirewallPortFilter { process { $_.Ports } }
function New-NetFirewallRule {
    param($Name, $LocalAddress, $RemoteAddress, $RemotePort, [Parameter(ValueFromRemainingArguments=$true)]$Rest)
    $script:rules += [pscustomobject]@{ Name=$Name; Action='Block'; Enabled='True'; Direction='Outbound'
        Addresses=[pscustomobject]@{ LocalAddress=$LocalAddress; RemoteAddress=$RemoteAddress }
        Ports=[pscustomobject]@{ RemotePort=[string]$RemotePort } }
}
function Get-NetFirewallRule { param($PolicyStore, $Name) $script:rules | Where-Object Name -EQ $Name }
function Remove-NetFirewallRule { throw 'Unexpected rule removal' }
function Assert-Containment([string]$Local,[string]$Remote,[int]$Port,[bool]$expected) {
    $added = $null -ne (Add-TemporaryContainment ([pscustomobject]@{ Local=$Local; Remote=$Remote; Port=$Port }))
    if ($added -ne $expected) { throw "Unexpected containment decision for port $Port" }
}
Assert-Containment '192.168.1.10' '8.8.4.4' 443 $true
Assert-Containment '192.168.1.10' '8.8.4.4' 443 $false
Assert-Containment '192.168.1.10' '8.8.4.4' 8443 $true
Assert-Containment '192.168.1.11' '8.8.4.4' 443 $true
foreach ($port in 1..5) { Assert-Containment '192.168.1.10' '8.8.4.4' $port $true }
Assert-Containment '192.168.1.10' '8.8.4.4' 9443 $false
if ($script:rules.Count -ne 8) { throw 'Containment rule limit was not applied' }

# Clock rollback must retire rules whose recorded expiry is more than a full
# containment interval ahead. Mock commands keep the host firewall untouched.
$epoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$expired = [pscustomobject]@{Name="MEGALODON-Temporary-$($epoch-30)-$([guid]::NewGuid().ToString('N'))"}
$valid = [pscustomobject]@{Name="MEGALODON-Temporary-$($epoch+300)-$([guid]::NewGuid().ToString('N'))"}
$future = [pscustomobject]@{Name="MEGALODON-Temporary-$($epoch+3600)-$([guid]::NewGuid().ToString('N'))"}
$script:rules = @($expired,$valid,$future)
$script:removed = @()
function Remove-NetFirewallRule { param($PolicyStore,$Name) $script:removed += $Name }
Remove-ExpiredRules
if ($script:removed.Count -ne 2 -or $script:removed -notcontains $expired.Name -or $script:removed -notcontains $future.Name) {
    throw 'Clock rollback expiry did not retire exactly the expired and future-dated rules.'
}
Write-Host 'All synthetic eligibility and exclusion checks passed.'
# Sensor framing only. No service, sensor, or firewall is started.
$buffer = [byte[]]::new(262144)
$stream = [IO.MemoryStream]::new()
try {
    $utf8 = [Text.Encoding]::UTF8
    $split = ('x' * 4095) + [char]0x20ac
    $data = $utf8.GetBytes("$split`r`nsecond`npart")
    $stream.Write($data, 0, $data.Length)
    $stream.Position = 0
    if ((Read-SensorLine $stream $buffer) -cne "$split`r") { throw 'Split Unicode record changed' }
    if ((Read-SensorLine $stream $buffer) -cne 'second') { throw 'Read ahead lost a record' }
    $offset = $stream.Position
    if ($null -ne (Read-SensorLine $stream $buffer) -or $stream.Position -ne $offset) {
        throw 'Partial record consumed'
    }
    $stream.Position = $stream.Length
    $tail = $utf8.GetBytes("ial`n")
    $stream.Write($tail, 0, $tail.Length)
    $stream.Position = $offset
    if ((Read-SensorLine $stream $buffer) -cne 'partial') { throw 'Append lost data' }

    $stream.SetLength(0)
    $data = $utf8.GetBytes(('a' * 262143) + "`n" + ('b' * 262144) + "`n")
    $stream.Write($data, 0, $data.Length)
    $stream.Position = 0
    if ((Read-SensorLine $stream $buffer).Length -ne 262143) { throw 'Maximum record rejected' }
    try {
        Read-SensorLine $stream $buffer
        throw 'Oversized record accepted'
    } catch {
        if ($_.Exception.Message -ne 'Oversized sensor record') { throw }
    }
} finally {
    $stream.Dispose()
}
