# Offline microbenchmark. Compare with -Baseline in a separate process.
# Times include JSON parsing, exclude file generation, and are not a CI threshold.
param([switch]$Baseline, [ValidateSet(256,4096,65536)][int]$RecordBytes = 256)
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Boot-Monitor.ps1') -Library

function Measure-Batch($reader) {
    for ($i=0; $i -lt 256 -and $reader.Position -lt $reader.Length; $i++) {
        if ($Baseline) {
            # Frozen reference from f580a90. Synthetic input only.
            $offset = $reader.Position
            $bytes = [Collections.Generic.List[byte]]::new()
            while ($bytes.Count -lt 262144) {
                $byte = $reader.ReadByte()
                if ($byte -eq -1 -or $byte -eq 10) { break }
                $bytes.Add([byte]$byte)
            }
            if ($byte -eq -1) { $reader.Position=$offset; break }
            if ($byte -ne 10) { throw 'Oversized sensor record' }
            $line = [Text.Encoding]::UTF8.GetString($bytes.ToArray())
        } else {
            $line = Read-SensorLine $reader $buffer
            if ($null -eq $line) { break }
        }
        $event = $line | ConvertFrom-Json
        if ($event.event_type -cne 'stats') { throw 'Unexpected record' }
    }
    return $i
}

$buffer = [byte[]]::new(262144)
$count = [Math]::Min(256, [int](1048576 / $RecordBytes))
$fixture = '{"event_type":"stats","pad":"'.PadRight($RecordBytes-3, 'x') + '"}' + "`n"
$path = [IO.Path]::GetTempFileName()
try {
    [IO.File]::WriteAllBytes($path, [Text.Encoding]::UTF8.GetBytes($fixture * $count))
    $reader = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
    try {
        $times = foreach ($n in 0..7) {
            $reader.Position = 0
            $timer = [Diagnostics.Stopwatch]::StartNew()
            $got = Measure-Batch $reader
            $timer.Stop()
            if ($got -ne $count -or $reader.Position -ne $reader.Length) { throw 'Incomplete batch' }
            if ($n) { $timer.Elapsed.TotalMilliseconds }
        }
        [pscustomobject]@{
            PowerShellVersion = $PSVersionTable.PSVersion.ToString()
            Baseline = [bool]$Baseline
            Records = $count
            BytesPerRecord = $RecordBytes
            MedianMs = ($times | Sort-Object)[3]
        }
    } finally { $reader.Dispose() }
} finally { Remove-Item -LiteralPath $path }
