# Run from a reviewed checkout in an ordinary PowerShell session.
$ErrorActionPreference = 'Stop'
& python.exe -IB (Join-Path $PSScriptRoot 'measure_process.py') @args
exit $LASTEXITCODE
