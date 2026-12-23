# Windows currently records inventory only.
$ErrorActionPreference = 'Stop'
& py -3 -IB (Join-Path $PSScriptRoot 'workstation.py') @args
exit $LASTEXITCODE
