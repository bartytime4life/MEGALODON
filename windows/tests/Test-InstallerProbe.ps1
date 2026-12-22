# Exercises the exact Windows PowerShell installer interpreter probe without setup.
param([Parameter(Mandatory=$true)][string]$Python)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
foreach ($file in Get-ChildItem -LiteralPath $root -File -Filter '*.ps1') {
    $errors = $null
    [Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$null,[ref]$errors) | Out-Null
    if ($errors) { throw ($errors | Out-String) }
}
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Install-MEGALODON.ps1'),[ref]$null,[ref]$errors)
$probe = $ast.FindAll({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Test-MonitorPython'
},$false)
if ($probe.Count -ne 1) { throw 'Installer interpreter probe was not found.' }
. ([scriptblock]::Create($probe[0].Extent.Text))
if (!(Test-MonitorPython $Python)) { throw 'Installer rejected the reviewed x64 interpreter.' }
if (Test-MonitorPython (Join-Path $root 'nonexistent-python.exe')) { throw 'Installer accepted a missing interpreter.' }
Write-Host 'Installer script syntax and interpreter probe passed.'
