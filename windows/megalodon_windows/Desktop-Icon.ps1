# Puts MEGALODON on this user's desktop. It opens the Start menu entry, so updates carry over.
$ErrorActionPreference = 'Stop'
$root = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'MEGALODON'
$start = Join-Path ([Environment]::GetFolderPath('Programs')) 'MEGALODON.lnk'
$desktop = [Environment]::GetFolderPath('Desktop')
if (!(Test-Path -LiteralPath $start -PathType Leaf)) { exit 2 }
if (!$desktop -or !(Test-Path -LiteralPath $desktop -PathType Container)) { exit 1 }
$python = Join-Path $root 'Python31411\pythonw.exe'
if (!(Test-Path -LiteralPath $python -PathType Leaf)) { exit 1 }
$open = '-I -B -c "import os; os.startfile(os.environ[''APPDATA''] + r''\Microsoft\Windows\Start Menu\Programs\MEGALODON.lnk'')"'
$path = Join-Path $desktop 'MEGALODON.lnk'
$link = (New-Object -ComObject WScript.Shell).CreateShortcut($path)
if (Test-Path -LiteralPath $path) {
    $ours = $link.TargetPath.StartsWith($root + '\',[StringComparison]::OrdinalIgnoreCase) -and
        $link.Arguments -match '\bmegalodon_windows\b|\\MEGALODON\.lnk\b'
    if (!$ours) { exit 3 }
}
$link.TargetPath = $python
$link.Arguments = $open
$link.WorkingDirectory = Join-Path $root 'windows'
$link.IconLocation = (Join-Path $root 'windows\MEGALODON.ico') + ',0'
$link.Description = 'Open MEGALODON'
$link.Save()
exit 0
