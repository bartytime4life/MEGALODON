# Puts MEGALODON on this user's desktop. It opens the Start menu entry, so updates carry over.
$ErrorActionPreference = 'Stop'
$root = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'MEGALODON'
$start = Join-Path ([Environment]::GetFolderPath('Programs')) 'MEGALODON.lnk'
$desktop = [Environment]::GetFolderPath('Desktop')
if (!(Test-Path -LiteralPath $start -PathType Leaf)) { exit 2 }
if (!$desktop -or !(Test-Path -LiteralPath $desktop -PathType Container)) { exit 1 }
$explorer = Join-Path $env:WINDIR 'explorer.exe'
$open = '"{0}"' -f $start
$path = Join-Path $desktop 'MEGALODON.lnk'
$link = (New-Object -ComObject WScript.Shell).CreateShortcut($path)
if (Test-Path -LiteralPath $path) {
    $ours = ($link.TargetPath -eq $explorer -and $link.Arguments -eq $open) -or
        ($link.TargetPath.StartsWith($root + '\',[StringComparison]::OrdinalIgnoreCase) -and $link.Arguments -match '\bmegalodon_windows\b')
    if (!$ours) { exit 3 }
}
$link.TargetPath = $explorer
$link.Arguments = $open
$link.WorkingDirectory = $env:WINDIR
$link.IconLocation = (Join-Path $root 'windows\MEGALODON.ico') + ',0'
$link.Description = 'Open MEGALODON'
$link.Save()
exit 0
