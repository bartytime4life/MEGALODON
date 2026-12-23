# Only disposable test links are modified. No fetch, prompt or protection changes.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\megalodon_windows\Update-Desktop.ps1')
$folder = Join-Path ([IO.Path]::GetTempPath()) ('desktop test ' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $folder | Out-Null
try {
    if ((Get-DesktopRevision $folder) -ne '') { throw 'Archive must use manual setup.' }
    $git = Join-Path $env:ProgramFiles 'Git\cmd\git.exe'
    if (Test-Path -LiteralPath $git) {
        # All Git operations in this fixture are local.
        & $git -C $folder init -q -b main
        & $git -C $folder -c user.name=Test -c user.email=test@example.invalid -c commit.gpgSign=false commit --allow-empty -qm fixture
        & $git -C $folder remote add origin https://example.invalid/project.git
        if ((Get-DesktopRevision $folder) -ne '') { throw 'Unexpected origin accepted.' }
        & $git -C $folder remote set-url origin https://github.com/bartytime4life/MEGALODON.git
        $head = & $git -C $folder rev-parse HEAD
        if (!$head -or (Get-DesktopRevision $folder) -ne $head) { throw 'Clean main revision missing.' }
        Set-Content -LiteralPath (Join-Path $folder 'local.txt') -Value 'untracked'
        if ((Get-DesktopRevision $folder) -ne '') { throw 'Local file was overlooked.' }
    }
    $shell = New-Object -ComObject WScript.Shell
    $previous = Join-Path $folder 'old copy\pythonw.exe'
    $target = Join-Path $folder 'new copy\pythonw.exe'
    foreach ($name in 'MEGALODON.lnk','MEGALODON - Inspect packets.lnk') {
        $link = $shell.CreateShortcut((Join-Path $folder $name))
        $link.TargetPath = $previous
        $link.Arguments = '-I -B -m megalodon_windows --live'
        if ($name -like '*Inspect*') { $link.Arguments = '-I -B -m megalodon_windows --inspect' }
        $link.Save()
        if ($name -eq 'MEGALODON.lnk' -and @(Get-Launchers $shell $folder $previous).Count -ne 1) {
            throw 'Demo-only installation must allow a single shortcut.'
        }
    }
    $links = @(Get-Launchers $shell $folder $previous)
    $links[1].Hash = 'simulated concurrent change'
    $result = Publish-Desktop $shell $links $target (Join-Path $folder 'recovery')
    if ($result -ne 14) { throw 'Expected a concurrent change refusal.' }
    $restored = @(Get-Launchers $shell $folder $previous)
    if ($restored.Count -ne 2 -or $links[0].Hash -ne $restored[0].Hash) { throw 'Rollback failed.' }
    $result = Publish-Desktop $shell $restored $target (Join-Path $folder 'saved')
    if ($result -ne 0) { throw 'Expected publication.' }
    $updated = @(Get-Launchers $shell $folder $target)
    foreach ($i in 0,1) {
        if ($updated[$i].Arguments -ne $links[$i].Arguments) { throw 'Launch mode changed.' }
    }
    $rejected = $false
    try { Get-Launchers $shell $folder $previous | Out-Null } catch { $rejected = $true }
    if (!$rejected) { throw 'An old app must not update the active shortcuts.' }
    Write-Host 'Desktop shortcut checks passed.'
} finally {
    $dir = Get-Item -LiteralPath $folder
    if ($dir.FullName -eq $folder -and $dir.Name -match '^desktop test [a-f0-9]{32}$' -and
        !($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Remove-Item -LiteralPath $dir.FullName -Recurse -Force
    }
}
