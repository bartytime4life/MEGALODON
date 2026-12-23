# The installed copy runs as the ordinary user. Never run the new checkout's installer.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'DesktopPackage.ps1')

function Get-Launchers($Shell, $Programs, $Expected) {
    foreach ($name in 'MEGALODON.lnk','MEGALODON - Inspect packets.lnk') {
        $path = Join-Path $Programs $name
        if (!(Test-Path -LiteralPath $path) -and $name -ne 'MEGALODON.lnk') { continue }
        $link = $Shell.CreateShortcut($path)
        $suffix = if ($name -eq 'MEGALODON.lnk') { '( --live)?' } else { ' --inspect' }
        if ($link.TargetPath -ne $Expected -or
            $link.Arguments -cnotmatch ('^-I -B -m megalodon_windows' + $suffix + '$')) {
            throw 'Unexpected shortcut. Reopen the current Start menu installation.'
        }
        [pscustomobject]@{ Path=$path; Arguments=$link.Arguments; Hash=(Get-FileHash -LiteralPath $path).Hash }
    }
}

function Publish-Desktop($Shell, $Links, $Target, $Backup) {
    New-Item -ItemType Directory -Path $Backup | Out-Null
    foreach ($item in $Links) {
        Copy-Item -LiteralPath $item.Path -Destination $Backup
    }
    $changed = @()
    try {
        foreach ($item in $Links) {
            if ((Get-FileHash -LiteralPath $item.Path).Hash -ne $item.Hash) { throw 'Shortcut changed.' }
            $link = $Shell.CreateShortcut($item.Path)
            $link.TargetPath = $Target
            $changed += $item
            $link.Save()
            $saved = $Shell.CreateShortcut($item.Path)
            if ($saved.TargetPath -ne $Target -or $saved.Arguments -cne $item.Arguments) {
                throw 'Shortcut verification failed.'
            }
        }
    } catch {
        $failed = $false
        foreach ($item in $changed) {
            try {
                $copy = Join-Path $Backup (Split-Path $item.Path -Leaf)
                Copy-Item -LiteralPath $copy -Destination $item.Path -Force
                if ((Get-FileHash -LiteralPath $item.Path).Hash -ne $item.Hash) { $failed = $true }
            } catch { $failed = $true }
        }
        if ($failed) { return 18 }
        return 14
    }
    return 0
}

function Invoke-DesktopUpdate {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        return 17
    }
    $root = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'MEGALODON'
    $venv = (Get-Item -LiteralPath $PSScriptRoot).Parent.Parent.Parent
    if ($venv.Name -ne '.venv' -or $venv.Parent.Parent.FullName -ne $root -or
        $venv.Parent.Name -cnotmatch '^windows-core\.[a-f0-9]{32}$') { return 14 }
    $current = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'desktop-revision.txt') -Raw).Trim()
    if ($current -cnotmatch '^[a-f0-9]{40}$') { return 15 }
    $git = Join-Path $env:ProgramFiles 'Git\cmd\git.exe'
    if (!(Test-Path -LiteralPath $git)) { return 13 }
    $programs = [Environment]::GetFolderPath('Programs')
    $shell = New-Object -ComObject WScript.Shell
    $active = Join-Path $venv.FullName 'Scripts\pythonw.exe'
    $id = [guid]::NewGuid().ToString('N')
    $source = Join-Path $root "desktop-source.$id"
    try {
        $lock = [IO.File]::Open((Join-Path $root 'desktop-update.lock'),'OpenOrCreate','ReadWrite','None')
    } catch [IO.IOException] { return 11 }
    try {
        try { $links = @(Get-Launchers $shell $programs $active) } catch { return 14 }
        $url = 'https://github.com/bartytime4life/MEGALODON.git'
        # Use the machine Git binary and a fixed HTTPS remote. Ignore user URL rewrites.
        Get-ChildItem Env: | Where-Object Name -Match '^GIT_' | ForEach-Object { Remove-Item -LiteralPath ('Env:' + $_.Name) }
        $env:GIT_CONFIG_NOSYSTEM = '1'
        $env:GIT_CONFIG_GLOBAL = 'NUL'
        $env:GIT_TERMINAL_PROMPT = '0'
        $env:GIT_ALLOW_PROTOCOL = 'https'
        $env:GIT_HTTP_LOW_SPEED_LIMIT = '100'
        $env:GIT_HTTP_LOW_SPEED_TIME = '60'
        $line = & $git ls-remote --exit-code $url refs/heads/main
        if ($LASTEXITCODE -or $line -cnotmatch '^([a-f0-9]{40})\s+refs/heads/main$') { return 16 }
        $next = $Matches[1]
        if ($next -eq $current) { return 10 }
        Add-Type -AssemblyName PresentationFramework
        $question = "Install the desktop from bartytime4life/MEGALODON main?`n`nRunning $current`nOffered $next`n`nThis builds source from GitHub with dependencies from PyPI. Reopen from Start after setup. ET Open runs separately."
        $answer = [System.Windows.MessageBox]::Show($question,'MEGALODON desktop update','YesNo','Question','No')
        if ($answer -ne 'Yes') { return 12 }
        & $git clone --quiet --filter=blob:none --single-branch --branch main --no-tags --no-checkout $url $source | Out-Host
        if ($LASTEXITCODE) { return 16 }
        $head = & $git -C $source rev-parse HEAD
        if ($LASTEXITCODE -or $head -ne $next) { return 15 }
        & $git -C $source merge-base --is-ancestor $current $next
        if ($LASTEXITCODE) { return 15 }
        & $git -C $source checkout --quiet --detach $next | Out-Host
        if ($LASTEXITCODE) { return 16 }
        $python = Join-Path $root 'Python31411\python.exe'
        try {
            $target = Install-DesktopPackage $root $python $source $next
            if (!(Test-Path -LiteralPath $target -PathType Leaf)) { return 17 }
        } catch { return 17 }
        return Publish-Desktop $shell $links $target (Join-Path $root "desktop-backup.$id")
    } finally {
        try {
            if (Test-Path -LiteralPath $source) {
                $dir = Get-Item -LiteralPath $source -Force
                if ($dir.Parent.FullName -eq $root -and $dir.Name -eq "desktop-source.$id" -and
                    !($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    Remove-Item -LiteralPath $dir.FullName -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        } finally { $lock.Dispose() }
    }
}

if ($MyInvocation.InvocationName -ne '.') { exit (Invoke-DesktopUpdate) }
