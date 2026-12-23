# Shared by setup and the ordinary-user desktop updater. No shortcut writes here.
function Install-DesktopPackage([string]$root, [string]$python, [string]$repo, [string]$revision) {
    $candidate = Join-Path $root ('windows-core.' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $candidate | Out-Null
    $venv = Join-Path $candidate '.venv'
    & $python -I -m venv $venv | Out-Host
    if ($LASTEXITCODE) { throw 'Virtual environment creation failed.' }
    $runtime = Join-Path $venv 'Scripts\python.exe'
    Get-ChildItem Env: | Where-Object Name -Match '^(PIP_|PYTHON)' | ForEach-Object { Remove-Item -LiteralPath ('Env:' + $_.Name) }
    $env:PIP_CONFIG_FILE = 'NUL'
    & $runtime -I -m pip install --no-deps --index-url https://pypi.org/simple $repo | Out-Host
    if ($LASTEXITCODE) { throw 'MEGALODON source installation failed.' }
    $package = Join-Path $venv 'Lib\site-packages\megalodon_windows'
    Copy-Item -LiteralPath (Join-Path $repo 'windows\megalodon_windows') -Destination $package -Recurse
    & $runtime -I -m pip check | Out-Host
    if ($LASTEXITCODE) { throw 'Dependency verification failed.' }
    & $runtime -I -B -c 'from megalodon_windows.ui import Monitor; from megalodon_windows.engine import Demo; import megalodon_windows.window, megalodon_windows.server as web; assert web.page() and web.script() and web.styles() and Demo().events and Demo().findings' | Out-Host
    if ($LASTEXITCODE) { throw 'Synthetic monitor smoke check failed.' }
    $receipt = Join-Path $package 'desktop-revision.txt'
    if (Test-Path -LiteralPath $receipt) { throw 'Unexpected source receipt.' }
    if ($revision) {
        if ($revision -cnotmatch '^[0-9a-f]{40}$') { throw 'Invalid source revision.' }
        Set-Content -LiteralPath $receipt -Value $revision -Encoding ASCII
    }
    return (Join-Path $venv 'Scripts\pythonw.exe')
}

function Get-DesktopRevision([string]$repo) {
    $git = Join-Path $env:ProgramFiles 'Git\cmd\git.exe'
    if (!(Test-Path -LiteralPath $git) -or !(Test-Path -LiteralPath (Join-Path $repo '.git'))) { return '' }
    $origin = & $git -C $repo remote get-url origin
    if ($LASTEXITCODE -or $origin -notmatch '^https://github\.com/bartytime4life/MEGALODON(\.git)?$') { return '' }
    $branch = & $git -C $repo branch --show-current
    if ($LASTEXITCODE -or $branch -ne 'main') { return '' }
    $changes = & $git -C $repo status --porcelain --untracked-files=all
    if ($LASTEXITCODE -or $changes) { return '' }
    $head = & $git -C $repo rev-parse HEAD
    if ($LASTEXITCODE -or $head -cnotmatch '^[0-9a-f]{40}$') { return '' }
    return $head
}
