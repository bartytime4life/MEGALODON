# Opens MEGALODON, or sets it up first. The two .cmd files in the main folder run this.
[CmdletBinding()]
param([switch]$Setup, [switch]$Library)
$ErrorActionPreference = 'Stop'
$origin = 'https://github.com/bartytime4life/MEGALODON.git'
$git = Join-Path $env:ProgramFiles 'Git\cmd\git.exe'
$menuLink = Join-Path ([Environment]::GetFolderPath('Programs')) 'MEGALODON.lnk'

function Read-LauncherRevision([string]$Path) {
    # Match the desktop's 64-byte ASCII receipt limit. Never edit the receipt.
    try {
        if (!(Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
        $file=Get-Item -LiteralPath $Path -Force
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected receipt' }
        $stream=$file.OpenRead()
        try {
            $length=$stream.Length
            if ($length -lt 40 -or $length -gt 64) { return '' }
            $buffer=[byte[]]::new([int]$length)
            if ($stream.Read($buffer,0,$buffer.Length) -ne $length) { return '' }
            $value=[Text.Encoding]::ASCII.GetString($buffer).Trim()
            if ($value -cmatch '^[a-f0-9]{40}$') { return $value }
            return ''
        } finally { $stream.Dispose() }
    } catch {
        throw 'Cannot read the installed build receipt. Check access and retry after any update finishes. Keep the existing copies.'
    }
}

function Get-InstalledDesktop([string]$Link, [string]$Root) {
    if (!(Test-Path -LiteralPath $Link -PathType Leaf)) { return }
    $target = (New-Object -ComObject WScript.Shell).CreateShortcut($Link).TargetPath
    if ($target -notmatch ('^' + [regex]::Escape($Root) + '\\windows-core\.[0-9a-f]{32}\\\.venv\\Scripts\\pythonw\.exe$') -or
        !(Test-Path -LiteralPath $target -PathType Leaf)) { return }
    $receipt = Join-Path (Split-Path (Split-Path $target)) 'Lib\site-packages\megalodon_windows\desktop-revision.txt'
    $revision = Read-LauncherRevision $receipt
    [pscustomobject]@{ Link=$Link; Revision=$revision }
}

function Test-RepeatedSetup($Installed, [string]$Revision, [bool]$Protection) {
    # A matching receipt can avoid another build. It cannot establish installation health.
    return (!$Protection -and $Revision -cmatch '^[a-f0-9]{40}$' -and $Installed -and
        $Installed.Revision -ceq $Revision)
}

function Confirm-DesktopRebuild([string]$Revision) {
    Write-Host "  The Start shortcut already selects $Revision."
    Write-Host '  Matching receipts do not verify file integrity. Rebuild to repair a damaged installation.'
    if ((Read-Choice '  Create another copy anyway? Y to rebuild, N to stop' @('Y','N')) -eq 'Y') { return $true }
    Write-Host '  No new installation created. Existing files retained.'
    return $false
}

function Get-SetupHead {
    $lines = @(& $git ls-remote --exit-code $origin refs/heads/main)
    if ($LASTEXITCODE -or $lines.Count -ne 1 -or $lines[0] -cnotmatch '^([a-f0-9]{40})\s+refs/heads/main$') {
        throw 'Could not verify the GitHub main revision. Setup stopped before download.'
    }
    return $Matches[1]
}

function Confirm-SetupSource($Installed, [string]$Revision, $Offer) {
    if ($Offer.revision) {
        if ($Revision -cne $Offer.revision) {
            throw 'The downloaded revision could not be verified against the offer. Restart setup.'
        }
    } elseif (Test-RepeatedSetup $Installed $Revision $false) {
        return Confirm-DesktopRebuild $Revision
    }
    return $true
}

function Read-Choice([string]$Question, [string[]]$Allowed) {
    foreach ($try in 1..3) {
        $answer = ([string](Read-Host $Question)).Trim().ToUpperInvariant()
        if ($Allowed -contains $answer) { return $answer }
        Write-Host ('  Type ' + ($Allowed -join ' or ') + ' and press Enter.')
    }
    return ''
}

# Only a clean Git copy of main can use Update now later. A downloaded ZIP has no Git history.
function Get-SetupSource([string]$Here, $Installed, [bool]$Protection, $Offer) {
    if (Test-Path -LiteralPath (Join-Path $Here '.git')) { return $Here }
    Write-Host ''
    Write-Host '  The newest version can come straight from GitHub. That copy can update itself later.'
    if ((Read-Choice '  Get the newest version? Y or N' @('Y','N')) -ne 'Y') { return $Here }
    if (!(Test-Path -LiteralPath $git)) {
        $winget = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\winget.exe'
        if ((Get-Command $winget -ErrorAction SilentlyContinue) -and
            (Read-Choice '  This needs Git for Windows. Install it now? Y or N' @('Y','N')) -eq 'Y') {
            & $winget install --id Git.Git --exact --source winget | Out-Host
        }
    }
    if (!(Test-Path -LiteralPath $git)) {
        Write-Host '  Git is not installed, so this folder is used. Install Git and open this file again to get updates.'
        return $Here
    }
    Get-ChildItem Env: | Where-Object Name -Match '^GIT_' | ForEach-Object { Remove-Item -LiteralPath ('Env:' + $_.Name) }
    $env:GIT_CONFIG_NOSYSTEM = '1'
    $env:GIT_CONFIG_GLOBAL = 'NUL'
    $env:GIT_TERMINAL_PROMPT = '0'
    $env:GIT_ALLOW_PROTOCOL = 'https'
    Get-RemoteSetupSource $Installed $Protection $Offer
}

function Get-RemoteSetupSource($Installed, [bool]$Protection, $Offer) {
    if (!$Protection -and $Installed.Revision) {
        # Only after the operator chose GitHub. A declined repeat needs no checkout.
        $Offer.revision = Get-SetupHead
        if ((Test-RepeatedSetup $Installed $Offer.revision $false) -and
            !(Confirm-DesktopRebuild $Offer.revision)) { return }
    }
    $source = Join-Path ([IO.Path]::GetTempPath()) ('megalodon-source.' + [guid]::NewGuid().ToString('N'))
    Write-Host '  Downloading the newest version...'
    & $git clone --quiet --depth 1 --single-branch --branch main --no-tags $origin $source | Out-Host
    if ($LASTEXITCODE) { throw 'The newest version could not be downloaded. Check the connection and try again.' }
    return $source
}

function Remove-SetupSource([string]$Source) {
    $dir = Get-Item -LiteralPath $Source -Force -ErrorAction SilentlyContinue
    if ($dir -and $dir.Name -match '^megalodon-source\.[0-9a-f]{32}$' -and !($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Remove-Item -LiteralPath $dir.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($Library) { return }
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Open this file with a normal double-click, not as administrator.'
    }
    $here = Split-Path -Parent $PSScriptRoot
    $root = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'MEGALODON'
    $installed = Get-InstalledDesktop $menuLink $root
    $extra = @()
    if ($installed -and !$Setup) {
        $update = $false
        if (!$installed.Revision) {
            Write-Host '  The installed build is unknown. Its receipt is missing or invalid. Automatic revision comparison is unavailable.'
            $update = (Read-Choice '  Set up a newer copy now? Y or N (N just opens it)' @('Y','N')) -eq 'Y'
        }
        if (!$update) {
            Write-Host '  Opening MEGALODON...'
            Invoke-Item -LiteralPath $menuLink
            exit 0
        }
    } else {
        Write-Host ''
        Write-Host '  MEGALODON for Windows 11'
        Write-Host ''
        Write-Host '  1  App and protection  (Suricata, Npcap, daily rules, Defender blocking)'
        Write-Host '     Windows asks for permission once. Npcap shows its own license.'
        if ($installed) { Write-Host '  2  App only            (leaves protection as it is)' }
        else { Write-Host '  2  App only            (opens with sample data, changes no protection)' }
        Write-Host '  3  Cancel'
        Write-Host ''
        $pick = Read-Choice '  Type 1, 2 or 3 and press Enter' @('1','2','3')
        if ($pick -notin @('1','2')) { Write-Host '  Nothing was changed.'; exit 1 }
        if ($pick -eq '1') { $extra = @('-EnableProtection') }
    }
    $offer = @{}
    $source = Get-SetupSource $here $installed ($extra.Count -gt 0) $offer
    if (!$source) { exit 0 }
    try {
        if ($installed -and $installed.Revision -and !$extra.Count) {
            . (Join-Path $PSScriptRoot 'megalodon_windows\DesktopPackage.ps1')
            $sourceRevision = Get-DesktopRevision $source
            if (!(Confirm-SetupSource $installed $sourceRevision $offer)) { exit 0 }
        }
        $ps = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
        & $ps -NoProfile -File (Join-Path $source 'windows\Install-MEGALODON.ps1') @extra | Out-Host
        if ($LASTEXITCODE) { throw 'Setup did not finish. The message above says why. Any earlier copy still works.' }
    } finally {
        if ($source -ne $here) { Remove-SetupSource $source }
    }
    Write-Host ''
    Write-Host '  Done. Opening MEGALODON. Next time, use its desktop icon or the Start menu.'
    Invoke-Item -LiteralPath $menuLink
    exit 0
} catch {
    Write-Host ''
    Write-Host ('  ' + $_.Exception.Message)
    exit 1
}
