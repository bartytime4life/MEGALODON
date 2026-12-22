# Windows 11 x64 candidate. Run from an ordinary PowerShell window.
[CmdletBinding()]
param([switch]$EnableProtection)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Start setup as your ordinary Windows account.'
}
if ([int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuild -lt 22000 -or
    $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { throw 'Windows 11 x64 is required.' }
if (!(Test-Path -LiteralPath (Join-Path $repo 'pyproject.toml'))) { throw 'Extract the complete reviewed repository first.' }
$local = [Environment]::GetFolderPath('LocalApplicationData')
if ($local -notmatch '^[A-Za-z]:\\' -or [IO.DriveInfo]::new($local.Substring(0,3)).DriveFormat -ne 'NTFS' -or
    [IO.DriveInfo]::new($local.Substring(0,3)).DriveType -ne 'Fixed') { throw 'Local NTFS storage is required.' }
$root = Join-Path $local 'MEGALODON'
$monitor = Join-Path $root 'windows'
$inspection = Join-Path $root 'inspection'
$allowed = @($identity.User.Value,'S-1-5-18','S-1-5-32-544','S-1-3-4')
function Assert-PrivateFolder([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Unexpected folder: $Path" }
    $acl = Get-Acl -LiteralPath $Path
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $identity.User.Value) { throw "Check folder ownership: $Path" }
    foreach ($entry in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($entry.AccessControlType -eq 'Allow' -and $allowed -notcontains $entry.IdentityReference.Value) { throw "Check shared access: $Path" }
    }
}
if (!(Test-Path -LiteralPath $root)) {
    New-Item -ItemType Directory -Path $root | Out-Null
    $acl = Get-Acl -LiteralPath $root
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($sid in $allowed[0..2]) {
        $who = [Security.Principal.SecurityIdentifier]::new($sid)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($who,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    Set-Acl -LiteralPath $root -AclObject $acl
}
Assert-PrivateFolder $root
foreach ($folder in @($monitor,$inspection)) {
    if (!(Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder | Out-Null }
    Assert-PrivateFolder $folder
}

function Test-MonitorPython([string]$Executable) {
    if (!(Test-Path -LiteralPath $Executable -PathType Leaf)) { return $false }
    $ErrorActionPreference = 'Continue'
    $probe = 'import sys,platform,sqlite3,tkinter,venv,sysconfig; assert sys.version_info[:2]==(3,14) and sys.version_info.micro>=11 and platform.machine() in (''AMD64'',''x86_64'') and sys.maxsize>2**32 and not sysconfig.get_config_var(''Py_GIL_DISABLED'')'
    & $Executable -I -c $probe 2>$null | Out-Null
    return $LASTEXITCODE -eq 0
}
# Windows Sandbox and other clean Windows images can lack App Installer / WinGet.
# Use the publisher's reviewed standalone installer for the maintained 3.14 line.
$runtimeFolder = Join-Path $root 'Python31411'
$python = Join-Path $runtimeFolder 'python.exe'
if (!(Test-MonitorPython $python)) {
    if (Test-Path -LiteralPath $runtimeFolder) {
        Assert-PrivateFolder $runtimeFolder
        if (Get-ChildItem -LiteralPath $runtimeFolder -Force) { throw 'Review the partial or incompatible private Python installation before retrying.' }
    }
    $pythonInstaller = Join-Path $inspection ('python-3.14.11-' + [guid]::NewGuid().ToString('N') + '.exe')
    try {
        Invoke-WebRequest -Uri 'https://www.python.org/ftp/python/3.14.11/python-3.14.11-amd64.exe' -MaximumRedirection 0 -TimeoutSec 120 -UseBasicParsing -OutFile $pythonInstaller
        if ((Get-FileHash -LiteralPath $pythonInstaller).Hash -ne '6151191BC5710E215E92EDD214056313415330105E563C8028B78054539DABAE' -or
            (Get-AuthenticodeSignature -LiteralPath $pythonInstaller).Status -ne 'Valid') { throw 'Python installer signature or hash verification failed.' }
        $arguments = '/quiet InstallAllUsers=0 Include_launcher=0 Include_pip=1 Include_tcltk=1 Include_test=0 AssociateFiles=0 PrependPath=0 Shortcuts=0 TargetDir="{0}"' -f $runtimeFolder
        $process = Start-Process -FilePath $pythonInstaller -ArgumentList $arguments -WindowStyle Hidden -Wait -PassThru
        if ($process.ExitCode -ne 0) { throw "Python installer returned $($process.ExitCode)." }
    } finally {
        if (Test-Path -LiteralPath $pythonInstaller) { Remove-Item -LiteralPath $pythonInstaller }
    }
    if (!(Test-MonitorPython $python)) { throw 'Verified Python installation did not become available.' }
}
Assert-PrivateFolder $runtimeFolder

# A fresh environment is prepared before changing shortcuts. Previous
# installations and databases remain available if setup fails.
$candidate = Join-Path $root ('windows-core.' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $candidate | Out-Null
$venv = Join-Path $candidate '.venv'
& $python -I -m venv $venv
if ($LASTEXITCODE) { throw 'Virtual environment creation failed.' }
$runtime = Join-Path $venv 'Scripts\python.exe'
$pythonw = Join-Path $venv 'Scripts\pythonw.exe'
Get-ChildItem Env: | Where-Object Name -Match '^(PIP_|PYTHON)' | ForEach-Object { Remove-Item -LiteralPath ('Env:' + $_.Name) }
$env:PIP_CONFIG_FILE = 'NUL'
& $runtime -I -m pip install --no-deps --index-url https://pypi.org/simple $repo
if ($LASTEXITCODE) { throw 'MEGALODON source installation failed.' }
$package = Join-Path $venv 'Lib\site-packages\megalodon_windows'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'megalodon_windows') -Destination $package -Recurse
& $runtime -I -m pip check
if ($LASTEXITCODE) { throw 'Dependency verification failed.' }
& $runtime -I -B -c 'from megalodon_windows.engine import Demo; assert Demo().events and Demo().findings'
if ($LASTEXITCODE) { throw 'Synthetic monitor smoke check failed.' }

$icon = Join-Path $monitor 'MEGALODON.ico'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'MEGALODON.ico') -Destination $icon

if ($EnableProtection) {
    $downloads = Join-Path $inspection ('installers.' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $downloads | Out-Null
    function Receive-PublisherInstaller([string]$Url,[string]$Name,[string]$Hash) {
        $path = Join-Path $downloads $Name
        Invoke-WebRequest -Uri $Url -MaximumRedirection 0 -TimeoutSec 120 -UseBasicParsing -OutFile $path
        if ((Get-FileHash -LiteralPath $path).Hash -ne $Hash -or (Get-AuthenticodeSignature -LiteralPath $path).Status -ne 'Valid') {
            throw "Publisher installer validation failed: $Name"
        }
    }
    $suricata = Join-Path $env:ProgramFiles 'Suricata\suricata.exe'
    if (!(Test-Path -LiteralPath $suricata)) {
        Receive-PublisherInstaller 'https://www.openinfosecfoundation.org/download/windows/Suricata-8.0.9-1-64bit.msi' 'Suricata.msi' '6A63F3B9E76B72EE62EEB14170214685ECC74EE475C016174B94F4699C1F9CB3'
    }
    if (!(Test-Path -LiteralPath (Join-Path $env:WINDIR 'System32\Npcap\wpcap.dll'))) {
        Receive-PublisherInstaller 'https://npcap.com/dist/npcap-1.90.exe' 'Npcap.exe' '682B57E1C05EF375931975C9D6DED40888F4BFDF9F4B11571E654F962F1199B6'
    }
    Write-Host 'Protection setup enables boot monitoring, daily ET Open updates, scoped Windows Firewall containment and Defender cloud reputation blocking.'
    Write-Host 'Approve Windows administrator consent. Review Npcap license and installation options if shown.'
    $ps = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $adminScript = Join-Path $PSScriptRoot 'Install-Protection.ps1'
    $args = '-NoProfile -ExecutionPolicy RemoteSigned -File "{0}" -OperatorSid "{1}" -Downloads "{2}"' -f $adminScript,$identity.User.Value,$downloads
    $admin = Start-Process -FilePath $ps -Verb RunAs -ArgumentList $args -Wait -PassThru
    if ($admin.ExitCode -ne 0) { throw 'Protection setup did not complete. Review the administrator setup message.' }
}

$shell = New-Object -ComObject WScript.Shell
$programs = [Environment]::GetFolderPath('Programs')
foreach ($kind in @('MEGALODON','MEGALODON - Inspect packets')) {
    if ($kind -ne 'MEGALODON' -and !$EnableProtection) { continue }
    $link = Join-Path $programs ($kind + '.lnk')
    $shortcut = $shell.CreateShortcut($link)
    if ($shortcut.TargetPath -and (!$shortcut.TargetPath.StartsWith($root + '\',[StringComparison]::OrdinalIgnoreCase) -or
        $shortcut.Arguments -notmatch '\bmegalodon_windows\b')) { throw "Existing unrelated shortcut: $kind" }
    $shortcut.TargetPath = $pythonw
    $shortcut.WorkingDirectory = $monitor
    $shortcut.IconLocation = "$icon,0"
    $shortcut.Arguments = '-I -B -m megalodon_windows'
    if ($kind -ne 'MEGALODON') { $shortcut.Arguments += ' --inspect' }
    elseif ($EnableProtection) { $shortcut.Arguments += ' --live' }
    $shortcut.Save()
}
Write-Host 'MEGALODON Windows candidate installed. Open MEGALODON from Start.'
