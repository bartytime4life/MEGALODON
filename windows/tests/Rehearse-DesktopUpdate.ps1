# Hosted runners only. Installs the PR's base as a standard user, then updates to the PR head
# with the installed updater, and opens the result from the Start menu shortcut.
# Two lines of the installed updater change: where main comes from, and the allowed protocol.
[CmdletBinding()]
param([string]$Base, [string]$Head, [string]$Python, [switch]$AsUser)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -and !$AsUser) { throw 'This rehearsal creates an account. Use a disposable runner.' }
$work = 'C:\megalodon-update-rehearsal'
$git = Join-Path $env:ProgramFiles 'Git\cmd\git.exe'
$ps = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'

if (!$AsUser) {
    $repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    New-Item -ItemType Directory -Path $work | Out-Null
    & $git -C $repo branch -f rehearsal-base $Base
    & $git -C $repo branch -f rehearsal-head $Head
    & $git -C $repo bundle create "$work\source.bundle" rehearsal-base rehearsal-head
    if ($LASTEXITCODE) { throw 'Could not bundle the source.' }
    Copy-Item -LiteralPath $PSCommandPath -Destination "$work\rehearse.ps1"
    $secret = ConvertTo-SecureString ('Aa1!' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
    New-LocalUser -Name 'mega-user' -Password $secret | Out-Null
    Add-LocalGroupMember -Group 'Users' -Member 'mega-user' -ErrorAction SilentlyContinue
    icacls $work /grant 'mega-user:(OI)(CI)M' | Out-Null
    $login = [pscredential]::new("$env:COMPUTERNAME\mega-user", $secret)
    $arguments = "-NoProfile -ExecutionPolicy RemoteSigned -File $work\rehearse.ps1 -AsUser -Base $Base -Head $Head -Python $(Split-Path $Python)"
    $run = Start-Process $ps -ArgumentList $arguments -Credential $login -LoadUserProfile -WorkingDirectory $work -PassThru `
        -RedirectStandardOutput "$work\out.txt" -RedirectStandardError "$work\err.txt"
    $null = $run.Handle
    $done = $run.WaitForExit(600000)
    if (!$done) {
        Get-CimInstance Win32_Process | Where-Object SessionId -ne 0 | Select-Object ProcessId,ParentProcessId,CommandLine | Format-List | Out-String -Width 300
    }
    Get-Content "$work\out.txt","$work\err.txt"
    if (!$done) { throw 'The rehearsal took too long.' }
    if ($run.ExitCode -ne 0) { throw "The rehearsal failed ($($run.ExitCode))." }
    return
}

function Step([string]$Text) { Write-Output ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $Text) }
function Native([string]$What) { if ($LASTEXITCODE) { throw "$What failed ($LASTEXITCODE)." } }
$env:GIT_CONFIG_NOSYSTEM = '1'
# Stands in for GitHub's main. Moving its branch is the merge.
$main = "$work\main.git"
$ErrorActionPreference = 'Continue'
& $git clone -q --bare "$work\source.bundle" $main 2>&1 | Out-Null; Native 'Bare clone'
& $git -C $main update-ref refs/heads/main $Base; Native 'Set main'
& $git clone -q --branch main $main "$work\checkout" 2>&1 | Out-Null; Native 'Checkout'
& $git -C "$work\checkout" remote set-url origin https://github.com/bartytime4life/MEGALODON.git
$ErrorActionPreference = 'Stop'

# Python's own setup program stalled in this account on the first try, so its files are put in
# place first. The installer checks them the same way it checks an earlier installation.
$data = Join-Path $env:LOCALAPPDATA 'MEGALODON'
New-Item -ItemType Directory -Path $data | Out-Null
icacls $data /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
Copy-Item -LiteralPath $Python -Destination (Join-Path $data 'Python31411') -Recurse

Step "Installing base $($Base.Substring(0,8)) with its own installer"
& $ps -NoProfile -ExecutionPolicy RemoteSigned -File "$work\checkout\windows\Install-MEGALODON.ps1"
Native 'Base installer'
$link = Join-Path ([Environment]::GetFolderPath('Programs')) 'MEGALODON.lnk'
function Installed {
    $target = (New-Object -ComObject WScript.Shell).CreateShortcut($link)
    $scripts = Split-Path $target.TargetPath
    $package = Join-Path (Split-Path $scripts) 'Lib\site-packages\megalodon_windows'
    [pscustomobject]@{ Python=(Join-Path $scripts 'python.exe'); Package=$package; Arguments=$target.Arguments
        Revision=(Get-Content (Join-Path $package 'desktop-revision.txt') -Raw).Trim() }
}
function Redirect($App) {
    $path = Join-Path $App.Package 'Update-Desktop.ps1'
    $text = [IO.File]::ReadAllText($path)
    foreach ($pair in @(@("'https://github.com/bartytime4life/MEGALODON.git'","'file:///$($main -replace '\\','/')'"),
                        @("GIT_ALLOW_PROTOCOL = 'https'","GIT_ALLOW_PROTOCOL = 'file'"))) {
        if (([regex]::Matches($text,[regex]::Escape($pair[0]))).Count -ne 1) { throw "Updater line not found: $($pair[0])" }
        $text = $text.Replace($pair[0],$pair[1])
    }
    [IO.File]::WriteAllText($path,$text)
}
Add-Type -Namespace Rehearsal -Name Dialog -MemberDefinition @'
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string c, string t);
[DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr h, int id);
[DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
'@
function Press-Yes {
    $window = [Rehearsal.Dialog]::FindWindow('#32770','MEGALODON desktop update')
    if ($window -eq [IntPtr]::Zero) { return $false }
    # Press the Yes button itself. Repeat until the question is gone.
    $yes = [Rehearsal.Dialog]::GetDlgItem($window,6)
    if ($yes -ne [IntPtr]::Zero) { [Rehearsal.Dialog]::PostMessage($yes,0xF5,[IntPtr]::Zero,[IntPtr]::Zero) | Out-Null }
    return $true
}
# The same object that the Update Now button uses.
[IO.File]::WriteAllText("$work\press.py", @'
import time
from megalodon_windows.updates import DesktopUpdates
job = DesktopUpdates()
job.start()
while job.process is not None:
    time.sleep(0.5)
    job.poll()
print(job.result)
'@)
function Press-Update($App) {
    $run = Start-Process $App.Python -ArgumentList '-I','-B',"$work\press.py" -PassThru -WindowStyle Hidden -RedirectStandardOutput "$work\press.txt"
    $asked = $false; $limit = (Get-Date).AddMinutes(4)
    while (!$run.HasExited) {
        if ((Get-Date) -gt $limit) {
            Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'git|python|Update-Desktop' } |
                Select-Object ProcessId,ParentProcessId,CommandLine | Format-List | Out-String -Width 400 | Write-Host
            throw "The updater did not finish. Question seen: $asked"
        }
        if (Press-Yes) { $asked = $true }
        Start-Sleep -Milliseconds 400
    }
    [pscustomobject]@{ Asked=$asked; Result=(Get-Content "$work\press.txt" -Raw).Trim() }
}
function Ask-App($Session, [string]$Path, $Body) {
    $web = New-Object Net.WebClient
    $web.Proxy = $null
    $web.Headers['Cookie'] = "megalodon_$($Session.port)=$($Session.key)"
    $web.Headers['X-Megalodon-Action'] = '1'
    $url = "http://127.0.0.1:$($Session.port)$Path"
    if ($Body) { $web.UploadString($url,($Body | ConvertTo-Json -Compress)) | ConvertFrom-Json }
    else { $web.DownloadString($url) | ConvertFrom-Json }
}
function Wait-Window([string]$OtherThan) {
    $limit = (Get-Date).AddSeconds(100)
    while ((Get-Date) -lt $limit) {
        Start-Sleep -Milliseconds 500
        try {
            $session = Get-Content -LiteralPath (Join-Path $data 'windows\session.json') -Raw | ConvertFrom-Json
            if ($session.key -eq $OtherThan) { continue }
            $alive = Ask-App $session '/alive'
            if ($alive.windows -ge 1) { return [pscustomobject]@{ Session=$session; Build=$alive.build } }
        } catch { }
    }
    throw 'The new window did not open.'
}

$old = Installed
if ($old.Revision -ne $Base) { throw 'The base is not recorded as an updatable copy.' }
Redirect $old
$before = Press-Update $old
Step "Before the merge: $($before.Result)"
if ($before.Result -notmatch 'already current') { throw 'Expected nothing to install before the merge.' }

& $git -C $main update-ref refs/heads/main $Head; Native 'Merge'
$after = Press-Update $old
Step "After the merge: $($after.Result)"
if ($after.Result -notmatch '^App updated' -or !$after.Asked) { throw 'The installed updater did not install the head.' }
$new = Installed
if ($new.Revision -ne $Head -or $new.Arguments -ne $old.Arguments) { throw 'The Start menu shortcut does not open the head.' }
Invoke-Item -LiteralPath $link
$window = Wait-Window ''
if ($window.Build -ne $new.Package) { throw 'A different copy opened.' }
Step 'The Start menu shortcut opened the new window in Edge'

# And the next update, from the new window's own buttons.
$tree = & $git -C $main rev-parse "$Head^{tree}"
$next = & $git -C $main -c user.name=Test -c user.email=test@example.invalid commit-tree $tree -p $Head -m next; Native 'Next commit'
& $git -C $main update-ref refs/heads/main $next; Native 'Next merge'
Redirect $new
Ask-App $window.Session '/act' @{ do='update' } | Out-Null
$limit = (Get-Date).AddMinutes(6); $asked = $false
do {
    if ((Get-Date) -gt $limit) { throw 'The new window did not finish its update.' }
    if (Press-Yes) { $asked = $true }
    Start-Sleep -Milliseconds 500
} until ((Installed).Revision -eq $next)
$opened = $false
while (!$opened) {
    if ((Get-Date) -gt $limit) { throw 'The new version could not be opened from the window.' }
    Start-Sleep -Seconds 1
    try { Ask-App $window.Session '/act' @{ do='reopen' } | Out-Null; $opened = $true } catch { }
}
$latest = Wait-Window $window.Session.key
if ($latest.Build -ne (Installed).Package) { throw 'The window reopened an older copy.' }
Step 'The new window updated itself and opened the newer copy'
Ask-App $latest.Session '/quit' @{ do='quit' } | Out-Null
Get-Process msedge,pythonw -ErrorAction SilentlyContinue | Where-Object { $_.Path } | Stop-Process -Force -ErrorAction SilentlyContinue
exit 0
