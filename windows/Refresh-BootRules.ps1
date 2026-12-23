# Scheduled and on-demand rule and indicator refresh from Emerging Threats Open.
[CmdletBinding()]
param([switch]$Library, [switch]$Manual)
$ErrorActionPreference = 'Stop'
$feedUrl = 'https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.zip'
$categories = @(
    'botcc','compromised','drop','threatview_CS_c2',
    'emerging-malware','emerging-phishing','emerging-coinminer','emerging-exploit',
    'emerging-exploit_kit','emerging-dns','emerging-current_events','emerging-attack_response',
    'emerging-worm','emerging-web_client','emerging-remote_access','emerging-ta_abused_services',
    'emerging-dos','emerging-ja3','emerging-scan','emerging-ftp','emerging-smtp',
    'emerging-imap','emerging-pop3','emerging-netbios','emerging-rpc','emerging-shellcode'
)

function Receive-RuleArchive([string]$Destination) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $request = [Net.HttpWebRequest]::Create($feedUrl)
    $request.AllowAutoRedirect = $false
    $request.Timeout = 45000
    $request.ReadWriteTimeout = 15000
    $request.UserAgent = 'MEGALODON Windows daily ET Open refresh'
    $response = $request.GetResponse()
    try {
        if ($response.StatusCode -ne [Net.HttpStatusCode]::OK -or $response.ResponseUri.AbsoluteUri -cne $feedUrl -or
            $response.ContentLength -gt 16MB) { throw 'Unexpected rule feed response' }
        $published = [DateTimeOffset]::MinValue
        if (![DateTimeOffset]::TryParse($response.Headers['Last-Modified'], [ref]$published) -or
            $published -gt [DateTimeOffset]::UtcNow.AddMinutes(5) -or
            $published -lt [DateTimeOffset]::UtcNow.AddDays(-7)) { throw 'Publisher timestamp is missing, invalid or stale' }
        $downloadTime = [Diagnostics.Stopwatch]::StartNew()
        $inputStream = $response.GetResponseStream()
        $outputStream = [IO.File]::Open($Destination,'CreateNew','Write','None')
        try {
            $buffer = [byte[]]::new(65536)
            $size = 0L
            while (($read = $inputStream.Read($buffer,0,$buffer.Length)) -gt 0) {
                $size += $read
                if ($size -gt 16MB -or $downloadTime.Elapsed.TotalSeconds -gt 120) { throw 'Feed download limit exceeded' }
                $outputStream.Write($buffer,0,$read)
            }
            if ($size -lt 1024 -or ($response.ContentLength -ge 0 -and $size -ne $response.ContentLength)) { throw 'Incomplete rule archive' }
        } finally {
            $outputStream.Dispose()
            $inputStream.Dispose()
        }
        return $published.ToUniversalTime()
    } finally { $response.Dispose() }
}

function Convert-RuleArchive([string]$Archive,[string]$Directory) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $utf8 = [Text.UTF8Encoding]::new($false,$true)
    $zip = [IO.Compression.ZipFile]::OpenRead($Archive)
    $writer = [IO.StreamWriter]::new((Join-Path $Directory 'active.rules'),$false,$utf8)
    $writer.NewLine = [string][char]10
    $ruleCount = 0
    $totalBytes = 0L
    $indicators = @{}
    $ambiguous = @{}
    try {
        if ($zip.Entries.Count -gt 512) { throw 'Unexpected archive entry count' }
        foreach ($category in @($categories | Sort-Object -CaseSensitive)) {
            $entries = @($zip.Entries | Where-Object FullName -CEQ "rules/$category.rules")
            if ($entries.Count -ne 1) { throw "Missing or duplicate approved rule category $category" }
            $entry = $entries[0]
            $totalBytes += $entry.Length
            if ($entry.Length -gt 32MB -or $totalBytes -gt 128MB) { throw 'Rule archive decompression limit exceeded' }
            $reader = [IO.StreamReader]::new($entry.Open(),$utf8,$true)
            try {
                while ($null -ne ($line=$reader.ReadLine())) {
                    if (!$line.StartsWith('alert ',[StringComparison]::Ordinal)) { continue }
                    if ($line -match '[;(]\s*(?:file\.magic|filemagic|lua|luajit|filestore|bypass|replace|tag|dataset|datarep)\s*[:;]') { continue }
                    if ($line.Length -gt 65536 -or !$line.TrimEnd().EndsWith(')') -or ++$ruleCount -gt 120000) { throw 'Unexpected rule format or count' }
                    $writer.WriteLine($line)
                    # Keep the existing conservative single-address botcc policy.
                    if ($category -ceq 'botcc' -and $line -cmatch '^alert ip \$HOME_NET any -> \[([0-9.]+)(?:/32)?\] any\s+\(') {
                        $address = $Matches[1]
                        if (!(Test-PublicIPv4 $address) -or $line -notmatch '\bsid:\s*(\d+);') { continue }
                        $sid = [int]$Matches[1]
                        if ($line -notmatch '\brev:\s*(\d+);') { continue }
                        $revision = [int]$Matches[1]
                        $key = [string]$sid
                        if ($indicators.ContainsKey($key)) { $ambiguous[$key]=$true }
                        $indicators[$key] = [ordered]@{sid=$sid;rev=$revision;address=$address}
                    }
                }
            } finally { $reader.Dispose() }
        }
    } finally {
        $writer.Dispose()
        $zip.Dispose()
    }
    if ($ruleCount -lt 1000) { throw 'Insufficient active rules' }
    foreach ($key in $ambiguous.Keys) { $indicators.Remove($key) }
    if ($indicators.Count -gt 128) { throw 'Indicator policy limit exceeded' }
    $list = @($indicators.Values | Sort-Object { $_.sid })
    [IO.File]::WriteAllText((Join-Path $Directory 'indicators.json'), (ConvertTo-Json -InputObject $list -Compress))
    [pscustomobject]@{ RuleCount=$ruleCount; IndicatorCount=$indicators.Count }
}

function Write-AtomicJson([string]$Path,$Value) {
    $tmp = "$Path.new"
    [IO.File]::WriteAllText($tmp, (ConvertTo-Json -InputObject $Value -Depth 5 -Compress))
    if ([IO.File]::Exists($Path)) {
        [IO.File]::Replace($tmp,$Path,"$Path.previous")
    } else { [IO.File]::Move($tmp,$Path) }
}

function Remove-UpdateDirectory([string]$Directory,[string]$Root) {
    $item = Get-Item -LiteralPath $Directory -Force -ErrorAction SilentlyContinue
    if (!$item -or !$item.PSIsContainer -or $item.Parent.FullName -ne $Root -or
        $item.Name -cnotmatch '^[a-f0-9]{32}$' -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return }
    $allowedFiles = @('active.rules','indicators.json','feed.zip','sensor.json','suricata.log','stats.log','fast.log')
    $files = @(Get-ChildItem -LiteralPath $item.FullName -Force)
    foreach ($file in $files) {
        if ($file.PSIsContainer -or $file.Name -notin $allowedFiles -or
            ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return }
    }
    foreach ($file in $files) { Remove-Item -LiteralPath $file.FullName -Force }
    Remove-Item -LiteralPath $item.FullName
}

function Assert-ReviewedEngine([string]$Engine) {
    if ((Get-FileHash -LiteralPath $Engine).Hash -ne '0743BFBE436CB60EE183897C7649928DAA62E355AE718754A5D21A4A8ACAE47D') { throw 'Unexpected Suricata engine' }
}

function Assert-RuleValidation([string]$Base,[string]$Engine,[string]$Directory) {
    $config = Join-Path $Base 'sensor-template.yaml'
    $args = ('-c "{0}" -S "{1}\active.rules" -l "{1}" --init-errors-fatal --runmode single -T' -f $config,$Directory)
    $validation = Start-Process -FilePath $Engine -ArgumentList $args -WorkingDirectory (Split-Path -Parent $Engine) -WindowStyle Hidden -PassThru
    if (!$validation.WaitForExit(180000)) { $validation.Kill(); $validation.WaitForExit(); throw 'Suricata rule validation timed out' }
    if ($validation.ExitCode -ne 0) { throw 'Suricata rejected candidate rules' }
}

function Invoke-RuleRefresh([string]$Base, [string]$Engine, [switch]$Manual) {
    $root = Join-Path $Base 'snapshots'
    $statusPath = Join-Path $Base 'update.json'
    $pointerPath = Join-Path $Base 'current.json'
    $now = [DateTimeOffset]::UtcNow
    $status = [ordered]@{attemptUtc=$now.ToString('o'); result='Checking publisher'; error=''; checkedUtc=$null;
        publishedUtc=$null; rules=0; indicators=0}
    $directory = $null
    $publishedGeneration = $false
    $clockRollback = $false

    # Share one writer across the SYSTEM task and all desktop sessions. A busy
    # caller must leave the running update's status and staging files alone.
    try {
        $lock = [IO.File]::Open((Join-Path $Base 'update.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    } catch [IO.IOException] {
        if (($_.Exception.GetBaseException().HResult -band 0xffff) -in @(32,33)) {
            throw 'Rule update already running'
        }
        throw
    }
    try {
        Assert-ReviewedEngine $Engine
        if (!(Test-Path -LiteralPath $root)) { New-Item -ItemType Directory -Path $root | Out-Null }
        $rootItem = Get-Item -LiteralPath $root -Force
        if (!$rootItem.PSIsContainer -or ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Invalid snapshot directory' }
        # Read verified content to retain the publication watermark even if the
        # previous local check time is now in the future. Only the updater can
        # use this content as a baseline; monitoring still requires valid dates.
        $old = Read-VerifiedSnapshot $Base
        if ($old) {
            $status.checkedUtc = $old.Checked.ToString('o')
            $status.publishedUtc = $old.Published.ToString('o')
            $status.rules = $old.RuleCount
            $status.indicators = $old.Indicators.Count
            if ($old.Published -gt $now.AddMinutes(5)) { throw 'Snapshot publication time is ahead of the system clock' }
            $clockRollback = $old.Checked -gt $now.AddMinutes(5)
            # A rollback must force a fresh publisher fetch and engine validation,
            # even on the same local day and when both manifests have future dates.
            if (!$Manual -and !$clockRollback -and $now.ToLocalTime().Date -eq $old.Checked.ToLocalTime().Date -and
                (Test-SnapshotFresh $old $now)) { return }
            if ($clockRollback) { $status.result = 'Checking publisher after clock rollback' }
        }
        Write-AtomicJson $statusPath $status
        $id = [guid]::NewGuid().ToString('N')
        $directory = Join-Path $root $id
        New-Item -ItemType Directory -Path $directory | Out-Null
        $zipPath = Join-Path $directory 'feed.zip'
        $published = Receive-RuleArchive $zipPath
        if ($old -and $published -lt $old.Published) { throw 'Publisher attempted to return an older snapshot' }
        $counts = Convert-RuleArchive $zipPath $directory
        $ruleHash = (Get-FileHash -LiteralPath "$directory\active.rules").Hash
        $indicatorHash = (Get-FileHash -LiteralPath "$directory\indicators.json").Hash
        $archiveHash = (Get-FileHash -LiteralPath $zipPath).Hash
        $reuse = $old -and !$clockRollback -and $old.RulesHash -ceq $ruleHash -and $old.IndicatorHash -ceq $indicatorHash
        # A manual check revalidates even identical content, but avoids an
        # unnecessary sensor restart if the installed generation still matches.
        if ($Manual -or !$reuse) { Assert-RuleValidation $Base $Engine $directory }
        $generation = if ($reuse) { $old.Generation } else { $id }
        $checked = [DateTimeOffset]::UtcNow
        # The system clock may also change during download or validation.
        if (!(Test-SnapshotFresh @{Checked=$checked; Published=$published} $checked)) { throw 'Publisher timestamp is invalid or stale at commit time' }
        $manifest = [ordered]@{generation=$generation; rulesHash=$ruleHash; indicatorHash=$indicatorHash; archiveHash=$archiveHash;
            checkedUtc=$checked.ToString('o'); publishedUtc=$published.ToString('o'); source=$feedUrl;
            ruleCount=$counts.RuleCount; indicatorCount=$counts.IndicatorCount}
        Write-AtomicJson $pointerPath $manifest
        $publishedGeneration = $generation -eq $id
        $status.result='Validated'
        $status.changed = !$reuse
        $status.checkedUtc=$manifest.checkedUtc
        $status.publishedUtc=$manifest.publishedUtc
        $status.rules=$manifest.ruleCount
        $status.indicators=$manifest.indicatorCount
        Write-AtomicJson $statusPath $status
        # Retain the active and previous generation and a two-day grace period.
        $keep = @($manifest.generation)
        if ($old) { $keep += $old.Generation }
        foreach ($folder in @(Get-ChildItem -LiteralPath $root -Directory)) {
            if ($folder.Name -notin $keep -and $folder.CreationTimeUtc -lt [DateTime]::UtcNow.AddDays(-2)) {
                try { Remove-UpdateDirectory $folder.FullName $root } catch { }
            }
        }
    } catch {
        $status.result='Refresh failed; previous snapshot retained'
        $status.error=$_.Exception.GetType().Name + ' at line ' + $_.InvocationInfo.ScriptLineNumber
        Write-AtomicJson $statusPath $status
        throw
    } finally {
        if ($directory -and !$publishedGeneration) {
            try { Remove-UpdateDirectory $directory $root } catch { }
        }
        $lock.Dispose()
    }
}

if ($Library) { return }
. (Join-Path $PSScriptRoot 'Boot-Monitor.ps1') -Library
try {
    Invoke-RuleRefresh $PSScriptRoot (Join-Path $env:ProgramFiles 'Suricata\suricata.exe') -Manual:$Manual
} catch {
    if ($Manual -and $_.Exception.Message -eq 'Rule update already running') { exit 2 }
    throw
}
