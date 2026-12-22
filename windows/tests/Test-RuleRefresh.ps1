# Offline regression for clock rollback. No publisher requests, driver, engine
# execution, administrator privileges or firewall operations are performed.
$ErrorActionPreference = 'Stop'
$windows = Split-Path -Parent $PSScriptRoot
. (Join-Path $windows 'Boot-Monitor.ps1') -Library
. (Join-Path $windows 'Refresh-BootRules.ps1') -Library

$temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$fixtureRoot = Join-Path $temp ('megalodon-clock-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixtureRoot | Out-Null
$script:engine = Join-Path $fixtureRoot 'suricata.exe'
$script:published = [DateTimeOffset]::UtcNow.AddHours(-3)
$script:downloads = 0
$script:validations = 0
$script:failDownload = $false
$script:validationExit = 0
$script:fixtureRules = 'Synthetic rules fixture'
$script:fixtureIndicators = '[]'

function Assert-ReviewedEngine([string]$Engine) {
    if ($Engine -cne $script:engine) { throw 'Unexpected engine check' }
}
function Receive-RuleArchive([string]$Destination) {
    $script:downloads++
    if ($script:failDownload) { throw 'Simulated publisher request failure' }
    [IO.File]::WriteAllText($Destination,'Synthetic publisher fixture')
    return $script:published
}
function Convert-RuleArchive([string]$Archive,[string]$Directory) {
    [IO.File]::WriteAllText((Join-Path $Directory 'active.rules'),$script:fixtureRules)
    [IO.File]::WriteAllText((Join-Path $Directory 'indicators.json'),$script:fixtureIndicators)
    return @{RuleCount=1000;IndicatorCount=0}
}
function Assert-RuleValidation([string]$Base,[string]$Engine,[string]$Directory) {
    if ($Engine -cne $script:engine) { throw 'Unexpected engine validation request' }
    $script:validations++
    if ($script:validationExit -ne 0) { throw 'Suricata rejected candidate rules' }
}
function New-Fixture([string]$Base,[DateTimeOffset]$Checked,[DateTimeOffset]$Published) {
    $generation = [guid]::NewGuid().ToString('N')
    $directory = Join-Path (Join-Path $Base 'snapshots') $generation
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
    Convert-RuleArchive '' $directory | Out-Null
    $manifest = [ordered]@{generation=$generation;
        rulesHash=(Get-FileHash -LiteralPath (Join-Path $directory 'active.rules')).Hash;
        indicatorHash=(Get-FileHash -LiteralPath (Join-Path $directory 'indicators.json')).Hash;
        checkedUtc=$Checked.ToString('o'); publishedUtc=$Published.ToString('o'); ruleCount=1000; indicatorCount=0}
    Write-AtomicJson (Join-Path $Base 'current.json') $manifest
    return $manifest
}
function Assert-Throws([scriptblock]$Action,[string]$Message) {
    try { & $Action | Out-Null } catch {
        if ($_.Exception.Message -like "*$Message*") { return }
        throw
    }
    throw "Expected failure: $Message"
}
function Assert-FailedRefresh([string]$Base,[string]$ExpectedError,[string]$PointerHash) {
    Assert-Throws { Invoke-RuleRefresh $Base $script:engine } $ExpectedError
    $actual = (Get-FileHash -LiteralPath (Join-Path $Base 'current.json')).Hash
    $status = Get-Content -LiteralPath (Join-Path $Base 'update.json') -Raw | ConvertFrom-Json
    if ($actual -cne $PointerHash -or $status.result -ne 'Refresh failed; previous snapshot retained') {
        throw 'A failed refresh replaced the snapshot or misreported its outcome.'
    }
}

try {
    $base = Join-Path $fixtureRoot 'rollback'
    $now = [DateTimeOffset]::UtcNow
    $priorPublished = $script:published
    $manifest = New-Fixture $base ($now.AddHours(6)) $priorPublished
    $pointer = Join-Path $base 'current.json'
    Copy-Item -LiteralPath $pointer -Destination "$pointer.previous"
    $old = Read-VerifiedSnapshot $base
    $oldHash = (Get-FileHash -LiteralPath $pointer).Hash
    Assert-Throws { Get-ValidatedSnapshot $base } 'Unexpected snapshot dates'
    Assert-Throws { Get-ValidatedSnapshot $base -Previous } 'Unexpected snapshot dates'
    if ((Test-SnapshotFresh $old $now) -or (Get-IndicatorPolicy $old $now) -notlike '*review only') {
        throw 'A future-dated generation was eligible for containment.'
    }

    $script:failDownload = $true
    Assert-FailedRefresh $base 'Simulated publisher request failure' $oldHash
    $script:failDownload = $false
    $script:published = $priorPublished.AddMinutes(-1)
    Assert-FailedRefresh $base 'Publisher attempted to return an older snapshot' $oldHash
    # A timestamp can become invalid after a download if Windows changes its
    # clock before publication. The final commit must still reject it.
    $script:published = $now.AddHours(1)
    Assert-FailedRefresh $base 'Publisher timestamp is invalid or stale at commit time' $oldHash
    $script:published = $priorPublished
    $script:validationExit = 1
    Assert-FailedRefresh $base 'Suricata rejected candidate rules' $oldHash
    if (@(Get-ChildItem -LiteralPath (Join-Path $base 'snapshots') -Directory).Count -ne 1) {
        throw 'Failed candidate generations were not cleaned up.'
    }

    $script:validationExit = 0
    Invoke-RuleRefresh $base $script:engine
    $recovered = Get-ValidatedSnapshot $base
    $updated = Get-Content -LiteralPath (Join-Path $base 'update.json') -Raw | ConvertFrom-Json
    if (!$recovered -or !$updated -or $updated.result -ne 'Validated' -or $recovered.Generation -eq $manifest.generation -or
        $recovered.RulesHash -cne $old.RulesHash -or $recovered.Published -ne $priorPublished -or
        $recovered.Checked -ge $old.Checked -or !(Test-SnapshotReplacement $old $recovered ([DateTimeOffset]::UtcNow)) -or
        (Get-FileHash -LiteralPath "$pointer.previous").Hash -cne $oldHash -or $script:validations -ne 3) {
        throw 'Clock rollback did not publish a newly verified generation and allow a safe reload.'
    }

    # Same-day checks still skip, and ordinary check-time or publication rollback
    # remains forbidden once the clock has a valid snapshot.
    $downloads = $script:downloads
    Invoke-RuleRefresh $base $script:engine
    if ($script:downloads -ne $downloads) { throw 'A normal same-day refresh was repeated.' }
    $older = @{Checked=$recovered.Checked.AddMinutes(-1); Published=$recovered.Published}
    $olderPublisher = @{Checked=$recovered.Checked; Published=$recovered.Published.AddMinutes(-1)}
    if ((Test-SnapshotReplacement $recovered $older ([DateTimeOffset]::UtcNow)) -or
        (Test-SnapshotReplacement $old $olderPublisher ([DateTimeOffset]::UtcNow))) {
        throw 'Clock recovery allowed an unrelated timestamp downgrade.'
    }

    # A future publication date and modified local content must fail closed.
    $futureBase = Join-Path $fixtureRoot 'future-publisher'
    New-Fixture $futureBase ($now.AddHours(6)) ($now.AddHours(2)) | Out-Null
    $futureHash = (Get-FileHash -LiteralPath (Join-Path $futureBase 'current.json')).Hash
    Assert-FailedRefresh $futureBase 'Snapshot publication time is ahead of the system clock' $futureHash
    if ($script:downloads -ne $downloads) { throw 'A future publisher watermark was bypassed.' }
    [IO.File]::AppendAllText($recovered.RuleFile,'Unexpected change')
    $recoveredHash = (Get-FileHash -LiteralPath $pointer).Hash
    Assert-FailedRefresh $base 'Snapshot verification failed' $recoveredHash
    if ($script:downloads -ne $downloads) { throw 'A modified snapshot was accepted for refresh.' }

    # A clean first installation has no prior manifest and follows the same
    # publisher and validation transaction.
    $clean = Join-Path $fixtureRoot 'clean'
    New-Item -ItemType Directory -Path $clean | Out-Null
    Invoke-RuleRefresh $clean $script:engine
    if (!(Get-ValidatedSnapshot $clean) -or $script:validations -ne 4) { throw 'Initial snapshot refresh failed.' }
    Write-Host 'Clock rollback, failed refresh retention, reload, expiry and initial refresh checks passed.'
} finally {
    $resolved = [IO.Path]::GetFullPath($fixtureRoot)
    if ([IO.Path]::GetDirectoryName($resolved) -ceq $temp.TrimEnd('\','/') -and
        [IO.Path]::GetFileName($resolved) -cmatch '^megalodon-clock-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
