param(
    [ValidateRange(1, 60)]
    [int]$Minutes = 15,
    [string]$OutputDirectory = $env:TEMP
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'Run this read-only check on the Windows device where the GSA diagnostics tool fails to launch.'
}
if (-not (Test-Path -LiteralPath $OutputDirectory -PathType Container)) {
    throw 'The output directory must already exist.'
}
$root = 'C:\Program Files\Global Secure Access Client'
$rootExists = Test-Path -LiteralPath $root -PathType Container
$files = @()
if ($rootExists) {
    $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.exe' |
        Where-Object { $_.Name -match 'Diagnostic|GlobalSecureAccess|Troubleshoot' } |
        Select-Object -First 25)
}
$fileEvidence = @(
    foreach ($file in $files) {
        $signature = Get-AuthenticodeSignature -LiteralPath $file.FullName
        [pscustomobject]@{
            File = $file.FullName
            Version = $file.VersionInfo.FileVersion
            SignatureStatus = [string]$signature.Status
            Publisher = $signature.SignerCertificate.Subject
        }
    }
)
$patterns = @([regex]::Escape($root))
$patterns += @($files | ForEach-Object { [regex]::Escape($_.Name) })
$pattern = $patterns -join '|'
$start = (Get-Date).AddMinutes(-$Minutes)
$channels = @(
    @{ Log = 'Microsoft-Windows-AppLocker/EXE and DLL'; Ids = @(8002, 8003, 8004) }
    @{ Log = 'Microsoft-Windows-AppLocker/MSI and Script'; Ids = @(8005, 8006, 8007) }
    @{ Log = 'Microsoft-Windows-CodeIntegrity/Operational'; Ids = @(3076, 3077) }
    @{ Log = 'Application'; Ids = @(1000, 1001, 1026) }
)
$eventEvidence = @(
    foreach ($channel in $channels) {
        $readStatus = 'Read'
        $readError = $null
        $events = @()
        try {
            $events = @(Get-WinEvent -FilterHashtable @{
                LogName = $channel.Log
                StartTime = $start
                Id = $channel.Ids
            } -MaxEvents 200 -ErrorAction Stop)
        }
        catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
                $readStatus = 'NoMatchingEventsInWindow'
            }
            else {
                $readStatus = 'Unavailable'
                $readError = $_.Exception.Message
            }
        }
        $matching = @($events | Where-Object { $_.Message -match $pattern } |
            Select-Object -First 10 |
            ForEach-Object {
                [pscustomobject]@{
                    TimeUtc = $_.TimeCreated.ToUniversalTime().ToString('o')
                    EventId = $_.Id
                    Provider = $_.ProviderName
                    Message = $_.Message
                }
            })
        [pscustomobject]@{
            Channel = $channel.Log
            ReadStatus = $readStatus
            ReadError = $readError
            MatchingEvents = $matching
        }
    }
)
$processNames = @($files | ForEach-Object { $_.BaseName })
$processes = @(Get-Process | Where-Object { $_.ProcessName -in $processNames } |
    Select-Object ProcessName, Id, Responding)
$report = [pscustomobject]@{
    CapturedAtUtc = [datetime]::UtcNow.ToString('o')
    HostName = $env:COMPUTERNAME
    WindowMinutes = $Minutes
    ClientRootExists = $rootExists
    Executables = $fileEvidence
    RunningClientProcesses = $processes
    LaunchEvents = $eventEvidence
    Scope = 'Read-only GSA component, signature, process and matching recent event checks. No software launch, elevation, policy change, tokens or network capture.'
    Limitations = 'Unavailable/no matching events do not establish that no block occurred. AppLocker 8003 and CodeIntegrity 3076 are audit findings, not proof of an enforced block. Correlate event time and executable with the failed Run tool click.'
}
$name = 'GSA-launch-evidence-' + [datetime]::UtcNow.ToString('yyyyMMdd-HHmmss') + '.json'
$path = Join-Path $OutputDirectory $name
if (Test-Path -LiteralPath $path) { throw 'Report file already exists; no overwrite.' }
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $path -Encoding utf8
$fileEvidence | Format-Table -AutoSize
$eventEvidence | Select-Object Channel, ReadStatus, @{
    Name = 'MatchingEvents'; Expression = { $_.MatchingEvents.Count }
} | Format-Table -AutoSize
Write-Output ('Report: ' + (Get-Item -LiteralPath $path).FullName)
