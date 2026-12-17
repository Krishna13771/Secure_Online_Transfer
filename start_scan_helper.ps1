[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Origin
)

$ErrorActionPreference = "Stop"

try {
    $originUri = [Uri]$Origin
} catch {
    throw "Origin must be an HTTPS URL such as https://192.168.1.41:5000."
}

if ($originUri.Scheme -ne "https" -or $originUri.AbsolutePath -ne "/" -or
    $originUri.Query -or $originUri.Fragment) {
    throw "Origin must contain only the HTTPS scheme, host, and optional port."
}
$allowedOrigin = $originUri.GetLeftPart([UriPartial]::Authority)

$clamavDirectory = Join-Path $env:ProgramFiles "ClamAV"
$clamdExecutable = Join-Path $clamavDirectory "clamd.exe"
$freshclamExecutable = Join-Path $clamavDirectory "freshclam.exe"
if (!(Test-Path $clamdExecutable) -or !(Test-Path $freshclamExecutable)) {
    throw "ClamAV is not installed. Install it with: winget install --id Cisco.ClamAV --exact"
}

$configDirectory = Join-Path $env:LOCALAPPDATA "ShieldNet\clamav"
$databaseDirectory = Join-Path $configDirectory "db"
New-Item -ItemType Directory -Force -Path $databaseDirectory | Out-Null

$clamdConfig = Join-Path $configDirectory "clamd.conf"
$freshclamConfig = Join-Path $configDirectory "freshclam.conf"
@"
DatabaseDirectory "$databaseDirectory"
CVDCertsDirectory "$clamavDirectory\certs"
LogFile "$configDirectory\clamd.log"
LogTime yes
TCPSocket 3310
TCPAddr 127.0.0.1
StreamMaxLength 250M
MaxFileSize 250M
MaxScanSize 1000M
AlertExceedsMax yes
"@ | Set-Content -Encoding ascii -Path $clamdConfig
@"
DatabaseDirectory "$databaseDirectory"
CVDCertsDirectory "$clamavDirectory\certs"
UpdateLogFile "$configDirectory\freshclam.log"
DatabaseMirror database.clamav.net
"@ | Set-Content -Encoding ascii -Path $freshclamConfig

$daemon = $null
try {
    & $freshclamExecutable "--config-file=$freshclamConfig"
    if ($LASTEXITCODE -ne 0) {
        throw "ClamAV signature update failed; uploads must not proceed without current signatures."
    }

    $daemonArgument = '--config-file="{0}"' -f $clamdConfig
    $daemon = Start-Process -FilePath $clamdExecutable `
        -ArgumentList @("--foreground", $daemonArgument) `
        -WorkingDirectory $clamavDirectory -WindowStyle Hidden -PassThru

    $deadline = (Get-Date).AddSeconds(120)
    $ready = $false
    while ((Get-Date) -lt $deadline) {
        if ($daemon.HasExited) {
            throw "ClamAV stopped before its local scanner became ready."
        }
        $connection = New-Object System.Net.Sockets.TcpClient
        try {
            $attempt = $connection.BeginConnect("127.0.0.1", 3310, $null, $null)
            if ($attempt.AsyncWaitHandle.WaitOne(500)) {
                $connection.EndConnect($attempt)
                $ready = $true
                break
            }
        } catch [System.Net.Sockets.SocketException] {
        } finally {
            $connection.Close()
        }
        Start-Sleep -Milliseconds 500
    }
    if (!$ready) {
        throw "ClamAV did not become ready on 127.0.0.1:3310."
    }

    $projectDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path
    Write-Output "ClamAV is ready. Keep this window open while uploading."
    & python (Join-Path $projectDirectory "scan_helper.py") --origin $allowedOrigin
    if ($LASTEXITCODE -ne 0) {
        throw "The ShieldNet scan helper stopped with an error."
    }
} finally {
    if ($daemon -and !$daemon.HasExited) {
        Stop-Process -Id $daemon.Id -Force
    }
}
