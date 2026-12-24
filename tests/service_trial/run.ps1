# SPDX-License-Identifier: MIT
# The agent as a real Windows service with NSSM, on a throwaway CI runner: the published
# version is updated to this one, this one to the next, and a program that does not start is
# refused. It runs as the system account, so no password is made or typed.
param(
    [Parameter(Mandatory)] [string] $Old,      # the published 1.0.4
    [Parameter(Mandatory)] [string] $New,      # this commit
    [Parameter(Mandatory)] [string] $Next,     # this commit, with a higher version
    [Parameter(Mandatory)] [string] $NewVersion,
    [Parameter(Mandatory)] [string] $NextVersion,
    [Parameter(Mandatory)] [string] $Nssm
)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'Only for a throwaway CI runner: it installs a service.' }

$Root = Join-Path $env:RUNNER_TEMP 'trial'
$App = 'C:\FreeSDNTrial\freesdn-agent.exe'
$Settings = 'C:\Windows\System32\config\systemprofile\AppData\Local\FreeSDN\FreeSDN Agent\config.json'
New-Item -ItemType Directory -Force $Root, (Split-Path $App) | Out-Null
Copy-Item $Old $App

function Seen { Invoke-RestMethod -SkipCertificateCheck https://localhost:8443/trial/state }
function Service { (Get-Service FreeSDNAgent).Status }
function Hash($path) { (Get-FileHash $path -Algorithm SHA256).Hash }
function Wait-For([string] $what, [int] $seconds, [scriptblock] $test) {
    $end = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $end) {
        try { if (& $test) { Write-Host "OK: $what"; return } } catch { }
        Start-Sleep 3
    }
    Get-Content "$Root\agent.log" -Tail 60 -ErrorAction SilentlyContinue
    Seen | ConvertTo-Json -Depth 6
    throw "Not within $seconds s: $what (service: $(Service))"
}

Start-Process python -ArgumentList "$PSScriptRoot\server.py", $Root -NoNewWindow
Wait-For 'the test server answers' 30 { $null -ne (Seen) }

# Registered as the account the service runs with: its settings and key belong to it.
@"
set SSL_CERT_FILE=$Root\ca.crt
set FREESDN_EMAIL=trial
set FREESDN_PASSWORD=trial
"$App" register --server https://localhost:8443 --site-id 00000000-0000-4000-8000-000000000002 > "$Root\register.log" 2>&1
"@ | Set-Content -Encoding ascii "$Root\register.cmd"
schtasks /create /tn FreeSDNTrial /tr "$Root\register.cmd" /sc once /st 23:59 /ru SYSTEM /f | Out-Null
schtasks /run /tn FreeSDNTrial | Out-Null
Wait-For 'the agent is registered as the system account' 60 { Test-Path $Settings }
Start-Sleep 5
schtasks /delete /tn FreeSDNTrial /f | Out-Null
$config = Get-Content $Settings -Raw | ConvertFrom-Json
$config.daemon.auto_update_interval = 300
$config | ConvertTo-Json -Depth 10 | Set-Content -Encoding utf8NoBOM $Settings

& $Nssm install FreeSDNAgent $App daemon
& $Nssm set FreeSDNAgent AppEnvironmentExtra "SSL_CERT_FILE=$Root\ca.crt"
& $Nssm set FreeSDNAgent AppStdout "$Root\agent.log"
& $Nssm set FreeSDNAgent AppStderr "$Root\agent.log"
& $Nssm start FreeSDNAgent
Wait-For 'the published version is connected' 60 { (Seen).connected }

Copy-Item $New "$Root\offers\$NewVersion.exe"
Wait-For 'the published version installs this one' 400 { (Hash $App) -eq (Hash $New) }
Start-Sleep 20
# Up to 1.0.4 its restart helper goes down with the service (DEPLOYMENT.md): said, not failed.
Write-Host "NOTE: after the update by the published version the service is $(Service)"
if ((Service) -ne 'Running') { & $Nssm start FreeSDNAgent }
$connects = (Seen).connects
Wait-For 'this version asks for updates' 400 { (Seen).version -eq $NewVersion -and (Seen).connected }

Copy-Item $Next "$Root\offers\$NextVersion.exe"
Wait-For 'this version installs the next' 400 { (Hash $App) -eq (Hash $Next) }
Wait-For 'NSSM started the next version by itself' 90 {
    (Service) -eq 'Running' -and (Seen).connected -and (Seen).connects -gt $connects }
Wait-For 'the next version asks for updates' 400 { (Seen).version -eq $NextVersion }

# Signed and complete, but no program: it must not take the place of the one that runs.
$bad = [version]$NextVersion
Set-Content -Encoding ascii "$Root\offers\$($bad.Major).$($bad.Minor).$($bad.Build + 1).exe" 'not a program'
Wait-For 'a program that does not start is refused and reported' 400 {
    @((Seen).reports | Where-Object { $_.success -eq $false }).Count -gt 0 }
if ((Hash $App) -ne (Hash $Next)) { throw 'The program that does not start took the place of the running one' }
if (-not (Seen).connected) { throw 'The agent is not connected after the refused update' }

$watch = [Diagnostics.Stopwatch]::StartNew()
& $Nssm stop FreeSDNAgent
Wait-For 'the service stops' 60 { (Service) -eq 'Stopped' }
Write-Host "OK: stopped after $([int]$watch.Elapsed.TotalSeconds) s"
if ((Seen).refused) { throw 'The key was refused at least once' }
& $Nssm remove FreeSDNAgent confirm
Write-Host 'SERVICE TRIAL PASSED'
