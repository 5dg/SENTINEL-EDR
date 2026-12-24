[CmdletBinding()]
param(
    [string]$ApiPath,
    [string]$AgentPath,
    [int]$TimeoutSeconds = 60
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$work = Join-Path ([IO.Path]::GetTempPath()) ('sentinel-e2e-' + [Guid]::NewGuid().ToString('N'))
$marker = 'sentinel lab -enc test'
$settings = 'SENTINEL_BOOTSTRAP_TOKEN', 'SENTINEL_ANALYST_TOKEN', 'SENTINEL_ANALYST_TENANT_ID', 'SENTINEL_RULES_DIR', 'SENTINEL_ADDR',
    'SENTINEL_COLLECTOR_URL', 'SENTINEL_HOST_ID', 'SENTINEL_AGENT_TOKEN', 'SENTINEL_BUFFER_PATH', 'SENTINEL_POLL_INTERVAL_MS'
$previous = @{}
foreach ($name in $settings) { $previous[$name] = [Environment]::GetEnvironmentVariable($name) }
$processes = @()

function Invoke-Build([string]$Directory, [string]$Command, [string[]]$Arguments) {
    Push-Location $Directory
    try {
        & $Command @Arguments
        if ($LASTEXITCODE -ne 0) { throw "$Command $($Arguments -join ' ') failed with exit code $LASTEXITCODE" }
    } finally {
        Pop-Location
    }
}

function Wait-For([string]$Description, [scriptblock]$Condition) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $result = & $Condition
        if ($result) { return $result }
        foreach ($process in $script:processes) {
            if ($process.HasExited) { throw "process $($process.Id) exited while waiting for $Description" }
        }
        Start-Sleep -Milliseconds 250
    }
    throw "Timed out after $TimeoutSeconds seconds waiting for $Description"
}

function Start-TestProcess([string]$Path, [string]$Log) {
    $process = Start-Process -FilePath $Path -PassThru -WindowStyle Hidden -WorkingDirectory $work -RedirectStandardError (Join-Path $work $Log) -RedirectStandardOutput (Join-Path $work "$Log.out")
    $script:processes += $process
}

function Assert-That([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "Assertion failed: $Message" }
    Write-Host "ok: $Message"
}

try {
    New-Item -ItemType Directory -Path $work | Out-Null
    if (-not $ApiPath) {
        $ApiPath = Join-Path $work 'sentinel-api.exe'
        Invoke-Build $root 'go' @('build', '-o', $ApiPath, './backend/cmd/sentinel-api')
    }
    if (-not $AgentPath) {
        Invoke-Build (Join-Path $root 'agent') 'cargo' @('build', '--locked', '--release')
        $targetDirectory = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root 'agent\target' }
        $AgentPath = Join-Path $targetDirectory 'release\sentinel-agent.exe'
    }
    $ApiPath = (Resolve-Path $ApiPath).Path
    $AgentPath = (Resolve-Path $AgentPath).Path
    $standin = Join-Path $work 'WINWORD.EXE'
    Invoke-Build $root 'go' @('build', '-o', $standin, './scripts/e2e/office-standin/main.go')

    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $address = "127.0.0.1:$($listener.LocalEndpoint.Port)"
    $listener.Stop()
    $api = "http://$address/api/v1"
    $bootstrapToken = [Guid]::NewGuid().ToString('N')
    $analyst = @{ Authorization = "Bearer $([Guid]::NewGuid().ToString('N'))" }

    $env:SENTINEL_BOOTSTRAP_TOKEN = $bootstrapToken
    $env:SENTINEL_ANALYST_TOKEN = $analyst.Authorization.Substring(7)
    $env:SENTINEL_ANALYST_TENANT_ID = 'tenant-e2e'
    $env:SENTINEL_RULES_DIR = Join-Path $root 'detection\rules'
    $env:SENTINEL_ADDR = $address
    Start-TestProcess $ApiPath 'api.log'
    Wait-For 'the API to answer' { try { Invoke-RestMethod "$api/hosts" -Headers $analyst | Out-Null; $true } catch { $false } } | Out-Null

    $registration = @{ tenant_id = 'tenant-e2e'; hostname = 'e2e-windows'; os = 'windows'; agent_version = '0.1.0' } | ConvertTo-Json
    $hostRecord = Invoke-RestMethod "$api/hosts/register" -Method Post -ContentType 'application/json' -Headers @{ Authorization = "Bearer $bootstrapToken" } -Body $registration
    $env:SENTINEL_BOOTSTRAP_TOKEN = $null
    $env:SENTINEL_ANALYST_TOKEN = $null
    $env:SENTINEL_COLLECTOR_URL = "http://$address"
    $env:SENTINEL_HOST_ID = $hostRecord.id
    $env:SENTINEL_AGENT_TOKEN = $hostRecord.agent_token
    $env:SENTINEL_BUFFER_PATH = Join-Path $work 'events.jsonl'
    $env:SENTINEL_POLL_INTERVAL_MS = '250'
    Start-TestProcess $AgentPath 'agent.log'
    Wait-For 'the agent to start observing' { Select-String -Path (Join-Path $work 'agent.log') -Pattern 'agent started' -Quiet } | Out-Null

    $office = Start-Process -FilePath $standin -PassThru -WindowStyle Hidden
    Write-Host "started the harmless WINWORD.EXE stand-in as PID $($office.Id)"

    $match = Wait-For 'the SENT-EXEC-001 alert' {
        $events = Invoke-RestMethod "$api/hosts/$($hostRecord.id)/events" -Headers $analyst
        $event = $events | Where-Object { $_.parent.pid -eq $office.Id -and $_.process.command_line -like "*$marker*" } | Select-Object -First 1
        if ($event) {
            $alerts = Invoke-RestMethod "$api/alerts" -Headers $analyst
            $alert = $alerts | Where-Object { $_.rule_id -eq 'SENT-EXEC-001' -and $_.evidence_event_ids -contains $event.id } | Select-Object -First 1
            if ($alert) { @{ Event = $event; Alert = $alert } }
        }
    }
    Assert-That ($match.Event.process.name -eq 'powershell.exe') 'the agent reported powershell.exe with its real command line'
    Assert-That ($match.Event.parent.name -eq 'WINWORD.EXE') 'the agent reported WINWORD.EXE as its parent'
    Assert-That ($match.Alert.host_id -eq $hostRecord.id) 'the alert belongs to the registered host'

    $investigation = Invoke-RestMethod "$api/investigations/$($match.Alert.investigation_id)" -Headers $analyst
    $parentNode = $investigation.process_tree
    while ($parentNode -and $parentNode.process.pid -ne $office.Id) { $parentNode = $parentNode.children | Select-Object -First 1 }
    Assert-That ($investigation.evidence_event_ids -contains $match.Event.id) 'the investigation cites the triggering event'
    Assert-That (@($parentNode.children | Where-Object { $_.role -eq 'evidence' -and $_.process.entity_id -eq $match.Event.process.entity_id }).Count -eq 1) 'the process tree links powershell.exe to WINWORD.EXE'
    Write-Host 'PASS'
} catch {
    foreach ($log in 'api.log', 'agent.log') {
        $path = Join-Path $work $log
        if (Test-Path $path) { Write-Host "--- $log"; Get-Content $path -Tail 20 | Write-Host }
    }
    Write-Host "FAIL: $($_.Exception.Message)"
    exit 1
} finally {
    if ($office -and -not $office.HasExited) { $office.WaitForExit(10000) | Out-Null }
    foreach ($process in $processes) {
        if (-not $process.HasExited) { $process.Kill(); $process.WaitForExit(5000) | Out-Null }
    }
    foreach ($name in $settings) { [Environment]::SetEnvironmentVariable($name, $previous[$name]) }
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
