param(
    [Parameter(Mandatory = $false)]
    [string]$WebhookUrl = "https://n8n-webhook-proxy.seenivasans359.workers.dev/"
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command cloudflared -ErrorAction SilentlyContinue)) {
    Write-Error "cloudflared is not installed or not on PATH."
    exit 1
}

$env:N8N_WEBHOOK_URL = $WebhookUrl
$env:WEBHOOK_URL = $WebhookUrl
try {
    $uri = [System.Uri]$WebhookUrl
    $env:N8N_HOST = $uri.Host
} catch {
    Write-Error "Invalid -WebhookUrl: $WebhookUrl"
    exit 1
}

$composeFile = Join-Path $PSScriptRoot "docker-compose.yml"
Write-Host "Starting local n8n container on http://127.0.0.1:5678 ..."

if (Get-Command docker-compose -ErrorAction SilentlyContinue) {
    & docker-compose -f $composeFile up -d
} else {
    & docker compose -f $composeFile up -d
}
if ($LASTEXITCODE -ne 0) {
    Write-Error "Failed to start n8n container. Make sure Docker Desktop is running."
    exit 1
}

Write-Host "Waiting for n8n healthcheck at http://127.0.0.1:5678/healthz ..."
$healthy = $false
for ($i = 0; $i -lt 30; $i++) {
    try {
        $resp = Invoke-RestMethod -Uri "http://127.0.0.1:5678/healthz" -TimeoutSec 2
        if ($resp.status -eq "ok") {
            $healthy = $true
            break
        }
    } catch {
        Start-Sleep -Seconds 2
    }
}
if (-not $healthy) {
    Write-Error "Timed out waiting for n8n at http://127.0.0.1:5678/healthz."
    exit 1
}

$logFile = Join-Path $PSScriptRoot ".cloudflared-quick-tunnel.log"
if (Test-Path $logFile) {
    Remove-Item $logFile -Force
}

Write-Host "Starting free Cloudflare Quick Tunnel (trycloudflare.com)..."
$tunnelProc = Start-Process -FilePath "cloudflared" `
    -ArgumentList @("tunnel", "--url", "http://127.0.0.1:5678", "--protocol", "http2", "--no-autoupdate") `
    -RedirectStandardError $logFile `
    -PassThru `
    -NoNewWindow

$tunnelUrl = $null
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Seconds 1
    if (Test-Path $logFile) {
        $content = Get-Content $logFile -Raw -ErrorAction SilentlyContinue
        if ($content -match "https://[a-z0-9-]+\.trycloudflare\.com") {
            $tunnelUrl = $Matches[0]
            break
        }
    }
    if ($tunnelProc.HasExited) {
        Write-Error "cloudflared exited early. Check $logFile"
        exit 1
    }
}

if (-not $tunnelUrl) {
    Write-Error "Timed out waiting for trycloudflare.com URL. Check $logFile"
    Stop-Process -Id $tunnelProc.Id -Force -ErrorAction SilentlyContinue
    exit 1
}

Write-Host "Quick Tunnel URL: $tunnelUrl"
Write-Host "Updating Cloudflare Worker N8N_ORIGIN_URL..."

Push-Location $PSScriptRoot
try {
    $env:WRANGLER_LOG = "none"
    & "$PSScriptRoot\node_modules\.bin\wrangler.cmd" deploy --var "N8N_ORIGIN_URL:$tunnelUrl"
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to update Worker N8N_ORIGIN_URL."
        exit 1
    }
} finally {
    Pop-Location
}

Write-Host ""
Write-Host "Ready!"
Write-Host "  n8n Editor UI : http://127.0.0.1:5678"
Write-Host "  Webhook Proxy : $WebhookUrl"
Write-Host "  Quick Tunnel  : $tunnelUrl"
Write-Host "Keep this window open while using the Quick Tunnel. Press Ctrl+C to stop cloudflared."
try {
    Wait-Process -Id $tunnelProc.Id
} finally {
    if (-not $tunnelProc.HasExited) {
        Stop-Process -Id $tunnelProc.Id -Force -ErrorAction SilentlyContinue
    }
}
