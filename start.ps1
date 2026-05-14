# MalTriage Launcher — starts backend + frontend in separate windows
# Usage:   .\start.ps1
# Flags:   .\start.ps1 -BackendOnly  |  .\start.ps1 -FrontendOnly

param(
    [switch]$BackendOnly,
    [switch]$FrontendOnly
)

$Root = $PSScriptRoot

function Write-Ok($msg)   { Write-Host "  [+] $msg" -ForegroundColor Green }
function Write-Warn($msg) { Write-Host "  [~] $msg" -ForegroundColor Yellow }
function Write-Fail($msg) { Write-Host "  [!] $msg" -ForegroundColor Red; exit 1 }

Clear-Host
Write-Host ""
Write-Host "  ================================" -ForegroundColor DarkRed
Write-Host "    MalTriage  v1.0.0  Launcher"   -ForegroundColor White
Write-Host "  ================================" -ForegroundColor DarkRed
Write-Host ""

# ── Preflight ────────────────────────────────────────────────────────────────

if (-not (Test-Path "$Root\.env")) {
    Write-Fail ".env missing — run .\setup.ps1 first"
}

try {
    Invoke-WebRequest -Uri "http://localhost:1234/v1/models" -TimeoutSec 2 -ErrorAction Stop | Out-Null
    Write-Ok "LM Studio: online on :1234"
} catch {
    Write-Warn "LM Studio not detected on :1234 — start it before submitting a file"
}

Write-Host ""

# ── Backend ──────────────────────────────────────────────────────────────────

if (-not $FrontendOnly) {
    Write-Ok "Launching backend  →  http://localhost:5000"
    $cmd = "Set-Location '$Root'; python -m backend.app; Write-Host 'Backend exited.'; pause"
    Start-Process powershell -ArgumentList "-NoExit", "-Command", $cmd
    Start-Sleep -Milliseconds 1200
}

# ── Frontend ─────────────────────────────────────────────────────────────────

if (-not $BackendOnly) {
    if (-not (Test-Path "$Root\frontend\node_modules")) {
        Write-Warn "node_modules missing — installing..."
        Push-Location "$Root\frontend"; npm install --silent; Pop-Location
    }
    Write-Ok "Launching frontend →  http://localhost:5173"
    $cmd = "Set-Location '$Root\frontend'; npm run dev; Write-Host 'Frontend exited.'; pause"
    Start-Process powershell -ArgumentList "-NoExit", "-Command", $cmd
}

# ── Done ─────────────────────────────────────────────────────────────────────

Write-Host ""
Write-Host "  Services starting in separate windows." -ForegroundColor White
Write-Host "  Open: http://localhost:5173" -ForegroundColor Cyan
Write-Host ""
