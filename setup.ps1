# MalTriage Setup Script — Windows (PowerShell)
# Run from the MalTriage project root: .\setup.ps1

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Step($msg) { Write-Host "`n[+] $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "    OK: $msg" -ForegroundColor Green }
function Write-Warn($msg) { Write-Host "    WARN: $msg" -ForegroundColor Yellow }
function Write-Fail($msg) { Write-Host "    FAIL: $msg" -ForegroundColor Red; exit 1 }

Write-Host "`n=============================" -ForegroundColor Magenta
Write-Host "  MalTriage Setup (Windows)" -ForegroundColor Magenta
Write-Host "=============================" -ForegroundColor Magenta

# ── 1. Python check ───────────────────────────────────────────────────────────
Write-Step "Checking Python..."
try {
    $pyver = python --version 2>&1
    Write-Ok $pyver
} catch {
    Write-Fail "Python not found. Install from https://python.org and re-run."
}

# ── 2. Install Python dependencies ────────────────────────────────────────────
Write-Step "Installing Python dependencies..."
python -m pip install --upgrade pip --quiet
python -m pip install -r requirements.txt --quiet
if ($LASTEXITCODE -ne 0) { Write-Fail "pip install failed. Check requirements.txt." }
Write-Ok "Python deps installed"

# ── 3. Create .env from example ───────────────────────────────────────────────
Write-Step "Setting up .env..."
if (-not (Test-Path ".env")) {
    if (Test-Path ".env.example") {
        Copy-Item ".env.example" ".env"
        Write-Ok ".env created from .env.example"
        Write-Warn "Open .env and set LLM_MODEL to your LM Studio model name before starting."
    } else {
        Write-Warn ".env.example not found — creating minimal .env"
        @"
LLM_PROVIDER=lmstudio
LLM_BASE_URL=http://localhost:1234/v1
LLM_API_KEY=lm-studio
LLM_MODEL=your-model-name-here
"@ | Set-Content ".env"
        Write-Warn "Edit .env and set LLM_MODEL before running the app."
    }
} else {
    Write-Ok ".env already exists — skipping"
}

# ── 4. Ensure YARA rules exist and are valid ──────────────────────────────────
Write-Step "Checking YARA rules..."
$yaraDir = "backend\yara_rules"
if (-not (Test-Path $yaraDir)) {
    New-Item -ItemType Directory -Path $yaraDir | Out-Null
}

$placeholder = Join-Path $yaraDir "malware_families.yar"
$needsRules = $false

if (-not (Test-Path $placeholder)) {
    $needsRules = $true
} else {
    $content = Get-Content $placeholder -Raw
    if ($content -notmatch "^rule\s") {
        Write-Warn "malware_families.yar is a placeholder — replacing with valid rules"
        $needsRules = $true
    }
}

if ($needsRules) {
    @'
rule Mimikatz_Strings {
    meta:
        description = "Detects Mimikatz credential dumper"
        author = "MalTriage"
    strings:
        $s1 = "mimikatz" ascii nocase
        $s2 = "sekurlsa" ascii nocase
        $s3 = "lsadump" ascii nocase
        $s4 = "privilege::debug" ascii nocase
        $s5 = "Pass-The-Hash" ascii nocase
    condition:
        2 of them
}
rule CobaltStrike_Beacon {
    meta:
        description = "Detects Cobalt Strike beacon patterns"
        author = "MalTriage"
    strings:
        $s1 = "beacon" ascii nocase
        $s2 = "ReflectiveLoader" ascii
        $s3 = "cobaltstrike" ascii nocase
        $b1 = { FC 48 83 E4 F0 E8 }
    condition:
        2 of them
}
rule Suspicious_PowerShell {
    meta:
        description = "Detects suspicious PowerShell download cradles"
        author = "MalTriage"
    strings:
        $s1 = "DownloadString" ascii nocase
        $s2 = "IEX" ascii
        $s3 = "Invoke-Expression" ascii nocase
        $s4 = "FromBase64String" ascii nocase
        $s5 = "bypass" ascii nocase
        $s6 = "-EncodedCommand" ascii nocase
        $s7 = "WebClient" ascii nocase
    condition:
        3 of them
}
rule Webshell_Generic {
    meta:
        description = "Detects common webshell patterns"
        author = "MalTriage"
    strings:
        $s1 = "eval(base64_decode" ascii nocase
        $s2 = "passthru" ascii nocase
        $s3 = "shell_exec" ascii nocase
        $s4 = "cmd.exe /c" ascii nocase
        $s5 = "net user /add" ascii nocase
    condition:
        2 of them
}
rule Meterpreter_Strings {
    meta:
        description = "Detects Meterpreter reverse shell strings"
        author = "MalTriage"
    strings:
        $s1 = "meterpreter" ascii nocase
        $s2 = "stdapi" ascii nocase
        $s3 = "metasploit" ascii nocase
    condition:
        2 of them
}
rule Process_Injection_APIs {
    meta:
        description = "Detects classic process injection API combinations"
        author = "MalTriage"
    strings:
        $a1 = "VirtualAllocEx" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "CreateRemoteThread" ascii
        $a4 = "NtCreateThreadEx" ascii
    condition:
        2 of them
}
rule Credential_Access_Strings {
    meta:
        description = "Detects credential harvesting strings"
        author = "MalTriage"
    strings:
        $s1 = "lsass.exe" ascii nocase
        $s2 = "NTDS.dit" ascii nocase
        $s3 = "CredEnumerate" ascii
        $s4 = "CryptUnprotectData" ascii
    condition:
        2 of them
}
rule Packer_Signatures {
    meta:
        description = "Detects common packer signatures"
        author = "MalTriage"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $mpress = "MPRESS1" ascii
    condition:
        any of them
}
'@ | Set-Content $placeholder
    Write-Ok "YARA rules written to $placeholder"
} else {
    Write-Ok "YARA rules already present"
}

# ── 5. Download ATT&CK bundle ─────────────────────────────────────────────────
Write-Step "Checking ATT&CK bundle..."
$attackPath = "backend\attack_data\enterprise-attack.json"
if (-not (Test-Path $attackPath)) {
    Write-Host "    Downloading ATT&CK bundle (~50MB)..." -ForegroundColor Yellow
    python -m backend.download_attack
    if ($LASTEXITCODE -ne 0) { Write-Fail "ATT&CK download failed." }
    Write-Ok "ATT&CK bundle downloaded"
} else {
    Write-Ok "ATT&CK bundle already present"
}

# ── 6. Node / npm check ───────────────────────────────────────────────────────
Write-Step "Checking Node.js..."
try {
    $nodeVer = node --version 2>&1
    Write-Ok "Node $nodeVer"
} catch {
    Write-Warn "Node.js not found. Install from https://nodejs.org to run the frontend."
}

# ── 7. Frontend deps ──────────────────────────────────────────────────────────
Write-Step "Installing frontend dependencies..."
if (Test-Path "frontend\package.json") {
    Push-Location frontend
    npm install --silent
    if ($LASTEXITCODE -ne 0) { Write-Warn "npm install failed — run manually: cd frontend && npm install" }
    else { Write-Ok "Frontend deps installed" }
    Pop-Location
} else {
    Write-Warn "frontend\package.json not found — skipping"
}

# ── Done ──────────────────────────────────────────────────────────────────────
Write-Host "`n=============================" -ForegroundColor Magenta
Write-Host "  Setup complete!" -ForegroundColor Green
Write-Host "=============================" -ForegroundColor Magenta
Write-Host @"

Next steps:
  1. Edit .env and set LLM_MODEL to your LM Studio model name
  2. Start LM Studio, load your model, enable Local Server (port 1234)
  3. Terminal 1:  python -m backend.app
  4. Terminal 2:  cd frontend && npm run dev
  5. Open:        http://localhost:5173

"@ -ForegroundColor White
