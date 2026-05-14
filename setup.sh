#!/usr/bin/env bash
# MalTriage Setup Script — Mac/Linux
# Run from the MalTriage project root: bash setup.sh

set -euo pipefail

GREEN='\033[0;32m'; CYAN='\033[0;36m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'

step() { echo -e "\n${CYAN}[+] $1${NC}"; }
ok()   { echo -e "    ${GREEN}OK: $1${NC}"; }
warn() { echo -e "    ${YELLOW}WARN: $1${NC}"; }
fail() { echo -e "    ${RED}FAIL: $1${NC}"; exit 1; }

echo -e "\n${CYAN}=============================${NC}"
echo -e "${CYAN}  MalTriage Setup (Unix)${NC}"
echo -e "${CYAN}=============================${NC}"

# ── 1. Python check ───────────────────────────────────────────────────────────
step "Checking Python..."
command -v python3 &>/dev/null || fail "python3 not found. Install it and re-run."
ok "$(python3 --version)"

# ── 2. Python deps ────────────────────────────────────────────────────────────
step "Installing Python dependencies..."
python3 -m pip install --upgrade pip -q
python3 -m pip install -r requirements.txt -q
ok "Python deps installed"

# ── 3. .env setup ─────────────────────────────────────────────────────────────
step "Setting up .env..."
if [ ! -f ".env" ]; then
    if [ -f ".env.example" ]; then
        cp .env.example .env
        ok ".env created from .env.example"
        warn "Edit .env and set LLM_MODEL before starting."
    else
        cat > .env <<'EOF'
LLM_PROVIDER=lmstudio
LLM_BASE_URL=http://localhost:1234/v1
LLM_API_KEY=lm-studio
LLM_MODEL=your-model-name-here
EOF
        warn "Minimal .env created — edit LLM_MODEL before starting."
    fi
else
    ok ".env already exists — skipping"
fi

# ── 4. YARA rules ─────────────────────────────────────────────────────────────
step "Checking YARA rules..."
mkdir -p backend/yara_rules
YARA_FILE="backend/yara_rules/malware_families.yar"

needs_rules=false
if [ ! -f "$YARA_FILE" ]; then
    needs_rules=true
elif ! grep -q "^rule " "$YARA_FILE" 2>/dev/null; then
    warn "Placeholder YARA file detected — replacing with valid rules"
    needs_rules=true
fi

if $needs_rules; then
    cat > "$YARA_FILE" <<'YARARULES'
rule Mimikatz_Strings {
    meta:
        description = "Detects Mimikatz credential dumper"
        author = "MalTriage"
    strings:
        $s1 = "mimikatz" ascii nocase
        $s2 = "sekurlsa" ascii nocase
        $s3 = "lsadump" ascii nocase
        $s4 = "privilege::debug" ascii nocase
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
YARARULES
    ok "YARA rules written"
else
    ok "YARA rules already present"
fi

# ── 5. ATT&CK bundle ──────────────────────────────────────────────────────────
step "Checking ATT&CK bundle..."
if [ ! -f "backend/attack_data/enterprise-attack.json" ]; then
    echo "    Downloading ATT&CK bundle (~50MB)..."
    python3 -m backend.download_attack
    ok "ATT&CK bundle downloaded"
else
    ok "ATT&CK bundle already present"
fi

# ── 6. Node check ─────────────────────────────────────────────────────────────
step "Checking Node.js..."
if command -v node &>/dev/null; then
    ok "$(node --version)"
else
    warn "Node.js not found. Install from https://nodejs.org to run the frontend."
fi

# ── 7. Frontend deps ──────────────────────────────────────────────────────────
step "Installing frontend dependencies..."
if [ -f "frontend/package.json" ]; then
    (cd frontend && npm install --silent)
    ok "Frontend deps installed"
else
    warn "frontend/package.json not found — skipping"
fi

# ── Done ──────────────────────────────────────────────────────────────────────
echo -e "\n${GREEN}=============================${NC}"
echo -e "${GREEN}  Setup complete!${NC}"
echo -e "${GREEN}=============================${NC}"
echo -e "
Next steps:
  1. Edit .env — set LLM_MODEL to your LM Studio model name
  2. Start LM Studio, load your model, enable Local Server (port 1234)
  3. Terminal 1:  python3 -m backend.app
  4. Terminal 2:  cd frontend && npm run dev
  5. Open:        http://localhost:5173
"
