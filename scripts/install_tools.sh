#!/usr/bin/env bash
# Best-effort installer for the external OSINT CLI tools wrapped by this framework.
# Intended for Kali / Parrot / Debian-based Linux with Python 3.11+ and Go.
# Each tool is installed independently; a failure is reported and the script continues.
# Some tools (ghunt, spiderfoot, mosint) need manual login/API configuration afterwards.
set -uo pipefail

PYTHON_BIN="${PYTHON_BIN:-python3}"
GO_BIN="${GO_BIN:-go}"
LOCAL_BIN="${LOCAL_BIN:-$HOME/.local/bin}"
mkdir -p "$LOCAL_BIN"
export PATH="$LOCAL_BIN:$PATH"
FAILED=()

log() { echo "[install_tools] $*"; }

have() { command -v "$1" >/dev/null 2>&1; }

apt_install() {
  if have apt-get; then
    local pkgs=("$@")
    if [ "$(id -u)" -eq 0 ]; then
      apt-get update -qq && apt-get install -y -qq "${pkgs[@]}"
    elif have sudo; then
      sudo apt-get update -qq && sudo apt-get install -y -qq "${pkgs[@]}"
    else
      log "no root/sudo for apt; skipping apt packages: ${pkgs[*]}"
      return 1
    fi
  else
    log "apt-get not found; skipping apt packages: ${pkgs[*]}"
    return 1
  fi
}

pip_install() {
  local spec="$1"
  "$PYTHON_BIN" -m pip install --user --upgrade "$spec"
}

try() {
  local name="$1"; shift
  log "installing $name ..."
  if "$@"; then
    log "OK: $name"
  else
    log "FAILED: $name (continuing)"
    FAILED+=("$name")
  fi
}

# --- OS packages used directly or by Python tools ---
try "os-packages" apt_install binutils curl exiftool libimage-exiftool-perl git python3-pip python3-venv build-essential libxml2-dev libxslt1-dev zlib1g-dev libffi-dev libssl-dev dnsutils

# --- pip-installable tools ---
have sherlock || try "sherlock" pip_install "sherlock-project"
have maigret || try "maigret" pip_install "maigret"
have holehe || try "holehe" pip_install "holehe"
have h8mail || try "h8mail" pip_install "h8mail"
have theHarvester || try "theHarvester" pip_install "theHarvester"
have metagoofil || try "metagoofil" pip_install "metagoofil"
have waybackpy || try "waybackpy" pip_install "waybackpy"
have emailrep || try "emailrep" pip_install "emailrep"

# --- Linux packages for recon-ng / spiderfoot ---
have recon-ng || try "recon-ng" apt_install recon-ng
have spiderfoot || try "spiderfoot" apt_install spiderfoot

# --- Go-installable single binaries ---
if have "$GO_BIN"; then
  have mosint || try "mosint" bash -c "GOBIN='$LOCAL_BIN' '$GO_BIN' install github.com/alpkeskin/mosint/v3/cmd/mosint@latest"
  have trufflehog || try "trufflehog" bash -c "GOBIN='$LOCAL_BIN' '$GO_BIN' install github.com/trufflesecurity/trufflehog/v3@latest"
else
  log "go not found; skipping mosint and trufflehog (install Go 1.21+ and re-run)"
  FAILED+=("mosint" "trufflehog")
fi

# --- phoneinfoga (prebuilt release binary, Linux amd64) ---
if ! have phoneinfoga; then
  log "installing phoneinfoga ..."
  if have curl; then
    (
      set -e
      tmpdir="$(mktemp -d)"
      url="$(curl -fsSL https://api.github.com/repos/sundowndev/phoneinfoga/releases/latest \
        | grep -o 'https://[^"]*linux_amd64\.tar\.gz' | head -n1)"
      [ -n "$url" ] || { echo "could not resolve phoneinfoga release URL"; exit 1; }
      curl -fsSL "$url" -o "$tmpdir/phoneinfoga.tar.gz"
      tar -xzf "$tmpdir/phoneinfoga.tar.gz" -C "$tmpdir"
      install -m 0755 "$(find "$tmpdir" -type f -name phoneinfoga | head -n1)" "$LOCAL_BIN/phoneinfoga"
      rm -rf "$tmpdir"
    ) || { log "FAILED: phoneinfoga (continuing)"; FAILED+=("phoneinfoga"); }
  else
    log "curl missing; skipping phoneinfoga"; FAILED+=("phoneinfoga")
  fi
fi

# --- ghunt (module mode; requires interactive `ghunt login` once) ---
if ! have ghunt; then
  log "installing ghunt ..."
  if git clone --depth 1 https://github.com/mxrch/GHunt.git "$HOME/.local/share/ghunt" 2>/dev/null || [ -d "$HOME/.local/share/ghunt/.git" ]; then
    (
      cd "$HOME/.local/share/ghunt"
      "$PYTHON_BIN" -m pip install --user -r requirements.txt >/dev/null 2>&1 || true
      cat > "$LOCAL_BIN/ghunt" <<'EOF'
#!/usr/bin/env bash
exec python3 "$HOME/.local/share/ghunt/ghunt.py" "$@"
EOF
      chmod +x "$LOCAL_BIN/ghunt"
    ) || { log "FAILED: ghunt"; FAILED+=("ghunt"); }
    log "ghunt installed. Run 'ghunt login' once (interactive) and set cookies before email scans."
  else
    log "FAILED: ghunt clone (continuing)"; FAILED+=("ghunt")
  fi
fi

log "done. PATH additions: $LOCAL_BIN"
if [ "${#FAILED[@]}" -gt 0 ]; then
  log "the following installs failed or were skipped: ${FAILED[*]}"
  log "the framework still runs; missing tools are skipped gracefully."
fi
exit 0
