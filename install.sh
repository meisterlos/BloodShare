#!/usr/bin/env bash
# BloodShare installer for Kali Linux and Debian-based systems.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

echo "BloodShare installer"
echo "Project directory: $ROOT"
echo

run_root() {
  if [[ "$(id -u)" -eq 0 ]]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
    sudo -n "$@"
  elif command -v sudo >/dev/null 2>&1 && [[ -t 0 ]]; then
    sudo "$@"
  else
    echo "Skipping privileged command (no passwordless sudo): $*" >&2
    return 1
  fi
}

debian_package_installed() {
  dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed"
}

install_system_packages() {
  local packages=(
    python3
    python3-venv
    python3-pip
    python3-dev
    iputils-ping
    ca-certificates
  )

  if command -v apt-get >/dev/null 2>&1; then
    echo "[1/4] Installing system packages with apt..."
    local missing_pkgs=()
    for pkg in "${packages[@]}"; do
      if ! debian_package_installed "$pkg"; then
        missing_pkgs+=("$pkg")
      fi
    done
    if [[ ${#missing_pkgs[@]} -eq 0 ]]; then
      echo "      System packages already installed: ${packages[*]}"
    elif ! run_root apt-get update -qq || ! run_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing_pkgs[@]}"; then
      echo "Could not install system packages automatically: ${missing_pkgs[*]}" >&2
      echo "Install them manually, for example:" >&2
      echo "  sudo apt-get install -y ${missing_pkgs[*]}" >&2
    fi
  elif command -v dnf >/dev/null 2>&1; then
    echo "[1/4] Installing system packages with dnf..."
    run_root dnf install -y python3 python3-pip iputils ca-certificates || true
  elif command -v pacman >/dev/null 2>&1; then
    echo "[1/4] Installing system packages with pacman..."
    run_root pacman -S --needed --noconfirm python python-pip iputils ca-certificates || true
  else
    echo "[1/4] No supported package manager found; checking required commands manually."
  fi

  local missing=0
  for cmd in python3 ping; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      echo "Missing required command: $cmd" >&2
      missing=1
    fi
  done
  if [[ "$missing" -ne 0 ]]; then
    exit 1
  fi

  if ! python3 -c "import venv" >/dev/null 2>&1; then
    echo "Python venv module is unavailable. Install python3-venv and run this script again." >&2
    exit 1
  fi
}

create_venv() {
  echo "[2/4] Preparing Python virtual environment..."
  if [[ ! -x .venv/bin/python ]]; then
    rm -rf .venv
    python3 -m venv .venv
  fi
}

install_python_packages() {
  echo "[3/4] Installing Python packages..."
  export PIP_DISABLE_PIP_VERSION_CHECK=1
  export PYTHONWARNINGS="ignore"

  .venv/bin/python -m pip install --upgrade pip setuptools wheel -q
  .venv/bin/python -m pip install -r requirements.txt -q

  .venv/bin/python -m pip install -e . -q

  .venv/bin/python - <<'PY'
import importlib

required = {
    "impacket": "impacket",
    "ldap3": "ldap3",
    "rich": "rich",
    "dns": "dnspython",
}
missing = []
for module, package in required.items():
    try:
        importlib.import_module(module)
    except Exception as exc:
        missing.append(f"{package} ({exc})")

from bloodshare import PRODUCT_NAME
from bloodshare.cli import main  # noqa: F401

if missing:
    raise SystemExit("Missing Python packages: " + ", ".join(missing))
print(f"Python dependencies verified for {PRODUCT_NAME}.")
PY
}

install_launchers() {
  echo "[4/4] Enabling launchers..."
  chmod +x "$ROOT/install.sh" "$ROOT/bloodshare"
  sed -i 's/\r$//' "$ROOT/install.sh" "$ROOT/bloodshare"

  if [[ ! -x "$ROOT/.venv/bin/bloodshare" ]]; then
    echo "Launcher entry point .venv/bin/bloodshare was not created." >&2
    exit 1
  fi
}

install_system_packages
create_venv
install_python_packages
install_launchers

cat <<EOF

BloodShare installed successfully.

Run it from this directory:

  ./bloodshare

Python dependencies:
  impacket, ldap3, rich, dnspython

System packages:
  python3, python3-venv, python3-pip, python3-dev, iputils-ping, ca-certificates

EOF
