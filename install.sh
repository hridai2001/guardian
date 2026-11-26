#!/usr/bin/env bash
# GUARDIAN installer for Linux and macOS.
#   ./install.sh                 core + AWS support
#   ./install.sh --gcp           also install Google Cloud support
#   ./install.sh --azure         also install Microsoft Azure support
#   ./install.sh --securebert    also install PyTorch (CPU) and transformers for the optional SecureBERT engine
set -euo pipefail
cd "$(dirname "$0")"

GCP=0; AZ=0; SB=0
for arg in "$@"; do
  case "$arg" in
    --gcp) GCP=1 ;;
    --azure) AZ=1 ;;
    --securebert) SB=1 ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
    *) echo "Unknown option: $arg (use --help)"; exit 1 ;;
  esac
done

need_gb=2; { [ "$GCP" = 1 ] || [ "$AZ" = 1 ]; } && need_gb=3; [ "$SB" = 1 ] && need_gb=5
free_kb=$(df -Pk . | awk 'NR==2 {print $4}')
if [ "$free_kb" -lt $((need_gb * 1024 * 1024)) ]; then
  echo "Not enough free disk space: about ${need_gb} GB is needed here. Free some space and run this again."
  echo "(Check with: df -h .   Clean with: sudo apt clean && sudo apt autoremove -y)"
  exit 1
fi

command -v python3 >/dev/null 2>&1 || { echo "Python 3 is not installed. On Debian/Ubuntu/Kali: sudo apt install python3 python3-venv"; exit 1; }
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' || { echo "Python 3.11 or newer is required."; exit 1; }

if [ ! -x venv/bin/python ]; then
  python3 -m venv venv 2>/dev/null || { rm -rf venv; python3 -m venv venv --without-pip; }
fi
if ! venv/bin/python -m pip --version >/dev/null 2>&1; then
  venv/bin/python -m ensurepip --upgrade >/dev/null 2>&1 || curl -sS https://bootstrap.pypa.io/get-pip.py | venv/bin/python
fi

venv/bin/python -m pip install --quiet --upgrade pip
echo "Installing core packages (a few minutes)..."
venv/bin/python -m pip install --quiet -r requirements.txt
if [ "$GCP" = 1 ]; then
  echo "Installing Google Cloud support..."
  venv/bin/python -m pip install --quiet -r requirements-gcp.txt
fi
if [ "$AZ" = 1 ]; then
  echo "Installing Microsoft Azure support..."
  venv/bin/python -m pip install --quiet -r requirements-azure.txt
fi
if [ "$SB" = 1 ]; then
  echo "Installing PyTorch (CPU) and transformers for SecureBERT..."
  venv/bin/python -m pip install --quiet "torch==2.14.1" --index-url https://download.pytorch.org/whl/cpu
  venv/bin/python -m pip install --quiet "transformers==5.20.2"
fi
echo
echo "Installation complete. Start GUARDIAN with:  ./run.sh"
