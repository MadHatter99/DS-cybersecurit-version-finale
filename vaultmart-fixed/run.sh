#!/usr/bin/env bash
# VaultMart (hardened build) launcher.
# Runs on port 5001 by default so the vulnerable copy on :5000 can stay up.
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d .venv ]; then
  python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
pip install -q -r requirements.txt

export PORT="${PORT:-5001}"
echo "VaultMart FIXED → http://127.0.0.1:${PORT}"
exec python3 app.py
