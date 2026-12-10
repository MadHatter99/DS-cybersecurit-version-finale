#!/usr/bin/env bash
# Start the VaultMart lab.
#   ./run.sh
# The first run creates instance/vaultmart.db, the AES key and the X.509 cert.
set -e
cd "$(dirname "$0")"
python3 app.py
