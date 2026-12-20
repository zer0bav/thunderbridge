#!/usr/bin/env bash
#
# thunderbridge helper script.
#
# Usage:
#   ./run.sh auth <proton-username>    # first login / re-login (once)
#   ./run.sh <proton-username>         # start IMAP+SMTP with TLS
#
# On first login Proton may ask for human verification (CAPTCHA) and open
# verify.proton.me in your browser. Install the userscript
# (tools/proton-hv-capture.user.js) or use the console snippet in docs/CAPTCHA.md;
# if the token cannot be sent automatically, paste it at the "> " prompt.

set -euo pipefail

# Work from the project root, wherever the script is called from.
cd "$(dirname "$0")"

BIN="${CARGO_TARGET_DIR:-./target}/release/thunderbridge"

echo "[thunderbridge] building release binary..."
cargo build --release

# --- auth mode: ./run.sh auth <user> ---
if [[ "${1:-}" == "auth" ]]; then
  USER="${2:-}"
  if [[ -z "$USER" ]]; then
    echo "usage: ./run.sh auth <proton-username>" >&2
    exit 1
  fi
  echo "[thunderbridge] logging in: $USER"
  exec "$BIN" auth "$USER"
fi

# --- serve mode: ./run.sh <user> ---
USER="${1:-}"
if [[ -z "$USER" ]]; then
  echo "usage:" >&2
  echo "  ./run.sh auth <proton-username>   # first time / re-login" >&2
  echo "  ./run.sh <proton-username>        # start the bridge with TLS" >&2
  exit 1
fi

cat <<INFO
[thunderbridge] starting with TLS. Mail client settings:
  IMAP  (plain):    127.0.0.1:1143
  IMAPS (SSL/TLS):  127.0.0.1:1993
  SMTP  (plain):    127.0.0.1:1025
  SMTPS (SSL/TLS):  127.0.0.1:1465
  Password: the BRIDGE PASSWORD printed by 'auth' (not your Proton password).
Press Ctrl+C to stop.
INFO

exec "$BIN" serve "$USER" --tls
