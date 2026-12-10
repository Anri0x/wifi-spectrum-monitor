#!/usr/bin/env bash
# Wi-Fi Monitor launcher for Linux / macOS (needs python3; iw and nmcli improve Wi-Fi details)
cd "$(dirname "$0")" || exit 1
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 not found. Install it with your package manager (e.g. sudo apt install python3)." >&2
  exit 1
fi
( sleep 1; command -v xdg-open >/dev/null 2>&1 && xdg-open "http://localhost:3456" >/dev/null 2>&1 ) &
exec python3 server.py
