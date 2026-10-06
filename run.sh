#!/usr/bin/env bash
# NetAudit launcher: sets up a venv on first run, then starts the dashboard.
set -e
cd "$(dirname "$0")"

if ! command -v nmap >/dev/null 2>&1; then
  echo "⚠  nmap is not installed. Install it with:"
  echo "     sudo apt install nmap"
  echo "   (the dashboard will still open, but scans won't run until it's installed)"
fi

if [ ! -d .venv ]; then
  echo "Creating virtual environment…"
  python3 -m venv .venv
  ./.venv/bin/pip install --quiet --upgrade pip
  ./.venv/bin/pip install --quiet -r requirements.txt
fi

echo "NetAudit running at http://127.0.0.1:5000  (Ctrl+C to stop)"
exec ./.venv/bin/python app.py
