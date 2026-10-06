#!/usr/bin/env bash
# NetAudit control script: start / stop / toggle the dashboard with no typing.
# Used by the app-menu launchers (netaudit.desktop / netaudit-stop.desktop).

DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR" || exit 1

URL="http://127.0.0.1:5000"
PIDFILE="$DIR/data/netaudit.pid"
LOG="$DIR/data/netaudit.log"
PY="$DIR/.venv/bin/python"
mkdir -p "$DIR/data"

notify() { command -v notify-send >/dev/null 2>&1 && notify-send -a NetAudit -i network-wireless "$1" "$2" || true; }
open_browser() { command -v xdg-open >/dev/null 2>&1 && setsid xdg-open "$URL" >/dev/null 2>&1 & }

port_open() { (exec 3<>/dev/tcp/127.0.0.1/5000) >/dev/null 2>&1; }

is_running() {
  [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE" 2>/dev/null)" 2>/dev/null && return 0
  port_open
}

ensure_venv() {
  if [ ! -x "$PY" ]; then
    python3 -m venv .venv || { notify "NetAudit" "Need: sudo apt install python3-venv"; exit 1; }
    ./.venv/bin/pip install --quiet --upgrade pip
    ./.venv/bin/pip install --quiet -r requirements.txt
  fi
}

start() {
  if is_running; then
    open_browser
    notify "NetAudit" "Already running — opening dashboard."
    return 0
  fi
  command -v nmap >/dev/null 2>&1 || notify "NetAudit" "nmap not found. Run: sudo apt install nmap"
  ensure_venv
  setsid "$PY" app.py >"$LOG" 2>&1 &
  echo $! > "$PIDFILE"
  for _ in $(seq 1 40); do port_open && break; sleep 0.25; done
  if port_open; then
    open_browser
    notify "NetAudit started" "Dashboard open at $URL"
  else
    notify "NetAudit failed to start" "See $LOG"
  fi
}

stop() {
  if [ -f "$PIDFILE" ]; then
    kill "$(cat "$PIDFILE" 2>/dev/null)" 2>/dev/null
    rm -f "$PIDFILE"
  fi
  pkill -f "$DIR/app.py" 2>/dev/null
  notify "NetAudit stopped" "Dashboard shut down."
}

case "${1:-start}" in
  start)  start ;;
  stop)   stop ;;
  status) is_running && echo running || echo stopped ;;
  toggle) is_running && stop || start ;;
  *) echo "usage: $0 {start|stop|status|toggle}" ;;
esac
