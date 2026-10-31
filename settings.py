"""
Persisted user settings for NetAudit's always-on live engine.

Stored in data/settings.json. Unknown keys are dropped and values are coerced
to their default's type, so a hand-edited or old file can never put the
engine into a weird state.
"""

from __future__ import annotations

import json
import os
import threading

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
SETTINGS_FILE = os.path.join(DATA_DIR, "settings.json")

DEFAULTS = {
    "live": True,               # background presence sweeps on/off
    "target": "",               # "" = auto-detect the current subnet each sweep
    "interval": 120,            # seconds between sweeps
    "auto_ports": True,         # rotate background port scans through devices
    "port_refresh_hours": 12,   # re-scan a device's ports once they're this old
    "alerts": True,             # desktop notifications on changes
    "forget_randomized_days": 3,  # drop offline randomized-MAC ghosts after N days (0 = never)
    "internet_watch": False,    # check internet each sweep and log outages (external calls)
    "speedtest_hours": 0,       # automatic speed test every N hours (0 = off; external calls)
    "bluetooth_watch": False,   # listen for nearby Bluetooth devices each sweep
    "bluetooth_constant": False,  # listen non-stop instead of 12 s per sweep
    "bluetooth_min_rssi": -70,  # signal (dBm) at or above which a device counts as close
}

# Clamp ranges so the engine stays sane whatever is posted.
_LIMITS = {
    "interval": (30, 3600),
    "port_refresh_hours": (1, 24 * 14),
    "forget_randomized_days": (0, 365),
    "speedtest_hours": (0, 24 * 7),
    "bluetooth_min_rssi": (-100, -30),
}

_LOCK = threading.Lock()


def _coerce(key: str, value):
    default = DEFAULTS[key]
    try:
        if isinstance(default, bool):
            if isinstance(value, str):
                return value.strip().lower() in ("1", "true", "yes", "on")
            return bool(value)
        if isinstance(default, int):
            v = int(float(value))
            lo, hi = _LIMITS.get(key, (v, v))
            return max(lo, min(hi, v))
        return str(value or "").strip()
    except (TypeError, ValueError):
        return default


def load() -> dict:
    out = dict(DEFAULTS)
    try:
        with open(SETTINGS_FILE, encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError):
        return out
    if isinstance(raw, dict):
        for k in DEFAULTS:
            if k in raw:
                out[k] = _coerce(k, raw[k])
    return out


def update(changes: dict) -> dict:
    """Merge known keys from `changes`, persist, and return the new settings."""
    with _LOCK:
        cur = load()
        for k, v in (changes or {}).items():
            if k in DEFAULTS:
                cur[k] = _coerce(k, v)
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            tmp = SETTINGS_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(cur, fh, indent=2)
            os.replace(tmp, SETTINGS_FILE)
        except OSError:
            pass   # settings still apply for this run
        return cur
