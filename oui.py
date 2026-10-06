"""
MAC-address → manufacturer lookup for NetAudit.

Uses the official IEEE OUI registry, downloaded once to data/oui.json and
then used fully offline. A small built-in table covers common vendors so
identification still works before (or without) the download.

Phones and modern laptops often use randomized ("locally administered") MACs
that aren't registered to any vendor; those are reported as such rather than
guessed wrong.
"""

from __future__ import annotations

import csv
import io
import json
import os
import urllib.error
import urllib.request

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
OUI_FILE = os.path.join(DATA_DIR, "oui.json")
OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"

# Fallback for common vendors when the full DB isn't present yet.
_BUILTIN = {
    "D43F32": "Shenzhen (router)", "001F3B": "Intel", "3C5AB4": "Google",
    "F4F5E8": "Google", "A4B197": "Apple", "001451": "Apple",
    "ACBC32": "Apple", "DCA632": "Raspberry Pi", "B827EB": "Raspberry Pi",
    "E45F01": "Raspberry Pi", "00156D": "Ubiquiti", "FCECDA": "Ubiquiti",
    "D052A8": "Amazon", "FCA667": "Amazon", "001788": "Philips Hue",
    "EC1BBD": "Roku", "CC6DA0": "Roku", "508569": "Samsung",
    "F8042E": "Samsung", "00247D": "Sony", "A0D37A": "Intel",
}

_DB: dict[str, str] | None = None


def _normalize(mac: str) -> str:
    return mac.upper().replace(":", "").replace("-", "").replace(".", "")


def oui_prefix(mac: str) -> str:
    return _normalize(mac)[:6]


def is_locally_administered(mac: str) -> bool:
    """True for randomized/private MACs (2nd-least-significant bit of byte 0)."""
    try:
        return bool(int(_normalize(mac)[:2], 16) & 0x02)
    except (ValueError, IndexError):
        return False


def _load() -> dict[str, str]:
    global _DB
    if _DB is not None:
        return _DB
    try:
        with open(OUI_FILE, encoding="utf-8") as fh:
            _DB = json.load(fh)
    except (OSError, ValueError):
        _DB = {}
    return _DB


def db_size() -> int:
    return len(_load())


def ensure_db(timeout: int = 60) -> dict:
    """
    Download + parse the IEEE OUI CSV into data/oui.json if not already present.
    Returns {"ok": bool, "count": int, "error": str|None}. Safe to call often;
    only downloads when the local DB is missing/empty.
    """
    if db_size() > 1000:
        return {"ok": True, "count": db_size(), "error": None}
    try:
        req = urllib.request.Request(OUI_URL, headers={"User-Agent": "NetAudit/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"ok": False, "count": db_size(), "error": str(exc)}

    db: dict[str, str] = {}
    reader = csv.reader(io.StringIO(raw))
    header = next(reader, None)  # Registry,Assignment,Organization Name,Address
    for row in reader:
        if len(row) >= 3:
            assignment = row[1].strip().upper().replace("-", "")
            org = row[2].strip()
            if len(assignment) == 6 and org:
                db[assignment] = org
    if not db:
        return {"ok": False, "count": 0, "error": "parsed 0 entries"}

    global _DB
    _DB = db
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        tmp = OUI_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(db, fh)
        os.replace(tmp, OUI_FILE)
    except OSError as exc:
        return {"ok": True, "count": len(db), "error": f"loaded but not saved: {exc}"}
    return {"ok": True, "count": len(db), "error": None}


def vendor(mac: str | None) -> str | None:
    """Return the manufacturer for a MAC, or a descriptive string / None."""
    if not mac:
        return None
    if is_locally_administered(mac):
        return "Randomized/private MAC"
    pfx = oui_prefix(mac)
    db = _load()
    return db.get(pfx) or _BUILTIN.get(pfx)
