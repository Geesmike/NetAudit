"""
Bluetooth presence watch for NetAudit: notices devices near this laptop that
may not be on the Wi-Fi at all.

Each scan asks BlueZ to listen for a few seconds (`bluetoothctl scan on`) and
reads what it heard over D-Bus (`busctl`). No root is needed, and nothing is
ever paired with or connected to. Off by default (`bluetooth_watch`). It scans
once per sweep, or back to back with `bluetooth_constant` (see engine.py).

Two kinds of device need different handling:

  * Stable addresses (fridges, TVs, headphones, trackers) can be recognised
    between scans, so each is stored and raises "bt_new_device" the first time
    it's heard with a strong signal.
  * Rotating addresses (most phones) change every few minutes, so a "new" one
    means nothing. They are only counted, never stored, and "bt_crowd" fires
    when more than usual stay close by for over a minute.

Signal strength is only a rough guide to distance, so a neighbour's device can
look close and a phone that isn't advertising isn't heard at all. Treat alerts
as a hint that someone may have arrived, not as proof.
"""

from __future__ import annotations

import json
import os
import re
import statistics
import subprocess
import threading
import time

import monitor
import oui

DATA_DIR = monitor.DATA_DIR
STORE_FILE = os.path.join(DATA_DIR, "bluetooth.json")
SCAN_SECS = 12
CONSTANT_SECS = 10          # length of each scan when listening constantly
HEARD_SECS = 45             # "heard now" grace, as a device can miss a scan or two
LEARN_SECS = 3600           # stay silent this long after the first scan: neighbours' devices get learned
KEEP_SECS = 30 * 86400      # forget a device not heard for this long
MAX_DEVICES = 500
CROWD_WINDOW = 200          # recent samples that define "usual"
CROWD_MIN_SCANS = 5         # too few samples can't define "usual"
COUNT_EVERY = 100           # seconds between samples, so scan rate doesn't change "usual"
CROWD_MARGIN = 2            # this many extra phones above usual counts as a crowd
CROWD_SECS = 60             # ...staying this long, so someone walking past doesn't alert
LINK_DISTANCE = 16          # a device's Bluetooth and Wi-Fi addresses sit this close at most

# Bluetooth SIG company identifiers from advertisements.
COMPANIES = {6: "Microsoft", 76: "Apple", 89: "Nordic Semiconductor", 117: "Samsung",
             135: "Garmin", 158: "Bose", 224: "Google", 301: "Sony", 369: "Amazon",
             911: "Xiaomi"}

_LOCK = threading.Lock()


def clean_name(name) -> str | None:
    """A device can call itself anything, so keep names short and printable."""
    if not isinstance(name, str):
        return None
    return re.sub(r"[\x00-\x1f\x7f]", "", name).strip()[:64] or None


def address_kind(address: str, address_type: str | None) -> str:
    """"stable" if the address identifies the device between scans, else "rotating"."""
    if address_type != "random":
        return "stable"
    try:
        # Top bits 11 = static random, which lasts at least until a power cycle.
        return "stable" if int(address.split(":")[0], 16) >> 6 == 0b11 else "rotating"
    except ValueError:
        return "rotating"


def _objects(timeout: int = 10) -> dict | None:
    try:
        out = subprocess.run(["busctl", "--json=short", "call", "org.bluez", "/",
                              "org.freedesktop.DBus.ObjectManager", "GetManagedObjects"],
                             capture_output=True, text=True, timeout=timeout)
        return json.loads(out.stdout)["data"][0]
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, IndexError):
        return None


def adapter_problem(objects: dict | None) -> str | None:
    if objects is None:
        return "Can't reach the Bluetooth service (bluez)."
    adapters = [i["org.bluez.Adapter1"] for i in objects.values() if "org.bluez.Adapter1" in i]
    if not adapters:
        return "This computer has no Bluetooth adapter."
    if not any(a.get("Powered", {}).get("data") for a in adapters):
        return "Bluetooth is turned off."
    return None


def parse_heard(objects: dict) -> list[dict]:
    """Devices heard during this discovery: BlueZ only has an RSSI for those."""
    heard = []
    for ifaces in objects.values():
        raw = ifaces.get("org.bluez.Device1")
        if not raw or "RSSI" not in raw or "Address" not in raw:
            continue
        d = {k: v.get("data") for k, v in raw.items()}
        address = str(d["Address"]).lower()
        company = next((COMPANIES[int(c)] for c in (d.get("ManufacturerData") or {})
                        if str(c).isdigit() and int(c) in COMPANIES), None)
        heard.append({
            "address": address,
            "kind": address_kind(address, d.get("AddressType")),
            "name": clean_name(d.get("Name")),
            "rssi": d["RSSI"],
            "company": company,
            "icon": clean_name(d.get("Icon")),
            "mine": bool(d.get("Paired") or d.get("Bonded") or d.get("Connected") or d.get("Trusted")),
        })
    return heard


def scan(seconds: int = SCAN_SECS) -> tuple[list[dict], str | None]:
    """Listen for `seconds`. Returns (devices heard, error)."""
    problem = adapter_problem(_objects())
    if problem:
        return [], problem
    try:
        proc = subprocess.Popen(["bluetoothctl", "--timeout", str(seconds + 2), "scan", "on"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        return [], "bluetoothctl is not installed (package bluez)."
    try:
        time.sleep(seconds)
        objects = _objects()   # read while still listening: RSSI disappears afterwards
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
    if objects is None:
        return [], "Can't reach the Bluetooth service (bluez)."
    return parse_heard(objects), None


# ---------------------------------------------------------------------------
# Linking a Bluetooth radio to the same device's Wi-Fi address
# ---------------------------------------------------------------------------

def same_hardware(bt_address: str, wifi_mac: str) -> bool:
    """Makers usually number one device's radios consecutively from one block."""
    try:
        a, b = bt_address.lower().split(":"), wifi_mac.lower().split(":")
        return (len(a) == len(b) == 6 and a[:3] == b[:3]
                and abs(int("".join(a[3:]), 16) - int("".join(b[3:]), 16)) <= LINK_DISTANCE)
    except ValueError:
        return False


def link_wifi(found: list[dict], ident: dict) -> None:
    """Give a nameless Wi-Fi device the name its Bluetooth radio advertises."""
    devices = load_store().get("devices", {})
    for host in found:
        ip, mac = host.get("ip"), host.get("mac")
        if not ip or not mac or (ident.get(ip) or {}).get("name"):
            continue
        for address, entry in devices.items():
            if entry.get("name") and same_hardware(address, mac):
                ident.setdefault(ip, {})["name"] = entry["name"]
                break


# ---------------------------------------------------------------------------
# Store + alert logic
# ---------------------------------------------------------------------------

def load_store() -> dict:
    try:
        with open(STORE_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_store(store: dict) -> None:
    os.makedirs(os.path.dirname(STORE_FILE), exist_ok=True)
    tmp = STORE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(store, fh)
    os.replace(tmp, STORE_FILE)


def _event(etype: str, key: str, label: str, vendor: str | None, detail: str, now: float) -> dict:
    # "Bluetooth: " up front also keeps a device-chosen name from starting the
    # label with "-", which notify-send would read as an option.
    return monitor.make_event(etype, f"bt:{key}", {"ip": None, "hostname": f"Bluetooth: {label}",
                                                   "vendor": vendor}, detail, now)


def merge_scan(store: dict, heard: list[dict], wifi_macs: list[str], min_rssi: int,
               now: float | None = None) -> list[dict]:
    """Fold one scan into the store. Returns the events it raised."""
    now = now or time.time()
    store.setdefault("seeded_at", now)
    learning = now - store["seeded_at"] < LEARN_SECS
    devices = store.setdefault("devices", {})
    events: list[dict] = []

    for h in [h for h in heard if h["kind"] == "stable"]:
        wifi = next((m for m in wifi_macs if same_hardware(h["address"], m)), None)
        vendor = h["company"] or oui.vendor(h["address"])
        e = devices.setdefault(h["address"], {"first_seen": now, "alerted": False})
        e.update(last_seen=now, rssi=h["rssi"], vendor=vendor, icon=h["icon"], mine=h["mine"],
                 wifi_mac=wifi, name=h["name"] or e.get("name"))
        if h["rssi"] >= min_rssi and not e["alerted"]:
            e["alerted"] = True
            if not (learning or h["mine"] or wifi):
                events.append(_event("bt_new_device", h["address"], e["name"] or h["address"],
                                     vendor, f"signal {h['rssi']} dBm, not on your Wi-Fi", now))

    # Rotating addresses are only counted, so they're never kept or tracked.
    close = sum(1 for h in heard if h["kind"] == "rotating" and h["rssi"] >= min_rssi and not h["mine"])
    counts = store.setdefault("counts", [])
    usual = statistics.median(counts) if len(counts) >= CROWD_MIN_SCANS else None
    busy = usual is not None and close - usual >= CROWD_MARGIN
    if not busy:
        store.update(busy_since=None, crowd_active=False)
    else:
        store["busy_since"] = store.get("busy_since") or now
        if now - store["busy_since"] >= CROWD_SECS and not store.get("crowd_active"):
            store["crowd_active"] = True
            if not learning:
                events.append(_event("bt_crowd", "crowd", "more phones nearby", None,
                                     f"{close} close by, usually {usual:g}", now))
    if now - store.get("last_count", 0) >= COUNT_EVERY:
        counts.append(close)
        store["last_count"] = now
        del counts[:-CROWD_WINDOW]

    keep = sorted((a for a, e in devices.items() if e.get("last_seen", 0) >= now - KEEP_SECS),
                  key=lambda a: devices[a]["last_seen"], reverse=True)[:MAX_DEVICES]
    store["devices"] = {a: devices[a] for a in keep}
    store.update(last_scan=now, close_now=close, close_usual=usual, last_error=None)
    return events


def watch(wifi_macs: list[str], min_rssi: int, seconds: int = SCAN_SECS) -> dict:
    """Scan, update the store and log events. One scan at a time."""
    if not _LOCK.acquire(blocking=False):
        return {"error": "A Bluetooth scan is already running.", "events": []}
    try:
        heard, error = scan(seconds)
        store = load_store()
        if error:
            store["last_error"] = error
            events = []
        else:
            events = merge_scan(store, heard, wifi_macs, min_rssi)
        try:
            save_store(store)
        except OSError:
            pass   # persistence must never break a sweep
        monitor.add_events(events)
        return {"error": error, "events": events}
    finally:
        _LOCK.release()


def summary(now: float | None = None) -> dict:
    """What the dashboard shows. Devices heard in the latest scan come first."""
    now = now or time.time()
    store = load_store()
    last = store.get("last_scan")
    seeded = store.get("seeded_at")
    devs = [{"address": a, **e,
             "heard_now": e.get("last_seen") == last or now - e.get("last_seen", 0) < HEARD_SECS,
             "is_new": bool(seeded and e.get("first_seen", 0) - seeded >= LEARN_SECS
                            and now - e.get("first_seen", 0) < 86400)}
            for a, e in store.get("devices", {}).items()]
    devs.sort(key=lambda d: (not d["heard_now"], -(d.get("rssi") or -999)))
    return {"last_scan": last, "last_error": store.get("last_error"), "devices": devs,
            "scanning": _LOCK.locked(),
            "close_now": store.get("close_now"), "close_usual": store.get("close_usual"),
            "learning_until": seeded + LEARN_SECS if seeded and now - seeded < LEARN_SECS else None}
