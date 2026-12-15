"""
Device presence store for NetAudit.

Holds the known-device baseline (data/known_devices.json) and the change-event
log (data/monitor_events.json), and folds each network sweep into them:

  * new device appears                       -> "new_device"
  * a device stops answering                 -> "device_offline"  (after MISS_LIMIT sweeps)
  * it comes back                            -> "device_online"
  * a known device moves to a new IP         -> "ip_change"
  * an IP-keyed device's MAC changes         -> "mac_change"
  * a new device answers at an online
    device's IP while that device is silent  -> "ip_conflict" (possible spoofing)
  * a port scan finds ports opened / closed  -> "new_port" / "closed_port" (devices.py)
  * a Bluetooth device or crowd shows up     -> "bt_new_device" / "bt_crowd" (bluetooth.py)
  * the internet connection fails / recovers -> "internet_down" / "internet_up" (nettools.py)
  * router MAC / ARP / DNS tampering signs   -> "gateway_mac_change", "arp_spoof",
                                                "mac_multi_ip", "dns_change" (guard.py)
  * a scheduled full audit finishes          -> "audit_done" (app.py)

Identity is keyed by MAC when available (stable across DHCP), else by IP.
Each device also keeps presence sessions ([start, end] pairs, last 7 days) so
the UI can draw an uptime timeline.

The sweep loop itself lives in engine.py; this module is the store + merge
logic so it stays easy to test.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import time

import scanner
import settings

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
KNOWN_FILE = os.path.join(DATA_DIR, "known_devices.json")
EVENTS_FILE = os.path.join(DATA_DIR, "monitor_events.json")
MAX_EVENTS = 1000
MISS_LIMIT = 2                  # consecutive missed sweeps before "offline"
SESSION_KEEP = 7 * 86400        # presence history retained per device

# Guards read-modify-write of KNOWN_FILE / EVENTS_FILE. The sweep loop, full
# scans, forget/reset and per-device scans all touch these files from
# different threads; hold this across load -> save.
STORE_LOCK = threading.RLock()

# Bumped on every store write so the dashboard can poll cheaply ("has
# anything changed since revision N?").
_REV = [0]
_REV_LOCK = threading.Lock()


def bump() -> int:
    with _REV_LOCK:
        _REV[0] += 1
        return _REV[0]


def rev() -> int:
    return _REV[0]


def _key(dev: dict) -> str:
    return (dev.get("mac") or dev.get("ip") or "").lower()


def load_known() -> dict:
    try:
        with open(KNOWN_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {"devices": {}, "updated": None, "seeded": False}


def save_known(data: dict) -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = KNOWN_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    os.replace(tmp, KNOWN_FILE)
    bump()


def load_events() -> list[dict]:
    try:
        with open(EVENTS_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return []


def save_events(events: list[dict]) -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = EVENTS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(events[-MAX_EVENTS:], fh, indent=2)
    os.replace(tmp, EVENTS_FILE)
    bump()


def add_events(new_events: list[dict]) -> None:
    new_events = filter_events(new_events)
    if not new_events:
        return
    with STORE_LOCK:
        save_events(load_events() + new_events)


def notify(title: str, body: str, urgency: str = "normal") -> bool:
    """Fire a desktop notification. Returns False if notify-send is absent."""
    if not shutil.which("notify-send"):
        return False
    try:
        subprocess.run(
            ["notify-send", "-a", "NetAudit", "-u", urgency,
             "-i", "network-wireless", title, body],
            timeout=10, check=False,
        )
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def dev_label(entry: dict) -> str:
    ident = entry.get("ident") or {}
    bits = [entry.get("ip"), ident.get("name") or ident.get("hostname")
            or entry.get("hostname"), entry.get("vendor")]
    return " · ".join(b for b in bits if b)


def make_event(etype: str, key: str, entry: dict, detail: str = "",
               now: float | None = None) -> dict:
    return {"ts": now or time.time(), "type": etype, "key": key,
            "ip": entry.get("ip"), "label": dev_label(entry), "detail": detail}


def _open_session(entry: dict, now: float) -> None:
    sessions = entry.setdefault("sessions", [])
    if not sessions or sessions[-1][1] is not None:
        sessions.append([now, None])


def _close_session(entry: dict, at: float) -> None:
    sessions = entry.get("sessions") or []
    if sessions and sessions[-1][1] is None:
        sessions[-1][1] = max(at, sessions[-1][0])


def _trim_sessions(entry: dict, now: float) -> None:
    keep = [s for s in entry.get("sessions") or []
            if s[1] is None or s[1] >= now - SESSION_KEEP]
    entry["sessions"] = keep


def merge_sweep(devices: list[dict], target: str, *, authoritative: bool,
                ident: dict | None = None, now: float | None = None
                ) -> tuple[list[dict], bool, list[tuple[str, str]]]:
    """
    Fold one sweep into the known-device store. Caller holds STORE_LOCK.

    `authoritative` sweeps cover the whole network, so every known device not
    seen counts as a miss. Ad-hoc scans of a narrower target only count misses
    for devices inside that target.

    Returns (new events, was the baseline already seeded, [(old_key, new_key)]
    re-keys so callers can move labels/ports along).
    """
    now = now or time.time()
    ident = ident or {}
    known = load_known()
    kmap: dict[str, dict] = known.get("devices", {})
    seeded = known.get("seeded", False)
    events: list[dict] = []
    rekeys: list[tuple[str, str]] = []

    def record(etype, key, entry, detail=""):
        if seeded:
            events.append(make_event(etype, key, entry, detail, now))

    # ip -> key of the most recently seen device at that IP.
    by_ip: dict[str, str] = {}
    for k, e in sorted(kmap.items(), key=lambda kv: kv[1].get("last_seen") or 0):
        if e.get("ip"):
            by_ip[e["ip"]] = k

    conflicts: list[tuple[str, str]] = []   # (previous holder's key, new key)
    seen: set[str] = set()
    for dev in devices:
        ip, mac = dev.get("ip"), (dev.get("mac") or "").lower() or None
        k = _key(dev)
        if not k:
            continue
        if not mac and by_ip.get(ip) and kmap[by_ip[ip]].get("mac"):
            # MAC unknown this time (ARP entry not populated yet): same device
            # as the MAC-keyed entry at this IP, not a new IP-keyed twin.
            k = by_ip[ip]
        elif mac and k not in kmap and ip in kmap and not kmap[ip].get("mac"):
            # An IP-keyed device just revealed its MAC: re-key it.
            kmap[k] = kmap.pop(ip)
            rekeys.append((ip, k))
        if k in seen:
            continue
        seen.add(k)
        if mac and by_ip.get(ip) not in (None, k):
            conflicts.append((by_ip[ip], k))

        if k in kmap:
            entry = kmap[k]
            old_mac = entry.get("mac")
            if mac and old_mac and mac != old_mac.lower():
                record("mac_change", k, entry, f"MAC {old_mac} → {mac}")
                entry["mac"] = mac
            if ip and entry.get("ip") and ip != entry["ip"]:
                record("ip_change", k, entry, f"IP {entry['ip']} → {ip}")
            if not entry.get("online", True):
                entry["ip"] = ip or entry.get("ip")
                record("device_online", k, entry, "back online")
        else:
            entry = {"ip": ip, "mac": mac, "vendor": dev.get("vendor"),
                     "hostname": dev.get("hostname"), "first_seen": now,
                     "online": True, "ports": None, "sessions": []}
            kmap[k] = entry
            record("new_device", k, entry, "new device")

        entry["ip"] = ip or entry.get("ip")
        entry["online"] = True
        entry["missed"] = 0
        entry["last_seen"] = now
        if mac and not entry.get("mac"):
            entry["mac"] = mac
        for f in ("hostname", "vendor"):
            if dev.get(f):
                entry[f] = dev[f]
        if ip in ident:
            prev = entry.get("ident") or {}
            new = {f: v for f, v in ident[ip].items() if v}
            entry["ident"] = {**prev, **new, "ts": now}
        _open_session(entry, now)

    # An online device's IP answering from a different MAC, with the device
    # itself silent, is a takeover or ARP spoof rather than a DHCP reassignment
    # (those only recycle addresses of devices long gone).
    for old_key, k in conflicts:
        old = kmap.get(old_key)
        if old and old_key not in seen and old.get("mac") and old.get("online", True):
            record("ip_conflict", k, kmap[k],
                   f"now answers at {kmap[k].get('ip')}, which belonged to {old['mac']}")

    # Drop IP-keyed twins of devices now known by MAC (older versions created
    # one whenever a sweep missed a device's MAC). Labels/ports move along.
    mac_ips = {kmap[k].get("ip") for k in seen if kmap[k].get("mac")}
    for k in [k for k, e in kmap.items()
              if not e.get("mac") and k == e.get("ip") and k in mac_ips and k not in seen]:
        twin = next(m for m in seen if kmap[m].get("mac") and kmap[m].get("ip") == k)
        old = kmap.pop(k)
        kmap[twin]["first_seen"] = min(kmap[twin].get("first_seen") or now,
                                       old.get("first_seen") or now)
        rekeys.append((k, twin))

    for k, entry in kmap.items():
        if k not in seen and (authoritative or scanner.in_target(target, entry.get("ip"))):
            if entry.get("online", True):
                entry["missed"] = entry.get("missed", 0) + 1
                if entry["missed"] >= MISS_LIMIT:
                    entry["online"] = False
                    _close_session(entry, entry.get("last_seen") or now)
                    record("device_offline", k, entry, "went offline")
        _trim_sessions(entry, now)

    events = filter_events(events)
    known["devices"] = kmap
    known["updated"] = now
    if not seeded:
        known["seeded"] = True
        known["seeded_at"] = now
    elif not known.get("seeded_at"):
        known["seeded_at"] = baseline_time(known)
    save_known(known)
    if events:
        save_events(load_events() + events)
    return events, seeded, rekeys


def baseline_time(known: dict) -> float | None:
    """When the baseline was recorded. Devices first seen after it are "new".
    Stores from before this field existed fall back to the earliest sighting
    plus a 10-minute grace for the initial discovery."""
    if known.get("seeded_at"):
        return known["seeded_at"]
    firsts = [e.get("first_seen") for e in known.get("devices", {}).values() if e.get("first_seen")]
    return min(firsts) + 600 if firsts else None


# Optional batch filter (devices.filter_events registers itself): drops events
# of devices the user muted or ignored before they are logged or alerted.
EVENT_FILTER = None


def filter_events(events: list[dict]) -> list[dict]:
    if not events or EVENT_FILTER is None:
        return events
    try:
        return EVENT_FILTER(events)
    except Exception:  # noqa: BLE001 - a broken filter must not lose events
        return events


# Which alert switch in settings each event type answers to.
ALERT_CATEGORY = {
    "new_device": "alert_new", "bt_new_device": "alert_new",
    "new_port": "alert_ports", "closed_port": "alert_ports", "audit_done": "alert_ports",
    "device_online": "alert_presence", "device_offline": "alert_presence",
    "ip_change": "alert_presence",
    "mac_change": "alert_security", "ip_conflict": "alert_security",
    "gateway_mac_change": "alert_security", "gateway_mac_restored": "alert_security",
    "arp_spoof": "alert_security", "mac_multi_ip": "alert_security",
    "dns_change": "alert_security", "bt_crowd": "alert_security",
    "internet_down": "alert_internet", "internet_up": "alert_internet",
}


def alertable(events: list[dict], s: dict | None = None) -> list[dict]:
    """The events whose category the user wants alerts for."""
    s = s or settings.load()
    return [e for e in events if s.get(ALERT_CATEGORY.get(e.get("type"), ""), True)]


# Extra alert sinks (push.dispatch registers itself at app start-up). Each is
# called with every batch, whether or not desktop alerts are on.
SINKS: list = []


def dispatch(events: list[dict], desktop: bool = True) -> None:
    """Send a batch of change events to the desktop (if `desktop`) and every sink."""
    events = alertable(filter_events(events))
    if not events:
        return
    if desktop:
        notify_events(events)
    for sink in SINKS:
        try:
            sink(events)
        except Exception:  # noqa: BLE001 - an alert channel must never break a sweep
            pass


def notify_events(events: list[dict]) -> None:
    """Fire desktop notifications for a batch of change events."""
    new_devs = [e for e in events if e["type"] == "new_device"]
    others = [e for e in events if e["type"] not in ("new_device", "ip_change", "closed_port")]

    if len(new_devs) == 1:
        notify("⚠ New device on your network", new_devs[0]["label"],
               urgency="critical")
    elif len(new_devs) > 1:
        ips = ", ".join(e["ip"] or "?" for e in new_devs[:6])
        extra = "" if len(new_devs) <= 6 else f" (+{len(new_devs)-6} more)"
        notify(f"⚠ {len(new_devs)} new devices on your network", ips + extra,
               urgency="critical")

    titles = {
        "new_port": "⚠ New open port",
        "mac_change": "⚠ MAC address changed",
        "ip_conflict": "⚠ Possible IP conflict or spoofing",
        "gateway_mac_change": "⚠ Router MAC changed: possible man-in-the-middle",
        "arp_spoof": "⚠ A host is impersonating your router",
        "mac_multi_ip": "One MAC answers for several addresses",
        "dns_change": "⚠ DNS resolvers changed",
        "audit_done": "Scheduled audit finished",
        "bt_new_device": "New Bluetooth device nearby",
        "bt_crowd": "More phones nearby than usual",
        "internet_down": "Internet connection lost",
        "internet_up": "Internet connection restored",
        "device_offline": "Device went offline",
        "device_online": "Device back online",
    }
    urgencies = {"new_port": "critical", "mac_change": "critical", "ip_conflict": "critical",
                 "gateway_mac_change": "critical", "arp_spoof": "critical",
                 "mac_multi_ip": "normal", "dns_change": "critical", "audit_done": "low",
                 "internet_down": "critical", "internet_up": "low",
                 "bt_new_device": "critical", "bt_crowd": "critical",
                 "device_offline": "normal", "device_online": "low"}
    for e in others:
        notify(titles.get(e["type"], "Network change"),
               f"{e['label']} — {e['detail']}",
               urgency=urgencies.get(e["type"], "normal"))


def reset_baseline() -> dict:
    """Forget all known devices and events; next sweep re-seeds silently."""
    # Under STORE_LOCK so an in-flight sweep can't write the old baseline
    # back after we delete it; it will load the empty store and re-seed.
    with STORE_LOCK:
        for path in (KNOWN_FILE, EVENTS_FILE):
            try:
                if os.path.exists(path):
                    os.remove(path)
            except OSError as exc:
                return {"error": str(exc)}
        bump()
    return {"ok": True}
