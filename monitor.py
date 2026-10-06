"""
Device monitor for NetAudit.

Periodically sweeps the local network and raises desktop notifications (via
notify-send) on meaningful changes:

  * new device appears on the network
  * a known device goes offline / comes back online
  * a known IP's MAC address changes (possible spoofing / new device on IP)
  * (optional) a known device opens a new port

The baseline persists to data/known_devices.json and an event log to
data/monitor_events.json, so both survive restarts. Identity is keyed by MAC
when available (stable across DHCP), else by IP.

Enable per-device port tracking by starting the monitor with scan_ports=True;
each sweep then runs a quick port scan of live hosts (heavier, but catches a
host suddenly exposing RDP/SMB/etc.).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import time

import scanner

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
KNOWN_FILE = os.path.join(DATA_DIR, "known_devices.json")
EVENTS_FILE = os.path.join(DATA_DIR, "monitor_events.json")
MAX_EVENTS = 200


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


def _dev_label(entry: dict) -> str:
    bits = [entry.get("ip")]
    if entry.get("hostname"):
        bits.append(entry["hostname"])
    if entry.get("vendor"):
        bits.append(entry["vendor"])
    return " · ".join(b for b in bits if b)


class Monitor:
    """Background polling monitor. One instance per app."""

    def __init__(self):
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.lock = threading.Lock()
        self.target = None
        self.interval = 300          # seconds
        self.scan_ports = False
        self.running = False
        self.last_check = None       # epoch
        self.last_error = None
        self.checks = 0

    # -- lifecycle ---------------------------------------------------------

    def start(self, target: str, interval: int, scan_ports: bool = False) -> dict:
        target = scanner.validate_target(target)   # may raise ScopeError
        with self.lock:
            if self.running:
                return {"error": "Monitor already running. Stop it first."}
            self.target = target
            self.interval = max(30, int(interval))
            self.scan_ports = bool(scan_ports)
            self._stop.clear()
            self.running = True
            self.last_error = None
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()
        return {"ok": True, "target": self.target, "interval": self.interval,
                "scan_ports": self.scan_ports}

    def stop(self) -> dict:
        self._stop.set()
        with self.lock:
            self.running = False
        return {"ok": True}

    # -- the loop ----------------------------------------------------------

    def _loop(self):
        while not self._stop.is_set():
            try:
                self._check_once()
            except scanner.ScopeError as exc:
                self.last_error = str(exc)
                with self.lock:
                    self.running = False
                return
            except Exception as exc:  # noqa: BLE001
                self.last_error = f"{type(exc).__name__}: {exc}"
            self._stop.wait(self.interval)

    def _scan_ports_for(self, ip: str) -> list[int] | None:
        """Quick port scan of one host. None on failure (treat as unknown)."""
        try:
            res = scanner.scan(ip, profile="quick", use_cve=False, timeout=180)
            hosts = res.get("hosts") or []
            if not hosts:
                return []
            return sorted(p["port"] for p in hosts[0].get("ports", []))
        except Exception:  # noqa: BLE001
            return None

    def _check_once(self):
        devices = scanner.discover_detailed(self.target)
        now = time.time()
        known = load_known()
        kmap = known.get("devices", {})
        seeded = known.get("seeded", False)
        events = load_events()

        seen_keys = set()
        new_events: list[dict] = []

        def record(etype, entry, detail=""):
            ev = {"ts": now, "type": etype, "ip": entry.get("ip"),
                  "label": _dev_label(entry), "detail": detail}
            new_events.append(ev)

        for dev in devices:
            k = _key(dev)
            if not k:
                continue
            seen_keys.add(k)
            ports = self._scan_ports_for(dev["ip"]) if self.scan_ports else None

            if k in kmap:
                entry = kmap[k]
                was_online = entry.get("online", True)
                # MAC change on a known IP-keyed device
                old_mac = entry.get("mac")
                if dev.get("mac") and old_mac and dev["mac"] != old_mac:
                    if seeded:
                        record("mac_change", entry,
                                f"MAC {old_mac} → {dev['mac']}")
                # New ports
                if ports is not None:
                    old_ports = entry.get("ports")
                    if old_ports is not None:
                        opened = sorted(set(ports) - set(old_ports))
                        if opened and seeded:
                            record("new_port", entry,
                                    "opened " + ", ".join(str(p) for p in opened))
                    entry["ports"] = ports
                # Back online
                if not was_online and seeded:
                    record("device_online", entry, "back online")
                entry["online"] = True
                entry["last_seen"] = now
                for f in ("hostname", "vendor", "mac"):
                    if dev.get(f) and not entry.get(f):
                        entry[f] = dev[f]
            else:
                entry = {
                    "ip": dev.get("ip"), "mac": dev.get("mac"),
                    "vendor": dev.get("vendor"), "hostname": dev.get("hostname"),
                    "first_seen": now, "last_seen": now, "online": True,
                    "ports": ports,
                }
                kmap[k] = entry
                if seeded:
                    record("new_device", entry, "new device")

        # Offline detection: known & previously-online devices not seen now.
        for k, entry in kmap.items():
            if k not in seen_keys and entry.get("online", True):
                entry["online"] = False
                if seeded:
                    record("device_offline", entry, "went offline")

        known["devices"] = kmap
        known["updated"] = now
        self.checks += 1
        self.last_check = now

        if not seeded:
            known["seeded"] = True
            save_known(known)
            notify("NetAudit monitoring started",
                   f"Baseline established: {len(kmap)} device(s) on "
                   f"{self.target}. You'll be alerted about changes.")
            return

        save_known(known)
        if new_events:
            events.extend(new_events)
            save_events(events)
            self._notify_events(new_events)

    def _notify_events(self, events: list[dict]):
        """Fire desktop notifications for a batch of change events."""
        new_devs = [e for e in events if e["type"] == "new_device"]
        others = [e for e in events if e["type"] != "new_device"]

        if len(new_devs) == 1:
            notify("⚠ New device on your network", new_devs[0]["label"],
                   urgency="critical")
        elif len(new_devs) > 1:
            ips = ", ".join(e["ip"] for e in new_devs[:6])
            extra = "" if len(new_devs) <= 6 else f" (+{len(new_devs)-6} more)"
            notify(f"⚠ {len(new_devs)} new devices on your network", ips + extra,
                   urgency="critical")

        titles = {
            "new_port": "⚠ New open port",
            "mac_change": "⚠ MAC address changed",
            "device_offline": "Device went offline",
            "device_online": "Device back online",
        }
        urgencies = {"new_port": "critical", "mac_change": "critical",
                     "device_offline": "normal", "device_online": "low"}
        for e in others:
            notify(titles.get(e["type"], "Network change"),
                   f"{e['label']} — {e['detail']}",
                   urgency=urgencies.get(e["type"], "normal"))

    # -- introspection -----------------------------------------------------

    def status(self) -> dict:
        known = load_known()
        devices = sorted(
            known.get("devices", {}).values(),
            key=lambda d: tuple(int(o) for o in (d.get("ip") or "0").split(".")
                                if o.isdigit()) or (0,),
        )
        events = load_events()
        return {
            "running": self.running,
            "target": self.target,
            "interval": self.interval,
            "scan_ports": self.scan_ports,
            "last_check": self.last_check,
            "last_error": self.last_error,
            "checks": self.checks,
            "seeded": known.get("seeded", False),
            "device_count": len(devices),
            "online_count": sum(1 for d in devices if d.get("online", True)),
            "devices": devices,
            "events": list(reversed(events[-30:])),   # newest first
            "notify_available": shutil.which("notify-send") is not None,
        }

    def reset_baseline(self) -> dict:
        """Forget all known devices and events; next sweep re-seeds silently."""
        for path in (KNOWN_FILE, EVENTS_FILE):
            try:
                if os.path.exists(path):
                    os.remove(path)
            except OSError as exc:
                return {"error": str(exc)}
        return {"ok": True}
