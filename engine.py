"""
NetAudit's always-on live engine.

Runs in the background from app start-up (unless disabled in settings) so the
dashboard never shows stale data:

  every sweep (default 2 min):
    1. discovery    nmap ping sweep + fresh ARP entries (scanner.discover_detailed)
    2. identify     mDNS / UPnP names, models, services (lanid.identify)
    2b. bluetooth   opt-in: listen for nearby devices that may not be on Wi-Fi
                    (bluetooth.py), and name Wi-Fi devices from their Bluetooth radio.
                    With `bluetooth_constant`, its own loop listens non-stop
                    instead, even when sweeps are turned off.
    3. merge        presence store: online/offline with a 2-sweep grace,
                    sessions, IP/MAC changes, new-device events (monitor.merge_sweep)
    4. tidy         drop long-gone randomized-MAC ghosts and orphan port records
    5. ports        refresh ONE device's open ports whose data is oldest /
                    older than `port_refresh_hours`, raising "new_port" /
                    "closed_port" events, and read its web pages + TLS certs
    6. internet     opt-in: log outages (`internet_watch`) and run scheduled
                    speed tests (`speedtest_hours`). These are the only steps
                    that leave the LAN, and both are off by default.

"Scan now" kicks the loop to sweep immediately. Every scan path validates
scope first (scanner.validate_target).
"""

from __future__ import annotations

import threading
import time

import bluetooth
import devices
import lanid
import monitor
import nettools
import scanner
import settings
import speedtest

# Don't retry a device whose background port scan just failed for this long.
PORT_RETRY_SECS = 3600
# Wait this long after a failed Bluetooth scan, e.g. with the adapter turned off.
BT_RETRY_SECS = 15


def ingest(found: list[dict], target: str, *, authoritative: bool,
           ident: dict | None = None, alerts: bool | None = None) -> list[dict]:
    """
    Fold discovered hosts into the presence store, move labels/ports for
    re-keyed devices, and fire desktop alerts. Used by sweeps and full scans.
    """
    with monitor.STORE_LOCK:
        events, seeded, rekeys = monitor.merge_sweep(
            found, target, authoritative=authoritative, ident=ident)
    for old, new in rekeys:
        devices.rekey(old, new)
    if alerts is None:
        alerts = settings.load()["alerts"]
    if seeded and events and alerts:
        monitor.notify_events(events)
    return events


def speedtest_due(s: dict, last_attempt: float = 0, now: float | None = None) -> bool:
    # A failed test isn't saved as the last result, so attempts count too, or a
    # rate-limited test would be retried every sweep.
    if not s["speedtest_hours"]:
        return False
    last = max((speedtest.load_last() or {}).get("ts") or 0, last_attempt)
    return (now or time.time()) - last >= s["speedtest_hours"] * 3600


class LiveEngine:
    """Background sweep loop. One instance per app."""

    def __init__(self, target_resolver=None):
        self._resolve = target_resolver or (lambda: "")
        self._thread: threading.Thread | None = None
        # Replaced on every start(), so a loop from a previous start keeps its
        # own (already set) event and exits instead of being revived.
        self._stop = threading.Event()
        self._kick = threading.Event()
        self._sweep_lock = threading.Lock()
        self.lock = threading.Lock()
        self.running = False
        self.sweeping = False
        self.phase = "idle"
        self.target = None
        self.last_check = None
        self.last_duration = None
        self.next_check = None
        self.last_error = None
        self.checks = 0
        self._port_attempts: dict[str, float] = {}
        self._speed_attempt = 0.0
        self._bt_thread: threading.Thread | None = None
        self._bt_stop = threading.Event()

    # -- lifecycle ---------------------------------------------------------

    def apply_settings(self) -> None:
        """Start, stop or restart to match the saved settings."""
        s = settings.load()
        self.sync_bluetooth(s)
        if s["live"]:
            self.stop()
            self.start()
        else:
            self.stop()

    def start(self) -> dict:
        with self.lock:
            if self.running:
                return {"error": "Live monitoring is already running."}
            self._stop = threading.Event()
            self.running = True
            self.last_error = None
            self._thread = threading.Thread(target=self._loop, args=(self._stop,),
                                            daemon=True)
            self._thread.start()
        return {"ok": True}

    def stop(self) -> dict:
        with self.lock:
            self._stop.set()
            self._kick.set()      # wake the loop so it notices
            self.running = False
            self.next_check = None
        return {"ok": True}

    def kick(self) -> dict:
        """Sweep now. Runs a one-off sweep if the loop is stopped."""
        if self.sweeping:
            return {"ok": True, "already": True}
        if self.running:
            self._kick.set()
        else:
            threading.Thread(target=self.sweep_once, daemon=True).start()
        return {"ok": True}

    # -- constant Bluetooth listening ---------------------------------------

    def sync_bluetooth(self, s: dict) -> None:
        """Start or stop the constant-listening loop to match the settings."""
        want = s["bluetooth_watch"] and s["bluetooth_constant"]
        with self.lock:
            alive = (self._bt_thread is not None and self._bt_thread.is_alive()
                     and not self._bt_stop.is_set())
            if want and not alive:
                # Its own event, so a loop finishing its last scan can't be revived.
                self._bt_stop = threading.Event()
                self._bt_thread = threading.Thread(target=self._bluetooth_loop,
                                                   args=(self._bt_stop,), daemon=True)
                self._bt_thread.start()
            elif not want:
                self._bt_stop.set()

    def _bluetooth_loop(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                s = settings.load()
                macs = [e["mac"] for e in monitor.load_known().get("devices", {}).values()
                        if e.get("mac")]
                ok = not self._bluetooth_scan(s, macs, bluetooth.CONSTANT_SECS)
            except Exception:  # noqa: BLE001 - keep the loop alive
                ok = False
            stop.wait(0.5 if ok else BT_RETRY_SECS)

    def _bluetooth_scan(self, s: dict, macs: list[str], seconds: int = bluetooth.SCAN_SECS) -> str | None:
        """One scan, with its alerts. Returns any error."""
        res = bluetooth.watch(macs, s["bluetooth_min_rssi"], seconds)
        if res["events"] and s["alerts"]:
            monitor.notify_events(res["events"])
        return res["error"]

    # -- the loop ----------------------------------------------------------

    def _loop(self, stop: threading.Event):
        while not stop.is_set():
            self.sweep_once()
            if stop.is_set():
                break
            interval = settings.load()["interval"]
            self.next_check = time.time() + interval
            self._kick.wait(interval)
            self._kick.clear()

    def current_target(self) -> str:
        return settings.load()["target"] or self._resolve()

    def sweep_once(self) -> None:
        if not self._sweep_lock.acquire(blocking=False):
            return   # a sweep is already in flight
        started = time.time()
        self.sweeping = True
        self._kick.clear()
        try:
            s = settings.load()
            target = scanner.validate_target(self.current_target())
            self.target = target
            self.phase = "discovering devices"
            found = scanner.discover_detailed(target)
            self.phase = "identifying devices"
            ident = lanid.identify([d["ip"] for d in found if d.get("ip")])
            if s["bluetooth_watch"] and not s["bluetooth_constant"]:
                self.phase = "listening for Bluetooth devices"
                self._bluetooth_scan(s, [d["mac"] for d in found if d.get("mac")])
            bluetooth.link_wifi(found, ident)
            ingest(found, target, authoritative=True, ident=ident, alerts=s["alerts"])
            devices.prune_ghosts(s["forget_randomized_days"])
            devices.prune_orphan_ports()
            self.last_error = None
            self.checks += 1
            self.last_check = time.time()
            if s["auto_ports"]:
                self._refresh_ports(s)
            if s["internet_watch"]:
                self.phase = "checking the internet"
                events = nettools.watch_internet(nettools.check_internet(nettools.default_gateway()))
                if s["alerts"]:
                    monitor.notify_events(events)
            if speedtest_due(s, self._speed_attempt):
                self.phase = "testing internet speed"
                self._speed_attempt = time.time()
                speedtest.run()
        except scanner.ScopeError as exc:
            self.last_error = str(exc)
        except Exception as exc:  # noqa: BLE001 - keep the loop alive
            self.last_error = f"{type(exc).__name__}: {exc}"
        finally:
            self.last_duration = round(time.time() - started, 1)
            self.phase = "idle"
            self.sweeping = False
            self._sweep_lock.release()

    def pick_port_candidate(self, s: dict, now: float | None = None) -> tuple[str, dict] | None:
        """The online device whose port data is missing or oldest (past the refresh age)."""
        now = now or time.time()
        known = monitor.load_known().get("devices", {})
        store = devices.load_device_ports()
        cutoff = now - s["port_refresh_hours"] * 3600
        best = None
        for k, e in known.items():
            if not e.get("online", True) or not e.get("ip"):
                continue
            if now - self._port_attempts.get(k, 0) < PORT_RETRY_SECS:
                continue
            ts = (store.get(k) or {}).get("ts") or 0
            if ts < cutoff and (best is None or ts < best[0]):
                best = (ts, k, e)
        return (best[1], best[2]) if best else None

    def _refresh_ports(self, s: dict) -> None:
        cand = self.pick_port_candidate(s)
        if not cand:
            return
        key, entry = cand
        ip = entry["ip"]
        self._port_attempts[key] = time.time()
        self.phase = f"checking open ports on {ip}"
        host, err = devices.scan_device_ports(ip, entry.get("mac"), "standard", use_cve=True)
        if err or not host:
            return
        if host.get("port_events") and s["alerts"]:
            monitor.notify_events(host["port_events"])

    # -- introspection -----------------------------------------------------

    def status(self) -> dict:
        known = monitor.load_known()
        devs = known.get("devices", {}).values()
        return {
            "running": self.running,
            "sweeping": self.sweeping,
            "phase": self.phase,
            "target": self.target or self.current_target(),
            "interval": settings.load()["interval"],
            "last_check": self.last_check,
            "last_duration": self.last_duration,
            "next_check": self.next_check if self.running else None,
            "last_error": self.last_error,
            "checks": self.checks,
            "seeded": known.get("seeded", False),
            "device_count": len(known.get("devices", {})),
            "online_count": sum(1 for d in devs if d.get("online", True)),
            "notify_available": monitor.shutil.which("notify-send") is not None,
            "rev": monitor.rev(),
        }
