"""
Device inventory, labelling, detail and network-info for NetAudit's
Fing-style device view.

- The device list is the presence store (monitor.py) — the live engine keeps
  it current, so online/offline and last-seen are never older than a sweep.
- Each device is enriched with manufacturer (OUI / UPnP), a friendly name and
  model (mDNS / UPnP via lanid.py), a guessed type + icon, port freshness,
  risk severity, 24 h uptime, and any custom name/notes you've saved.
- Per-device detail (ports, services, CVEs, presence timeline, events), ping,
  Wake-on-LAN, forget, CSV export, and a network-wide security overview.
- Gathers network info (gateway, local + public IP, ISP, DNS, WiFi SSID).
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request

import analysis
import fingerprint
import identify
import lanid
import monitor
import oui
import scanner
import storage

# Port data older than this is flagged "stale" in the UI.
PORTS_STALE_SECS = 24 * 3600
NEW_DEVICE_SECS = 24 * 3600

DATA_DIR = monitor.DATA_DIR
LABELS_FILE = os.path.join(DATA_DIR, "device_labels.json")
# Per-device port-scan results: {key: {"ports": [portobj,...], "severity": str, "ts": float}}
# Written by both the full network scan and on-demand single-device scans, so
# each device keeps its own freshest ports regardless of what was scanned last.
DEVICE_PORTS_FILE = os.path.join(DATA_DIR, "device_ports.json")
# A full scan and a per-device scan run in separate threads and can finish in
# either order; serialize load -> mutate -> save so neither drops the other's.
_PORTS_LOCK = threading.Lock()


def load_device_ports() -> dict:
    try:
        with open(DEVICE_PORTS_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_device_ports(store: dict) -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = DEVICE_PORTS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(store, fh)
    os.replace(tmp, DEVICE_PORTS_FILE)
    monitor.bump()


def port_change_events(key: str, entry: dict, old: dict | None, host: dict, profile: str,
                       now: float | None = None) -> list[dict]:
    """
    "new_port" / "closed_port" events between a device's stored ports and a new
    scan. Only like-for-like scans compare: a quick scan covers fewer ports than
    a standard one, so anything else would report phantom changes. A scan that
    finds nothing open reports no closures, as the device is likely just asleep,
    and its ports coming back afterwards aren't reported as newly opened.
    """
    if not old or old.get("profile", "standard") != profile:
        return []
    # An asleep device leaves an empty record: compare with what it last had open.
    before = {p["port"] for p in old.get("ports", [])} or set(old.get("last_open", []))
    after = {p["port"] for p in host.get("ports", [])}
    events = []
    opened, closed = sorted(after - before), sorted(before - after)
    if opened:
        events.append(monitor.make_event("new_port", key, entry,
                                         "opened " + ", ".join(map(str, opened)), now))
    if closed and after:
        events.append(monitor.make_event("closed_port", key, entry,
                                         "closed " + ", ".join(map(str, closed)), now))
    return events


def record_host_ports(hosts: list[dict], profile: str = "standard") -> list[dict]:
    """Persist each scanned host's ports into the per-device store and log what changed."""
    events: list[dict] = []
    known = monitor.load_known().get("devices", {})
    with _PORTS_LOCK:
        store = load_device_ports()
        now = time.time()
        for h in hosts:
            key = dev_key(h.get("mac"), h.get("ip"))
            if not key:
                continue
            old = store.get(key) or {}
            # Label from the presence entry, which knows the device's friendly name.
            events += port_change_events(key, known.get(key) or h, store.get(key),
                                         h, profile, now)
            is_open = [p["port"] for p in h.get("ports", [])]
            last_open = is_open or old.get("last_open") or [p["port"] for p in old.get("ports", [])]
            store[key] = {"ports": h.get("ports", []), "profile": profile, "last_open": last_open,
                          "severity": h.get("severity", "info"), "ts": now,
                          "probe": h.get("probe")}
        save_device_ports(store)
    monitor.add_events(events)
    return events


# -- labels (custom name / notes / type override) --------------------------

def load_labels() -> dict:
    try:
        with open(LABELS_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_labels(data: dict) -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = LABELS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    os.replace(tmp, LABELS_FILE)
    monitor.bump()


def dev_key(mac: str | None, ip: str | None) -> str:
    return ((mac or ip) or "").lower()


_LABELS_LOCK = threading.Lock()


def set_label(key: str, name: str = "", notes: str = "",
              type_override: str = "") -> dict:
    with _LABELS_LOCK:
        labels = load_labels()
        entry = labels.get(key, {})
        if name is not None:
            entry["name"] = name.strip()
        if notes is not None:
            entry["notes"] = notes.strip()
        if type_override:
            entry["type"] = type_override.strip()
        elif type_override == "":
            entry.pop("type", None)
        # Drop empty entries entirely.
        entry = {k: v for k, v in entry.items() if v}
        if entry:
            labels[key] = entry
        else:
            labels.pop(key, None)
        save_labels(labels)
    return {"ok": True, "key": key, "label": entry}


# -- noise control: mute (no join/leave lines) and ignore (out of sight) -----

# Events about the network itself, never silenced by muting or ignoring a
# device: ignoring the router must not hide a man-in-the-middle.
ALWAYS_SHOWN = {"gateway_mac_change", "gateway_mac_restored", "arp_spoof", "dns_change"}
PRESENCE_TYPES = {"device_online", "device_offline", "ip_change"}


def set_flags(key: str, quiet: bool | None = None, ignore: bool | None = None) -> dict:
    """Mute a device's joins/leaves (`quiet`) or ignore it completely (`ignore`)."""
    with _LABELS_LOCK:
        labels = load_labels()
        entry = labels.get(key, {})
        for flag, val in (("quiet", quiet), ("ignore", ignore)):
            if val is not None:
                entry[flag] = bool(val)
        entry = {k: v for k, v in entry.items() if v}
        if entry:
            labels[key] = entry
        else:
            labels.pop(key, None)
        save_labels(labels)
    monitor.bump()      # the board shows the flags
    return {"ok": True, "key": key, "quiet": bool(entry.get("quiet")),
            "ignore": bool(entry.get("ignore"))}


def ignored_keys(labels: dict | None = None) -> set[str]:
    labels = load_labels() if labels is None else labels
    return {k for k, v in labels.items() if v.get("ignore")}


def filter_events(events: list[dict], labels: dict | None = None) -> list[dict]:
    """Drop events the user silenced: everything about an ignored device, and
    joins/leaves/moves of a muted one. Network-level alerts always pass."""
    labels = load_labels() if labels is None else labels
    out = []
    for e in events:
        lab = labels.get(e.get("key") or "") or {}
        if e.get("type") not in ALWAYS_SHOWN:
            if lab.get("ignore"):
                continue
            if lab.get("quiet") and e.get("type") in PRESENCE_TYPES:
                continue
        out.append(e)
    return out


monitor.EVENT_FILTER = lambda events: filter_events(events)


def rekey(old: str, new: str) -> None:
    """Move labels/ports from an IP key to the MAC key the device now has."""
    with _LABELS_LOCK:
        labels = load_labels()
        if old in labels and new not in labels:
            labels[new] = labels.pop(old)
            save_labels(labels)
    with _PORTS_LOCK:
        store = load_device_ports()
        if old in store and new not in store:
            store[new] = store.pop(old)
            save_device_ports(store)


def forget(key: str) -> dict:
    """Remove a device everywhere: presence store, ports and labels."""
    with monitor.STORE_LOCK:
        known = monitor.load_known()
        found = known.get("devices", {}).pop(key, None) is not None
        if found:
            monitor.save_known(known)
    with _PORTS_LOCK:
        store = load_device_ports()
        if store.pop(key, None) is not None:
            save_device_ports(store)
            found = True
    with _LABELS_LOCK:
        labels = load_labels()
        if labels.pop(key, None) is not None:
            save_labels(labels)
    return {"ok": True} if found else {"error": "unknown device"}


def prune_ghosts(days: int, now: float | None = None) -> list[str]:
    """
    Drop randomized-MAC devices offline for more than `days` days. Phones
    re-randomize their MAC, leaving a trail of dead entries; anything you've
    named or annotated is kept.
    """
    if days <= 0:
        return []
    now = now or time.time()
    labels = load_labels()
    with monitor.STORE_LOCK:
        known = monitor.load_known()
        kmap = known.get("devices", {})
        gone = [k for k, e in kmap.items()
                if not e.get("online", True) and e.get("mac")
                and oui.is_locally_administered(e["mac"]) and k not in labels
                and (e.get("last_seen") or 0) < now - days * 86400]
        for k in gone:
            kmap.pop(k)
        if gone:
            monitor.save_known(known)
    if gone:
        with _PORTS_LOCK:
            store = load_device_ports()
            for k in gone:
                store.pop(k, None)
            save_device_ports(store)
    return gone


def reanalyse_store() -> int:
    """
    Re-apply the offline risk rules to every stored port result, so a rule
    added or changed in analysis.py shows up on existing data right away
    instead of after each device's next port scan. Existing CVEs are kept.
    """
    with _PORTS_LOCK:
        store = load_device_ports()
        for rec in store.values():
            host = {"ip": "", "ports": rec.get("ports", [])}
            analysis.analyse({"hosts": [host]}, enrich_cve=False)
            rec["severity"] = host.get("severity", "info")
        if store:
            save_device_ports(store)
    return len(store)


def prune_orphan_ports() -> int:
    """Drop port records for devices that are no longer in the presence store."""
    known = monitor.load_known().get("devices", {})
    if not known:
        return 0
    with _PORTS_LOCK:
        store = load_device_ports()
        orphans = [k for k in store if k not in known]
        for k in orphans:
            store.pop(k)
        if orphans:
            save_device_ports(store)
    return len(orphans)


def scan_device_ports(ip: str, mac: str | None, profile: str = "standard",
                      use_cve: bool = True, safe_scripts: bool = False,
                      gateway: str | None = None,
                      prioritize: bool = False) -> tuple[dict | None, str | None]:
    """
    -Pn port/service scan of one known device, recorded in the per-device
    store under the same key the device card uses. Returns (host, error).
    """
    scanner.validate_target(ip)
    res = scanner.scan_known_hosts([ip], profile=profile, use_cve=use_cve,
                                   safe_scripts=safe_scripts)
    if res.get("error"):
        return None, res["error"]
    fingerprint.probe_hosts(res["hosts"])
    analysis.analyse(res, enrich_cve=use_cve, prioritize=prioritize)
    hosts = res["hosts"]
    # `--open` drops a host that has zero open ports, so synthesize an empty
    # entry — a scanned device must be recorded (with a timestamp) even when
    # nothing is open, or its card would still look "never scanned".
    if not any(h.get("ip") == ip for h in hosts):
        hosts.append({"ip": ip, "mac": mac, "hostname": None,
                      "vendor": None, "ports": [], "severity": "info"})
    for h in hosts:
        if not h.get("mac"):
            h["mac"] = mac   # keep the same MAC key the card uses
    labels = load_labels()
    hosts = [enrich(h, gateway, h, labels) for h in hosts]
    events = record_host_ports(hosts, profile)
    host = next((h for h in hosts if h.get("ip") == ip), None)
    if host:
        host["ts"] = time.time()
        host["port_events"] = events
    return host, None


def wake(mac: str | None) -> dict:
    """Send a Wake-on-LAN magic packet (UDP broadcast on the local segment)."""
    hexmac = re.sub(r"[^0-9a-fA-F]", "", mac or "")
    if len(hexmac) != 12:
        return {"error": "This device has no usable MAC address."}
    packet = b"\xff" * 6 + bytes.fromhex(hexmac) * 16
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            for port in (9, 7):
                sock.sendto(packet, ("255.255.255.255", port))
    except OSError as exc:
        return {"error": str(exc)}
    return {"ok": True}


# -- enrichment -------------------------------------------------------------

def _port_ints(entry: dict, scan_host: dict | None) -> list[int]:
    ports = entry.get("ports")
    if ports and isinstance(ports[0], dict):
        return [p["port"] for p in ports]
    if scan_host:
        return [p["port"] for p in scan_host.get("ports", [])]
    return list(ports) if ports else []


def _clean_hostname(h: str | None) -> str | None:
    if not h or h.startswith("_"):
        return None
    h = h.rstrip(".")
    return h[:-6] if h.lower().endswith(".local") else h


def uptime(sessions: list | None, window: float = 86400,
           now: float | None = None) -> float | None:
    """Fraction of the last `window` seconds the device was online."""
    if not sessions:
        return None
    now = now or time.time()
    lo = now - window
    on = 0.0
    for start, end in sessions:
        end = now if end is None else end
        if end > lo:
            on += end - max(start, lo)
    first = sessions[0][0]
    span = now - max(lo, first)
    return round(min(1.0, on / span), 3) if span > 0 else None


def _issue_count(ports: list[dict]) -> int:
    return sum(1 for p in ports for f in p.get("findings", [])
               if f.get("severity") in ("critical", "high", "medium"))


def enrich(entry: dict, gateway: str | None = None,
           scan_host: dict | None = None, labels: dict | None = None,
           port_rec: dict | None = None, now: float | None = None,
           new_after: float | None = None) -> dict:
    labels = load_labels() if labels is None else labels
    now = now or time.time()
    mac, ip = entry.get("mac"), entry.get("ip")
    key = dev_key(mac, ip)
    lab = labels.get(key, {})
    ident = entry.get("ident") or {}

    if port_rec:
        scan_host = {"ports": port_rec.get("ports", []),
                     "severity": port_rec.get("severity"),
                     "probe": port_rec.get("probe")}
    probe = (scan_host or {}).get("probe") or {}
    port_ints = _port_ints(entry, scan_host)
    told = ident.get("manufacturer") or probe.get("manufacturer")
    # A private MAC's "vendor" is only that label, so what the device says beats it.
    vend = (told or oui.vendor(mac)) if mac and oui.is_locally_administered(mac) \
        else (oui.vendor(mac) or told)
    vend = vend or entry.get("vendor")
    hostname = _clean_hostname(ident.get("hostname")) or _clean_hostname(entry.get("hostname"))
    services = list(dict.fromkeys((ident.get("services") or []) + (probe.get("services") or [])))
    model = ident.get("model") or probe.get("model")
    tkey = lab.get("type") or identify.guess_type(
        vend, hostname or ident.get("name") or entry.get("hostname"), port_ints, ip, gateway,
        services=services, model=model)
    desc = identify.describe(tkey)
    randomized = bool(mac and oui.is_locally_administered(mac))
    fallback = f"Private device (.{ip.rsplit('.', 1)[-1]})" if randomized and ip else (vend or ip)
    name = lab.get("name") or ident.get("name") or probe.get("name") or hostname or fallback

    ports_ts = port_rec.get("ts") if port_rec else (scan_host or {}).get("ts")
    if ports_ts is None and not port_rec and not scan_host:
        ports_state = "never"
    elif ports_ts and now - ports_ts > PORTS_STALE_SECS:
        ports_state = "stale"
    else:
        ports_state = "fresh"
    detail_ports = (scan_host or {}).get("ports") or []
    if detail_ports and not isinstance(detail_ports[0], dict):
        detail_ports = []
    severity = (scan_host or {}).get("severity") or entry.get("severity") or "info"

    out = dict(entry)
    out.pop("sessions", None)
    out.update(desc)
    out.update({
        "key": key,
        "vendor": vend,
        "name": name,
        "hostname": hostname,
        "model": model,
        "workgroup": ident.get("workgroup"),
        "probe": probe or None,
        "services": [lanid.SERVICE_LABELS.get(s, s) for s in services],
        "custom_name": bool(lab.get("name")),
        "quiet": bool(lab.get("quiet")),
        "ignored": bool(lab.get("ignore")),
        "notes": lab.get("notes", ""),
        "open_ports": port_ints,
        "ports_ts": ports_ts,
        "ports_state": ports_state,
        "severity": severity,
        "issues": _issue_count(detail_ports),
        "randomized": randomized,
        "online": entry.get("online", True),
        # New = joined after the baseline was recorded, within the last day.
        "is_new": bool(new_after and entry.get("first_seen")
                       and entry["first_seen"] > new_after
                       and now - entry["first_seen"] < NEW_DEVICE_SECS),
        "uptime_24h": uptime(entry.get("sessions"), now=now),
        # Last 24 h of presence for the board's ribbons (open session = still here).
        "presence": [[max(a, now - 86400), b] for a, b in entry.get("sessions") or []
                     if b is None or b > now - 86400],
    })
    return out


_SCAN_MAP_CACHE: dict = {"stamp": None, "map": {}}


def _latest_scan_map() -> dict[str, dict]:
    """
    {ip: host} from the newest multi-host saved scan — a ports fallback for
    devices with no per-device record. Cached on the scans dir's mtime so the
    live dashboard poll doesn't re-read every saved scan.
    """
    try:
        stamp = os.stat(storage.SCANS_DIR).st_mtime_ns
    except OSError:
        return {}
    if _SCAN_MAP_CACHE["stamp"] == (storage.SCANS_DIR, stamp):
        return _SCAN_MAP_CACHE["map"]
    result: dict[str, dict] = {}
    # Only full (multi-host) scans seed the ports fallback. A single-IP scan
    # (e.g. "Scan gateway only" or an on-demand device scan) must NOT become
    # the fallback, or it would wipe ports for every other device.
    for s in storage.list_scans():  # newest first
        target = s.get("target") or ""
        if "/" not in target and "-" not in target:
            continue  # single address — skip
        rec = storage.load_scan(s["scan_id"])
        if rec:
            saved = rec.get("saved_at")
            result = {h["ip"]: {**h, "ts": saved}
                      for h in (rec.get("result") or {}).get("hosts", [])}
            break
    _SCAN_MAP_CACHE.update(stamp=(storage.SCANS_DIR, stamp), map=result)
    return result


def _sort_key(d: dict):
    ip = d.get("ip") or "0"
    return tuple(int(o) for o in ip.split(".") if o.isdigit()) or (0,)


def inventory(gateway: str | None = None) -> list[dict]:
    """Every known device, enriched. The presence store is the source of truth."""
    labels = load_labels()
    latest = _latest_scan_map()
    port_store = load_device_ports()
    store = monitor.load_known()
    known = store.get("devices", {})
    new_after = monitor.baseline_time(store)
    now = time.time()

    out = []
    for e in known.values():
        key = dev_key(e.get("mac"), e.get("ip"))
        # Prefer the per-device port store; fall back to the latest full scan.
        rec = port_store.get(key)
        scan_host = None if rec else latest.get(e.get("ip"))
        out.append(enrich(e, gateway, scan_host, labels, port_rec=rec, now=now,
                          new_after=new_after))
    out.sort(key=_sort_key)
    return out


def get_device(key: str, gateway: str | None = None) -> dict | None:
    store = monitor.load_known()
    entry = store.get("devices", {}).get(key)
    if entry is None:
        return None
    rec = load_device_ports().get(key)
    host = None if rec else _latest_scan_map().get(entry.get("ip"))
    d = enrich(entry, gateway, host, load_labels(), port_rec=rec,
               new_after=monitor.baseline_time(store))
    # Full port objects (service/version/CVEs): per-device store first, else
    # the latest full scan, else the bare port numbers the monitor recorded.
    if rec:
        d["ports_detail"] = rec.get("ports", [])
    elif host:
        d["ports_detail"] = host.get("ports", [])
    else:
        d["ports_detail"] = [{"port": p, "protocol": "tcp"}
                             for p in d.get("open_ports", [])]
    d["sessions"] = entry.get("sessions") or []
    d["uptime_7d"] = uptime(entry.get("sessions"), window=7 * 86400)
    d["events"] = [e for e in monitor.load_events()
                   if e.get("key") == key or (not e.get("key") and e.get("ip") == d["ip"])][-30:]
    return d


_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def overview(devs: list[dict], extra: list[dict] | None = None) -> dict:
    """Network-wide security + freshness summary for the dashboard.
    `extra` adds network-level findings (guard.findings) to the list and score.
    Ignored devices count for nothing: they're the user's call, not a risk."""
    ignored = sum(1 for d in devs if d.get("ignored"))
    devs = [d for d in devs if not d.get("ignored")]
    store = load_device_ports()
    findings = list(extra or [])
    cves = 0
    for d in devs:
        rec = store.get(d["key"]) or {}
        for p in rec.get("ports", []):
            cves += len(p.get("cves", []))
            items = [f for f in p.get("findings", [])
                     if f.get("severity") in ("critical", "high", "medium")]
            # A port can be high/critical purely from its CVE scores; surface
            # that as a finding too, or the score would say "A" next to a
            # device card that says "high".
            psev = p.get("severity")
            if psev in ("critical", "high", "medium") and not any(
                    f["severity"] == psev for f in items):
                n = len(p.get("cves", []))
                sw = " ".join(x for x in (p.get("product"), p.get("version")) if x)
                items.append({
                    "severity": psev,
                    "title": f"{n} known vulnerabilit{'y' if n == 1 else 'ies'}"
                             + (f" in {sw}" if sw else ""),
                    "advice": "Update this device's firmware/software; "
                              "check the CVEs in the device details.",
                })
            for f in items:
                findings.append({
                    "key": d["key"], "name": d["name"], "ip": d["ip"],
                    "port": p.get("port"), "service": p.get("service"),
                    "severity": f["severity"], "title": f.get("title"),
                    "advice": f.get("advice"), "online": d["online"],
                })
    findings.sort(key=lambda f: (_SEV_ORDER.get(f["severity"], 9), f["ip"] or ""))
    count = {s: sum(1 for f in findings if f["severity"] == s)
             for s in ("critical", "high", "medium")}
    score = max(0, 100 - 25 * count["critical"] - 10 * count["high"] - 3 * count["medium"])
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 \
        else "D" if score >= 40 else "F"
    # A single serious issue caps the grade, however clean everything else is.
    if count["critical"]:
        grade = max(grade, "D")
    elif count["high"]:
        grade = max(grade, "B")
    online = [d for d in devs if d["online"]]
    return {
        "total": len(devs),
        "ignored": ignored,
        "online": len(online),
        "new_24h": sum(1 for d in devs if d["is_new"]),
        "randomized": sum(1 for d in devs if d["randomized"]),
        "ports_fresh": sum(1 for d in online if d["ports_state"] == "fresh"),
        "ports_pending": sum(1 for d in online if d["ports_state"] != "fresh"),
        "open_ports": sum(len(d["open_ports"]) for d in devs),
        "cves": cves,
        "findings": findings[:50],
        "by_severity": count,
        "score": score,
        "grade": grade,
    }


def devices_csv(devs: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["name", "ip", "mac", "vendor", "model", "type", "online",
                "first_seen", "last_seen", "open_ports", "ports_scanned",
                "severity", "uptime_24h", "notes"])

    def iso(ts):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else ""

    for d in devs:
        w.writerow([d["name"], d["ip"], d.get("mac") or "", d.get("vendor") or "",
                    d.get("model") or "", d.get("type_label"),
                    "yes" if d["online"] else "no", iso(d.get("first_seen")),
                    iso(d.get("last_seen")), " ".join(map(str, d["open_ports"])),
                    iso(d.get("ports_ts")), d["severity"],
                    "" if d["uptime_24h"] is None else f"{d['uptime_24h']:.0%}",
                    d.get("notes") or ""])
    return buf.getvalue()


# -- ping -------------------------------------------------------------------

def ping(ip: str, count: int = 3) -> dict:
    try:
        scanner.validate_target(ip)
    except scanner.ScopeError as exc:
        return {"ok": False, "error": str(exc)}
    try:
        out = subprocess.run(["ping", "-c", str(count), "-W", "1", ip],
                             capture_output=True, text=True, timeout=count * 2 + 5)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "error": str(exc)}
    text = out.stdout
    loss = re.search(r"(\d+)% packet loss", text)
    rtt = re.search(r"=\s*[\d.]+/([\d.]+)/", text)  # min/avg/max
    return {
        "ok": True, "ip": ip,
        "loss": int(loss.group(1)) if loss else None,
        "avg_ms": float(rtt.group(1)) if rtt else None,
        "reachable": bool(loss and int(loss.group(1)) < 100),
        "raw": text.strip(),
    }


# -- network info -----------------------------------------------------------

def _cmd(args: list[str], timeout: int = 5) -> str:
    try:
        return subprocess.run(args, capture_output=True, text=True,
                              timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def dns_servers() -> list[str]:
    resolv = _cmd(["resolvectl", "dns"]) or _cmd(["cat", "/etc/resolv.conf"])
    return sorted(set(re.findall(r"(\d+\.\d+\.\d+\.\d+)", resolv)))


def parse_link_dns(text: str) -> list[str]:
    """IPv4 resolvers from `resolvectl dns <iface>` ("Link 2 (wlp1s0): a b")."""
    return sorted(set(re.findall(r"(?<![\d.])(\d+\.\d+\.\d+\.\d+)(?![\d.])",
                                 text.split(":", 1)[-1])))


def route_dns() -> list[str]:
    """
    Resolvers of the interface that carries the default route only. The
    whole-system list also has VPN/container links (tailscale0, docker0...),
    which come and go and would look like a DNS hijack every time.
    Without systemd-resolved, /etc/resolv.conf is the only (stable) answer.
    """
    m = re.search(r"default via \S+ dev (\S+)", _cmd(["ip", "route", "show", "default"]))
    if m:
        own = parse_link_dns(_cmd(["resolvectl", "dns", m.group(1)]))
        if own:
            return own
    return sorted(set(re.findall(r"(\d+\.\d+\.\d+\.\d+)", _cmd(["cat", "/etc/resolv.conf"]))))


def netinfo(include_public: bool = True) -> dict:
    info: dict = {"local_ip": None, "cidr": None, "gateway": None,
                  "dns": [], "ssid": None, "iface": None,
                  "public_ip": None, "isp": None, "location": None}

    # Gateway + interface
    route = _cmd(["ip", "route", "show", "default"])
    m = re.search(r"default via (\S+) dev (\S+)", route)
    if m:
        info["gateway"] = m.group(1)
        info["iface"] = m.group(2)

    # Local IP + CIDR for that interface
    addr = _cmd(["ip", "-o", "-4", "addr", "show"])
    for line in addr.splitlines():
        parts = line.split()
        if info["iface"] and info["iface"] in parts and "inet" in parts:
            cidr = parts[parts.index("inet") + 1]
            info["local_ip"] = cidr.split("/")[0]
            info["cidr"] = cidr
            break

    info["dns"] = dns_servers()

    # WiFi SSID — `iw` is instant and reliable; nmcli as a fallback.
    ssid = ""
    if info["iface"]:
        link = _cmd(["iw", "dev", info["iface"], "link"])
        m2 = re.search(r"SSID:\s*(.+)", link)
        if m2:
            ssid = m2.group(1).strip()
    if not ssid:
        nm = _cmd(["nmcli", "-t", "-f", "active,ssid", "dev", "wifi"], timeout=8)
        for line in nm.splitlines():
            if line.startswith("yes:"):
                ssid = line.split(":", 1)[1]
                break
    info["ssid"] = ssid or None

    # Public IP + ISP (one external request)
    if include_public:
        try:
            req = urllib.request.Request("https://ipinfo.io/json",
                                         headers={"User-Agent": "NetAudit/1.0"})
            with urllib.request.urlopen(req, timeout=6) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            info["public_ip"] = data.get("ip")
            info["isp"] = data.get("org")
            loc = ", ".join(x for x in (data.get("city"), data.get("region"),
                                        data.get("country")) if x)
            info["location"] = loc or None
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            pass

    return info
