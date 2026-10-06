"""
Device inventory, labelling, detail and network-info for NetAudit's
Fing-style device view.

- Merges the monitor's known-device store with the most recent saved scan so
  the device list is populated whether you've scanned, monitored, or both.
- Enriches each device with manufacturer (OUI), a guessed type + icon, and
  any custom name/notes you've saved.
- Provides per-device detail (ports, services, CVEs, history) and a ping tool.
- Gathers network info (gateway, local + public IP, ISP, DNS, WiFi SSID).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request

import identify
import monitor
import oui
import scanner
import storage

DATA_DIR = monitor.DATA_DIR
LABELS_FILE = os.path.join(DATA_DIR, "device_labels.json")
# Per-device port-scan results: {key: {"ports": [portobj,...], "severity": str, "ts": float}}
# Written by both the full network scan and on-demand single-device scans, so
# each device keeps its own freshest ports regardless of what was scanned last.
DEVICE_PORTS_FILE = os.path.join(DATA_DIR, "device_ports.json")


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


def record_host_ports(hosts: list[dict]) -> None:
    """Persist each scanned host's ports into the per-device store."""
    store = load_device_ports()
    now = time.time()
    for h in hosts:
        key = dev_key(h.get("mac"), h.get("ip"))
        if not key:
            continue
        store[key] = {"ports": h.get("ports", []),
                      "severity": h.get("severity", "info"), "ts": now}
    save_device_ports(store)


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


def dev_key(mac: str | None, ip: str | None) -> str:
    return ((mac or ip) or "").lower()


def set_label(key: str, name: str = "", notes: str = "",
              type_override: str = "") -> dict:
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


# -- enrichment -------------------------------------------------------------

def _port_ints(entry: dict, scan_host: dict | None) -> list[int]:
    ports = entry.get("ports")
    if ports and isinstance(ports[0], dict):
        return [p["port"] for p in ports]
    if scan_host:
        return [p["port"] for p in scan_host.get("ports", [])]
    return list(ports) if ports else []


def enrich(entry: dict, gateway: str | None = None,
           scan_host: dict | None = None, labels: dict | None = None) -> dict:
    labels = load_labels() if labels is None else labels
    mac, ip = entry.get("mac"), entry.get("ip")
    key = dev_key(mac, ip)
    lab = labels.get(key, {})

    port_ints = _port_ints(entry, scan_host)
    vend = oui.vendor(mac)
    tkey = lab.get("type") or identify.guess_type(
        vend, entry.get("hostname"), port_ints, ip, gateway)
    desc = identify.describe(tkey)
    name = lab.get("name") or entry.get("hostname") or vend or ip

    out = dict(entry)
    out.update(desc)
    out.update({
        "key": key,
        "vendor": vend,
        "name": name,
        "custom_name": bool(lab.get("name")),
        "notes": lab.get("notes", ""),
        "open_ports": port_ints,
        "online": entry.get("online", True),
    })
    return out


def _latest_scan_map() -> dict[str, dict]:
    # Only full (multi-host) scans seed the ports fallback. A single-IP scan
    # (e.g. "Scan gateway only" or an on-demand device scan) must NOT become
    # the fallback, or it would wipe ports for every other device.
    for s in storage.list_scans():  # newest first
        target = s.get("target") or ""
        if "/" not in target and "-" not in target:
            continue  # single address — skip
        rec = storage.load_scan(s["scan_id"])
        if rec:
            return {h["ip"]: h for h in (rec.get("result") or {}).get("hosts", [])}
    return {}


def upsert_discovered(devs: list[dict]) -> int:
    """
    Merge discovery results (ip/mac/vendor/hostname) into the monitor's
    known-devices store — updating last_seen/online and adding new devices —
    without emitting change events or notifications. Used by discovery-only
    scans so the device list populates without a port scan.
    """
    known = monitor.load_known()
    kmap = known.get("devices", {})
    now = time.time()
    for d in devs:
        key = dev_key(d.get("mac"), d.get("ip"))
        if not key:
            continue
        if key in kmap:
            e = kmap[key]
            e["last_seen"] = now
            e["online"] = True
            if d.get("ip"):
                e["ip"] = d["ip"]
            for f in ("hostname", "vendor", "mac"):
                if d.get(f) and not e.get(f):
                    e[f] = d[f]
        else:
            kmap[key] = {"ip": d.get("ip"), "mac": d.get("mac"),
                         "vendor": d.get("vendor"), "hostname": d.get("hostname"),
                         "first_seen": now, "last_seen": now,
                         "online": True, "ports": None}
    known["devices"] = kmap
    known["updated"] = now
    monitor.save_known(known)
    return len(kmap)


def inventory(gateway: str | None = None) -> list[dict]:
    """Merged, enriched device list from the monitor store + per-device ports."""
    labels = load_labels()
    latest = _latest_scan_map()
    port_store = load_device_ports()
    known = monitor.load_known().get("devices", {})

    merged: dict[str, dict] = {}
    for k, e in known.items():
        merged[k] = dict(e)
    for ip, host in latest.items():
        k = dev_key(host.get("mac"), ip)
        if k not in merged:
            merged[k] = {"ip": ip, "mac": host.get("mac"),
                         "hostname": host.get("hostname"),
                         "vendor": host.get("vendor"),
                         "first_seen": None, "last_seen": None,
                         "online": True, "ports": None}

    out = []
    for e in merged.values():
        key = dev_key(e.get("mac"), e.get("ip"))
        # Prefer the per-device port store; fall back to the latest full scan.
        sp = port_store.get(key)
        scan_host = {"ports": sp["ports"]} if sp else latest.get(e.get("ip"))
        out.append(enrich(e, gateway, scan_host, labels))
    out.sort(key=lambda d: tuple(int(o) for o in (d.get("ip") or "0").split(".")
                                 if o.isdigit()) or (0,))
    return out


def get_device(key: str, gateway: str | None = None) -> dict | None:
    for d in inventory(gateway):
        if d["key"] == key:
            # Full port objects (service/version/CVEs): per-device store first,
            # else the latest full scan.
            sp = load_device_ports().get(key)
            if sp:
                d["ports_detail"] = sp.get("ports", [])
                d["ports_scanned_ts"] = sp.get("ts")
            else:
                host = _latest_scan_map().get(d["ip"])
                d["ports_detail"] = host.get("ports", []) if host else []
                d["ports_scanned_ts"] = None
            d["events"] = [e for e in monitor.load_events() if e.get("ip") == d["ip"]][-20:]
            return d
    return None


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

    # DNS servers
    resolv = _cmd(["resolvectl", "dns"]) or _cmd(["cat", "/etc/resolv.conf"])
    dns = re.findall(r"(\d+\.\d+\.\d+\.\d+)", resolv)
    info["dns"] = sorted(set(dns))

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
