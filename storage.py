"""
Scan persistence + diffing for NetAudit.

Completed scans are written to data/scans/<scan_id>.json so they survive
restarts and can be compared over time. diff_scans() reports what changed
between two scans of (ideally) the same target: hosts that appeared or
vanished, ports opened or closed, and newly-reported CVEs — the signal that
matters most for spotting drift or compromise.
"""

from __future__ import annotations

import json
import os
import time

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
SCANS_DIR = os.path.join(DATA_DIR, "scans")
MAX_SCANS = 100   # keep the newest N; older ones are pruned


def _ensure_dir() -> None:
    os.makedirs(SCANS_DIR, exist_ok=True)


def save_scan(record: dict) -> None:
    """Persist a finished scan record (must contain 'scan_id')."""
    sid = record.get("scan_id")
    if not sid:
        return
    _ensure_dir()
    record = dict(record)
    record.setdefault("saved_at", time.time())
    tmp = os.path.join(SCANS_DIR, sid + ".json.tmp")
    final = os.path.join(SCANS_DIR, sid + ".json")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(record, fh)
    os.replace(tmp, final)
    _prune()


def _prune() -> None:
    try:
        files = [os.path.join(SCANS_DIR, f) for f in os.listdir(SCANS_DIR)
                 if f.endswith(".json")]
    except OSError:
        return
    files.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    for stale in files[MAX_SCANS:]:
        try:
            os.remove(stale)
        except OSError:
            pass


def load_scan(scan_id: str) -> dict | None:
    path = os.path.join(SCANS_DIR, scan_id + ".json")
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def list_scans() -> list[dict]:
    """Return lightweight summaries of saved scans, newest first."""
    _ensure_dir()
    out = []
    try:
        names = [f for f in os.listdir(SCANS_DIR) if f.endswith(".json")]
    except OSError:
        return out
    for name in names:
        rec = load_scan(name[:-5])
        if not rec:
            continue
        res = rec.get("result") or {}
        out.append({
            "scan_id": rec.get("scan_id"),
            "target": (rec.get("meta") or {}).get("target"),
            "profile": (rec.get("meta") or {}).get("profile"),
            "saved_at": rec.get("saved_at"),
            "elapsed": rec.get("elapsed"),
            "summary": res.get("summary"),
        })
    out.sort(key=lambda r: r.get("saved_at") or 0, reverse=True)
    return out


# ---------------------------------------------------------------------------
# Diffing
# ---------------------------------------------------------------------------

def _port_map(result: dict) -> dict[str, dict[int, dict]]:
    """{ip: {port_number: port_obj}} for a scan result."""
    hosts = {}
    for host in (result or {}).get("hosts", []):
        hosts[host["ip"]] = {p["port"]: p for p in host.get("ports", [])}
    return hosts


def _cve_ids(port: dict) -> set[str]:
    return {c["id"] for c in port.get("cves", []) if c.get("id")}


def diff_scans(base: dict, head: dict) -> dict:
    """
    Compare two saved scan records (base = older, head = newer).
    Returns a structured description of what changed.
    """
    base_res = base.get("result") or {}
    head_res = head.get("result") or {}
    bmap = _port_map(base_res)
    hmap = _port_map(head_res)

    base_ips = set(bmap)
    head_ips = set(hmap)

    new_hosts = sorted(head_ips - base_ips)
    gone_hosts = sorted(base_ips - head_ips)

    host_changes = []
    for ip in sorted(base_ips & head_ips):
        bports = bmap[ip]
        hports = hmap[ip]
        opened = sorted(set(hports) - set(bports))
        closed = sorted(set(bports) - set(hports))

        new_ports = [{
            "port": p, "service": hports[p].get("service"),
            "severity": hports[p].get("severity", "info"),
        } for p in opened]
        closed_ports = [{
            "port": p, "service": bports[p].get("service"),
        } for p in closed]

        # New CVEs on ports present in both scans
        new_cves = []
        for p in set(bports) & set(hports):
            added = _cve_ids(hports[p]) - _cve_ids(bports[p])
            for cve in hports[p].get("cves", []):
                if cve.get("id") in added:
                    new_cves.append({"port": p, "id": cve["id"],
                                     "cvss": cve.get("cvss", 0)})

        if new_ports or closed_ports or new_cves:
            host_changes.append({
                "ip": ip,
                "new_ports": new_ports,
                "closed_ports": closed_ports,
                "new_cves": sorted(new_cves, key=lambda c: c["cvss"], reverse=True),
            })

    return {
        "base": {"scan_id": base.get("scan_id"), "saved_at": base.get("saved_at"),
                 "target": (base.get("meta") or {}).get("target")},
        "head": {"scan_id": head.get("scan_id"), "saved_at": head.get("saved_at"),
                 "target": (head.get("meta") or {}).get("target")},
        "new_hosts": [{"ip": ip, "ports": sorted(hmap[ip])} for ip in new_hosts],
        "gone_hosts": gone_hosts,
        "host_changes": host_changes,
        "changed": bool(new_hosts or gone_hosts or host_changes),
    }


def latest_two_for_target(target: str) -> tuple[dict | None, dict | None]:
    """Return (base, head) = the two most recent scans of a target."""
    matching = [s for s in list_scans() if s.get("target") == target]
    if len(matching) < 2:
        return None, None
    head = load_scan(matching[0]["scan_id"])
    base = load_scan(matching[1]["scan_id"])
    return base, head
