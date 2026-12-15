"""
Network security posture report.

Pulls everything NetAudit already knows into one document: the grade, a
service-exposure matrix (which devices offer remote admin, file sharing,
databases, cameras...), device hygiene, the LAN attack watch, recent security
events, internet reliability and a ranked action plan. `build()` is pure so
it's easy to test; app.py feeds it and serves it as JSON (/api/report) and as
a printable page (/report).

Nothing here touches the network.
"""

from __future__ import annotations

import time

WEEK = 7 * 86400

# port -> (category, service name). Ports a home network should know about.
EXPOSURE = {
    22: ("remote", "SSH"), 23: ("remote", "Telnet"), 2323: ("remote", "Telnet (alt)"),
    3389: ("remote", "RDP"), 5900: ("remote", "VNC"), 5901: ("remote", "VNC"),
    5902: ("remote", "VNC"), 5985: ("remote", "WinRM"), 5986: ("remote", "WinRM (TLS)"),
    7547: ("remote", "TR-069 ISP management"),
    21: ("files", "FTP"), 139: ("files", "NetBIOS/SMB"), 445: ("files", "SMB"),
    2049: ("files", "NFS"), 548: ("files", "AFP"), 873: ("files", "rsync"),
    111: ("files", "RPC portmapper"),
    1433: ("database", "MS SQL"), 1521: ("database", "Oracle"), 3306: ("database", "MySQL"),
    5432: ("database", "PostgreSQL"), 5984: ("database", "CouchDB"), 6379: ("database", "Redis"),
    9200: ("database", "Elasticsearch"), 11211: ("database", "Memcached"),
    27017: ("database", "MongoDB"),
    554: ("camera", "RTSP video"), 8554: ("camera", "RTSP video"), 1935: ("camera", "RTMP video"),
    37777: ("camera", "Dahua DVR"), 34567: ("camera", "XMEye DVR"),
    80: ("web", "HTTP"), 81: ("web", "HTTP"), 443: ("web", "HTTPS"), 8000: ("web", "HTTP"),
    8008: ("web", "HTTP"), 8080: ("web", "HTTP"), 8443: ("web", "HTTPS"), 8888: ("web", "HTTP"),
    9443: ("web", "HTTPS"),
    1883: ("iot", "MQTT (plain)"), 8883: ("iot", "MQTT (TLS)"), 8123: ("iot", "Home Assistant"),
    5683: ("iot", "CoAP"), 1900: ("iot", "UPnP"),
    515: ("print", "LPD"), 631: ("print", "IPP"), 9100: ("print", "raw printing"),
}
CATEGORIES = [
    ("remote", "Remote admin", "Anyone on the LAN can try to log in. Use keys/strong passwords, "
                               "turn off what you don't use, never Telnet."),
    ("files", "File sharing", "Shares can leak files or spread ransomware. Require passwords "
                              "and SMB signing; switch off FTP."),
    ("database", "Databases", "Databases should rarely listen on the LAN. Bind them to "
                              "localhost or require authentication."),
    ("camera", "Cameras / video", "Video streams are often unauthenticated. Set passwords "
                                  "and update firmware."),
    ("iot", "Smart home / IoT", "Plain MQTT and UPnP let other devices listen in or open "
                                "ports. Prefer TLS and turn UPnP off."),
    ("print", "Printing", "Printers are rarely patched. Keep their firmware current."),
    ("web", "Web interfaces", "Admin pages over plain HTTP send passwords in the clear."),
]
# Services that are a problem on their own, whatever version runs.
RISKY = {23, 2323, 21, 5900, 5901, 5902, 6379, 9200, 11211, 27017, 1883, 7547, 37777, 34567}

_SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def exposure(devs: list[dict]) -> list[dict]:
    """[{category, label, advice, services: [{port, service, devices: [...]}]}]."""
    by_port: dict[int, list[dict]] = {}
    for d in devs:
        for p in d.get("open_ports") or []:
            if p in EXPOSURE:
                by_port.setdefault(p, []).append(
                    {"key": d["key"], "name": d["name"], "ip": d.get("ip"),
                     "online": d.get("online", True)})
    out = []
    for cat, label, advice in CATEGORIES:
        services = [{"port": p, "service": EXPOSURE[p][1], "risky": p in RISKY,
                     "devices": sorted(by_port[p], key=lambda x: x["ip"] or "")}
                    for p in sorted(by_port) if EXPOSURE[p][0] == cat]
        if services:
            out.append({"category": cat, "label": label, "advice": advice,
                        "services": services,
                        "device_count": len({x["key"] for s in services for x in s["devices"]})})
    return out


def hygiene(devs: list[dict], baseline: float | None, now: float) -> dict:
    online = [d for d in devs if d.get("online", True)]
    unknown = [d for d in devs if d.get("type") == "unknown" and not d.get("custom_name")]
    unnamed = [d for d in devs if not d.get("custom_name")]
    new_week = [d for d in devs if baseline and (d.get("first_seen") or 0) > baseline
                and now - (d.get("first_seen") or 0) < WEEK]
    never = [d for d in online if d.get("ports_state") == "never"]
    stale = [d for d in online if d.get("ports_state") == "stale"]
    brief = lambda ds: [{"key": d["key"], "name": d["name"], "ip": d.get("ip"),  # noqa: E731
                         "vendor": d.get("vendor")} for d in ds]
    return {
        "total": len(devs), "online": len(online),
        "unknown": brief(unknown), "unnamed": len(unnamed),
        "randomized": sum(1 for d in devs if d.get("randomized")),
        "new_week": brief(new_week),
        "never_scanned": brief(never), "stale_ports": len(stale),
        "labelled_pct": round(100 * (len(devs) - len(unnamed)) / len(devs)) if devs else 0,
    }


SECURITY_EVENTS = {"new_device", "new_port", "mac_change", "ip_conflict", "gateway_mac_change",
                   "arp_spoof", "mac_multi_ip", "dns_change", "bt_crowd"}


def actions(ov: dict, expo: list[dict], hyg: dict, guard_status: dict,
            router: dict | None) -> list[dict]:
    """A ranked to-do list, one item per distinct problem (grouped across devices)."""
    items: dict[str, dict] = {}

    def add(sev, title, why, where=None):
        it = items.setdefault(title, {"severity": sev, "title": title, "why": why, "where": []})
        if _SEV[sev] < _SEV[it["severity"]]:
            it["severity"] = sev
        if where and where not in it["where"]:
            it["where"].append(where)

    for f in guard_status.get("findings") or []:
        add(f["severity"], f["title"], f.get("advice") or "")
    for f in ov.get("findings") or []:
        if f.get("source") == "guard":
            continue
        where = f"{f['name']} ({f['ip']}:{f['port']})" if f.get("port") else f"{f['name']} ({f['ip']})"
        add(f["severity"], f["title"], f.get("advice") or "", where)
    for cat in expo:
        for s in cat["services"]:
            if s["risky"]:
                for dv in s["devices"]:
                    add("medium", f"{s['service']} is open on the network", cat["advice"],
                        f"{dv['name']} ({dv['ip']}:{s['port']})")
    if hyg["unknown"]:
        add("medium", f"Identify {len(hyg['unknown'])} unknown device"
                      f"{'s' if len(hyg['unknown']) != 1 else ''}",
            "You can't secure what you can't name. Open each one, work out what it is and "
            "label it, or block it at the router if it isn't yours.")
    if hyg["never_scanned"]:
        add("low", f"Check ports on {len(hyg['never_scanned'])} device"
                   f"{'s' if len(hyg['never_scanned']) != 1 else ''} never scanned",
            "Their risk is unknown until their ports are checked. The background "
            "refresh gets to them one per sweep, or run a full scan.")
    for f in (router or {}).get("findings") or []:
        if f["severity"] != "info":
            add(f["severity"], f["title"], f.get("advice") or "", "router")
    return sorted(items.values(), key=lambda i: (_SEV[i["severity"]], -len(i["where"])))


def internet_summary(log: dict, now: float) -> dict:
    lo = now - WEEK
    outs = [o for o in log.get("outages") or [] if (o.get("end") or now) > lo]
    down = sum((o.get("end") or now) - max(o.get("start") or lo, lo) for o in outs)
    return {"outages_week": len(outs), "downtime_week_s": round(down),
            "availability_week": round(max(0.0, 1 - down / WEEK), 4),
            "watching": log.get("state") is not None}


def build(devs: list[dict], ov: dict, guard_status: dict, events: list[dict],
          internet_log: dict, scans: list[dict], *, baseline: float | None = None,
          router: dict | None = None, network: dict | None = None,
          now: float | None = None) -> dict:
    now = now or time.time()
    expo = exposure(devs)
    hyg = hygiene(devs, baseline, now)
    sec_events = [e for e in events if e.get("type") in SECURITY_EVENTS
                  and (e.get("ts") or 0) > now - WEEK]
    sec_events.sort(key=lambda e: e.get("ts") or 0, reverse=True)
    acts = actions(ov, expo, hyg, guard_status, router)
    return {
        "generated": now,
        "network": network or {},
        "grade": ov.get("grade"),
        "score": ov.get("score"),
        "by_severity": ov.get("by_severity"),
        "findings": ov.get("findings") or [],
        "cves": ov.get("cves", 0),
        "open_ports": ov.get("open_ports", 0),
        "exposure": expo,
        "hygiene": hyg,
        "guard": guard_status,
        "events_week": sec_events[:100],
        "event_counts": {t: sum(1 for e in sec_events if e["type"] == t)
                         for t in sorted({e["type"] for e in sec_events})},
        "internet": internet_summary(internet_log, now),
        "router": router,
        "audits": [{"scan_id": s.get("scan_id"), "saved_at": s.get("saved_at"),
                    "target": s.get("target"), "summary": s.get("summary")}
                   for s in scans[:10]],
        "actions": acts,
    }
