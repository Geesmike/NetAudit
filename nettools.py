"""
On-demand network diagnostics for NetAudit: internet check + outage log, DNS
lookup, traceroute and a read-only check of the router's UPnP port forwards.

External calls here are flagged in CLAUDE.md. The internet check connects to
1.1.1.1 / 8.8.8.8 and resolves one name; DNS lookups go to the resolvers this
machine already uses; traceroute accepts a private address or the fixed
"internet" preset, never an arbitrary public host, so the scope lock holds. The
router check only ever talks to the default gateway on the LAN.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import time
from urllib.parse import urljoin, urlparse

import devices
import lanid
import monitor
import scanner

DATA_DIR = monitor.DATA_DIR
LOG_FILE = os.path.join(DATA_DIR, "internet_log.json")
MAX_OUTAGES = 200
FAIL_LIMIT = 2              # consecutive failed checks before declaring an outage
PROBE_HOSTS = (("1.1.1.1", 443), ("8.8.8.8", 53))
PROBE_NAME = "one.one.one.one"
INTERNET_PRESET = "1.1.1.1"
MAX_MAPPINGS = 64


def default_gateway() -> str | None:
    m = re.search(r"default via (\S+)", devices._cmd(["ip", "route", "show", "default"]))
    return m.group(1) if m else None


# ---------------------------------------------------------------------------
# Internet check + outage log
# ---------------------------------------------------------------------------

def _tcp_ms(host: str, port: int, timeout: float = 3.0) -> float | None:
    start = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return round((time.time() - start) * 1000, 1)
    except OSError:
        return None


def _dns_ok(name: str = PROBE_NAME) -> bool:
    try:
        return bool(socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP))
    except OSError:
        return False


def classify(gateway_up: bool | None, wan_ms: float | None, dns_ok: bool) -> tuple[str, str | None]:
    """(state, cause). A silent gateway alone proves nothing: some drop pings."""
    if wan_ms is not None:
        return ("ok", None) if dns_ok else ("degraded", "DNS is not resolving")
    if gateway_up is False:
        return "down", "can't reach the router"
    return "down", "router is up but the internet is unreachable (likely the ISP)"


def check_internet(gateway: str | None) -> dict:
    gw_up = devices.ping(gateway, count=1).get("reachable") if gateway else None
    wan = {f"{h}:{p}": _tcp_ms(h, p) for h, p in PROBE_HOSTS}
    best = min((v for v in wan.values() if v is not None), default=None)
    dns_ok = _dns_ok()
    state, cause = classify(gw_up, best, dns_ok)
    return {"ts": time.time(), "state": state, "cause": cause, "gateway": gateway,
            "gateway_up": gw_up, "wan_ms": best, "wan": wan, "dns_ok": dns_ok}


def load_log() -> dict:
    try:
        with open(LOG_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {"state": None, "fails": 0, "first_fail": None, "outages": []}


def save_log(log: dict) -> None:
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    tmp = LOG_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(log, fh)
    os.replace(tmp, LOG_FILE)


def fold_check(log: dict, check: dict) -> str | None:
    """Fold one check into the log. Returns "internet_down" / "internet_up" on a change."""
    now = check["ts"]
    outages = log.setdefault("outages", [])
    if check["state"] == "ok":
        log.update(fails=0, first_fail=None, state="ok")
        if outages and outages[-1].get("end") is None:
            outages[-1]["end"] = now
            return "internet_up"
        return None
    log["fails"] = log.get("fails", 0) + 1
    log["first_fail"] = log.get("first_fail") or now
    if log["fails"] < FAIL_LIMIT or (outages and outages[-1].get("end") is None):
        return None
    log["state"] = check["state"]
    outages.append({"start": log["first_fail"], "end": None, "cause": check["cause"]})
    del outages[:-MAX_OUTAGES]
    return "internet_down"


def watch_internet(check: dict) -> list[dict]:
    """Record a check in the outage log, returning any change event it raised."""
    log = load_log()
    change = fold_check(log, check)
    try:
        save_log(log)
    except OSError:
        pass   # a persistence failure must never break a sweep
    if not change:
        return []
    detail = check["cause"] if change == "internet_down" else "back online"
    ev = monitor.make_event(change, "", {"ip": None, "hostname": "Internet"}, detail or "",
                            check["ts"])
    monitor.add_events([ev])
    return [ev]


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

_HOSTNAME = re.compile(r"^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62}\.)*[a-z0-9_-]{0,63}\.?$", re.I)


def _dns_query(server: str, name: str, qtype: int, timeout: float = 2.0) -> dict:
    query = bytearray(lanid.build_query([(name, qtype)]))
    query[:4] = struct.pack("!HH", int(time.time() * 1000) & 0xFFFF, 0x0100)   # id, RD=1
    start = time.time()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((server, 53))    # only accept replies from this server
            sock.send(bytes(query))
            data = sock.recv(4096)
    except OSError as exc:
        return {"server": server, "answers": [], "ms": None, "error": str(exc) or "no reply"}
    rcode = data[3] & 0x0F if len(data) >= 4 else 2
    answers = [d for _n, t, d in lanid.parse_message(data) if t == qtype and isinstance(d, str)]
    return {"server": server, "answers": sorted(set(answers)),
            "ms": round((time.time() - start) * 1000, 1),
            "error": {0: None, 2: "server failure", 3: "no such name",
                      5: "refused"}.get(rcode, f"rcode {rcode}")}


def dns_lookup(name: str, servers: list[str] | None = None) -> dict:
    """Ask each configured resolver directly, so one that disagrees or lags stands out."""
    name = (name or "").strip()
    try:
        addr = ipaddress.ip_address(name)
    except ValueError:
        addr = None
    if addr is not None and addr.version != 4:
        return {"error": "Only IPv4 addresses are supported."}
    if addr is None and not _HOSTNAME.match(name):
        return {"error": f"Not a valid hostname: {name!r}"}
    if servers is None:
        # A private address means nothing to an outside resolver, and shouldn't
        # be sent to one: only the router can know its name.
        private = addr is not None and _is_private_wan(name)
        servers = [s for s in [default_gateway()] if s] if private else devices.dns_servers()
    if not servers:
        return {"error": "No DNS servers configured."}
    qname, qtype, kind = (lanid._reverse_name(name), lanid.T_PTR, "reverse") if addr \
        else (name, lanid.T_A, "forward")
    return {"name": name, "kind": kind,
            "results": [_dns_query(s, qname, qtype) for s in servers]}


# ---------------------------------------------------------------------------
# Traceroute
# ---------------------------------------------------------------------------

def parse_tracepath(text: str) -> list[dict]:
    """One entry per hop number, keeping the first address that answered it."""
    hops: dict[int, dict] = {}
    for line in text.splitlines():
        m = re.match(r"\s*(\d+)\??:\s+(\S+)(.*)", line)
        if not m or m.group(2) == "[LOCALHOST]":
            continue
        num = int(m.group(1))
        hop = hops.setdefault(num, {"hop": num, "ip": None, "ms": None})
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", m.group(2)) and not hop["ip"]:
            hop["ip"] = m.group(2)
            ms = re.search(r"([\d.]+)ms", m.group(3))
            hop["ms"] = float(ms.group(1)) if ms else None
    return [hops[n] for n in sorted(hops)]


def traceroute(target: str, max_hops: int = 16) -> dict:
    target = (target or "").strip()
    if target == "internet":
        ip = INTERNET_PRESET
    else:
        if "/" in target or "-" in target:
            return {"error": "Traceroute takes a single address."}
        try:
            ip = scanner.validate_target(target)
        except scanner.ScopeError as exc:
            return {"error": str(exc)}
    try:
        out = subprocess.run(["tracepath", "-n", "-m", str(max_hops), ip],
                             capture_output=True, text=True, timeout=90)
    except subprocess.TimeoutExpired as exc:
        partial = exc.stdout or ""
        if isinstance(partial, bytes):
            partial = partial.decode("utf-8", "replace")
        return {"target": ip, "hops": parse_tracepath(partial), "partial": True}
    except OSError:
        return {"error": "tracepath is not installed (package iputils-tracepath)."}
    return {"target": ip, "hops": parse_tracepath(out.stdout)}


# ---------------------------------------------------------------------------
# Router check: read-only UPnP IGD queries against the default gateway
# ---------------------------------------------------------------------------

_IGD_SERVICE = re.compile(r"urn:schemas-upnp-org:service:WAN(?:IP|PPP)Connection:\d")


def find_wan_service(xml: str, base: str) -> tuple[str, str] | None:
    """(service type, absolute control URL) of the WAN connection service, if any."""
    for block in re.findall(r"<service>(.*?)</service>", xml, re.S):
        stype = _IGD_SERVICE.search(block)
        ctrl = re.search(r"<controlURL>\s*([^<]+?)\s*</controlURL>", block)
        if stype and ctrl:
            return stype.group(0), urljoin(base, ctrl.group(1))
    return None


def _xml_field(xml: str, name: str) -> str | None:
    m = re.search(rf"<{name}>\s*([^<]*?)\s*</{name}>", xml)
    return m.group(1) if m else None


def parse_mapping(xml: str) -> dict:
    ext, inner = _xml_field(xml, "NewExternalPort"), _xml_field(xml, "NewInternalPort")
    return {"external_port": int(ext) if (ext or "").isdigit() else ext,
            "protocol": _xml_field(xml, "NewProtocol"),
            "internal_ip": _xml_field(xml, "NewInternalClient"),
            "internal_port": int(inner) if (inner or "").isdigit() else inner,
            "description": _xml_field(xml, "NewPortMappingDescription"),
            "enabled": _xml_field(xml, "NewEnabled") != "0"}


def _gateway_http(gw: str, url: str, *, soap: tuple[str, str, str] | None = None) -> tuple[int, str] | None:
    """GET a URL, or POST a SOAP action, on the gateway itself and nowhere else."""
    u = urlparse(url)
    if u.scheme != "http" or u.hostname != gw:
        return None
    try:
        conn = http.client.HTTPConnection(gw, u.port or 80, timeout=4)
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        if soap:
            stype, action, args = soap
            body = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                    's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                    f'<u:{action} xmlns:u="{stype}">{args}</u:{action}></s:Body></s:Envelope>')
            conn.request("POST", path, body=body, headers={
                "Content-Type": 'text/xml; charset="utf-8"',
                "SOAPAction": f'"{stype}#{action}"', "User-Agent": "NetAudit/1.0"})
        else:
            conn.request("GET", path, headers={"User-Agent": "NetAudit/1.0"})
        resp = conn.getresponse()
        out = resp.status, resp.read(131072).decode("utf-8", "replace")
        conn.close()
        return out
    except (OSError, http.client.HTTPException, ValueError):
        return None


def _gateway_locations(gw: str, timeout: float = 2.5) -> list[str]:
    locations: list[str] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("", 0))
            sock.settimeout(0.25)
            sock.sendto(lanid._msearch(gw), (gw, lanid.SSDP_ADDR[1]))
            sock.sendto(lanid._msearch(lanid.SSDP_ADDR[0]), lanid.SSDP_ADDR)
            deadline = time.time() + timeout
            while time.time() < deadline:
                try:
                    data, (src, _port) = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                loc = lanid.parse_ssdp_response(data).get("location")
                if src == gw and loc and loc not in locations:
                    locations.append(loc)
    except OSError:
        pass
    return locations[:6]


def _is_private_wan(ip: str | None) -> bool:
    try:
        return bool(ip) and scanner._is_private(ipaddress.ip_network(ip))
    except ValueError:
        return False


def router_findings(res: dict) -> list[dict]:
    out = []
    behind_nat = _is_private_wan(res["external_ip"])
    if res["igd"]:
        out.append({"severity": "low", "title": "UPnP port mapping is enabled",
                    "advice": "Any device on your network can open ports to the internet "
                              "without asking. Turn it off unless a game or app needs it."})
    for m in [m for m in res["mappings"] if m.get("enabled", True)]:
        reach = ("Your ISP's address sharing probably blocks it from the internet for now."
                 if behind_nat else "This service may be reachable from the internet.")
        out.append({"severity": "low" if behind_nat else "medium",
                    "title": f"Port {m['external_port']}/{m['protocol']} is forwarded to "
                             f"{m['internal_ip']}:{m['internal_port']}",
                    "advice": f"{reach} Remove the forward if you don't recognise it "
                              f"({m['description'] or 'no description'})."})
    if behind_nat:
        out.append({"severity": "info", "title": f"The router's WAN address {res['external_ip']} is private",
                    "advice": "You're behind double NAT or your ISP's CGNAT, so port forwards "
                              "on this router probably won't reach the internet."})
    return out


def router_check(gateway: str) -> dict:
    """
    Ask the gateway what it forwards from the internet. Read-only: only the IGD
    Get* actions are ever sent, so no mapping can be added or removed.
    """
    scanner.validate_target(gateway)
    res: dict = {"gateway": gateway, "ssdp": False, "igd": False, "external_ip": None,
                 "mappings": [], "findings": []}
    service = None
    for loc in _gateway_locations(gateway):
        res["ssdp"] = True
        got = _gateway_http(gateway, loc)
        if got and got[0] == 200:
            service = find_wan_service(got[1], loc)
            if service:
                break
    if service:
        stype, ctrl = service
        res["igd"] = True
        got = _gateway_http(gateway, ctrl, soap=(stype, "GetExternalIPAddress", ""))
        if got and got[0] == 200:
            res["external_ip"] = _xml_field(got[1], "NewExternalIPAddress")
        for i in range(MAX_MAPPINGS):
            got = _gateway_http(gateway, ctrl, soap=(
                stype, "GetGenericPortMappingEntry",
                f"<NewPortMappingIndex>{i}</NewPortMappingIndex>"))
            if not got or got[0] != 200:
                break   # 713 SpecifiedArrayIndexInvalid = end of the table
            res["mappings"].append(parse_mapping(got[1]))
    res["findings"] = router_findings(res)
    return res
