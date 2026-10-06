"""
LAN device identification for NetAudit: friendly names, models and services.

Two link-local protocols, stdlib only, nothing leaves the LAN:

  * mDNS / DNS-SD (port 5353). Queries are sent *unicast to each known
    device* (RFC 6762 §5.5) as well as to 224.0.0.251. Host firewalls such as
    ufw drop unicast replies to a multicast query (conntrack can't match
    them), but a reply to a direct query is ordinary ESTABLISHED traffic.
    Gives hostnames (Johns-iPhone.local), advertised services (_airplay,
    _googlecast, _ipp…), friendly names (TXT fn=) and models (md= / ty=).
  * SSDP / UPnP (port 1900). M-SEARCH sent the same two ways, then each
    responder's device-description XML is fetched — only from the
    responder's own private IP — for friendlyName / manufacturer / modelName.

Everything is best-effort: any failure yields an empty result, never raises.
"""

from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import struct
import threading
import time
from urllib.parse import urlparse

MDNS_ADDR = ("224.0.0.251", 5353)
SSDP_ADDR = ("239.255.255.250", 1900)

T_A, T_PTR, T_TXT, T_SRV = 1, 12, 16, 33

# Service types worth asking for directly (many devices don't answer the
# _services meta-query). Order = preference when picking a friendly name.
SERVICE_TYPES = [
    "_airplay._tcp", "_raop._tcp", "_googlecast._tcp", "_companion-link._tcp",
    "_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp",
    "_hap._tcp", "_homekit._tcp", "_spotify-connect._tcp", "_sonos._tcp",
    "_amzn-wplay._tcp", "_androidtvremote2._tcp", "_device-info._tcp",
    "_smb._tcp", "_afpovertcp._tcp", "_workstation._tcp", "_ssh._tcp",
    "_sftp-ssh._tcp", "_http._tcp", "_matter._tcp", "_meshcop._udp",
]

# Human-readable labels for the services we surface in the UI.
SERVICE_LABELS = {
    "_airplay._tcp": "AirPlay", "_raop._tcp": "AirPlay audio",
    "_googlecast._tcp": "Google Cast", "_companion-link._tcp": "Apple device",
    "_ipp._tcp": "Printer (IPP)", "_ipps._tcp": "Printer (IPPS)",
    "_printer._tcp": "Printer (LPD)", "_pdl-datastream._tcp": "Printer (raw)",
    "_hap._tcp": "HomeKit", "_homekit._tcp": "HomeKit",
    "_spotify-connect._tcp": "Spotify Connect", "_sonos._tcp": "Sonos",
    "_amzn-wplay._tcp": "Amazon Fire TV / Echo", "_androidtvremote2._tcp": "Android TV",
    "_device-info._tcp": "Device info", "_smb._tcp": "File sharing (SMB)",
    "_afpovertcp._tcp": "File sharing (AFP)", "_workstation._tcp": "Workstation",
    "_ssh._tcp": "SSH", "_sftp-ssh._tcp": "SFTP", "_http._tcp": "Web interface",
    "_matter._tcp": "Matter", "_meshcop._udp": "Thread border router",
}


def _is_private_ip(ip: str) -> bool:
    import scanner   # local import keeps this module importable standalone
    try:
        return scanner._is_private(ipaddress.ip_network(ip))
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# DNS wire format (just enough for mDNS answers)
# ---------------------------------------------------------------------------

def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("utf-8")[:63]
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(questions: list[tuple[str, int]]) -> bytes:
    hdr = struct.pack("!HHHHHH", 0, 0, len(questions), 0, 0, 0)
    return hdr + b"".join(_encode_name(n) + struct.pack("!HH", t, 1)
                          for n, t in questions)


def _read_name(buf: bytes, off: int) -> tuple[str, int]:
    """Decode a (possibly compressed) name; return (name, offset after it)."""
    labels: list[str] = []
    end = None
    for _ in range(128):   # bounds pointer loops in malformed packets
        if off >= len(buf):
            raise ValueError("name overruns packet")
        ln = buf[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(buf):
                raise ValueError("bad pointer")
            if end is None:
                end = off + 2
            off = ((ln & 0x3F) << 8) | buf[off + 1]
            continue
        off += 1
        labels.append(buf[off:off + ln].decode("utf-8", "replace"))
        off += ln
    else:
        raise ValueError("name too long / pointer loop")
    return ".".join(labels), (end if end is not None else off)


def _parse_txt(rdata: bytes) -> dict[str, str]:
    out, i = {}, 0
    while i < len(rdata):
        ln = rdata[i]
        item = rdata[i + 1:i + 1 + ln].decode("utf-8", "replace")
        i += 1 + ln
        if "=" in item:
            k, v = item.split("=", 1)
            out.setdefault(k.lower(), v)
    return out


def parse_message(buf: bytes) -> list[tuple[str, int, object]]:
    """Return [(name, rtype, data)] for A/PTR/TXT/SRV records in a DNS packet."""
    try:
        _id, _flags, qd, an, ns, ar = struct.unpack("!HHHHHH", buf[:12])
    except struct.error:
        return []
    off, recs = 12, []
    try:
        for _ in range(qd):
            _, off = _read_name(buf, off)
            off += 4
        for _ in range(an + ns + ar):
            name, off = _read_name(buf, off)
            rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", buf[off:off + 10])
            off += 10
            rd = off
            off += rdlen
            if off > len(buf):
                break
            if rtype == T_PTR:
                data = _read_name(buf, rd)[0]
            elif rtype == T_A and rdlen == 4:
                data = socket.inet_ntoa(buf[rd:rd + 4])
            elif rtype == T_TXT:
                data = _parse_txt(buf[rd:rd + rdlen])
            elif rtype == T_SRV and rdlen >= 7:
                port = struct.unpack("!H", buf[rd + 4:rd + 6])[0]
                data = (port, _read_name(buf, rd + 6)[0])
            else:
                continue
            recs.append((name, rtype, data))
    except (ValueError, struct.error):
        pass   # keep whatever parsed cleanly
    return recs


def _reverse_name(ip: str) -> str:
    return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"


def _strip_local(name: str | None) -> str | None:
    if not name:
        return None
    name = name.rstrip(".")
    return name[:-6] if name.lower().endswith(".local") else name


def _svc_of(instance_ptr_owner: str) -> str | None:
    """'_airplay._tcp.local' -> '_airplay._tcp'."""
    m = re.match(r"^(_[^.]+\._(?:tcp|udp))\.local\.?$", instance_ptr_owner, re.I)
    return m.group(1).lower() if m else None


# Services whose instance names are generic ("SpotifyConnect") or not a
# device name at all; never use them as the device's friendly name.
_NO_FRIENDLY = {"_spotify-connect._tcp", "_meshcop._udp", "_http._tcp", "_ssh._tcp",
                "_sftp-ssh._tcp", "_matter._tcp"}


def _friendly_from_instance(svc: str, instance: str) -> str | None:
    if svc in _NO_FRIENDLY:
        return None
    if svc == "_raop._tcp" and "@" in instance:
        instance = instance.split("@", 1)[1]           # "AABBCC@Living Room"
    if svc == "_workstation._tcp":
        instance = re.sub(r"\s*\[[0-9a-f:]+\]$", "", instance, flags=re.I)
    if svc in ("_googlecast._tcp", "_companion-link._tcp") and re.search(r"[0-9a-f]{16}", instance, re.I):
        return None                                     # uuid-ish, not friendly
    return instance.strip() or None


def fold_mdns(records: list[tuple[str, int, object]], src: str, out: dict) -> None:
    """Fold one response's records into out[ip] = {hostname, name, model, services}."""
    def slot(ip):
        return out.setdefault(ip, {"hostname": None, "name": None, "model": None,
                                   "services": set(), "_names": {}})

    host_ips: dict[str, str] = {}
    for name, rtype, data in records:
        if rtype == T_A:
            host_ips[name.lower()] = data
    info = slot(src)
    for name, rtype, data in records:
        lname = name.lower()
        if rtype == T_PTR and lname.endswith(".in-addr.arpa"):
            parts = lname[:-len(".in-addr.arpa")].split(".")
            if len(parts) == 4:
                slot(".".join(reversed(parts)))["hostname"] = _strip_local(data)
        elif rtype == T_PTR and lname == "_services._dns-sd._udp.local":
            svc = _svc_of(data)
            if svc:
                info["services"].add(svc)
        elif rtype == T_PTR:
            svc = _svc_of(name)
            if svc and data.lower().endswith(lname):
                info["services"].add(svc)
                inst = data[:-(len(name) + 1)]
                friendly = _friendly_from_instance(svc, inst)
                if friendly:
                    info["_names"].setdefault(svc, friendly)
        elif rtype == T_TXT:
            if data.get("fn"):
                info["name"] = data["fn"]
            for key in ("md", "ty", "usb_mdl", "model"):
                if data.get(key) and not info["model"]:
                    info["model"] = data[key]
        elif rtype == T_A and data == src and not info["hostname"]:
            info["hostname"] = _strip_local(name)
        elif rtype == T_SRV and not info["hostname"]:
            tgt = data[1].lower()
            if host_ips.get(tgt) in (None, src):
                info["hostname"] = _strip_local(data[1])


def _finish_mdns(out: dict) -> dict:
    for info in out.values():
        if not info["name"]:
            for svc in SERVICE_TYPES:
                if svc in info["_names"]:
                    info["name"] = info["_names"][svc]
                    break
        info.pop("_names", None)
        info["services"] = sorted(info["services"])
    return {ip: i for ip, i in out.items()
            if i["hostname"] or i["name"] or i["model"] or i["services"]}


def mdns_scan(ips: list[str], timeout: float = 2.5) -> dict[str, dict]:
    out: dict[str, dict] = {}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return {}
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        sock.bind(("", 0))
        sock.settimeout(0.25)
        svc_q = build_query([("_services._dns-sd._udp.local", T_PTR)] +
                            [(s + ".local", T_PTR) for s in SERVICE_TYPES])
        targets = [ip for ip in ips if _is_private_ip(ip)]

        def send(to):
            for ip in to:
                try:
                    sock.sendto(build_query([(_reverse_name(ip), T_PTR)]), (ip, 5353))
                    sock.sendto(svc_q, (ip, 5353))
                except OSError:
                    continue

        sock.sendto(svc_q, MDNS_ADDR)
        send(targets)
        answered: set[str] = set()
        start = time.time()
        resent = False
        while time.time() < start + timeout:
            # UDP is lossy and some responders rate-limit: ask the silent
            # ones once more partway through.
            if not resent and time.time() > start + timeout / 2:
                send([ip for ip in targets if ip not in answered])
                resent = True
            try:
                data, (src, _port) = sock.recvfrom(9000)
            except socket.timeout:
                continue
            if _is_private_ip(src):
                answered.add(src)
                fold_mdns(parse_message(data), src, out)
    except OSError:
        pass
    finally:
        sock.close()
    return _finish_mdns(out)


# ---------------------------------------------------------------------------
# SSDP / UPnP
# ---------------------------------------------------------------------------

def _msearch(host: str) -> bytes:
    return (f"M-SEARCH * HTTP/1.1\r\nHOST: {host}:1900\r\n"
            'MAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n').encode()


def parse_ssdp_response(data: bytes) -> dict[str, str]:
    headers = {}
    for line in data.decode("utf-8", "replace").split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return headers


def parse_description(xml: str) -> dict[str, str | None]:
    """Pull the root device's identity fields out of a UPnP description."""
    def tag(name):
        m = re.search(rf"<{name}>\s*([^<]{{1,200}}?)\s*</{name}>", xml)
        return m.group(1).strip() if m else None
    return {"name": tag("friendlyName"), "manufacturer": tag("manufacturer"),
            "model": tag("modelName"), "model_number": tag("modelNumber")}


def _fetch_description(src: str, location: str) -> dict:
    u = urlparse(location)
    # Only ever talk to the device that answered, on the LAN, over plain HTTP.
    if u.scheme != "http" or u.hostname != src or not _is_private_ip(src):
        return {}
    try:
        conn = http.client.HTTPConnection(src, u.port or 80, timeout=2)
        conn.request("GET", (u.path or "/") + (f"?{u.query}" if u.query else ""),
                     headers={"User-Agent": "NetAudit/1.0"})
        resp = conn.getresponse()
        body = resp.read(65536).decode("utf-8", "replace") if resp.status == 200 else ""
        conn.close()
    except (OSError, http.client.HTTPException, ValueError):
        return {}
    return parse_description(body) if body else {}


def ssdp_scan(ips: list[str], timeout: float = 2.5) -> dict[str, dict]:
    found: dict[str, dict] = {}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return {}
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.bind(("", 0))
        sock.settimeout(0.25)
        sock.sendto(_msearch(SSDP_ADDR[0]), SSDP_ADDR)
        for ip in ips:
            if _is_private_ip(ip):
                try:
                    sock.sendto(_msearch(ip), (ip, 1900))
                except OSError:
                    continue
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, (src, _port) = sock.recvfrom(4096)
            except socket.timeout:
                continue
            if not _is_private_ip(src):
                continue
            h = parse_ssdp_response(data)
            e = found.setdefault(src, {"server": None, "location": None})
            e["server"] = e["server"] or h.get("server")
            # Prefer the root device's description.
            if h.get("location") and (not e["location"] or "rootdevice" in h.get("st", "")):
                e["location"] = h["location"]
    except OSError:
        pass
    finally:
        sock.close()

    out: dict[str, dict] = {}
    lock = threading.Lock()

    def work(ip, e):
        desc = _fetch_description(ip, e["location"]) if e["location"] else {}
        with lock:
            out[ip] = {"server": e["server"], **desc}

    threads = [threading.Thread(target=work, args=(ip, e), daemon=True)
               for ip, e in found.items()]
    for t in threads:
        t.start()
    for t in threads:
        t.join(4)
    return out


# ---------------------------------------------------------------------------

def identify(ips: list[str], timeout: float = 3.0) -> dict[str, dict]:
    """
    Run mDNS + SSDP in parallel. Returns
    {ip: {"hostname", "name", "model", "manufacturer", "services": [...]}}
    for every IP that answered either protocol.
    """
    res: dict[str, dict] = {}
    mdns: dict = {}
    ssdp: dict = {}

    def run_mdns():
        mdns.update(mdns_scan(ips, timeout))

    def run_ssdp():
        ssdp.update(ssdp_scan(ips, timeout))

    ts = [threading.Thread(target=run_mdns, daemon=True),
          threading.Thread(target=run_ssdp, daemon=True)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout + 6)

    for ip in set(mdns) | set(ssdp):
        m, s = mdns.get(ip, {}), ssdp.get(ip, {})
        res[ip] = {
            "hostname": m.get("hostname"),
            "name": m.get("name") or s.get("name"),
            "model": m.get("model") or s.get("model"),
            "manufacturer": s.get("manufacturer"),
            "services": m.get("services", []) + (["UPnP"] if ip in ssdp else []),
        }
    return res
