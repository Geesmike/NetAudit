"""
Direct device probes for NetAudit: what a device says about itself on the
ports a scan already found open.

  * TLS certificate: subject, issuer, validity, SANs (often a model or serial).
  * Web page: Server header, <title>, auth realm. Credentials are never sent.
  * Cast `eureka_info` and Roku `device-info`: unauthenticated local endpoints
    that name the device and its model.

Stdlib only, LAN only, and scope-checked: every probe validates its target and
reads one page or one handshake. Everything is best-effort: any failure yields
an empty result, never raises.
"""

from __future__ import annotations

import concurrent.futures
import http.client
import json
import re
import socket
import ssl
import time

import scanner

TIMEOUT = 3.0
READ_BUDGET = 5.0           # seconds to read one page body, however slowly it arrives
MAX_PORTS = 12              # per host, so one busy device can't stall a sweep
TLS_PORTS = {443, 4443, 5001, 8009, 8443, 9443}
HTTP_PORTS = {80, 81, 3000, 5000, 8000, 8008, 8060, 8080, 8081, 8888}
CAST_PORT = 8008
ROKU_PORT = 8060


# ---------------------------------------------------------------------------
# X.509, just enough DER to read a certificate (the stdlib only parses verified ones)
# ---------------------------------------------------------------------------

OID_CN = bytes.fromhex("550403")
OID_ORG = bytes.fromhex("55040a")
OID_SAN = bytes.fromhex("551d11")


def _tlv(buf: bytes, off: int) -> tuple[int, int, int]:
    """Read one DER header at `off`; return (tag, value start, value end)."""
    tag, ln = buf[off], buf[off + 1]
    off += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[off:off + n], "big")
        off += n
    if off + ln > len(buf):
        raise ValueError("DER value overruns buffer")
    return tag, off, off + ln


def _children(buf: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out, off = [], start
    while off < end:
        item = _tlv(buf, off)
        out.append(item)
        off = item[2]
    return out


def _x509_name(buf: bytes, start: int, end: int) -> dict[str, str]:
    out: dict[str, str] = {}
    for _, s, e in _children(buf, start, end):              # SET
        for _, s2, e2 in _children(buf, s, e):              # SEQUENCE {oid, value}
            parts = _children(buf, s2, e2)
            if len(parts) < 2:
                continue
            oid = buf[parts[0][1]:parts[0][2]]
            value = buf[parts[1][1]:parts[1][2]].decode("utf-8", "replace")
            if oid == OID_CN:
                out.setdefault("cn", value)
            elif oid == OID_ORG:
                out.setdefault("org", value)
    return out


def _x509_time(tag: int, raw: bytes) -> str | None:
    text = raw.decode("ascii", "replace")
    try:
        if tag == 0x17:     # UTCTime: YYMMDDHHMMSSZ, 50-99 meaning 19xx (RFC 5280)
            year = int(text[:2])
            text = f"{1900 + year if year >= 50 else 2000 + year}{text[2:]}"
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.strptime(text[:14], "%Y%m%d%H%M%S"))
    except ValueError:
        return None


def _x509_sans(buf: bytes, start: int, end: int) -> list[str]:
    sans: list[str] = []
    for _, s, e in _children(buf, start, end):              # Extensions SEQUENCE
        for _, s2, e2 in _children(buf, s, e):              # Extension
            parts = _children(buf, s2, e2)
            if buf[parts[0][1]:parts[0][2]] != OID_SAN:
                continue
            _, os_, oe = parts[-1]                          # OCTET STRING
            _, gs, ge = _tlv(buf, os_)                      # GeneralNames
            for tag, vs, ve in _children(buf, gs, ge):
                if tag == 0x82:                             # dNSName
                    sans.append(buf[vs:ve].decode("ascii", "replace"))
                elif tag == 0x87 and ve - vs == 4:          # iPAddress
                    sans.append(socket.inet_ntoa(buf[vs:ve]))
    return sans


def parse_certificate(der: bytes) -> dict | None:
    """Pick the identity fields out of a DER certificate, or None if malformed."""
    try:
        _, s, e = _tlv(der, 0)
        _, ts, te = _children(der, s, e)[0]                 # TBSCertificate
        fields = _children(der, ts, te)
        if fields[0][0] == 0xA0:                            # optional [0] version
            fields = fields[1:]
        issuer, validity, subject = fields[2], fields[3], fields[4]
        not_before, not_after = _children(der, validity[1], validity[2])[:2]
        subj = _x509_name(der, subject[1], subject[2])
        issu = _x509_name(der, issuer[1], issuer[2])
        sans: list[str] = []
        for tag, vs, ve in fields[6:]:
            if tag == 0xA3:                                 # [3] extensions
                sans = _x509_sans(der, vs, ve)
    except (ValueError, IndexError):
        return None
    return {
        "subject": subj.get("cn") or subj.get("org"),
        "org": subj.get("org"),
        "issuer": issu.get("cn") or issu.get("org"),
        "self_signed": der[subject[1]:subject[2]] == der[issuer[1]:issuer[2]],
        "not_before": _x509_time(not_before[0], der[not_before[1]:not_before[2]]),
        "not_after": _x509_time(not_after[0], der[not_after[1]:not_after[2]]),
        "sans": sans[:10],
    }


def _insecure_context() -> ssl.SSLContext:
    # We're reading what the device presents, not trusting it, and old devices
    # must still complete a handshake for their certificate to be seen.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    except (ssl.SSLError, ValueError):
        pass
    return ctx


def read_tls_cert(ip: str, port: int, timeout: float = TIMEOUT) -> dict | None:
    scanner.validate_target(ip)
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with _insecure_context().wrap_socket(raw) as sock:
                der = sock.getpeercert(binary_form=True)
                version = sock.version()
    except (OSError, ValueError):
        return None
    cert = parse_certificate(der) if der else None
    if cert:
        cert["tls_version"] = version
    return cert


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

def _read_body(resp, deadline: float, limit: int = 65536) -> bytes:
    """Read up to `limit` bytes, stopping at `deadline`. The socket timeout only
    bounds each read, so a device dripping bytes could otherwise stall a sweep."""
    out = b""
    while len(out) < limit and time.time() < deadline:
        chunk = resp.read1(limit - len(out))
        if not chunk:
            break
        out += chunk
    return out


def _http_get(ip: str, port: int, path: str = "/", tls: bool = False,
              timeout: float = TIMEOUT) -> tuple[int, dict, str] | None:
    scanner.validate_target(ip)
    try:
        if tls:
            conn = http.client.HTTPSConnection(ip, port, timeout=timeout,
                                               context=_insecure_context())
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        try:
            conn.request("GET", path, headers={"User-Agent": "NetAudit/1.0", "Accept": "*/*"})
            resp = conn.getresponse()
            body = _read_body(resp, time.time() + READ_BUDGET).decode("utf-8", "replace")
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, body
        finally:
            conn.close()
    except (OSError, http.client.HTTPException, ValueError):
        return None


def parse_http(status: int, headers: dict, body: str) -> dict:
    title = re.search(r"<title[^>]*>\s*([^<]{1,120}?)\s*</title>", body, re.I)
    realm = re.search(r'realm="([^"]{1,120})"', headers.get("www-authenticate", ""), re.I)
    return {"status": status, "server": headers.get("server"),
            "title": title.group(1) if title else None,
            "realm": realm.group(1) if realm else None,
            "redirect": headers.get("location")}


def http_probe(ip: str, port: int, tls: bool = False) -> dict | None:
    res = _http_get(ip, port, tls=tls)
    return parse_http(*res) if res else None


def parse_cast_info(body: str) -> dict:
    try:
        data = json.loads(body)
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    info = data.get("device_info")
    info = info if isinstance(info, dict) else {}

    def text(value):     # a device can send anything here, not just strings
        return value if isinstance(value, str) else None

    name = text(data.get("name"))
    model = text(info.get("model_name"))
    if not name and not model:
        return {}
    return {"name": name, "model": model, "manufacturer": text(info.get("manufacturer")),
            "services": ["_googlecast._tcp"]}


def parse_roku_info(body: str) -> dict:
    def tag(name):
        m = re.search(rf"<{name}>\s*([^<]{{1,120}}?)\s*</{name}>", body)
        return m.group(1) if m else None
    if not tag("model-name"):
        return {}
    return {"name": tag("friendly-device-name") or tag("user-device-name"),
            "model": tag("model-name"), "manufacturer": tag("vendor-name") or "Roku"}


# ---------------------------------------------------------------------------

def _is_tls(port: dict) -> bool:
    svc = (port.get("service") or "").lower()
    return (port.get("tunnel") == "ssl" or "https" in svc or "ssl" in svc
            or port["port"] in TLS_PORTS)


def _is_http(port: dict) -> bool:
    return "http" in (port.get("service") or "").lower() or port["port"] in HTTP_PORTS


def probe_host(host: dict) -> dict:
    """
    Probe a scanned host's open TCP ports in place: each port gets `tls` / `http`
    where it answered, and host["probe"] collects the identity they revealed.
    """
    ip = host.get("ip")
    probe: dict = {"ts": time.time()}
    tcp = [p for p in host.get("ports", []) if p.get("protocol", "tcp") == "tcp"]
    for port in [p for p in tcp if _is_tls(p) or _is_http(p)][:MAX_PORTS]:
        num = port["port"]
        tls = _is_tls(port)
        if tls:
            cert = read_tls_cert(ip, num)
            if cert:
                port["tls"] = cert
        if _is_http(port):
            page = http_probe(ip, num, tls=tls)
            if page:
                port["http"] = page

    found = {p["port"] for p in tcp}
    for num, path, parser in ((CAST_PORT, "/setup/eureka_info?params=name,device_info", parse_cast_info),
                              (ROKU_PORT, "/query/device-info", parse_roku_info)):
        if num in found:
            res = _http_get(ip, num, path)
            if res and res[0] == 200:
                probe.update({k: v for k, v in parser(res[2]).items() if v})
    host["probe"] = probe
    return probe


def probe_hosts(hosts: list[dict]) -> None:
    """Probe many hosts concurrently. A failed probe only leaves a host unprobed."""
    todo = [h for h in hosts if h.get("ports")]
    if not todo:
        return
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for fut in [pool.submit(probe_host, h) for h in todo]:
            try:
                fut.result()
            except Exception:  # noqa: BLE001 - a device's odd reply must never fail a scan
                pass
