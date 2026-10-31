"""
NetAudit scanner engine.

Wraps nmap for discovery + service/version detection and parses its XML
output into structured results. All targets are validated to be inside
private (RFC1918 / link-local / CGNAT) ranges before any scan runs, so the
tool can only ever audit a local network.

This module performs DEFENSIVE assessment only: host discovery, port and
service/version detection, and safe NSE scripts. It never launches exploits
or credential attacks.
"""

from __future__ import annotations

import ipaddress
import shutil
import subprocess
import xml.etree.ElementTree as ET

# ---------------------------------------------------------------------------
# Target validation — hard scope limit to private networks
# ---------------------------------------------------------------------------

# Ranges we consider "local". Public addresses are rejected outright.
_PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),   # link-local
    ipaddress.ip_network("100.64.0.0/10"),    # CGNAT (common on routers/Tailscale)
    ipaddress.ip_network("127.0.0.0/8"),      # loopback (self-audit)
]


class ScopeError(ValueError):
    """Raised when a target is outside the allowed private ranges."""


def _is_private(net: ipaddress._BaseNetwork) -> bool:
    # subnet_of() raises TypeError across IP versions, so IPv6 input must be
    # filtered here to surface as a clean ScopeError rather than a 500.
    return any(net.version == p.version and net.subnet_of(p) for p in _PRIVATE_NETS)


def validate_target(target: str) -> str:
    """
    Accept a single IP, a CIDR block, or a simple dashed range like
    192.168.4.1-50. Return a cleaned target string or raise ScopeError.
    """
    target = (target or "").strip()
    if not target:
        raise ScopeError("No target provided.")

    # Dashed range: 192.168.4.1-50  (last octet range)
    if "-" in target and "/" not in target:
        base, _, end = target.partition("-")
        try:
            start_ip = ipaddress.ip_address(base.strip())
        except ValueError as exc:
            raise ScopeError(f"Invalid address: {base!r}") from exc
        if not _is_private(ipaddress.ip_network(start_ip)):
            raise ScopeError(
                f"{start_ip} is not a private/local address. "
                "This tool only scans your own LAN."
            )
        # Validate the end octet is numeric; nmap handles the expansion.
        if not end.strip().isdigit():
            raise ScopeError(f"Invalid range end: {end!r}")
        return f"{start_ip}-{end.strip()}"

    # CIDR or single IP
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError as exc:
        raise ScopeError(f"Invalid target {target!r}: {exc}") from exc

    if not _is_private(net):
        raise ScopeError(
            f"{target} is outside private address space. "
            "NetAudit only scans local networks (10/8, 172.16/12, "
            "192.168/16, 169.254/16, 100.64/10)."
        )
    return str(net) if "/" in target else str(net.network_address)


def in_target(target: str, ip: str | None) -> bool:
    """True if `ip` falls inside a validated target (IP, CIDR, or a.b.c.x-y)."""
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
        if "-" in target and "/" not in target:
            base, _, end = target.partition("-")
            start = ipaddress.ip_address(base)
            if addr.version != 4 or start.version != 4:
                return False
            return (addr.packed[:3] == start.packed[:3]
                    and start.packed[3] <= addr.packed[3] <= int(end))
        return addr in ipaddress.ip_network(target, strict=False)
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# nmap orchestration
# ---------------------------------------------------------------------------

PROFILES = {
    # name: (description, extra nmap args)
    "quick":    ("Top 100 ports, light version detection (~30s/host)",
                 ["-F", "--version-light"]),
    "standard": ("Top 1000 ports, full version detection (default)",
                 []),
    "thorough": ("All 65535 ports + safe default scripts (slow)",
                 ["-p-", "-sC"]),
}


def nmap_available() -> bool:
    return shutil.which("nmap") is not None


def vulners_available() -> bool:
    """True if the (optional) vulners NSE script is installed."""
    import os
    for root in ("/usr/share/nmap/scripts", "/usr/local/share/nmap/scripts"):
        if os.path.exists(os.path.join(root, "vulners.nse")):
            return True
    return False


def discover(target: str) -> list[str]:
    """Ping/ARP sweep; return a list of live host IPs."""
    target = validate_target(target)
    cmd = ["nmap", "-sn", "-T4", "-oX", "-", target]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    hosts = []
    try:
        root = ET.fromstring(out.stdout)
    except ET.ParseError:
        return hosts
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") == "up":
            addr = host.find("address[@addrtype='ipv4']")
            if addr is not None:
                hosts.append(addr.get("addr"))
    return hosts


def _neigh() -> dict[str, tuple[str, str]]:
    """Read the kernel neighbor (ARP) table: {ip: (mac, state)}. No root needed."""
    table: dict[str, tuple[str, str]] = {}
    try:
        out = subprocess.run(["ip", "neigh", "show"],
                             capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return table
    return parse_neigh(out.stdout)


def parse_neigh(text: str) -> dict[str, tuple[str, str]]:
    table: dict[str, tuple[str, str]] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0].count(".") != 3 or "lladdr" not in parts:
            continue
        if parts[-1] in ("FAILED", "INCOMPLETE"):
            continue
        try:
            mac = parts[parts.index("lladdr") + 1]
        except (ValueError, IndexError):
            continue
        if mac:
            table[parts[0]] = (mac, parts[-1])
    return table


def _arp_table() -> dict[str, str]:
    """{ip: mac} for every resolved neighbor entry."""
    return {ip: mac for ip, (mac, _state) in _neigh().items()}


# Neighbor states that mean "answered ARP within the last ~30 s". nmap's ping
# sweep makes the kernel ARP every address, so a device that ignores nmap's
# TCP probes (sleeping phones, firewalled PCs) still shows up here.
_FRESH_STATES = {"REACHABLE", "DELAY", "PROBE"}


def discover_detailed(target: str) -> list[dict]:
    """
    Ping/ARP sweep returning per-host identity info:
        [{"ip", "mac", "vendor", "hostname"}, ...]

    nmap only fills MAC/vendor when run as root, so we additionally enrich
    from the system ARP table (`ip neigh`), which exposes the MAC of every
    device the machine has recently talked to — no root required.
    """
    target = validate_target(target)
    cmd = ["nmap", "-sn", "-T4", "-oX", "-", target]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    hosts = []
    try:
        root = ET.fromstring(out.stdout)
    except ET.ParseError:
        return hosts
    neigh = _neigh()
    arp = {ip: mac for ip, (mac, _st) in neigh.items()}
    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue
        ip_el = host.find("address[@addrtype='ipv4']")
        mac_el = host.find("address[@addrtype='mac']")
        hn_el = host.find("hostnames/hostname")
        if ip_el is None:
            continue
        ip = ip_el.get("addr")
        hosts.append({
            "ip": ip,
            "mac": (mac_el.get("addr") if mac_el is not None else None) or arp.get(ip),
            "vendor": mac_el.get("vendor") if mac_el is not None else None,
            "hostname": hn_el.get("name") if hn_el is not None else None,
        })
    # Add devices that answered ARP but not nmap's probes.
    seen = {h["ip"] for h in hosts}
    for ip, (mac, state) in neigh.items():
        if ip not in seen and state in _FRESH_STATES and in_target(target, ip):
            hosts.append({"ip": ip, "mac": mac, "vendor": None, "hostname": None})
    return hosts


# Curated NSE scripts — non-exploit, non-brute-force config checks (TLS
# strength, SMB signing, SSH algorithms, web banners). Most are in nmap's
# "safe" category; `ssl-enum-ciphers` is tagged "intrusive" (and `http-
# server-header` is "version") because they open many connections / probe
# versions — they do NOT attack the host. Opt-in: slower than a plain scan.
SAFE_SCRIPTS = [
    "banner", "ssl-cert", "ssl-enum-ciphers",
    "smb-security-mode", "smb2-security-mode",
    "ssh2-enum-algos", "http-title", "http-server-header",
]


def build_scan_cmd(targets: list[str], profile: str, use_cve: bool,
                   safe_scripts: bool = False) -> list[str]:
    """Build the service-scan command for an explicit list of live hosts."""
    if profile not in PROFILES:
        profile = "standard"
    _, extra = PROFILES[profile]

    # -Pn: hosts are already known-up from the discovery pass, so skip
    # re-pinging. --open limits the *port* list to open ports (hosts with no
    # open ports are still kept, because we merge onto the discovery list).
    cmd = ["nmap", "-sV", "-T4", "--open", "-Pn"]
    cmd += extra

    scripts = []
    if use_cve and vulners_available():
        scripts.append("vulners")
    if safe_scripts:
        scripts += SAFE_SCRIPTS
    if scripts:
        cmd += ["--script", ",".join(scripts)]

    cmd += ["-oX", "-"] + targets
    return cmd


def scan(target: str, profile: str = "standard", use_cve: bool = True,
         safe_scripts: bool = False, timeout: int = 3600) -> dict:
    """
    Two-phase scan:
      1. Discover every live host on the target (so nothing is dropped).
      2. Service/version-scan those hosts and merge ports back in.

    Returns {"hosts": [{ip, hostname, vendor, mac, ports:[...]}, ...],
             "raw_args": "...", "error": None}. A live host with no open ports
    still appears (with an empty port list) — important for seeing every
    device on the network, not just those exposing services.
    """
    target = validate_target(target)

    discovered = discover_detailed(target)
    if not discovered:
        return {"hosts": [], "raw_args": f"nmap -sn {target}", "error": None}

    ips = [d["ip"] for d in discovered]
    cmd = build_scan_cmd(ips, profile, use_cve, safe_scripts)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    parsed = parse_nmap_xml(proc.stdout, " ".join(cmd[:6]) + f" … ({len(ips)} hosts)")
    if parsed.get("error") and not proc.stdout.strip():
        parsed["error"] = proc.stderr.strip() or parsed["error"]

    pmap = {h["ip"]: h for h in parsed["hosts"]}
    merged = []
    for d in discovered:
        h = pmap.get(d["ip"])
        if h is None:
            h = {"ip": d["ip"], "hostname": d.get("hostname"),
                 "vendor": d.get("vendor"), "mac": d.get("mac"), "ports": []}
        else:
            h.setdefault("mac", None)
            for f in ("hostname", "vendor", "mac"):
                if not h.get(f) and d.get(f):
                    h[f] = d[f]
        merged.append(h)

    merged.sort(key=lambda h: tuple(int(o) for o in h["ip"].split(".")
                                    if o.isdigit()) or (0,))
    return {"hosts": merged, "raw_args": parsed["raw_args"],
            "error": parsed.get("error")}


def scan_known_hosts(ips: list[str], profile: str = "standard",
                     use_cve: bool = True, safe_scripts: bool = False,
                     timeout: int = 3600) -> dict:
    """
    Service/version-scan explicit, already-known hosts WITHOUT a discovery pass
    (build_scan_cmd uses -Pn). This finds ports even on hosts that drop ping
    probes (e.g. a firewalled Windows box) — important for on-demand
    per-device scans where we already know the host is real.
    """
    ips = [validate_target(ip) for ip in ips]   # each must be in scope
    cmd = build_scan_cmd(ips, profile, use_cve, safe_scripts)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    parsed = parse_nmap_xml(proc.stdout,
                            " ".join(cmd[:6]) + f" … ({len(ips)} host)")
    if parsed.get("error") and not proc.stdout.strip():
        parsed["error"] = proc.stderr.strip() or parsed["error"]
    return parsed


def parse_nmap_xml(xml_text: str, raw_args: str = "") -> dict:
    result = {"hosts": [], "raw_args": raw_args, "error": None}
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        result["error"] = f"Could not parse nmap output: {exc}"
        return result

    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue

        addr_el = host.find("address[@addrtype='ipv4']")
        mac_el = host.find("address[@addrtype='mac']")
        ip = addr_el.get("addr") if addr_el is not None else "?"
        vendor = mac_el.get("vendor") if mac_el is not None else None

        hostname = None
        hn = host.find("hostnames/hostname")
        if hn is not None:
            hostname = hn.get("name")

        ports = []
        for port in host.findall("ports/port"):
            state_el = port.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            svc = port.find("service")
            cpes = [c.text for c in (svc.findall("cpe") if svc is not None else [])]

            # Collect CVE ids from vulners, and any other NSE script output.
            cves = []
            scripts = []
            for scr in port.findall("script"):
                if scr.get("id") == "vulners":
                    cves.extend(_extract_vulners_cves(scr))
                else:
                    scripts.append({"id": scr.get("id"),
                                    "output": (scr.get("output") or "").strip()})

            ports.append({
                "port": int(port.get("portid")),
                "protocol": port.get("protocol"),
                "service": (svc.get("name") if svc is not None else "unknown"),
                "product": (svc.get("product") if svc is not None else None),
                "version": (svc.get("version") if svc is not None else None),
                "extrainfo": (svc.get("extrainfo") if svc is not None else None),
                "tunnel": (svc.get("tunnel") if svc is not None else None),
                "cpe": cpes,
                "cves": cves,
                "scripts": scripts,
            })

        result["hosts"].append({
            "ip": ip,
            "hostname": hostname,
            "vendor": vendor,
            "ports": sorted(ports, key=lambda p: p["port"]),
        })

    result["hosts"].sort(key=lambda h: tuple(int(o) for o in h["ip"].split(".")
                                             if o.isdigit()) or (0,))
    return result


def _extract_vulners_cves(script_el) -> list[dict]:
    """Pull CVE id + CVSS out of a vulners NSE <script> element."""
    cves = []
    # vulners emits structured tables: table/table/elem(key=id/cvss/type)
    for tbl in script_el.iter("table"):
        entry = {}
        for elem in tbl.findall("elem"):
            key = elem.get("key")
            if key in ("id", "cvss", "type"):
                entry[key] = elem.text
        if entry.get("id", "").upper().startswith("CVE"):
            try:
                score = float(entry.get("cvss") or 0)
            except ValueError:
                score = 0.0
            cves.append({"id": entry["id"], "cvss": score, "source": "vulners"})
    # De-dup by id, keep highest score
    best: dict[str, dict] = {}
    for c in cves:
        if c["id"] not in best or c["cvss"] > best[c["id"]]["cvss"]:
            best[c["id"]] = c
    return list(best.values())
