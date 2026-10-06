"""
Risk analysis + CVE enrichment for NetAudit.

Two layers:

1. Heuristic risk rules (fully offline). These flag insecure-by-design
   services and risky exposure regardless of version — cleartext protocols,
   exposed databases, remote access, etc. Each finding carries a severity
   and concrete remediation advice.

2. CVE enrichment (optional, online). For services where nmap detected a
   CPE (vendor:product:version), we query the free, keyless CIRCL CVE
   database (cve.circl.lu) to list known CVEs. nmap's own vulners script
   output, if present, is merged in too.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
CVE_CACHE_FILE = os.path.join(DATA_DIR, "cve_cache.json")
CVE_CACHE_TTL = 7 * 24 * 3600   # re-check a CPE's CVEs after 7 days

# ---------------------------------------------------------------------------
# Heuristic rules: service/port -> (severity, title, advice)
# ---------------------------------------------------------------------------

# Cleartext protocols that expose credentials/data on the wire.
_CLEARTEXT = {
    21:  ("high",   "FTP (cleartext)", "Credentials and files sent unencrypted. Use SFTP/FTPS or disable FTP."),
    23:  ("critical","Telnet (cleartext)", "Telnet sends passwords in plain text. Disable it and use SSH."),
    25:  ("medium", "SMTP (plain)", "If this isn't a mail server you run, close it. Require STARTTLS/auth."),
    69:  ("high",   "TFTP", "No authentication, often leaks config/firmware. Disable unless strictly needed."),
    110: ("medium", "POP3 (cleartext)", "Use POP3S (995) with TLS or disable."),
    143: ("medium", "IMAP (cleartext)", "Use IMAPS (993) with TLS or disable."),
    513: ("critical","rlogin", "Legacy trust-based remote login. Disable; use SSH."),
    514: ("critical","rsh/shell", "Legacy remote shell, no real auth. Disable; use SSH."),
    873: ("medium", "rsync daemon", "Often exposes modules without auth. Restrict to localhost/VPN."),
}

# Services that should almost never be exposed on a LAN without a reason.
_SENSITIVE = {
    445:  ("high",    "SMB/CIFS file sharing", "Common ransomware/worm target. Restrict shares, require auth, keep patched."),
    139:  ("high",    "NetBIOS/SMB", "Legacy SMB exposure. Disable SMBv1, restrict access."),
    3389: ("high",    "RDP (Remote Desktop)", "Frequent brute-force/exploit target. Use a VPN, enable NLA, strong passwords, or disable."),
    5900: ("high",    "VNC", "Often weak/no auth and unencrypted. Tunnel over SSH/VPN, set a strong password."),
    5901: ("high",    "VNC", "Often weak/no auth and unencrypted. Tunnel over SSH/VPN, set a strong password."),
    161:  ("medium",  "SNMP", "Default 'public' community strings leak device info. Use SNMPv3 or disable."),
    1900: ("low",     "UPnP/SSDP", "UPnP can auto-open router ports. Disable UPnP on the router if unused."),
    631:  ("low",     "IPP/CUPS printing", "Printer admin interface. Restrict to localhost if not sharing printers."),
    111:  ("medium",  "rpcbind/portmapper", "Exposes RPC services, useful for recon. Firewall off if not needed."),
    2049: ("high",    "NFS", "Network file shares often world-readable. Restrict exports to specific hosts."),
    5555: ("high",    "Android Debug Bridge (ADB) over network",
           "ADB gives full shell access to the device to anyone on your network. "
           "Turn off 'ADB debugging' / 'Network debugging' in the device's developer options."),
}

# Database services — should not be reachable from the general LAN.
_DATABASES = {
    3306: ("high", "MySQL/MariaDB", "Database exposed on the network. Bind to localhost or restrict by firewall; require strong auth."),
    5432: ("high", "PostgreSQL", "Database exposed on the network. Bind to localhost or restrict by firewall; require strong auth."),
    27017:("high", "MongoDB", "Historically shipped with no auth. Enable authentication and bind to localhost/VPN."),
    6379: ("critical","Redis", "Redis defaults to NO authentication and allows command execution. Bind to localhost, set a password."),
    9200: ("high", "Elasticsearch", "Often no auth by default; data fully exposed. Enable security, restrict access."),
    11211:("high", "Memcached", "No auth, usable for DDoS amplification. Bind to localhost, disable UDP."),
    1433: ("high", "MS SQL Server", "Database exposed. Restrict by firewall, require strong auth, keep patched."),
}


def analyse_host(host: dict, enrich_cve: bool = False) -> dict:
    """Add findings + per-port severity to a parsed host dict (in place-ish)."""
    findings = []

    for port in host.get("ports", []):
        pnum = port["port"]
        svc = (port.get("service") or "").lower()
        sev = "info"
        port_findings = []

        def add(severity, title, advice):
            nonlocal sev
            port_findings.append({"severity": severity, "title": title, "advice": advice})
            if SEVERITY_ORDER[severity] > SEVERITY_ORDER[sev]:
                sev = severity

        if pnum in _CLEARTEXT:
            add(*_CLEARTEXT[pnum])
        if pnum in _SENSITIVE:
            add(*_SENSITIVE[pnum])
        if pnum in _DATABASES:
            add(*_DATABASES[pnum])

        # Plain HTTP admin surfaces
        if svc in ("http",) and pnum in (80, 8080, 8000, 8888):
            add("low", "Unencrypted HTTP",
                "If this serves a login/admin page, move it to HTTPS so credentials aren't sent in the clear.")

        # Telnet detected by service name even on odd ports
        if svc == "telnet" and pnum not in _CLEARTEXT:
            add("critical", "Telnet service", "Disable telnet; use SSH.")

        # Findings from opt-in safe NSE scripts (conservative — display the
        # rest of the raw output in the UI without flagging).
        for s in port.get("scripts", []):
            sid = s.get("id", "")
            out = (s.get("output") or "").lower()
            if sid == "ssl-enum-ciphers" and any(
                    x in out for x in ("sslv3", "tlsv1.0", "tlsv1.1")) or (
                    sid == "ssl-enum-ciphers" and ("least strength: c" in out
                    or "least strength: d" in out or "least strength: e" in out
                    or "least strength: f" in out)):
                add("medium", "Weak TLS/SSL configuration",
                    "Supports deprecated protocols/ciphers (SSLv3 / TLS 1.0 / "
                    "1.1 or weak ciphers). Disable them and prefer TLS 1.2+.")
            if sid in ("smb-security-mode", "smb2-security-mode") and \
                    "signing" in out and ("disabled" in out or "not required" in out):
                add("medium", "SMB message signing not enforced",
                    "Enable SMB signing to resist tampering and relay attacks.")

        # CVE enrichment via CIRCL for detected CPEs
        if enrich_cve:
            # De-dupe by CVE id: vulners and CIRCL can both report the same
            # one with different fields, so whole-dict comparison misses it.
            seen = {c.get("id") for c in port["cves"]}
            for cpe in port.get("cpe", []):
                for cve in cve_lookup_cpe(cpe):
                    if cve.get("id") not in seen:
                        seen.add(cve.get("id"))
                        port["cves"].append(cve)

        # Fold CVE severity into the port severity
        for cve in port.get("cves", []):
            cs = cve.get("cvss") or 0
            csev = cvss_to_severity(cs)
            if SEVERITY_ORDER[csev] > SEVERITY_ORDER[sev]:
                sev = csev

        port["severity"] = sev
        port["findings"] = port_findings
        # Sort CVEs by score desc
        port["cves"] = sorted(port.get("cves", []),
                              key=lambda c: c.get("cvss") or 0, reverse=True)
        if port_findings or port["cves"]:
            findings.append({"port": pnum, "severity": sev})

    # Host-level rollup
    host["severity"] = _max_sev([p.get("severity", "info") for p in host.get("ports", [])])
    host["open_count"] = len(host.get("ports", []))
    host["cve_count"] = sum(len(p.get("cves", [])) for p in host.get("ports", []))
    return host


def analyse(result: dict, enrich_cve: bool = False) -> dict:
    for host in result.get("hosts", []):
        analyse_host(host, enrich_cve=enrich_cve)
    result["summary"] = summarise(result)
    return result


def summarise(result: dict) -> dict:
    counts = {k: 0 for k in SEVERITY_ORDER}
    total_ports = 0
    total_cves = 0
    for host in result.get("hosts", []):
        for port in host.get("ports", []):
            total_ports += 1
            counts[port.get("severity", "info")] += 1
            total_cves += len(port.get("cves", []))
    return {
        "hosts": len(result.get("hosts", [])),
        "open_ports": total_ports,
        "cves": total_cves,
        "by_severity": counts,
    }


def _max_sev(sevs: list[str]) -> str:
    best = "info"
    for s in sevs:
        if SEVERITY_ORDER.get(s, 0) > SEVERITY_ORDER[best]:
            best = s
    return best


def cvss_to_severity(score: float) -> str:
    try:
        score = float(score)
    except (TypeError, ValueError):
        return "info"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


# ---------------------------------------------------------------------------
# CIRCL CVE lookup (free, keyless). Gracefully degrades offline.
# ---------------------------------------------------------------------------

# Disk-backed cache: {cpe: {"ts": epoch, "cves": [...]}}. Loaded once at import.
def _load_cve_cache() -> dict:
    try:
        with open(CVE_CACHE_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _save_cve_cache() -> None:
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        tmp = CVE_CACHE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(_CVE_CACHE, fh)
        os.replace(tmp, CVE_CACHE_FILE)
    except OSError:
        pass


_CVE_CACHE: dict[str, dict] = _load_cve_cache()


def cve_lookup_cpe(cpe: str, limit: int = 8, timeout: int = 8) -> list[dict]:
    """
    Query cve.circl.lu for CVEs affecting a given CPE string.
    Returns a list of {id, cvss, summary, source}. Returns [] on any error
    (offline, rate-limited, unknown CPE) so scanning never hard-fails.

    Results are cached to disk for CVE_CACHE_TTL so repeat scans are fast and
    work offline; an expired entry is re-fetched.
    """
    if not cpe:
        return []

    cached = _CVE_CACHE.get(cpe)
    if cached and (time.time() - cached.get("ts", 0)) < CVE_CACHE_TTL:
        return cached["cves"]

    # CIRCL expects the cpe without the leading "cpe:/" scheme prefix variants.
    url = "https://cve.circl.lu/api/cvefor/" + urllib.parse.quote(cpe, safe="")
    out: list[dict] = []
    ok = False
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "NetAudit/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        # Response may be a list of CVE objects.
        items = data if isinstance(data, list) else data.get("data", [])
        for item in items:
            cid = item.get("id") or item.get("cve")
            if not cid:
                continue
            score = (item.get("cvss") or
                     item.get("cvss3") or
                     (item.get("metrics", {}) or {}).get("cvss", 0) or 0)
            try:
                score = float(score)
            except (TypeError, ValueError):
                score = 0.0
            out.append({
                "id": cid,
                "cvss": score,
                "summary": (item.get("summary") or "")[:300],
                "source": "circl",
            })
        out.sort(key=lambda c: c["cvss"], reverse=True)
        out = out[:limit]
        ok = True
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        ok = False

    if ok:
        _CVE_CACHE[cpe] = {"ts": time.time(), "cves": out}
        _save_cve_cache()
        return out

    # Fetch failed (offline/rate-limited): serve a stale cached copy if we have
    # one, rather than caching an empty result over good data.
    if cached:
        return cached["cves"]
    return []
