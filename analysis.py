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
import re
import time
from datetime import datetime, timezone
import urllib.error
import urllib.parse
import urllib.request

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
CVE_CACHE_FILE = os.path.join(DATA_DIR, "cve_cache.json")
CVE_CACHE_TTL = 7 * 24 * 3600   # re-check a CPE's CVEs after 7 days

# Opt-in exploitation-prioritization feeds (CISA KEV + FIRST EPSS). Both are
# keyless, read-only, and cached ~1 day; they degrade to stale/empty offline.
KEV_CACHE_FILE = os.path.join(DATA_DIR, "kev_cache.json")
EPSS_CACHE_FILE = os.path.join(DATA_DIR, "epss_cache.json")
KEV_EPSS_TTL = 24 * 3600
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
EPSS_URL = "https://api.first.org/data/v1/epss"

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


# Weak SSH primitives (SHA-1 key exchange, CBC ciphers, MD5/SHA-1 MACs, DSA/RSA-SHA1
# host keys, arcfour, 3des). Read straight from nmap's ssh2-enum-algos output.
_WEAK_SSH = ("diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1",
             "ssh-dss", "ssh-rsa", "rsa-sha", "hmac-md5", "hmac-sha1", "hmac-sha1-96",
             "arcfour", "3des-cbc", "-cbc", "umac-64")


def _ssh_weak(out: str) -> bool:
    return any(w in out for w in _WEAK_SSH)


def _ssl_cert_findings(out: str) -> list[tuple[str, str, str]]:
    """Flag self-signed and expired certs from nmap's ssl-cert output. Read-only."""
    found = []
    if "self-signed" in out or "self signed" in out:
        found.append(("low", "Self-signed TLS certificate",
            "The certificate isn't signed by a trusted CA, so clients can't verify "
            "the device's identity. Fine for internal-only use; otherwise use an "
            "internal CA or a free cert (Let's Encrypt)."))
    m = re.search(r"not valid after:\s*([0-9]{4}-[0-9]{2}-[0-9]{2}t[0-9:]+)", out)
    if m:
        try:
            exp = datetime.strptime(m.group(1), "%Y-%m-%dt%H:%M:%S").replace(tzinfo=timezone.utc)
            if exp < datetime.now(timezone.utc):
                found.append(("medium", "Expired TLS certificate",
                    f"The certificate expired on {m.group(1).split('t')[0]}. Clients will "
                    "warn or refuse to connect. Renew it."))
        except ValueError:
            pass
    return found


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
            if sid == "ssh2-enum-algos" and _ssh_weak(out):
                add("medium", "Weak SSH algorithms offered",
                    "This SSH service offers outdated key-exchange, cipher or MAC "
                    "algorithms (SHA-1 KEX, CBC ciphers, HMAC-MD5/SHA-1, or DSA keys). "
                    "Restrict KexAlgorithms/Ciphers/MACs to modern options in sshd_config.")
            if sid == "ssl-cert":
                for sv, title, advice in _ssl_cert_findings(out):
                    add(sv, title, advice)

        # Certificate read directly by fingerprint.py; nmap's ssl-cert output
        # above already covers the same facts when that script ran.
        tls = port.get("tls")
        if tls and not any(sc.get("id") == "ssl-cert" for sc in port.get("scripts", [])):
            if tls.get("self_signed"):
                add("low", "Self-signed TLS certificate",
                    "The certificate isn't signed by a trusted CA, so clients can't "
                    "verify the device's identity. Fine for internal-only use.")
            if tls.get("not_after") and tls["not_after"] < datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"):
                add("medium", "Expired TLS certificate",
                    f"The certificate expired on {tls['not_after'][:10]}. Clients will "
                    "warn or refuse to connect. Renew it or update the firmware.")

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


def analyse(result: dict, enrich_cve: bool = False,
            prioritize: bool = False) -> dict:
    for host in result.get("hosts", []):
        analyse_host(host, enrich_cve=enrich_cve)
    if prioritize:
        apply_prioritization(result)   # KEV/EPSS: opt-in, may raise severity
    result["summary"] = summarise(result)
    return result


def summarise(result: dict) -> dict:
    counts = {k: 0 for k in SEVERITY_ORDER}
    total_ports = 0
    total_cves = 0
    kev_cves = 0
    for host in result.get("hosts", []):
        for port in host.get("ports", []):
            total_ports += 1
            counts[port.get("severity", "info")] += 1
            total_cves += len(port.get("cves", []))
            kev_cves += sum(1 for c in port.get("cves", []) if c.get("kev"))
    return {
        "hosts": len(result.get("hosts", [])),
        "open_ports": total_ports,
        "cves": total_cves,
        "kev_cves": kev_cves,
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


# ---------------------------------------------------------------------------
# Exploitation prioritization — CISA KEV + FIRST EPSS (opt-in, keyless).
#
# KEV lists CVEs CISA has confirmed are exploited in the wild; EPSS gives each
# CVE a probability of exploitation in the next 30 days. Together they let a
# genuinely-attacked CVE outrank a theoretically-severe one nobody exploits.
# Both are cached ~1 day and degrade to stale/empty offline, so a scan never
# hard-fails on them. These are the ONLY calls gated behind the prioritize
# flag; by default NetAudit never contacts CISA or FIRST.
# ---------------------------------------------------------------------------

def _read_json(path: str):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _write_json(path: str, obj) -> None:
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(obj, fh)
        os.replace(tmp, path)
    except OSError:
        pass


def load_kev(timeout: int = 15) -> dict:
    """{cve_id: {due_date, ransomware, name}} from CISA's KEV catalog."""
    cache = _read_json(KEV_CACHE_FILE) or {}
    if cache.get("kev") and (time.time() - cache.get("ts", 0)) < KEV_EPSS_TTL:
        return cache["kev"]
    try:
        req = urllib.request.Request(KEV_URL, headers={"User-Agent": "NetAudit/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        kev = {}
        for v in data.get("vulnerabilities", []):
            cid = v.get("cveID")
            if cid:
                kev[cid] = {
                    "due_date": v.get("dueDate"),
                    "ransomware": (v.get("knownRansomwareCampaignUse") or "").lower() == "known",
                    "name": (v.get("vulnerabilityName") or "")[:200],
                }
        _write_json(KEV_CACHE_FILE, {"ts": time.time(), "kev": kev})
        return kev
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return cache.get("kev", {}) if cache else {}


def epss_lookup(cve_ids: list[str], timeout: int = 15) -> dict:
    """{cve_id: {epss, percentile}} from FIRST's EPSS API, cached per CVE."""
    cache = _read_json(EPSS_CACHE_FILE) or {}
    now = time.time()
    need = [c for c in set(cve_ids)
            if not (cache.get(c) and now - cache[c].get("ts", 0) < KEV_EPSS_TTL)]
    fetched = False
    for i in range(0, len(need), 100):      # API caps the CVE list per call
        batch = need[i:i + 100]
        try:
            url = EPSS_URL + "?cve=" + urllib.parse.quote(",".join(batch), safe=",")
            req = urllib.request.Request(url, headers={"User-Agent": "NetAudit/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            seen = set()
            for d in data.get("data", []):
                cid = d.get("cve")
                if not cid:
                    continue
                seen.add(cid)
                cache[cid] = {"ts": now, "epss": float(d.get("epss") or 0),
                              "percentile": float(d.get("percentile") or 0)}
            # CVEs EPSS doesn't score: cache a zero so we don't re-query each scan.
            for c in batch:
                if c not in seen:
                    cache[c] = {"ts": now, "epss": 0.0, "percentile": 0.0}
            fetched = True
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            pass
    if fetched:
        _write_json(EPSS_CACHE_FILE, cache)
    return {c: {"epss": cache[c]["epss"], "percentile": cache[c]["percentile"]}
            for c in cve_ids if c in cache}


def _priority_floor(kev_hit: dict | None, epss: float) -> str:
    """Severity a CVE earns from real-world exploitation, independent of CVSS."""
    if kev_hit:
        return "critical"          # confirmed exploited in the wild
    if epss >= 0.5:
        return "high"              # >=50% chance of exploitation in 30 days
    if epss >= 0.1:
        return "medium"
    return "info"


def apply_prioritization(result: dict) -> dict:
    """
    Enrich every CVE with KEV + EPSS and let real-world exploitation raise
    severity. Only ever RAISES severity (a KEV/high-EPSS CVE can't lower a
    port already flagged critical), so it's safe to run after analyse_host.
    """
    ids = sorted({c["id"] for h in result.get("hosts", [])
                  for p in h.get("ports", [])
                  for c in p.get("cves", []) if c.get("id")})
    if not ids:
        return result
    kev = load_kev()
    epss = epss_lookup(ids)

    for host in result.get("hosts", []):
        for port in host.get("ports", []):
            psev = port.get("severity", "info")
            for c in port.get("cves", []):
                hit = kev.get(c.get("id"))
                e = epss.get(c.get("id"), {})
                prob = e.get("epss", 0.0)
                c["kev"] = bool(hit)
                if hit:
                    c["kev_due"] = hit.get("due_date")
                    c["kev_ransomware"] = hit.get("ransomware", False)
                c["epss"] = round(prob, 4)
                c["epss_pct"] = round(e.get("percentile", 0.0), 4)
                # Priority blends severity, confirmed exploitation and likelihood.
                c["priority"] = round((c.get("cvss") or 0) * 10
                                      + (40 if hit else 0) + min(30.0, prob * 30), 1)
                floor = _priority_floor(hit, prob)
                if SEVERITY_ORDER[floor] > SEVERITY_ORDER[psev]:
                    psev = floor
            port["severity"] = psev
            port["cves"] = sorted(
                port.get("cves", []),
                key=lambda c: (c.get("priority") if c.get("priority") is not None
                               else (c.get("cvss") or 0)), reverse=True)
        host["severity"] = _max_sev([p.get("severity", "info")
                                     for p in host.get("ports", [])])
    return result
