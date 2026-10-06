# NetAudit

A local-network scanner and security auditor with a web dashboard — a
Fing-style view of **your own LAN**. It discovers every device, identifies
each one (manufacturer via the IEEE OUI database, guessed type + icon,
online/offline status), lets you rename and annotate them, and drills into
any device for its open ports, services, CVEs, history and a ping test. On
the security side it flags insecure configurations and cross-references
detected software against known CVEs.

**Live, Fing-style features**
- **Always-on live view**: a background engine sweeps your network every
  couple of minutes (configurable), so online/offline status, "seen 2 min
  ago" ages and the activity feed are never stale. **Scan now** forces a
  sweep. A device only goes offline after two missed sweeps, so sleeping
  phones don't flap.
- **Real device names**: mDNS and UPnP (LAN-only) supply names, models and
  advertised services (e.g. *eero Pro 6E*, *firestick*, *AirPlay*,
  *Google Cast*), plus the manufacturer from the IEEE OUI database.
- **Device list** with icons by type, search, filters (online / offline /
  new / issues), sorting, a NEW badge for devices that joined after your
  baseline, and CSV export.
- **Ports kept fresh automatically**: one device per sweep gets a background
  port/service scan, and every card shows how old its port data is.
- **Security overview**: a network grade and score, plus every risky service
  or vulnerable version across your devices, with advice.
- **Device detail**: model, hostname, services, a 24 h presence timeline and
  uptime, ports + CVEs, recent activity, **Ping**, **Scan ports**,
  **Wake-on-LAN**, **Forget**, and a rename / notes / type override.
- **Activity feed + desktop alerts**: new devices, devices going offline or
  coming back, IP/MAC changes, newly opened ports.
- **Network panel**: WiFi SSID, local + public IP, ISP, gateway, DNS.
- **Internet speed test** (Cloudflare) with a history chart.
- **Settings**: live monitoring on/off, network, sweep interval, port refresh
  age, alerts, and auto-forgetting old randomized-MAC "ghost" devices.

**This is a defensive assessment tool.** It performs discovery, service/
version detection, safe nmap scripts, and CVE reporting. It does **not**
run exploits, brute-force passwords, or attack hosts. Scope is hard-limited
in code to private address ranges — public IPs are rejected.

> Only scan networks you own or are explicitly authorised to test.

## Setup

```bash
# One time, needs your password:
sudo apt install nmap
```

### Easiest: app-menu icons

Open the Activities / app grid and search **NetAudit**:

- **NetAudit** — starts the dashboard and opens it in your browser. If it's
  already running, it just opens the page. (First launch auto-creates the
  Python environment, so it may take a few extra seconds.)
- **Stop NetAudit** — shuts the dashboard down.

No terminal needed. The dashboard binds to localhost only, so it's never
exposed to the network.

### Or from a terminal

```bash
~/netaudit/netaudit-ctl.sh start    # start + open browser
~/netaudit/netaudit-ctl.sh stop     # shut down
~/netaudit/netaudit-ctl.sh toggle   # start if stopped, stop if running
~/netaudit/netaudit-ctl.sh status
```

`./run.sh` still works too (runs in the foreground; Ctrl+C to stop).

## Using it

1. The **Target** box is pre-filled with your detected subnet (e.g.
   `192.168.4.0/24`). You can also enter a single IP (`192.168.4.10`) or a
   range (`192.168.4.1-50`).
2. Pick a **profile**:
   - **quick** — top 100 ports, fast
   - **standard** — top 1000 ports with version detection (recommended)
   - **thorough** — all 65535 ports + safe default scripts (slow)
3. Leave **Look up known CVEs** checked to enrich results from the free
   CIRCL CVE database (needs internet).
4. Click **Start scan**. Results stream in grouped by host, sorted with the
   riskiest hosts first. Each open port shows its service, version, any risk
   findings with remediation advice, and linked CVEs with CVSS scores.
5. Export with **Print / PDF report** or **Download JSON**.

## What gets flagged

- **Cleartext protocols** — telnet, FTP, rlogin/rsh, TFTP, plain POP3/IMAP
- **Exposed remote access** — RDP, VNC, SMB/NetBIOS
- **Exposed databases** — MySQL, PostgreSQL, MongoDB, Redis, Elasticsearch,
  Memcached, MS SQL (many ship with weak or no auth)
- **Risky services** — SNMP, NFS, rpcbind, UPnP/SSDP, unencrypted HTTP admin
- **Known CVEs** — matched from nmap-detected CPE fingerprints

Severity combines these heuristics with the highest CVSS score found.

## Scan history & diffing

Every completed scan is saved automatically to `data/scans/<id>.json` (the
newest 100 are kept). The **Scan history** panel lists them and lets you pick
any two scans of the same target and **Compare** them. The diff reports what
changed:

- hosts that appeared or vanished
- ports opened or closed on existing hosts
- CVEs newly reported for a service

This is the real security signal — a host that suddenly exposes RDP, or a new
CVE on a service you thought was fine, stands out immediately.

API: `GET /api/history`, `GET /api/diff/<base_id>/<head_id>`,
`GET /api/diff/latest?target=<t>`.

## Device monitor (desktop alerts on network changes)

The **Device monitor** card watches your network and raises desktop
notifications on meaningful changes — not just new devices:

| Change | Alert |
|--------|-------|
| New device appears | critical |
| Known device opens a new port (deep mode) | critical |
| MAC address on a known IP changes (possible spoofing) | critical |
| Known device goes offline | normal |
| Device comes back online | low |

1. Set the network and check interval, optionally tick **Also track open
   ports (deep)**, then **Start monitoring**.
2. The **first sweep records the baseline silently** (no alerts) and pops a
   "monitoring started" notification.
3. After that, changes fire desktop alerts and appear in the **Recent
   changes** event log on the card.

- Baseline persists to `data/known_devices.json` and events to
  `data/monitor_events.json` (newest 200), so both survive restarts.
  **Reset baseline** clears them and re-seeds on the next sweep.
- **Deep mode** runs a quick port scan of each live host every sweep, so it's
  heavier — use a longer interval on larger networks.
- Devices are keyed by **MAC address** when available (stable across DHCP),
  else by IP. To get MAC addresses and vendor names, run with elevated
  privileges (`sudo ./.venv/bin/python app.py`); reading the ARP table
  requires root. Without it, monitoring still works but keys on IP.
- Alerts use `notify-send` (libnotify). The card warns if it isn't available.

## CVE cache

CVE lookups are cached to `data/cve_cache.json` for 7 days, so repeat scans
are fast and work offline. An expired entry is re-fetched; if the network is
down, the last good result is served rather than an empty one.

## Better scans (optional)

- Running with elevated privileges lets nmap use a faster SYN scan and read
  MAC/vendor details itself. The tool works fine without it (it uses a TCP
  connect scan and reads MACs from the system ARP table).
- Installing the **vulners** nmap script adds inline CVE lookups during the
  scan itself. The dashboard detects it automatically if present.
- Tick **Safe scripts** (on the scan form, or in a device's popup) to run
  curated non-exploit nmap scripts — TLS cipher strength, SMB signing, SSH
  algorithms, web banners. Slower (TLS cipher enumeration opens many
  connections), but surfaces config weaknesses; output is shown per port and
  weak TLS / unsigned SMB are flagged. No exploitation or brute-forcing is
  ever run.

## Tests

```bash
./run_tests.sh      # stdlib unittest suite in tests/ (no extra dependencies)
```

Covers scope validation, nmap XML parsing, scan-command building, risk
heuristics, CVE caching, scan diffing, device enrichment/identification, and
the speed-test math. UI still needs a browser check.

## Files

| File | Purpose |
|------|---------|
| `app.py` | Flask server + scan API |
| `scanner.py` | nmap orchestration, XML parsing, **scope validation** |
| `analysis.py` | risk heuristics + CIRCL CVE enrichment |
| `templates/index.html`, `static/` | dashboard UI |
| `run.sh` | venv bootstrap + launcher |

## Notes & limits

- Results are advisory. Verify findings (especially CVEs matched by version)
  before acting — version banners can be inaccurate.
- The CIRCL lookup needs internet; without it you still get full discovery,
  version detection, and heuristic risk findings offline.
