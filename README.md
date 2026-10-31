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
- **Real device names**: mDNS, UPnP, NetBIOS and WS-Discovery (LAN-only)
  supply names, models, workgroups and advertised services (e.g. *Orbi
  RBR50*, *firestick*, *AirPlay*, *Google Cast*, *IP camera (ONVIF)*), plus the
  manufacturer from the IEEE OUI database.
- **Device probes**: when a port scan finds web or TLS ports, NetAudit reads the
  page title, Server header and login realm, the TLS certificate (subject,
  issuer, expiry, SANs), and Cast/Roku device info. No credentials are sent.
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
  coming back, IP/MAC changes, IP takeovers, ports opened or closed, internet
  outages.
- **Network tools** (`netaudit tools`): internet check with outage log, DNS
  lookup per resolver, traceroute, and a read-only router check that lists
  UPnP port forwards. Each runs only when you press it.
- **Bluetooth watch** (opt-in): notices nearby devices that may not be on your
  Wi-Fi, and names Wi-Fi devices from their Bluetooth radio (see below).
- **Network panel**: WiFi SSID, local + public IP, ISP, gateway, DNS.
- **Internet speed test** (Cloudflare) with a history chart, on demand or on
  a schedule.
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
   `192.168.1.0/24`). You can also enter a single IP (`192.168.1.10`) or a
   range (`192.168.1.1-50`).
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
| Known device opens a new port | critical |
| Known device closes a port (log only, no desktop alert) | none |
| MAC address on a known IP changes, or a new device answers at a silent online device's IP (possible spoofing) | critical |
| Internet goes down / comes back (opt-in) | critical / low |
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

## Network tools

| Tool | API | Leaves your network? |
|------|-----|----------------------|
| Internet check + outage log | `GET /api/internet` | Yes: TCP to 1.1.1.1:443 and 8.8.8.8:53, one DNS lookup |
| DNS lookup (forward or reverse) | `GET /api/dns?name=` | Only through the resolvers you already use |
| Traceroute | `GET /api/traceroute?target=` | Only for `target=internet` (fixed: 1.1.1.1). Other public addresses are refused |
| Router check | `GET /api/router` | No: read-only UPnP queries to your gateway |

Under **netaudit config** you can turn on **log internet outages** (a check
each sweep; an outage needs two failed checks in a row, so one shorter than two
sweeps may be missed) and **automatic speed tests**. Both are off by default,
so background sweeps stay local unless you enable them.

The router check lists what UPnP has forwarded. It can't see forwards you set
up by hand or test what's reachable from outside: that would need a server
outside your network.

## Bluetooth watch

The **bluetooth** panel on the dashboard shows what's nearby, with live signal
bars and filters for devices heard now, devices not on your Wi-Fi, and new ones.
Press **listen now** for a single scan, or turn on **listen in the background**
to scan for 12 seconds on each sweep. Add **constantly** to listen non-stop,
which works even with sweeps turned off. No sudo is needed, and it only listens:
it never pairs with or connects to anything, and nothing leaves your computer. It
stays quiet for the first hour while it learns what's normal.

- **Stable addresses** (fridges, TVs, headphones, trackers): stored in
  `data/bluetooth.json`, with one alert the first time each is heard with a
  strong signal. Paired devices and devices already on your Wi-Fi don't alert.
- **Rotating addresses** (most phones): they change every few minutes, so
  they're only counted and never stored. You get an alert when more than usual
  stay close by for over a minute.

**This is a hint that someone may have arrived, not proof.** A phone that isn't
advertising won't be heard, even when it's in the room. Signal strength is only
a rough guide to distance, so a neighbour's device can look close. It also can't
tell you who someone is. Without **constantly**, it listens for only 12 seconds
per sweep, so a short visit can be missed. Listening uses this laptop's radio,
which may slow Wi-Fi if the two share a chip, and constant listening uses more
battery.

Only use it to look after your own home, and tell people who live with or visit
you that it's running.

## Compared with Fing

NetAudit is an independent implementation built from Fing's public feature
descriptions and standard protocols. It contains no Fing code or data.

| Fing feature | NetAudit |
|--------------|----------|
| Device discovery (ping/ARP), MAC vendor | Yes |
| mDNS, UPnP, NetBIOS names | Yes, plus WS-Discovery |
| Service/port scan | Yes (nmap) |
| Ping, traceroute, DNS, Wake-on-LAN | Yes |
| New-device and change alerts, event timeline, presence | Yes |
| Speed test, scheduled speed tests, ISP info | Yes (one test server: Cloudflare) |
| Internet outage log | Partial: your own connection only, no crowd-sourced data |
| Security and router checks | Partial: risk rules, CVEs, UPnP forwards; no check from outside your network |
| Device-model recognition | Partial: only what a device says about itself. Fing's recognition database is proprietary and isn't used |
| Hidden-camera detection | Partial: ONVIF, RTSP, camera vendors and names |
| Block or pause a device | No: without router support this needs ARP spoofing, which NetAudit won't do |
| Per-device bandwidth | No: needs the router's or a Fingbox's vantage point |
| Remote access, cloud sync, ISP benchmarks | No: NetAudit stays local-only |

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
heuristics, CVE caching, scan diffing, device enrichment/identification, the
speed-test math, NetBIOS/WS-Discovery/certificate parsing, and outage logic. UI still needs a browser check.

## Files

| File | Purpose |
|------|---------|
| `app.py` | Flask server + scan API |
| `scanner.py` | nmap orchestration, XML parsing, **scope validation** |
| `analysis.py` | risk heuristics + CIRCL CVE enrichment |
| `lanid.py` | mDNS, UPnP, NetBIOS and WS-Discovery identification |
| `fingerprint.py` | TLS certificate, web page and Cast/Roku probes |
| `nettools.py` | internet check + outage log, DNS, traceroute, router check |
| `bluetooth.py` | Bluetooth presence watch and Wi-Fi name linking |
| `templates/index.html`, `static/` | dashboard UI |
| `run.sh` | venv bootstrap + launcher |

## Notes & limits

- Results are advisory. Verify findings (especially CVEs matched by version)
  before acting — version banners can be inaccurate.
- The CIRCL lookup needs internet; without it you still get full discovery,
  version detection, and heuristic risk findings offline.
