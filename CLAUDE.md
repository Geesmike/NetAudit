# NetAudit — project context for Claude

Local-network scanner + security auditor with a Flask web dashboard (a
Fing-style device view) backed by an always-on live engine, so the UI never
shows stale data. Defensive only: discovery, service/version detection,
risk heuristics, CVE reporting. **Never add exploitation, brute-forcing, or
payload delivery.**

Start NetAudit sessions from the repo folder
so this file loads at startup.

## Commands

```bash
./run.sh                    # foreground (creates .venv on first run); Ctrl+C to stop
./netaudit-ctl.sh start     # detached + opens browser; also: stop | toggle | status
./run_tests.sh              # unittest suite in tests/ (stdlib only, ~0.01s)
python3 -m py_compile *.py  # syntax check
```

Tests live in `tests/` (pure-logic, no network/nmap; nmap is stubbed via
monkeypatched `subprocess.run`). Run them after changing any backend module.
They cover the bugs this project has hit: scope lock (incl. IPv6 → clean
`ScopeError`), the `--open` host-drop (via `scan()`'s discovery+merge), the
single-IP ports wipe (`_latest_scan_map`), the guard (`test_guard.py`), push payloads,
report building and `audit_due` (`test_push_report.py`), MAC-key agreement between
`monitor._key` and `devices.dev_key`, CVE-cache offline fallback, and (in
`test_live.py`) presence merging: offline grace, IP-keyed twins, re-keying,
"new" semantics, engine restart, mDNS packet parsing. NOT unit-tested:
`app.py` endpoints (importing `app` starts the OUI thread AND the live
engine), `lanid`'s real network I/O, and the whole UI (no JS engine here).
Verify those in the browser pane / over HTTP.

Dashboard: http://127.0.0.1:5000 (localhost-only). App-menu launchers in
`~/.local/share/applications/netaudit*.desktop` both call `netaudit-ctl.sh`,
which runs `setsid .venv/bin/python app.py` detached.

## Setup prerequisites (host, need sudo)

- `nmap` — the scan engine; nothing scans without it.
- `python3-venv` (e.g. `python3.14-venv`) — `.venv` creation fails without it.
- Running as **root** (`sudo ./.venv/bin/python app.py`) makes nmap default to
  a SYN scan and fill in MAC/vendor itself. Unprivileged runs use a TCP-connect
  scan and read MACs from the ARP table instead. (No OS detection either way —
  `-O` is not used anywhere.)

## Architecture

Flask app (`app.py`) + single-page dashboard (`templates/index.html`,
`static/app.js`, `static/style.css`). Logic is split into focused modules:

| Module | Responsibility |
|--------|----------------|
| `engine.py` | **always-on sweep loop** (`LiveEngine`) + `ingest()`; started at app import |
| `monitor.py` | presence store + `merge_sweep` (events, sessions, offline grace), alerts |
| `lanid.py` | mDNS / UPnP / NetBIOS / WS-Discovery names, models, services (LAN-only, stdlib) |
| `fingerprint.py` | TLS cert (own DER parser), web page, Cast/Roku probes on open ports |
| `nettools.py` | internet check + outage log, DNS, traceroute, read-only UPnP router check |
| `guard.py` | passive LAN attack watch: router-MAC pin, ARP spoof, shared MACs, DNS change |
| `report.py` | posture report (exposure matrix, hygiene, action plan) for `/report` + `/api/report` |
| `localonly.py` | per-request check: loopback Host only, no cross-site writes (CSRF / DNS rebinding) |
| `push.py` | opt-in webhook alerts (ntfy / Discord / Slack / JSON) via `monitor.SINKS` |
| `bluetooth.py` | opt-in Bluetooth presence watch via `bluetoothctl` + `busctl` (no root, listen-only) |
| `scanner.py` | nmap orchestration, XML parse, ARP table, **scope validation** |
| `analysis.py` | risk heuristics + CVE enrichment (CIRCL) + disk cache |
| `devices.py` | inventory/enrich, labels, ports store, forget/prune, overview, WoL, CSV |
| `identify.py` | device-type/icon guessing (services → hostname → vendor → ports) |
| `settings.py` | persisted engine settings (`data/settings.json`), clamped |
| `storage.py` | full-scan persistence + diffing |
| `oui.py` | IEEE OUI MAC→vendor DB (downloaded once) |
| `speedtest.py` | internet speed test (Cloudflare, stdlib http.client) + history |

The UI polls `/api/live?rev=N` every 3 s: engine status always, devices /
overview / events only when `monitor.rev()` moved (every store write calls
`monitor.bump()`). A 1 s ticker re-renders every `.ago` relative time.

## Gotchas (non-obvious, learned the hard way)

- **Scope is hard-locked to private ranges** in `scanner.validate_target()`
  (10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10, 127/8). Public targets
  raise `ScopeError`. This is a safety guarantee — keep it on every scan/ping
  entry point.
- **Discovery and port-scan are deliberately separate** (`scanner.scan`): a
  single `nmap -sV --open` run drops hosts that have no open ports, so devices
  like phones vanish. Always discover first, then merge ports onto the full
  live-host list. Don't "simplify" this back into one nmap call.
- **Three distinct scan flavors — keep them separate:**
  (a) **Live sweep** (`engine.LiveEngine.sweep_once`, every `interval` s and
  on `/api/sweep` = "Scan now"): discovery + `lanid.identify` +
  `engine.ingest(authoritative=True)`, then ONE background port refresh of
  the device with the oldest port data. Never saved to history.
  (b) **Full audit** (`/api/scan` → `scanner.scan`, the "Start scan" form):
  discovery + `-sV` + CVE, saved to history for diffing; its hosts are also
  ingested (`authoritative=False` → only misses devices inside its target).
  (c) **Per-device** (`devices.scan_device_ports`: the modal's "Scan ports"
  and the engine's background refresh): `-Pn` scan of one IP, writes only
  `device_ports.json`, NOT history.
- **The presence store is the device list.** `inventory()` never adds hosts
  from old saved scans (that resurrected long-gone devices as "online");
  saved scans are only a ports fallback.
- **Offline needs `MISS_LIMIT` (2) consecutive missed sweeps**, and
  discovery also counts fresh ARP entries (`REACHABLE/DELAY/PROBE`) because
  nmap's unprivileged ping misses sleeping phones. Both stop online/offline
  flapping.
- **A MAC-less sighting matches the MAC-keyed entry at that IP**; an
  IP-keyed entry that reveals its MAC is re-keyed and `devices.rekey` moves its
  labels/ports. Old IP-keyed twins are merged away on the next sweep.
- **"New" = first seen after `known["seeded_at"]`** (the baseline), not
  "first seen today".
- **ufw drops unicast replies to multicast queries** (conntrack can't match
  them), so `lanid` sends mDNS/SSDP queries *directly to each device* as well
  as to the multicast group. Don't "simplify" this to multicast only.
- **Stored port results are re-analysed at start-up** (`reanalyse_store`),
  so new rules in `analysis.py` apply to existing data immediately.
- **`_latest_scan_map()` must ignore single-address scans** (target without
  `/` or `-`). A single-IP scan becoming the ports fallback wipes every other
  device's ports. Per-device results live in `device_ports.json`, keyed by the
  SAME MAC key the card uses — on-demand scans set `host["mac"]` before
  `record_host_ports`, or the store entry won't match on reopen.
- **MACs without root** come from `scanner._arp_table()` (`ip neigh`), not nmap.
- **Modern phones randomize their MAC**, so a device can reappear as "new"
  after re-randomizing. `oui.is_locally_administered()` flags these.
- **Router detection** keys on DNS (port 53) + vendor, not port 80/443 (too
  common). See `identify.guess_type`.
- **Device identity key** = MAC (lowercased) when available, else IP. Two
  functions compute it — `monitor._key()` and `devices.dev_key()` — and they
  MUST stay logically identical, or the monitor store, scan merge, and labels
  won't line up.

- **Port-change events only compare like-for-like profiles** (`devices.
  port_change_events`): a quick scan covers fewer ports, so comparing it with a
  standard one invents changes. An all-empty scan reports no closures either,
  since the device is probably asleep, and `last_open` in the port record stops
  its ports counting as "opened" when it wakes.
- **Traceroute keeps the scope lock**: private single addresses or the fixed
  `internet` preset only, never an arbitrary public host.
- **The router check must stay read-only**: only IGD `Get*` SOAP actions, only to
  the default gateway. Never add `AddPortMapping`/`DeletePortMapping`.
- **Never add device blocking via ARP spoofing**, even though Fing does it.
- **When scans run is the user's call.** `engine.sweep_window()` gates every
  AUTOMATIC scan (sweeps, background ports, constant Bluetooth): `paused_until`
  wins, then `use_hours` + `scan_hours` (24-bit mask, local hours). `live=False`
  is "only when I ask". "Scan now" sets `_forced` and always runs. A loop
  restart (any settings save) doesn't re-sweep if the last sweep is fresh.
- **Muted/ignored devices are filtered at the source**: `monitor.filter_events`
  (registered by devices.py) runs in `merge_sweep`, `add_events` and `dispatch`,
  so they never reach the log, desktop or push. Muted = no joins/leaves/moves;
  ignored = nothing, hidden from hosts, not graded, no background port scans.
  `devices.ALWAYS_SHOWN` (router-MAC/ARP-spoof/DNS) can never be silenced.
- **Alert categories** (`alert_new/ports/security/internet/presence`, mapped in
  `monitor.ALERT_CATEGORY`) gate desktop AND push, not the log. Joins/leaves
  are off by default: phones sleep and wake all day.
- **Alerts go through `monitor.dispatch(events, desktop)`**, never straight to
  `notify_events`: dispatch also feeds the sinks (webhook push), which must fire
  even when desktop alerts are off.
- **The guard only trusts fresh ARP states** (`REACHABLE/DELAY/PROBE`): a STALE
  entry can be an old DHCP lease, which would fake a "shared MAC". Pins are per
  gateway IP so roaming networks stays silent. A MAC answering for most fresh
  neighbours (≥ `PROXY_MIN` = 6) is treated as a MAC-NAT range extender; below
  that, a small LAN could hide real spoofing behind the extender rule.
- **The scan schedule lives in the hero**, not config: mode switch, interval,
  pause, and the clickable/draggable hour bar (`renderSchedule`). The prompt
  line (`#p-cmd`) mirrors the mode. The log defaults to "changes that matter"
  (joins/leaves hidden, count shown), remembered in localStorage.
- **Every request passes `localonly.allowed`** (`app._local_only`): the Host
  must be loopback and writes must not be cross-site. `get_json(force=True)`
  parses a text/plain cross-site POST, so without this any web page could set
  `webhook_url` and receive every alert. Keep it when adding endpoints.
- **The guard's DNS is the default-route link only** (`devices.route_dns`), not
  `dns_servers()`: VPN/container links come and go and would read as hijacks.
  Router MACs are a trusted *list* per network (`macs`), so a trusted range
  extender doesn't re-alert on every roam; a spoof state is kept, not cleared,
  on a sweep where the router is missing from the ARP table.
- **Scheduled audits run on their own thread** (`app._scheduled_audit`): a full
  `-sV` scan takes minutes and must not stall presence sweeps. One at a time.
  NSE scripts only with `audit_scripts` (opt-in). The last-audit time is read
  from history once per target, then kept by `LiveEngine.note_audit`.
- **Bluetooth stays listen-only**: never pair or connect. Rotating addresses are
  counted, never stored, because a stored one identifies nothing and would only
  log strangers. RSSI exists on a device only while discovery is running, so
  `bluetooth.scan` must read D-Bus before `bluetoothctl` exits.
- **Bluetooth's alert timing is in seconds, not scans**, because constant mode
  scans about six times as often: `CROWD_SECS` for how long a crowd must stay and
  `COUNT_EVERY` for sampling "usual". Counting scans would change both by mode.

## Working-in-this-session gotchas (environment, not code)

- **`pkill -f app.py` matches the Bash tool's own shell and kills it** (exit
  144). To stop the server use `./netaudit-ctl.sh stop` or `fuser -k 5000/tcp`.
- **A stale server on :5000 keeps serving OLD code** while a fresh `start`
  fails with exit 1 — this produced a misleading "only 5 hosts, no MACs"
  result once. After editing code: stop old server → confirm port free → then
  test over HTTP. The engine sweeps on boot, so a restart also triggers nmap.
- **No passwordless sudo here.** Hand sudo steps to the user as `!`-prefixed
  commands rather than running them.
- **No JS engine (node) installed.** `app.js` can only be bracket/sanity
  checked; UI changes need a real browser check.

## Persistence (`data/`)

`scans/<id>.json` (newest 100) · `known_devices.json` (incl. per-device
`sessions` for 7 days, `ident`, `missed`; `seeded_at`) · `monitor_events.json`
(newest 1000) · `cve_cache.json` (7-day TTL) · `oui.json` (~1.4 MB, ~40k
vendors) · `device_labels.json` · `device_ports.json` · `settings.json`
· `guard.json` (per-gateway MAC/DNS pins, shared MACs, acks)
· `speedtest_last.json` + `speedtest_history.json` (newest 100)
· `internet_log.json` (outages, newest 200)
· `bluetooth.json` (stable-address devices, 30 days; recent rotating counts)
· `netaudit.pid` + `netaudit.log`.

`device_ports.json` is the per-device port store (`{key: {ports, severity, ts, profile, last_open, probe}}`),
written by BOTH the full network scan and on-demand single-device scans
(`/api/device/<key>/scan`). Device cards/detail read ports from it (falling back
to the latest full scan), so scanning one device never wipes the others' ports.

## Claude skills (`.claude/skills/`)

Defensive vuln-prioritization skills vendored from a private skills
collection (Apache-2.0, author mahipal; LICENSE kept in each). They extend
NetAudit's CVE reporting with prioritization methodology:

- `prioritizing-vulnerabilities-with-cvss-scoring` — CVSS v3.1/v4.0 vectors + scoring
- `performing-cve-prioritization-with-kev-catalog` — cross-reference CISA KEV
- `implementing-epss-score-for-vulnerability-prioritization` — FIRST EPSS probabilities

These are tooling for working ON NetAudit, NOT part of the app runtime — nothing
in `app.py`/backend imports them. Their helper scripts use `requests` (not
stdlib) and reach out to CISA (`cisa.gov`) and FIRST (`first.org`); that's the
skill scripts only, and does NOT change NetAudit's own local-only guarantee.
That collection is a mixed red-team one; only these defensive, in-scope skills were
pulled in. Do NOT vendor its offensive/evasion skills — they violate the
defensive-only charter above.

## External network calls (everything else is local)

1. CIRCL `cve.circl.lu` — CVE lookup by CPE (cached; degrades offline). Note:
   only the cache + offline fallback have been exercised, not a live hit.
2. IEEE `standards-oui.ieee.org/oui/oui.csv` — one-time OUI download.
3. `ipinfo.io/json` — public IP + ISP for the network panel (on demand).
4. If the optional `vulners` NSE script is installed, nmap queries
   vulners.com during a scan.
5. `speed.cloudflare.com` — download/upload/latency for the speed test (on
   demand; Cloudflare caps a single `__down` request so it loops ~25 MB
   chunks within an ~8 s time box).
6. `cisa.gov` (KEV catalog) + `api.first.org` (EPSS) — exploitation-based CVE
   prioritization in `analysis.py`. **Opt-in only** via `prioritize=True` on
   `/api/scan` and `/api/device/<key>/scan` ("rank by real-world exploitation"
   checkbox), OFF by default; cached ~1 day (`kev_cache.json`/`epss_cache.json`),
   degrades to stale/empty offline. Background sweeps never set it, so the
   always-on engine stays fully local.

Local radio only: Bluetooth listening (`bluetooth.py`), opt-in via `bluetooth_watch`.

LAN-only (never leaves the local segment): mDNS (5353), SSDP (1900), NetBIOS
(137) and WS-Discovery (3702) queries plus UPnP description fetches from
`lanid.py`, each sweep — the description is only fetched from the responding
device's own private IP. `fingerprint.py` reads one page / handshake from a
scanned device's open ports; `nettools.router_check` talks only to the gateway.
Wake-on-LAN sends a UDP broadcast on demand.

7. `1.1.1.1:443`, `8.8.8.8:53`, one DNS lookup — internet check. On demand
   (`/api/internet`), or each sweep only if the user opts in (`internet_watch`).
   Off by default, as are scheduled speed tests (`speedtest_hours`).
8. `tracepath` to `1.1.1.1` — only for `/api/traceroute?target=internet`.
9. The user's `webhook_url` (`push.py`) — **opt-in, empty by default**; alert
   text (device names/IPs) is POSTed there. Only http(s) accepted. "send test
   alert" in config hits `/api/push/test`.

Don't add external calls without flagging it — users expect this to stay local.

## Conventions

- Stdlib-only backend except Flask (`requirements.txt`). Keep it that way.
- Every nmap/ping/scan path validates scope first.
- Persistence must never break a scan: wrap writes so failures are swallowed.
- **NSE scripts** (`scanner.SAFE_SCRIPTS`) are opt-in via `safe_scripts` on
  `/api/scan` and `/api/device/<key>/scan`. Keep them **non-exploit and
  non-brute-force** — never add brute/exploit scripts. Not all are nmap-"safe":
  `ssl-enum-ciphers` is tagged "intrusive" (opens many connections) and
  `http-server-header` is "version"; both are harmless. Output is captured per
  port (`port["scripts"]`); `analysis` flags only weak-TLS and SMB-signing.
- **UI design system ("terminal console")**: true-black background, ANSI
  palette used as a status language (green = up, amber = attention, red =
  critical, magenta = new, cyan = clickable/typeable, dim = away). Fonts are
  self-hosted in `static/fonts/` (OFL, no external requests): JetBrains Mono
  for everything, Departure Mono (pixel) only for big names. Hosts render as
  an htop-style table with text presence bars (`█` online, `·` away, `░`
  untracked; needs `presence` from `enrich`). Keyboard: `/ j k ⏎ s t 1-5 ?`,
  `b` (Bluetooth listen), `r` (report), `1-6` filters (6 = ignored), and `m i` (mute/ignore) plus `c p w` inside the inspector. Messages use `[OK]/[ERR]/[HIGH]` tags.
- **Static assets are cache-busted** with `?v=<mtime>` (see `_asset_ver` in
  app.py). After editing `app.js`/`style.css` a normal reload suffices; no
  hard-reload needed.
