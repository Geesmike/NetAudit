"""
NetAudit — local-network security auditor with a web dashboard.

Defensive assessment only: host discovery, service/version detection,
risk heuristics, and CVE reporting. Scope is hard-limited to private
(local) networks. No exploitation or credential attacks.

Run:  python3 app.py   then open http://127.0.0.1:5000
"""

from __future__ import annotations

import getpass
import ipaddress
import os
import socket
import subprocess
import threading
import time
import uuid

from flask import Flask, Response, jsonify, render_template, request

import analysis
import bluetooth
import devices as devices_mod
import engine
import fingerprint
import guard
import localonly
import monitor
import nettools
import oui
import push
import report
import scanner
import settings
import speedtest
import storage

app = Flask(__name__)


@app.before_request
def _local_only():
    """Refuse DNS-rebinding hosts and cross-site writes (see localonly.py)."""
    ok, why = localonly.allowed(request.method, request.host,
                                request.headers.get("Origin"),
                                request.headers.get("Sec-Fetch-Site"))
    if not ok:
        return jsonify({"error": why}), 403
    return None


_GW_CACHE = {"ts": 0.0, "gw": None}


def _gateway() -> str | None:
    """Default gateway, cached for 30 s (the dashboard polls every few seconds)."""
    if time.time() - _GW_CACHE["ts"] < 30:
        return _GW_CACHE["gw"]
    gw = nettools.default_gateway()
    _GW_CACHE.update(ts=time.time(), gw=gw)
    return gw


def _suggest_subnet() -> str:
    """
    Guess the local network CIDR from the primary interface. Reads the real
    prefix length (e.g. /22) from `ip addr` so the whole network is covered,
    not just a /24 slice. Falls back to a /24 around the primary IP.
    """
    # Primary outbound IP (no packets sent).
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
    except OSError:
        return "192.168.1.0/24"

    # Find the interface prefix for that IP.
    try:
        out = subprocess.run(["ip", "-o", "-4", "addr", "show"],
                             capture_output=True, text=True, timeout=5)
        for line in out.stdout.splitlines():
            for tok in line.split():
                if tok.startswith(ip + "/"):
                    return str(ipaddress.ip_interface(tok).network)
    except (OSError, subprocess.SubprocessError, ValueError):
        pass

    octets = ip.split(".")
    return f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"


def _scheduled_audit(target: str, scripts: bool = False) -> None:
    """Engine hook: start a full audit in the background (it can take minutes,
    and presence sweeps must keep running meanwhile)."""
    with _LOCK:
        if any(r["meta"].get("scheduled") and not r["finished"] for r in _SCANS.values()):
            return
        scan_id = uuid.uuid4().hex[:12]
        _SCANS[scan_id] = {"status": "queued", "started": time.time(), "finished": None,
                           "result": None, "error": None,
                           "meta": {"target": target, "profile": "standard", "cve": True,
                                    "safe_scripts": scripts, "scheduled": True}}
        _prune_scans()

    def run():
        _run_scan(scan_id, target, "standard", True, safe_scripts=scripts)
        rec = _SCANS.get(scan_id) or {}
        if rec.get("status") != "done":
            return
        ev = monitor.make_event("audit_done", "", {"ip": None, "hostname": "Scheduled audit"},
                                _audit_detail(target, rec["result"]))
        monitor.add_events([ev])
        monitor.dispatch([ev], settings.load()["alerts"])
    threading.Thread(target=run, daemon=True).start()


def _audit_detail(target: str, result: dict) -> str:
    summ = (result or {}).get("summary") or {}
    sev = summ.get("by_severity") or {}
    bits = [f"{summ.get('hosts', len(result.get('hosts', [])))} hosts",
            f"{summ.get('open_ports', 0)} open ports"]
    bits += [f"{sev[k]} {k}" for k in ("critical", "high") if sev.get(k)]
    try:
        base, head = storage.latest_two_for_target(target)
        if base and head:
            d = storage.diff_scans(base, head)
            opened = sum(len(h["new_ports"]) for h in d["host_changes"])
            cves = sum(len(h["new_cves"]) for h in d["host_changes"])
            change = [f"+{len(d['new_hosts'])} hosts" if d["new_hosts"] else "",
                      f"+{opened} ports" if opened else "",
                      f"+{cves} CVEs" if cves else ""]
            change = [c for c in change if c]
            bits.append(("vs last: " + ", ".join(change)) if change else "no change since last audit")
    except Exception:  # noqa: BLE001 - the summary is a nicety
        pass
    return "; ".join(bits)


ENGINE = engine.LiveEngine(target_resolver=_suggest_subnet,
                           audit_runner=_scheduled_audit,
                           gateway_resolver=lambda: _gateway())
monitor.SINKS.append(push.dispatch)

# Fetch the IEEE OUI database in the background on first boot (non-blocking),
# then start the live engine (sweeps the network every couple of minutes).
threading.Thread(target=oui.ensure_db, daemon=True).start()
try:
    devices_mod.reanalyse_store()
except Exception:  # noqa: BLE001 - never block start-up on old data
    pass
ENGINE.apply_settings()


# ---------------------------------------------------------------------------
# Full security scan (discovery + -sV + CVE, saved to history)
# ---------------------------------------------------------------------------

# In-memory scan registry. scan_id -> {status, started, finished, result, error, meta}
# Bounded: finished scans are already persisted by storage, so the oldest
# finished entries are dropped past MAX_MEM_SCANS.
_SCANS: dict[str, dict] = {}
_LOCK = threading.Lock()
MAX_MEM_SCANS = 20


def _prune_scans() -> None:
    """Drop the oldest finished scans beyond MAX_MEM_SCANS. Caller holds _LOCK."""
    done = sorted((sid for sid, r in _SCANS.items() if r["finished"]),
                  key=lambda sid: _SCANS[sid]["started"])
    for sid in done[:max(0, len(_SCANS) - MAX_MEM_SCANS)]:
        del _SCANS[sid]


def _run_scan(scan_id: str, target: str, profile: str, use_cve: bool,
              safe_scripts: bool = False, prioritize: bool = False):
    rec = _SCANS[scan_id]
    try:
        rec["status"] = "discovering"
        result = scanner.scan(target, profile=profile, use_cve=use_cve,
                              safe_scripts=safe_scripts)
        if result.get("error"):
            rec["status"] = "error"
            rec["error"] = result["error"]
            rec["finished"] = time.time()
            return
        rec["status"] = "analysing"
        fingerprint.probe_hosts(result["hosts"])
        analysis.analyse(result, enrich_cve=use_cve, prioritize=prioritize)
        # The scan's discovery pass is a fresh presence sighting too.
        engine.ingest([{f: h.get(f) for f in ("ip", "mac", "vendor", "hostname")}
                       for h in result["hosts"]], target, authoritative=False)
        # Fing-style enrichment: vendor (OUI), device type/icon, custom name.
        gw = _gateway()
        labels = devices_mod.load_labels()
        result["hosts"] = [devices_mod.enrich(h, gw, h, labels)
                           for h in result["hosts"]]
        changes = devices_mod.record_host_ports(result["hosts"], profile)
        monitor.dispatch(changes, settings.load()["alerts"])
        rec["result"] = result
        rec["status"] = "done"
        rec["finished"] = time.time()
        # Persist for history / diffing.
        try:
            storage.save_scan({
                "scan_id": scan_id,
                "meta": rec["meta"],
                "elapsed": round(rec["finished"] - rec["started"], 1),
                "result": result,
            })
            ENGINE.note_audit(target, time.time())
        except Exception:  # noqa: BLE001 - persistence must never break a scan
            pass
    except scanner.ScopeError as exc:
        rec["status"] = "error"
        rec["error"] = str(exc)
    except Exception as exc:  # noqa: BLE001 - surface any failure to the UI
        rec["status"] = "error"
        rec["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        rec["finished"] = time.time()


def _asset_ver(filename: str) -> int:
    """mtime of a static file, for cache-busting query strings."""
    try:
        return int(os.path.getmtime(
            os.path.join(os.path.dirname(__file__), "static", filename)))
    except OSError:
        return 0


@app.route("/")
def index():
    return render_template(
        "index.html",
        suggest=_suggest_subnet(),
        user=getpass.getuser(),
        profiles=scanner.PROFILES,
        nmap_ok=scanner.nmap_available(),
        vulners_ok=scanner.vulners_available(),
        css_ver=_asset_ver("style.css"),
        js_ver=_asset_ver("app.js"),
    )


@app.route("/api/scan", methods=["POST"])
def api_scan():
    if not scanner.nmap_available():
        return jsonify({"error": "nmap is not installed. Run: sudo apt install nmap"}), 400

    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target", "")
    profile = data.get("profile", "standard")
    use_cve = bool(data.get("cve", True))
    safe_scripts = bool(data.get("scripts", False))
    prioritize = bool(data.get("prioritize", False))

    try:
        target = scanner.validate_target(target)
    except scanner.ScopeError as exc:
        return jsonify({"error": str(exc)}), 400

    scan_id = uuid.uuid4().hex[:12]
    with _LOCK:
        _prune_scans()
        _SCANS[scan_id] = {
            "status": "queued",
            "started": time.time(),
            "finished": None,
            "result": None,
            "error": None,
            "meta": {"target": target, "profile": profile, "cve": use_cve,
                     "scripts": safe_scripts, "prioritize": prioritize},
        }
    t = threading.Thread(target=_run_scan,
                         args=(scan_id, target, profile, use_cve, safe_scripts,
                               prioritize),
                         daemon=True)
    t.start()
    return jsonify({"scan_id": scan_id})


@app.route("/api/scan/<scan_id>")
def api_scan_status(scan_id: str):
    rec = _SCANS.get(scan_id)
    if not rec:
        return jsonify({"error": "unknown scan id"}), 404
    elapsed = (rec["finished"] or time.time()) - rec["started"]
    return jsonify({
        "status": rec["status"],
        "error": rec["error"],
        "elapsed": round(elapsed, 1),
        "meta": rec["meta"],
        "result": rec["result"],
    })


@app.route("/api/suggest")
def api_suggest():
    return jsonify({"subnet": _suggest_subnet()})


# ---------------------------------------------------------------------------
# Scan history + diff
# ---------------------------------------------------------------------------

@app.route("/api/history")
def api_history():
    return jsonify({"scans": storage.list_scans()})


@app.route("/api/history/<scan_id>")
def api_history_one(scan_id: str):
    rec = storage.load_scan(scan_id)
    if not rec:
        return jsonify({"error": "unknown scan id"}), 404
    return jsonify(rec)


@app.route("/api/diff/<base_id>/<head_id>")
def api_diff(base_id: str, head_id: str):
    base = storage.load_scan(base_id)
    head = storage.load_scan(head_id)
    if not base or not head:
        return jsonify({"error": "one or both scans not found"}), 404
    return jsonify(storage.diff_scans(base, head))


@app.route("/api/diff/latest")
def api_diff_latest():
    target = request.args.get("target", "")
    base, head = storage.latest_two_for_target(target)
    if not base or not head:
        return jsonify({"error": "need at least two saved scans of this target"}), 404
    return jsonify(storage.diff_scans(base, head))


# ---------------------------------------------------------------------------
# Live dashboard: one cheap poll endpoint + engine controls + settings
# ---------------------------------------------------------------------------

@app.route("/api/live")
def api_live():
    """
    Engine status every call; devices/overview/events only when the store
    revision has moved past the client's `rev`, so polling every few seconds
    stays cheap and the UI is never behind the store.
    """
    status = ENGINE.status()
    try:
        client_rev = int(request.args.get("rev", "-1"))
    except ValueError:
        client_rev = -1
    out = {"status": status, "rev": status["rev"], "changed": client_rev != status["rev"]}
    if out["changed"]:
        gw = _gateway()
        devs = devices_mod.inventory(gw)
        gstat = guard.status(gw)
        out["devices"] = devs
        out["overview"] = devices_mod.overview(devs, gstat["findings"])
        out["events"] = list(reversed(monitor.load_events()[-60:]))
        out["guard"] = gstat
    return jsonify(out)


@app.route("/api/sweep", methods=["POST"])
def api_sweep():
    if not scanner.nmap_available():
        return jsonify({"error": "nmap is not installed."}), 400
    return jsonify(ENGINE.kick())


@app.route("/api/settings", methods=["GET", "POST"])
def api_settings():
    if request.method == "GET":
        return jsonify({"settings": settings.load(), "auto_target": _suggest_subnet(),
                        "push_last": push.last_result()})
    data = request.get_json(force=True, silent=True) or {}
    if data.get("webhook_url") and not push.valid_url(str(data["webhook_url"]).strip()):
        return jsonify({"error": "Webhook URL must start with http:// or https://"}), 400
    if data.get("target"):
        try:
            data["target"] = scanner.validate_target(data["target"])
        except scanner.ScopeError as exc:
            return jsonify({"error": str(exc)}), 400
    new = settings.update(data)
    ENGINE.apply_settings()
    return jsonify({"settings": new, "auto_target": _suggest_subnet(),
                    "push_last": push.last_result()})


@app.route("/api/pause", methods=["POST"])
def api_pause():
    """Hold automatic scans for `minutes` (0 resumes). "Scan now" still works."""
    data = request.get_json(force=True, silent=True) or {}
    try:
        minutes = max(0, min(7 * 24 * 60, int(float(data.get("minutes", 0)))))
    except (TypeError, ValueError):
        return jsonify({"error": "minutes must be a number"}), 400
    settings.update({"paused_until": time.time() + minutes * 60 if minutes else 0})
    ENGINE.apply_settings()
    return jsonify({"ok": True, "status": ENGINE.status()})


@app.route("/api/baseline/reset", methods=["POST"])
def api_baseline_reset():
    res = monitor.reset_baseline()
    if res.get("ok"):
        ENGINE.kick()
    return jsonify(res)


@app.route("/api/events")
def api_events():
    try:
        limit = max(1, min(1000, int(request.args.get("limit", "200"))))
    except ValueError:
        limit = 200
    return jsonify({"events": list(reversed(monitor.load_events()[-limit:]))})


# ---------------------------------------------------------------------------
# Fing-style device inventory, detail, labels, ping, wake, network info
# ---------------------------------------------------------------------------

@app.route("/api/netinfo")
def api_netinfo():
    public = request.args.get("public", "1") != "0"
    return jsonify(devices_mod.netinfo(include_public=public))


@app.route("/api/devices")
def api_devices():
    oui_info = {"count": oui.db_size()}
    return jsonify({"devices": devices_mod.inventory(_gateway()), "oui": oui_info})


@app.route("/api/devices.csv")
def api_devices_csv():
    body = devices_mod.devices_csv(devices_mod.inventory(_gateway()))
    stamp = time.strftime("%Y%m%d-%H%M")
    return Response(body, mimetype="text/csv", headers={
        "Content-Disposition": f"attachment; filename=netaudit-devices-{stamp}.csv"})


@app.route("/api/device/<key>")
def api_device(key: str):
    dev = devices_mod.get_device(key, _gateway())
    if not dev:
        return jsonify({"error": "unknown device"}), 404
    return jsonify(dev)


@app.route("/api/device/<key>", methods=["DELETE"])
def api_device_forget(key: str):
    res = devices_mod.forget(key)
    return jsonify(res), (404 if res.get("error") else 200)


@app.route("/api/device/<key>/flags", methods=["POST"])
def api_device_flags(key: str):
    """Mute a device's joins/leaves, or ignore it entirely."""
    data = request.get_json(force=True, silent=True) or {}
    pick = lambda f: None if f not in data else bool(data[f])  # noqa: E731
    return jsonify(devices_mod.set_flags(key.lower(), quiet=pick("quiet"),
                                         ignore=pick("ignore")))


@app.route("/api/device/<key>/label", methods=["POST"])
def api_device_label(key: str):
    data = request.get_json(force=True, silent=True) or {}
    return jsonify(devices_mod.set_label(
        key, name=data.get("name", ""), notes=data.get("notes", ""),
        type_override=data.get("type", "")))


@app.route("/api/device/<key>/wake", methods=["POST"])
def api_device_wake(key: str):
    dev = devices_mod.get_device(key)
    if not dev:
        return jsonify({"error": "unknown device"}), 404
    try:
        scanner.validate_target(dev["ip"])   # only devices on our private LAN
    except scanner.ScopeError as exc:
        return jsonify({"error": str(exc)}), 400
    res = devices_mod.wake(dev.get("mac"))
    return jsonify(res), (400 if res.get("error") else 200)


# On-demand single-device port scan (background; one at a time).
_DEVSCAN = {"running": False, "key": None, "phase": None,
            "result": None, "error": None}


def _run_devscan(key: str, ip: str, mac: str, profile: str, use_cve: bool,
                 safe_scripts: bool = False, prioritize: bool = False):
    try:
        _DEVSCAN["phase"] = "scanning"
        host, err = devices_mod.scan_device_ports(ip, mac, profile, use_cve,
                                                  safe_scripts, _gateway(),
                                                  prioritize=prioritize)
        if err:
            _DEVSCAN["error"] = err
        else:
            _DEVSCAN["result"] = host
    except scanner.ScopeError as exc:
        _DEVSCAN["error"] = str(exc)
    except Exception as exc:  # noqa: BLE001
        _DEVSCAN["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        _DEVSCAN["running"] = False
        _DEVSCAN["phase"] = "done"


@app.route("/api/device/<key>/scan", methods=["POST"])
def api_device_scan_start(key: str):
    if not scanner.nmap_available():
        return jsonify({"error": "nmap is not installed."}), 400
    if _DEVSCAN["running"]:
        return jsonify({"error": "A device scan is already running."}), 409
    dev = devices_mod.get_device(key, _gateway())
    if not dev:
        return jsonify({"error": "unknown device"}), 404
    data = request.get_json(force=True, silent=True) or {}
    profile = data.get("profile", "standard")
    use_cve = bool(data.get("cve", True))
    safe_scripts = bool(data.get("scripts", False))
    prioritize = bool(data.get("prioritize", False))
    _DEVSCAN.update({"running": True, "key": key, "phase": "starting",
                     "result": None, "error": None})
    threading.Thread(target=_run_devscan,
                     args=(key, dev["ip"], dev.get("mac"), profile, use_cve,
                           safe_scripts, prioritize),
                     daemon=True).start()
    return jsonify({"ok": True, "ip": dev["ip"]})


@app.route("/api/device/<key>/scan", methods=["GET"])
def api_device_scan_status(key: str):
    for_key = _DEVSCAN["key"] == key
    return jsonify({
        "running": _DEVSCAN["running"] and for_key,
        "phase": _DEVSCAN["phase"] if for_key else None,
        "result": _DEVSCAN["result"] if (for_key and not _DEVSCAN["running"]) else None,
        "error": _DEVSCAN["error"] if for_key else None,
    })


@app.route("/api/ping")
def api_ping():
    ip = request.args.get("ip", "")
    return jsonify(devices_mod.ping(ip))


# ---------------------------------------------------------------------------
# Network tools: internet check + outage log, DNS, traceroute, router check
# ---------------------------------------------------------------------------

@app.route("/api/internet")
def api_internet():
    """Check now (TCP to 1.1.1.1 / 8.8.8.8, one DNS lookup) and return the outage log."""
    return jsonify({"check": nettools.check_internet(_gateway()), "log": nettools.load_log()})


@app.route("/api/dns")
def api_dns():
    return jsonify(nettools.dns_lookup(request.args.get("name", "")))


@app.route("/api/traceroute")
def api_traceroute():
    res = nettools.traceroute(request.args.get("target", ""))
    return jsonify(res), (400 if res.get("error") else 200)


@app.route("/api/router")
def api_router():
    gw = _gateway()
    if not gw:
        return jsonify({"error": "No default gateway found."}), 400
    try:
        return jsonify(nettools.router_check(gw))
    except scanner.ScopeError as exc:
        return jsonify({"error": str(exc)}), 400


# ---------------------------------------------------------------------------
# LAN attack watch (ARP poisoning / router MAC / DNS), posture report, push
# ---------------------------------------------------------------------------

@app.route("/api/guard")
def api_guard():
    return jsonify(guard.status(_gateway()))


@app.route("/api/guard/accept", methods=["POST"])
def api_guard_accept():
    res = guard.accept(_gateway())
    return jsonify(res), (400 if res.get("error") else 200)


def _report(with_router: bool) -> dict:
    gw = _gateway()
    devs = [d for d in devices_mod.inventory(gw) if not d.get("ignored")]
    gstat = guard.status(gw)
    router = None
    if with_router and gw:
        try:
            router = nettools.router_check(gw)
        except Exception as exc:  # noqa: BLE001 - the report still stands without it
            router = {"error": str(exc), "findings": []}
    known = monitor.load_known()
    return report.build(
        devs, devices_mod.overview(devs, gstat["findings"]), gstat, monitor.load_events(),
        nettools.load_log(), storage.list_scans(),
        baseline=monitor.baseline_time(known), router=router,
        network={"target": ENGINE.current_target(), "gateway": gw,
                 "dns": gstat.get("dns") or devices_mod.dns_servers()})


@app.route("/api/report")
def api_report():
    return jsonify(_report(request.args.get("router") == "1"))


@app.route("/report")
def report_page():
    return render_template("report.html", r=_report(request.args.get("router") == "1"),
                           fmt_time=lambda ts: time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))
                           if ts else "never")


@app.route("/api/push/test", methods=["POST"])
def api_push_test():
    data = request.get_json(force=True, silent=True) or {}
    url = str(data.get("url") or settings.load()["webhook_url"]).strip()
    if not url:
        return jsonify({"error": "Enter a webhook URL first."}), 400
    res = push.test(url)
    return jsonify(res), (400 if res.get("error") else 200)


# ---------------------------------------------------------------------------
# Bluetooth presence watch
# ---------------------------------------------------------------------------

def _bluetooth_state() -> dict:
    s = settings.load()
    return {**bluetooth.summary(), "watch": s["bluetooth_watch"], "live": s["live"],
            "constant": s["bluetooth_constant"], "min_rssi": s["bluetooth_min_rssi"]}


@app.route("/api/bluetooth")
def api_bluetooth():
    return jsonify(_bluetooth_state())


@app.route("/api/bluetooth/scan", methods=["POST"])
def api_bluetooth_scan():
    macs = [e["mac"] for e in monitor.load_known().get("devices", {}).values() if e.get("mac")]
    res = bluetooth.watch(macs, settings.load()["bluetooth_min_rssi"])
    monitor.dispatch(res["events"], settings.load()["alerts"])
    return jsonify({**_bluetooth_state(), "error": res["error"]}), (400 if res["error"] else 200)


# ---------------------------------------------------------------------------
# Internet speed test (background so it never blocks the dashboard polling)
# ---------------------------------------------------------------------------

_SPEEDTEST = {"running": False, "phase": None, "result": None}


def _run_speedtest():
    def progress(phase):
        _SPEEDTEST["phase"] = phase
    try:
        _SPEEDTEST["result"] = speedtest.run(progress=progress)
    except Exception as exc:  # noqa: BLE001
        _SPEEDTEST["result"] = {"error": f"{type(exc).__name__}: {exc}"}
    finally:
        _SPEEDTEST["running"] = False
        _SPEEDTEST["phase"] = "done"


@app.route("/api/speedtest/start", methods=["POST"])
def api_speedtest_start():
    if _SPEEDTEST["running"]:
        return jsonify({"error": "A speed test is already running."}), 409
    _SPEEDTEST["running"] = True
    _SPEEDTEST["phase"] = "starting"
    _SPEEDTEST["result"] = None
    threading.Thread(target=_run_speedtest, daemon=True).start()
    return jsonify({"ok": True})


@app.route("/api/speedtest/status")
def api_speedtest_status():
    return jsonify({
        "running": _SPEEDTEST["running"],
        "phase": _SPEEDTEST["phase"],
        "result": _SPEEDTEST["result"] or speedtest.load_last(),
        "history": speedtest.load_history()[-30:],
    })


if __name__ == "__main__":
    # Bind to localhost only — the dashboard is for you, not the network.
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
