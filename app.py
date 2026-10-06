"""
NetAudit — local-network security auditor with a web dashboard.

Defensive assessment only: host discovery, service/version detection,
risk heuristics, and CVE reporting. Scope is hard-limited to private
(local) networks. No exploitation or credential attacks.

Run:  python3 app.py   then open http://127.0.0.1:5000
"""

from __future__ import annotations

import os
import threading
import time
import uuid

from flask import Flask, jsonify, render_template, request, send_file

import analysis
import devices as devices_mod
import monitor as monitor_mod
import oui
import scanner
import speedtest
import storage

app = Flask(__name__)
MONITOR = monitor_mod.Monitor()

# Fetch the IEEE OUI database in the background on first boot (non-blocking).
threading.Thread(target=oui.ensure_db, daemon=True).start()


def _gateway() -> str | None:
    import re
    import subprocess
    try:
        out = subprocess.run(["ip", "route", "show", "default"],
                             capture_output=True, text=True, timeout=5).stdout
        m = re.search(r"default via (\S+)", out)
        return m.group(1) if m else None
    except (OSError, subprocess.SubprocessError):
        return None

# In-memory scan registry. scan_id -> {status, started, finished, result, error, meta}
_SCANS: dict[str, dict] = {}
_LOCK = threading.Lock()


def _suggest_subnet() -> str:
    """
    Guess the local network CIDR from the primary interface. Reads the real
    prefix length (e.g. /22) from `ip addr` so the whole network is covered,
    not just a /24 slice. Falls back to a /24 around the primary IP.
    """
    import ipaddress
    import socket
    import subprocess

    # Primary outbound IP (no packets sent).
    ip = None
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
                    net = ipaddress.ip_interface(tok).network
                    return str(net)
    except (OSError, subprocess.SubprocessError, ValueError):
        pass

    octets = ip.split(".")
    return f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"


def _run_scan(scan_id: str, target: str, profile: str, use_cve: bool,
              safe_scripts: bool = False):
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
        analysis.analyse(result, enrich_cve=use_cve)
        # Fing-style enrichment: vendor (OUI), device type/icon, custom name.
        gw = _gateway()
        labels = devices_mod.load_labels()
        result["hosts"] = [devices_mod.enrich(h, gw, h, labels)
                           for h in result["hosts"]]
        devices_mod.record_host_ports(result["hosts"])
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
        gateway=_suggest_subnet().rsplit(".", 1)[0] + ".1",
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

    try:
        target = scanner.validate_target(target)
    except scanner.ScopeError as exc:
        return jsonify({"error": str(exc)}), 400

    scan_id = uuid.uuid4().hex[:12]
    with _LOCK:
        _SCANS[scan_id] = {
            "status": "queued",
            "started": time.time(),
            "finished": None,
            "result": None,
            "error": None,
            "meta": {"target": target, "profile": profile, "cve": use_cve,
                     "scripts": safe_scripts},
        }
    t = threading.Thread(target=_run_scan,
                         args=(scan_id, target, profile, use_cve, safe_scripts),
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
# Fing-style device inventory, detail, labels, ping, network info
# ---------------------------------------------------------------------------

@app.route("/api/netinfo")
def api_netinfo():
    public = request.args.get("public", "1") != "0"
    return jsonify(devices_mod.netinfo(include_public=public))


@app.route("/api/devices")
def api_devices():
    oui_info = {"count": oui.db_size()}
    return jsonify({"devices": devices_mod.inventory(_gateway()), "oui": oui_info})


@app.route("/api/device/<key>")
def api_device(key: str):
    dev = devices_mod.get_device(key, _gateway())
    if not dev:
        return jsonify({"error": "unknown device"}), 404
    return jsonify(dev)


@app.route("/api/device/<key>/label", methods=["POST"])
def api_device_label(key: str):
    data = request.get_json(force=True, silent=True) or {}
    return jsonify(devices_mod.set_label(
        key, name=data.get("name", ""), notes=data.get("notes", ""),
        type_override=data.get("type", "")))


# On-demand single-device port scan (background; one at a time).
_DEVSCAN = {"running": False, "key": None, "phase": None,
            "result": None, "error": None}


def _run_devscan(key: str, ip: str, mac: str, profile: str, use_cve: bool,
                 safe_scripts: bool = False):
    try:
        scanner.validate_target(ip)
        _DEVSCAN["phase"] = "scanning"
        # -Pn host scan (no discovery pass) so a firewalled host is still scanned.
        res = scanner.scan_known_hosts([ip], profile=profile, use_cve=use_cve,
                                       safe_scripts=safe_scripts)
        if res.get("error"):
            _DEVSCAN["error"] = res["error"]
            return
        analysis.analyse(res, enrich_cve=use_cve)
        gw = _gateway()
        labels = devices_mod.load_labels()
        hosts = res["hosts"]
        # `--open` drops a host that has zero open ports, so synthesize an empty
        # entry — a scanned device must be recorded (with a timestamp) even when
        # nothing is open, or its card would still look "never scanned".
        if not any(h.get("ip") == ip for h in hosts):
            hosts.append({"ip": ip, "mac": mac, "hostname": None,
                          "vendor": None, "ports": []})
        for h in hosts:
            if not h.get("mac"):
                h["mac"] = mac   # keep the same MAC key the card uses
        hosts = [devices_mod.enrich(h, gw, h, labels) for h in hosts]
        devices_mod.record_host_ports(hosts)
        host = next((h for h in hosts if h.get("ip") == ip), None)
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
    _DEVSCAN.update({"running": True, "key": key, "phase": "starting",
                     "result": None, "error": None})
    threading.Thread(target=_run_devscan,
                     args=(key, dev["ip"], dev.get("mac"), profile, use_cve,
                           safe_scripts),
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


# Discovery-only scan: find devices (no port scan). Fast. Feeds the device list.
_DISCOVER = {"running": False, "phase": None, "count": None, "error": None}


def _run_discover(target: str):
    try:
        _DISCOVER["phase"] = "discovering"
        devs = scanner.discover_detailed(target)
        _DISCOVER["count"] = devices_mod.upsert_discovered(devs)
    except scanner.ScopeError as exc:
        _DISCOVER["error"] = str(exc)
    except Exception as exc:  # noqa: BLE001
        _DISCOVER["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        _DISCOVER["running"] = False
        _DISCOVER["phase"] = "done"


@app.route("/api/discover", methods=["POST"])
def api_discover():
    if not scanner.nmap_available():
        return jsonify({"error": "nmap is not installed."}), 400
    if _DISCOVER["running"]:
        return jsonify({"error": "A discovery scan is already running."}), 409
    data = request.get_json(force=True, silent=True) or {}
    try:
        target = scanner.validate_target(data.get("target", ""))
    except scanner.ScopeError as exc:
        return jsonify({"error": str(exc)}), 400
    _DISCOVER.update({"running": True, "phase": "starting",
                      "count": None, "error": None})
    threading.Thread(target=_run_discover, args=(target,), daemon=True).start()
    return jsonify({"ok": True})


@app.route("/api/discover/status")
def api_discover_status():
    return jsonify(_DISCOVER)


# Internet speed test (background so it never blocks the dashboard polling).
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
    })


# ---------------------------------------------------------------------------
# Device monitor — desktop alerts on network changes
# ---------------------------------------------------------------------------

@app.route("/api/monitor/start", methods=["POST"])
def api_monitor_start():
    if not scanner.nmap_available():
        return jsonify({"error": "nmap is not installed."}), 400
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target", "")
    interval = data.get("interval", 300)
    scan_ports = bool(data.get("scan_ports", False))
    try:
        res = MONITOR.start(target, interval, scan_ports=scan_ports)
    except scanner.ScopeError as exc:
        return jsonify({"error": str(exc)}), 400
    code = 400 if res.get("error") else 200
    return jsonify(res), code


@app.route("/api/monitor/stop", methods=["POST"])
def api_monitor_stop():
    return jsonify(MONITOR.stop())


@app.route("/api/monitor/status")
def api_monitor_status():
    return jsonify(MONITOR.status())


@app.route("/api/monitor/reset", methods=["POST"])
def api_monitor_reset():
    return jsonify(MONITOR.reset_baseline())


if __name__ == "__main__":
    # Bind to localhost only — the dashboard is for you, not the network.
    app.run(host="127.0.0.1", port=5000, debug=False)
