"""
Internet speed test for NetAudit.

Measures download, upload, and latency against Cloudflare's public speed-test
endpoints (speed.cloudflare.com) — keyless and stdlib-only (`http.client`), so
it adds no dependencies.

A single persistent HTTPS connection is reused across all samples: opening a
fresh TLS connection per request would add 2–3 round-trips of handshake to
every latency sample (inflating a true ~17 ms ping to ~80 ms) and force TCP
slow-start on every download chunk. Download/upload are time-boxed so the test
stays bounded on fast and slow links alike; all failures degrade to None.

Results are approximate (single-stream) — fine for an "is my internet OK?"
check, not a lab benchmark.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import statistics
import subprocess
import time

_HOST = "speed.cloudflare.com"
_UA = {"User-Agent": "NetAudit/1.0"}

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
LAST_FILE = os.path.join(DATA_DIR, "speedtest_last.json")
HISTORY_FILE = os.path.join(DATA_DIR, "speedtest_history.json")
MAX_HISTORY = 100


def _connect(timeout: int = 20) -> http.client.HTTPSConnection:
    return http.client.HTTPSConnection(_HOST, timeout=timeout)


def _get(conn, path: str) -> int:
    """Issue a GET, fully drain the body, return bytes read (keeps conn reusable).
    Raises on a non-200 status (e.g. 429 rate-limit) so error bodies are never
    counted as throughput."""
    conn.request("GET", path, headers=_UA)
    resp = conn.getresponse()
    got = 0
    while True:
        b = resp.read(65536)
        if not b:
            break
        got += len(b)
    if resp.status != 200:
        raise http.client.HTTPException(f"HTTP {resp.status}")
    return got


def _mbps(byte_count: int, seconds: float) -> float | None:
    if seconds <= 0 or byte_count <= 0:
        return None
    return round(byte_count * 8 / seconds / 1_000_000, 1)


def _latency_ping(host: str = "1.1.1.1", count: int = 5) -> dict | None:
    """True ICMP latency (what Fing/speedtest show). None if ping is blocked."""
    try:
        out = subprocess.run(["ping", "-c", str(count), "-W", "2", host],
                             capture_output=True, text=True,
                             timeout=count * 3 + 5).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"=\s*[\d.]+/([\d.]+)/[\d.]+/([\d.]+)", out)  # min/avg/max/mdev
    if not m:
        return None
    return {"latency_ms": round(float(m.group(1)), 1),
            "jitter_ms": round(float(m.group(2)), 1)}


def _latency(conn, samples: int = 5) -> dict:
    """HTTP-based latency fallback (reused connection). Higher than ICMP."""
    try:
        _get(conn, "/__down?bytes=0")  # warm up (discarded)
    except (http.client.HTTPException, OSError):
        return {"latency_ms": None, "jitter_ms": None}
    times = []
    for _ in range(samples):
        t = time.time()
        try:
            _get(conn, "/__down?bytes=0")
            times.append((time.time() - t) * 1000)
        except (http.client.HTTPException, OSError):
            pass
    if not times:
        return {"latency_ms": None, "jitter_ms": None}
    return {
        "latency_ms": round(min(times), 1),
        "jitter_ms": round(statistics.pstdev(times), 1) if len(times) > 1 else 0.0,
    }


def _download(conn, chunk_bytes: int = 25_000_000, max_secs: float = 8.0) -> float | None:
    # Cloudflare caps a single __down request (~100 MB → 403); loop safe-sized
    # full reads on the reused connection until the time box fills.
    path = f"/__down?bytes={chunk_bytes}"
    got = 0
    start = time.time()
    try:
        while time.time() - start < max_secs:
            got += _get(conn, path)
    except (http.client.HTTPException, OSError, socket.timeout):
        if got == 0:
            return None
    return _mbps(got, time.time() - start)


def _upload(conn, nbytes: int = 10_000_000) -> float | None:
    # Non-compressible payload so we measure the link, not gzip.
    data = os.urandom(nbytes)
    start = time.time()
    try:
        conn.request("POST", "/__up", body=data,
                     headers={**_UA, "Content-Type": "application/octet-stream"})
        resp = conn.getresponse()
        resp.read()
        if resp.status not in (200, 204):
            return None
    except (http.client.HTTPException, OSError, socket.timeout):
        return None
    return _mbps(nbytes, time.time() - start)


def run(progress=None) -> dict:
    """Run the full test. `progress(phase)` is called with 'latency' /
    'download' / 'upload' / 'done' as it proceeds."""
    def p(phase):
        if progress:
            progress(phase)

    res = {"ts": time.time(), "server": "Cloudflare"}
    try:
        conn = _connect()
    except OSError:
        res["error"] = "Could not reach the speed-test server (offline?)."
        return res

    try:
        p("latency")
        res.update(_latency_ping() or _latency(conn))
        p("download")
        res["download_mbps"] = _download(conn)
        p("upload")
        # A fresh connection for upload avoids a half-dead socket after download.
        try:
            conn.close()
            conn = _connect()
        except OSError:
            pass
        res["upload_mbps"] = _upload(conn)
    finally:
        try:
            conn.close()
        except OSError:
            pass
    p("done")

    if res.get("download_mbps") is None and res.get("upload_mbps") is None:
        res["error"] = ("Speed test failed — offline, blocked, or temporarily "
                        "rate-limited. Try again in a minute.")
        return res  # don't persist a useless all-None result

    _save_last(res)
    return res


def _write(path: str, data) -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    os.replace(tmp, path)


def _save_last(res: dict) -> None:
    try:
        _write(LAST_FILE, res)
        _write(HISTORY_FILE, (load_history() + [res])[-MAX_HISTORY:])
    except OSError:
        pass


def load_history() -> list[dict]:
    """Past results, oldest first. Seeds from the last result if no history yet."""
    try:
        with open(HISTORY_FILE, encoding="utf-8") as fh:
            hist = json.load(fh)
            if isinstance(hist, list):
                return hist
    except (OSError, ValueError):
        pass
    last = load_last()
    return [last] if last else []


def load_last() -> dict | None:
    try:
        with open(LAST_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None
