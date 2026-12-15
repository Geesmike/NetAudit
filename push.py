"""
Opt-in push alerts to a webhook, so alerts reach your phone when you're away.

OFF by default (`webhook_url` empty). When set, the same change events that
raise desktop alerts are POSTed to that URL, which is an EXTERNAL call unless
it points at something on your LAN (e.g. Home Assistant). The payload is
shaped for the service the URL belongs to:

  ntfy (ntfy.sh or self-hosted, "ntfy" in the host) -> plain text + Title/Priority headers
  Discord webhooks                                   -> {"content": ...}
  Slack incoming webhooks                            -> {"text": ...}
  anything else                                      -> {"title", "message", "events"} JSON

Only http(s) URLs are accepted. Sending runs on a background thread so a slow
or dead endpoint can never stall a sweep.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import monitor
import settings

TIMEOUT = 10
MAX_LINES = 10
USER_AGENT = "netaudit-push/1"

# Event types a phone can be woken for. Which of them actually are is up to
# the alert categories in settings (monitor.alertable runs before sinks).
IMPORTANT = {
    "new_device", "new_port", "mac_change", "ip_conflict",
    "gateway_mac_change", "arp_spoof", "mac_multi_ip", "dns_change",
    "internet_down", "internet_up", "bt_new_device", "bt_crowd", "audit_done",
}
PRESENCE = {"device_online", "device_offline"}
URGENT = {"new_device", "new_port", "mac_change", "ip_conflict",
          "gateway_mac_change", "arp_spoof", "internet_down"}

TITLES = {
    "new_device": "New device on your network",
    "new_port": "New open port",
    "mac_change": "MAC address changed",
    "ip_conflict": "Possible IP conflict or spoofing",
    "gateway_mac_change": "Router MAC changed: possible man-in-the-middle",
    "arp_spoof": "A host is impersonating your router",
    "mac_multi_ip": "One MAC answers for several addresses",
    "dns_change": "DNS resolvers changed",
    "internet_down": "Internet connection lost",
    "internet_up": "Internet connection restored",
    "bt_new_device": "New Bluetooth device nearby",
    "bt_crowd": "More phones nearby than usual",
    "audit_done": "Scheduled audit finished",
    "device_online": "Device back online",
    "device_offline": "Device went offline",
}


def valid_url(url: str) -> bool:
    try:
        u = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    return u.scheme in ("http", "https") and bool(u.hostname)


def kind(url: str) -> str:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    if host.endswith("discord.com") or host.endswith("discordapp.com"):
        return "discord"
    if host == "hooks.slack.com":
        return "slack"
    if "ntfy" in host:
        return "ntfy"
    return "generic"         # Home Assistant & friends take JSON


def select(events: list[dict]) -> list[dict]:
    return [e for e in events if e.get("type") in IMPORTANT | PRESENCE]


def _line(e: dict) -> str:
    who = e.get("label") or e.get("ip") or "a device"
    detail = e.get("detail") or ""
    return f"• {who}: {detail}" if detail else f"• {who}"


def compose(events: list[dict]) -> tuple[str, str, bool]:
    """(title, body, urgent) for a batch."""
    if len(events) == 1:
        title = TITLES.get(events[0]["type"], "Network change")
    else:
        kinds = {e["type"] for e in events}
        title = (TITLES.get(next(iter(kinds)), "Network change") + f" ({len(events)})"
                 if len(kinds) == 1 else f"{len(events)} network changes")
    lines = [_line(e) for e in events[:MAX_LINES]]
    if len(events) > MAX_LINES:
        lines.append(f"… and {len(events) - MAX_LINES} more")
    urgent = any(e["type"] in URGENT for e in events)
    return "NetAudit: " + title, "\n".join(lines), urgent


def build_request(url: str, events: list[dict]) -> urllib.request.Request:
    title, body, urgent = compose(events)
    k = kind(url)
    headers = {"User-Agent": USER_AGENT}
    if k == "ntfy":
        headers.update({"Title": title.encode("utf-8").decode("latin-1", "replace"),
                        "Priority": "urgent" if urgent else "default",
                        "Tags": "rotating_light" if urgent else "satellite",
                        "Content-Type": "text/plain; charset=utf-8"})
        data = body.encode("utf-8")
    else:
        if k == "discord":
            payload = {"content": f"**{title}**\n{body}"[:1900]}
        elif k == "slack":
            payload = {"text": f"*{title}*\n{body}"}
        else:
            payload = {"title": title, "message": body, "urgent": urgent,
                       "events": [{f: e.get(f) for f in ("ts", "type", "ip", "label", "detail")}
                                  for e in events]}
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    return urllib.request.Request(url, data=data, headers=headers, method="POST")


def send(url: str, events: list[dict]) -> dict:
    """POST now, synchronously. Returns {"ok"} or {"error"}."""
    if not valid_url(url):
        return {"error": "Webhook URL must start with http:// or https://"}
    if not events:
        return {"ok": True, "sent": 0}
    try:
        with urllib.request.urlopen(build_request(url, events), timeout=TIMEOUT) as resp:
            return {"ok": True, "status": resp.status, "sent": len(events)}
    except urllib.error.HTTPError as exc:
        return {"error": f"HTTP {exc.code} from the webhook"}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"error": f"couldn't reach the webhook: {getattr(exc, 'reason', exc)}"}


_LAST = {"result": None}


def dispatch(events: list[dict]) -> None:
    """monitor sink: push the important events in the background, if configured."""
    s = settings.load()
    url = s.get("webhook_url") or ""
    if not url:
        return
    batch = select(events)
    if not batch:
        return

    def run():
        prev = _LAST["result"]
        res = _LAST["result"] = {**send(url, batch), "ts": time.time(), "count": len(batch)}
        if res.get("error") and not (prev or {}).get("error"):
            # Once per failure streak, so a dead webhook doesn't go unnoticed.
            monitor.notify("NetAudit push alerts are failing", res["error"], urgency="normal")
    threading.Thread(target=run, daemon=True).start()


def last_result() -> dict | None:
    """Outcome of the newest background delivery, for the config pane."""
    return _LAST["result"]


def test(url: str) -> dict:
    return send(url, [{"ts": None, "type": "test", "label": "NetAudit",
                       "detail": "test alert: push notifications are working", "ip": None}])
