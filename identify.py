"""
Device-type classification for NetAudit (Fing-style icons + labels).

Guesses what a device *is* from its manufacturer, hostname, open ports, and
whether it's the gateway. Heuristic and best-effort — meant to make the device
list readable, not to be authoritative.
"""

from __future__ import annotations

# type key -> (human label, emoji icon)
TYPES = {
    "router":   ("Router / Gateway", "🌐"),
    "phone":    ("Phone / Mobile", "📱"),
    "computer": ("Computer", "🖥️"),
    "laptop":   ("Laptop", "💻"),
    "tv":       ("TV / Streaming", "📺"),
    "speaker":  ("Smart speaker", "🔊"),
    "printer":  ("Printer", "🖨️"),
    "nas":      ("NAS / Storage", "💾"),
    "camera":   ("Camera", "📷"),
    "iot":      ("Smart home / IoT", "🔌"),
    "server":   ("Server", "🖧"),
    "unknown":  ("Unknown device", "❓"),
}


def _has(ports, *wanted) -> bool:
    s = set(ports or [])
    return any(w in s for w in wanted)


def guess_type(vendor: str | None, hostname: str | None,
               ports: list[int] | None, ip: str | None = None,
               gateway: str | None = None) -> str:
    v = (vendor or "").lower()
    h = (hostname or "").lower()
    ports = ports or []

    # Gateway is the router, full stop.
    if ip and gateway and ip == gateway:
        return "router"

    # Vendor-driven strong signals
    # A router/AP vendor that also answers DNS (port 53) is the real signal;
    # 80/443 alone is far too common (cameras, plugs, NAS all serve web UIs).
    router_vendors = ("eero", "ubiquiti", "netgear", "asustek",
                      "d-link", "cisco", "mikrotik", "aruba", "ruckus", "zyxel")
    if any(rv in v for rv in router_vendors) and _has(ports, 53):
        return "router"

    cam_vendors = ("hikvision", "dahua", "reolink", "wyze", "amcrest", "lorex", "axis")
    if any(cv in v for cv in cam_vendors) or _has(ports, 554) or "cam" in h:
        return "camera"

    nas_vendors = ("synology", "qnap", "western digital", "wd ", "netgear")
    if any(nv in v for nv in nas_vendors) or _has(ports, 2049) or "nas" in h:
        return "nas"

    if _has(ports, 9100, 515, 631) or "print" in h or "epson" in v or "brother" in v \
            or "canon" in v or ("hp" == v.strip()):
        return "printer"

    # Media / streaming (Chromecast/Cast on 8008/8009)
    tv_vendors = ("roku", "samsung", "sony", "lg electronics", "vizio", "tcl")
    if _has(ports, 8008, 8009) or any(tv in v for tv in tv_vendors) \
            or "tv" in h or "chromecast" in h or "roku" in h:
        return "tv"

    speaker_hints = ("sonos", "google", "nest")
    if "echo" in h or "alexa" in h or any(sh in v for sh in speaker_hints) and _has(ports, 8008, 8009):
        return "speaker"

    if "amazon" in v:
        return "tv" if _has(ports, 8008, 8009) else "iot"

    if "raspberry pi" in v:
        return "server" if ports else "computer"

    if "apple" in v:
        return "laptop" if _has(ports, 22, 88, 445, 5900) else "phone"

    iot_vendors = ("philips", "hue", "tuya", "espressif", "sonoff", "shelly",
                   "ring", "wemo", "lifx", "tplink smart")
    if any(iv in v for iv in iot_vendors):
        return "iot"

    # Port-driven
    if _has(ports, 445, 139, 3389, 5900):
        return "computer"
    if ports == [22] or (22 in ports and len(ports) <= 2):
        return "server"

    # Randomized MAC with no server ports → almost always a phone/personal device
    if vendor and "randomized" in v and not ports:
        return "phone"

    return "unknown"


def describe(type_key: str) -> dict:
    label, icon = TYPES.get(type_key, TYPES["unknown"])
    return {"type": type_key, "type_label": label, "icon": icon}
