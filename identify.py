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


def _from_services(services: set[str], model: str, h: str, v: str) -> str | None:
    """Advertised mDNS services are the strongest signal we get."""
    if services & {"_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp"}:
        return "printer"
    if services & {"_wsd-print", "_wsd-scan"}:
        return "printer"
    if "_onvif" in services:
        return "camera"
    if "_meshcop._udp" in services:
        return "router"            # Thread border router = mesh AP (eero, Nest Wifi)
    if "_googlecast._tcp" in services:
        if any(w in model for w in ("home", "nest", "speaker", "audio", "mini", "max")):
            return "speaker"
        return "tv"
    if services & {"_amzn-wplay._tcp", "_androidtvremote2._tcp"}:
        return "tv"
    if "_airplay._tcp" in services and model.startswith("appletv"):
        return "tv"
    if "_sonos._tcp" in services or ("_raop._tcp" in services and "_airplay._tcp" not in services):
        return "speaker"
    if "_companion-link._tcp" in services:
        if services & {"_smb._tcp", "_ssh._tcp", "_afpovertcp._tcp"} or "mac" in model:
            return "laptop"
        return "phone"
    if services & {"_hap._tcp", "_homekit._tcp", "_matter._tcp"}:
        return "iot"
    if services & {"_workstation._tcp", "_smb._tcp", "_afpovertcp._tcp", "_wsd-computer"}:
        return "computer"
    return None


_HOST_HINTS = [
    (("firestick", "firetv", "fire-tv", "aftv", "chromecast", "roku", "appletv",
      "apple-tv", "bravia", "-tv", "tv-", "smarttv", "shield"), "tv"),
    (("iphone", "android", "galaxy", "pixel", "oneplus", "redmi", "ipad", "tablet"), "phone"),
    (("macbook", "laptop", "notebook", "vivobook", "thinkpad", "zenbook", "xps"), "laptop"),
    (("desktop", "-pc", "workstation", "imac"), "computer"),
    (("echo", "alexa", "homepod", "sonos", "nest-mini", "google-home"), "speaker"),
    (("printer", "print", "epson", "brother", "canon", "hp-"), "printer"),
    (("cam", "doorbell"), "camera"),
    (("fridge", "refrigerator", "washer", "dryer", "dishwasher", "oven"), "iot"),
    (("eero", "router", "gateway", "mesh", "orbi", "deco"), "router"),
    (("nas", "synology", "diskstation", "qnap"), "nas"),
    (("raspberrypi", "pihole", "homeassistant", "server"), "server"),
]


def guess_type(vendor: str | None, hostname: str | None,
               ports: list[int] | None, ip: str | None = None,
               gateway: str | None = None, services: list[str] | None = None,
               model: str | None = None) -> str:
    v = (vendor or "").lower()
    h = (hostname or "").lower()
    ports = ports or []

    # Gateway is the router, full stop.
    if ip and gateway and ip == gateway:
        return "router"

    by_svc = _from_services(set(services or []), (model or "").lower(), h, v)
    if by_svc:
        return by_svc
    cast = _has(ports, 8008, 8009)
    for hints, tkey in _HOST_HINTS:
        if any(x in h for x in hints):
            # A generic "android" hostname answering on the Cast ports is a
            # Fire TV / Android TV box, not a phone.
            return "tv" if tkey == "phone" and cast else tkey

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

    # Cast-enabled speakers also answer on 8008/8009, so check them before the
    # generic Cast -> TV rule below. A TV/Chromecast hostname still wins.
    tv_name = "tv" in h or "chromecast" in h or "roku" in h
    speaker_hints = ("sonos", "google", "nest")
    if "echo" in h or "alexa" in h or (
            any(sh in v for sh in speaker_hints) and _has(ports, 8008, 8009)
            and not tv_name):
        return "speaker"

    # Media / streaming (Chromecast/Cast on 8008/8009)
    tv_vendors = ("roku", "samsung", "sony", "lg electronics", "vizio", "tcl")
    if _has(ports, 8008, 8009) or any(tv in v for tv in tv_vendors) or tv_name:
        return "tv"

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

    # 62078 is Apple's device-sync service, normally an iPhone or iPad. Apple TVs
    # were caught by their services above. This works behind a private MAC too.
    if _has(ports, 62078):
        return "phone"

    # Port-driven. Answering NetBIOS is a weak signal, so it comes this late:
    # a NAS named "diskstation" answers too and has already matched above.
    if _has(ports, 445, 139, 3389, 5900) or "_netbios" in (services or []):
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
