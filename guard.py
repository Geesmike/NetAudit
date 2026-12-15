"""
LAN attack watch: spot the signs of ARP poisoning / man-in-the-middle.

Passive and read-only. Each sweep it looks at the kernel's neighbour (ARP)
table, which nmap's ping sweep has just refreshed, plus the system's DNS
resolvers, and compares them with what it pinned earlier:

  * the router's MAC changed while its IP stayed the same -> "gateway_mac_change"
    (the classic ARP-poisoning MITM; or a replaced router, which the user can
    accept from the dashboard)
  * another host answers with the router's MAC            -> "arp_spoof"
  * one MAC answers for several IPs at once                -> "mac_multi_ip"
  * the DNS resolvers changed                              -> "dns_change"
  * the router's MAC is back to the pinned one             -> "gateway_mac_restored"

Pins are kept per gateway IP, so a laptop moving between networks doesn't
raise anything. The first sighting of a network pins silently.

Wi-Fi range extenders that bridge with MAC-NAT ("proxy ARP") answer for every
client with their own MAC. When most fresh neighbours share one MAC the check
treats it as such an extender and doesn't cry spoof.

Nothing here sends a packet; it only reads `ip neigh` and the resolver config.
"""

from __future__ import annotations

import json
import os
import threading
import time

import monitor

DATA_DIR = monitor.DATA_DIR
STATE_FILE = os.path.join(DATA_DIR, "guard.json")

# Neighbour states meaning "answered ARP within the last ~30 s". A STALE entry
# can be a DHCP lease the device has since given up, so it can't prove that one
# MAC holds two addresses right now.
FRESH = {"REACHABLE", "DELAY", "PROBE"}
# Share of fresh neighbours behind one MAC above which it's a MAC-NAT extender.
PROXY_SHARE = 0.5
PROXY_MIN = 6   # below this a small LAN could hide real spoofing behind "extender"

_LOCK = threading.Lock()

SEVERITY = {
    "gateway_mac_change": "critical",
    "arp_spoof": "critical",
    "mac_multi_ip": "medium",
    "dns_change": "medium",
    "gateway_mac_restored": "info",
}


def load_state() -> dict:
    try:
        with open(STATE_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
            if isinstance(data, dict):
                data.setdefault("networks", {})
                return data
    except (OSError, ValueError):
        pass
    return {"networks": {}}


def save_state(state: dict) -> None:
    try:
        os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
        tmp = STATE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2)
        os.replace(tmp, STATE_FILE)
        monitor.bump()
    except OSError:
        pass   # persistence must never break a sweep


def _event(etype: str, key: str, ip: str | None, label: str, detail: str, now: float) -> dict:
    return {"ts": now, "type": etype, "key": key, "ip": ip, "label": label,
            "detail": detail, "severity": SEVERITY.get(etype, "info")}


def proxy_mac(fresh: dict[str, str]) -> str | None:
    """The MAC of a MAC-NAT extender answering for most neighbours, if any."""
    if len(fresh) < PROXY_MIN:
        return None
    counts: dict[str, int] = {}
    for mac in fresh.values():
        counts[mac] = counts.get(mac, 0) + 1
    mac, n = max(counts.items(), key=lambda kv: kv[1])
    return mac if n / len(fresh) > PROXY_SHARE else None


def evaluate(state: dict, gateway: str | None, neigh: dict[str, tuple[str, str]],
             dns: list[str] | None, now: float | None = None) -> list[dict]:
    """
    Compare one sweep's neighbour table + resolvers with the pins in `state`
    (updated in place). Returns new events. Pure apart from `state`.
    """
    now = now or time.time()
    if not gateway:
        return []
    events: list[dict] = []
    nets = state.setdefault("networks", {})
    net = nets.get(gateway)
    fresh = {ip: mac.lower() for ip, (mac, st) in neigh.items() if st in FRESH}
    gw_mac = (neigh.get(gateway) or (None, None))[0]
    gw_mac = gw_mac.lower() if gw_mac else None
    proxy = proxy_mac(fresh)
    label = f"router {gateway}"

    if net is None:
        # First time on this network: pin what we see, say nothing.
        nets[gateway] = net = {"mac": gw_mac, "macs": [gw_mac] if gw_mac else [],
                               "since": now, "pending": None,
                               "dns": sorted(dns or []), "multi": {}, "spoof": None,
                               "proxy": proxy, "checked": now}
        return events

    net["checked"] = now
    net["proxy"] = proxy

    # 1. Router MAC pinning. Every MAC the user has trusted for this router
    # counts (stores from before "macs" existed only have "mac"), so roaming
    # between the router and a trusted MAC-NAT extender stays quiet.
    trusted = net.setdefault("macs", [net["mac"]] if net.get("mac") else [])
    if gw_mac:
        if not net.get("mac"):
            net["mac"], net["since"] = gw_mac, now
            trusted.append(gw_mac)
        elif gw_mac not in trusted:
            if net.get("pending") != gw_mac:
                net["pending"] = gw_mac
                net["pending_since"] = now
                # A MAC answering for most of the LAN may be a range extender,
                # but a whole-subnet ARP poisoner looks the same, so it's still
                # raised once; trusting it silences it for good.
                why = (f"{gw_mac} also answers for most other devices: a Wi-Fi range "
                       f"extender (trust it if you have one) or ARP poisoning of the "
                       f"whole network." if gw_mac == proxy else
                       "Possible ARP poisoning (man-in-the-middle), unless you replaced "
                       "the router.")
                events.append(_event(
                    "gateway_mac_change", gw_mac, gateway, label,
                    f"router MAC {net['mac']} → {gw_mac}. {why}", now))
        else:
            net["mac"] = gw_mac
            if net.get("pending"):
                events.append(_event("gateway_mac_restored", gw_mac, gateway, label,
                                     f"router MAC is {gw_mac} again", now))
                net["pending"] = None
                net.pop("pending_since", None)

    # 2. Another host answering with the router's MAC. Only judged when the
    # router is in the table this sweep: an unknown answer keeps the old state,
    # so a one-sweep gap can't clear a live alert and then raise it again.
    if gw_mac:
        spoof = None
        if gw_mac != proxy:
            others = sorted(ip for ip, mac in fresh.items() if mac == gw_mac and ip != gateway)
            if others:
                spoof = {"mac": gw_mac, "ips": others}
        if spoof and spoof != net.get("spoof"):
            events.append(_event(
                "arp_spoof", gw_mac, spoof["ips"][0], label,
                f"{', '.join(spoof['ips'])} answer{'s' if len(spoof['ips']) == 1 else ''} "
                f"with the router's MAC {gw_mac}. A host may be impersonating the router.", now))
        net["spoof"] = spoof

    # 3. One MAC holding several addresses right now. An empty table means
    # the read failed, not that every shared MAC went away.
    if not fresh:
        return events + _dns_events(net, gateway, dns, now)
    by_mac: dict[str, list[str]] = {}
    for ip, mac in fresh.items():
        if mac not in (proxy, gw_mac):
            by_mac.setdefault(mac, []).append(ip)
    multi = {mac: sorted(ips) for mac, ips in by_mac.items() if len(ips) > 1}
    old = net.get("multi") or {}
    for mac, ips in multi.items():
        if not set(ips) <= set(old.get(mac, [])):
            events.append(_event(
                "mac_multi_ip", mac, ips[0], f"{mac}",
                f"one MAC answers for {', '.join(ips)}. Normal for some VMs and "
                f"bridges; otherwise a sign of ARP spoofing.", now))
    net["multi"] = multi
    return events + _dns_events(net, gateway, dns, now)


def _dns_events(net: dict, gateway: str, dns: list[str] | None, now: float) -> list[dict]:
    """4. The resolvers of the network's own interface (see engine._guard)."""
    events: list[dict] = []
    if dns:
        new = sorted(set(dns))
        if net.get("dns") and new != net["dns"]:
            events.append(_event(
                "dns_change", "dns", gateway, "DNS resolvers",
                f"{', '.join(net['dns'])} → {', '.join(new)}. Expected if you changed "
                f"DNS settings; otherwise your lookups may be redirected.", now))
        net["dns"] = new
    return events


def findings(state: dict, gateway: str | None) -> list[dict]:
    """Issues that are still active, in the overview's finding shape."""
    net = (state.get("networks") or {}).get(gateway or "")
    if not net:
        return []
    out = []
    base = {"key": None, "name": f"router {gateway}", "ip": gateway, "port": None,
            "service": None, "online": True, "source": "guard"}
    if net.get("pending"):
        out.append({**base, "severity": "critical", "kind": "gateway_mac_change",
                    "title": f"Router MAC changed to {net['pending']} (was {net['mac']})",
                    "advice": "If you didn't replace the router, someone may be intercepting "
                              "traffic (ARP poisoning). Check for unknown devices; once you're "
                              "sure the router is genuine, accept the new MAC."})
    if net.get("spoof"):
        s = net["spoof"]
        out.append({**base, "severity": "critical", "kind": "arp_spoof",
                    "title": f"{', '.join(s['ips'])} answers with the router's MAC",
                    "advice": "A host impersonating the router can read and alter traffic. "
                              "Find and unplug that device, then restart the router."})
    ack = net.get("ack") or {}
    for mac, ips in (net.get("multi") or {}).items():
        if set(ips) <= set(ack.get(mac, [])):
            continue   # the user said this one is fine (a VM host, a bridge)
        out.append({**base, "severity": "medium", "kind": "mac_multi_ip", "ip": ips[0],
                    "name": mac,
                    "title": f"One MAC ({mac}) answers for {len(ips)} addresses",
                    "advice": f"{', '.join(ips)}. Fine for VMs or a bridge; otherwise "
                              "a device may be spoofing addresses."})
    return out


def status(gateway: str | None) -> dict:
    state = load_state()
    net = (state.get("networks") or {}).get(gateway or "") or {}
    return {
        "gateway": gateway,
        "gateway_mac": net.get("mac"),
        "pinned_since": net.get("since"),
        "pending": net.get("pending"),
        "spoof": net.get("spoof"),
        "multi": net.get("multi") or {},
        "dns": net.get("dns") or [],
        "proxy": net.get("proxy"),
        "checked": net.get("checked"),
        "findings": findings(state, gateway),
    }


def check(gateway: str | None, neigh: dict[str, tuple[str, str]], dns: list[str]) -> list[dict]:
    """Run one evaluation against the stored pins; log and return its events."""
    with _LOCK:
        state = load_state()
        events = evaluate(state, gateway, neigh, dns)
        save_state(state)
    monitor.add_events(events)
    return events


def accept(gateway: str | None) -> dict:
    """The user vouches for the router's current MAC: pin it."""
    with _LOCK:
        state = load_state()
        net = (state.get("networks") or {}).get(gateway or "")
        if not net:
            return {"error": "Nothing pinned for this network yet."}
        if net.get("pending"):
            net["mac"], net["since"] = net["pending"], time.time()
            macs = net.setdefault("macs", [])
            if net["mac"] not in macs:
                macs.append(net["mac"])
        net["pending"] = None
        net.pop("pending_since", None)
        # Shared MACs the user has looked at stay quiet until they grow.
        net["ack"] = {**(net.get("ack") or {}), **(net.get("multi") or {})}
        save_state(state)
    return {"ok": True}
