import os
import struct
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import devices  # noqa: E402
import engine  # noqa: E402
import identify  # noqa: E402
import lanid  # noqa: E402
import monitor  # noqa: E402
import scanner  # noqa: E402
import settings  # noqa: E402
from test_devices import isolate  # noqa: E402

NET = "192.168.4.0/24"
A = {"ip": "192.168.4.5", "mac": "aa:00:00:00:00:01"}
B = {"ip": "192.168.4.6", "mac": "aa:00:00:00:00:02"}


def sweep(devs, target=NET, authoritative=True, ident=None):
    return engine.ingest(devs, target, authoritative=authoritative,
                         ident=ident, alerts=False)


class TestPresence(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())

    def known(self):
        return monitor.load_known()["devices"]

    def test_first_sweep_seeds_silently_then_new_device(self):
        self.assertEqual(sweep([A]), [])
        self.assertTrue(monitor.load_known()["seeded"])
        ev = sweep([A, B])
        self.assertEqual([e["type"] for e in ev], ["new_device"])
        self.assertEqual(ev[0]["key"], B["mac"])
        self.assertEqual(len(monitor.load_events()), 1)

    def test_offline_needs_two_missed_sweeps(self):
        sweep([A, B])
        sweep([A])
        self.assertTrue(self.known()[B["mac"]]["online"])       # one miss: grace
        ev = sweep([A])
        self.assertFalse(self.known()[B["mac"]]["online"])
        self.assertEqual([e["type"] for e in ev], ["device_offline"])
        ev = sweep([A, B])
        self.assertEqual([e["type"] for e in ev], ["device_online"])
        self.assertEqual(self.known()[B["mac"]]["missed"], 0)

    def test_narrow_scan_only_misses_devices_in_its_target(self):
        sweep([A, B])
        for _ in range(3):
            sweep([A], target="192.168.4.5", authoritative=False)
        self.assertTrue(self.known()[B["mac"]]["online"])

    def test_macless_sighting_does_not_duplicate(self):
        sweep([A])
        sweep([{"ip": A["ip"], "mac": None}])
        self.assertEqual(list(self.known()), [A["mac"]])

    def test_ip_keyed_device_rekeys_to_mac_with_its_label(self):
        sweep([{"ip": "192.168.4.9", "mac": None}])
        devices.set_label("192.168.4.9", name="Laptop")
        devices.save_device_ports({"192.168.4.9": {"ports": [], "ts": 1}})
        sweep([{"ip": "192.168.4.9", "mac": "aa:00:00:00:00:09"}])
        self.assertEqual(list(self.known()), ["aa:00:00:00:00:09"])
        self.assertEqual(devices.load_labels()["aa:00:00:00:00:09"]["name"], "Laptop")
        self.assertIn("aa:00:00:00:00:09", devices.load_device_ports())

    def test_ip_change_event(self):
        sweep([A])
        ev = sweep([{"ip": "192.168.4.50", "mac": A["mac"]}])
        self.assertEqual([e["type"] for e in ev], ["ip_change"])
        self.assertEqual(self.known()[A["mac"]]["ip"], "192.168.4.50")

    def test_sessions_open_and_close(self):
        sweep([A])
        sweep([])
        sweep([])
        s = self.known()[A["mac"]]["sessions"]
        self.assertEqual(len(s), 1)
        self.assertIsNotNone(s[0][1])      # closed at last_seen
        sweep([A])
        s = self.known()[A["mac"]]["sessions"]
        self.assertEqual(len(s), 2)
        self.assertIsNone(s[1][1])

    def test_ident_is_kept_between_sweeps(self):
        sweep([A], ident={A["ip"]: {"name": "Living Room", "services": ["_airplay._tcp"]}})
        sweep([A], ident={})
        self.assertEqual(self.known()[A["mac"]]["ident"]["name"], "Living Room")
        d = devices.inventory()[0]
        self.assertEqual(d["name"], "Living Room")
        self.assertIn("AirPlay", d["services"])

    def test_ip_keyed_twin_is_merged_into_mac_entry(self):
        # Older versions left an IP-keyed twin when a sweep missed the MAC.
        monitor.save_known({"seeded": True, "devices": {
            A["mac"]: {"ip": A["ip"], "mac": A["mac"], "first_seen": 50, "online": True},
            A["ip"]: {"ip": A["ip"], "mac": None, "first_seen": 10, "online": False}}})
        devices.set_label(A["ip"], name="Printer")
        sweep([A])
        self.assertEqual(list(self.known()), [A["mac"]])
        self.assertEqual(self.known()[A["mac"]]["first_seen"], 10)
        self.assertEqual(devices.load_labels()[A["mac"]]["name"], "Printer")

    def test_new_means_after_baseline(self):
        sweep([A])
        sweep([A, B])
        new = {d["key"]: d["is_new"] for d in devices.inventory()}
        self.assertEqual(new, {A["mac"]: False, B["mac"]: True})

    def test_reset_then_sweep_reseeds(self):
        sweep([A])
        monitor.reset_baseline()
        self.assertEqual(sweep([B]), [])
        self.assertEqual(list(self.known()), [B["mac"]])


class TestEngine(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())

    def test_restart_does_not_revive_old_loop(self):
        # stop() then start() mid-sweep: the old loop must exit, not keep
        # running alongside the new one.
        eng = engine.LiveEngine(lambda: NET)
        gate, started = threading.Event(), threading.Event()

        def slow_sweep():
            started.set()
            gate.wait(2)
        eng.sweep_once = slow_sweep
        eng.start()
        self.assertTrue(started.wait(2))
        old = eng._thread
        eng.stop()
        eng.start()
        gate.set()
        old.join(2)
        self.assertFalse(old.is_alive())
        eng.stop()

    def test_port_candidate_is_oldest_online_past_refresh(self):
        now = time.time()
        monitor.save_known({"seeded": True, "devices": {
            "a": {"ip": "192.168.4.1", "online": True},
            "b": {"ip": "192.168.4.2", "online": True},
            "c": {"ip": "192.168.4.3", "online": False},
            "d": {"ip": "192.168.4.4", "online": True}}})
        devices.save_device_ports({"a": {"ts": now - 20 * 3600, "ports": []},
                                   "b": {"ts": now - 60, "ports": []},
                                   "d": {"ts": now - 30 * 3600, "ports": []}})
        eng = engine.LiveEngine(lambda: NET)
        s = settings.load()
        self.assertEqual(eng.pick_port_candidate(s, now)[0], "d")
        eng._port_attempts["d"] = now          # just tried d: skip it for a while
        self.assertEqual(eng.pick_port_candidate(s, now)[0], "a")

    def test_sweep_survives_scope_error(self):
        eng = engine.LiveEngine(lambda: "8.8.8.0/24")
        eng.sweep_once()
        self.assertIn("outside private", eng.last_error)
        self.assertFalse(eng.sweeping)


class TestSettings(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())

    def test_defaults_and_clamping(self):
        self.assertEqual(settings.load()["interval"], 120)
        s = settings.update({"interval": "5", "auto_ports": "false", "bogus": 1})
        self.assertEqual(s["interval"], 30)          # clamped to the minimum
        self.assertFalse(s["auto_ports"])
        self.assertNotIn("bogus", settings.load())


def _rr(name: str, rtype: int, rdata: bytes) -> bytes:
    return lanid._encode_name(name) + struct.pack("!HHIH", rtype, 1, 120, len(rdata)) + rdata


def _txt(**kv) -> bytes:
    out = b""
    for k, v in kv.items():
        item = f"{k}={v}".encode()
        out += bytes([len(item)]) + item
    return out


class TestLanId(unittest.TestCase):
    def packet(self, records):
        return struct.pack("!HHHHHH", 0, 0x8400, 0, len(records), 0, 0) + b"".join(records)

    def test_parse_cast_device(self):
        inst = "Chromecast-0123456789abcdef0123._googlecast._tcp.local"
        pkt = self.packet([
            _rr("_googlecast._tcp.local", lanid.T_PTR, lanid._encode_name(inst)),
            _rr(inst, lanid.T_TXT, _txt(fn="Living Room TV", md="Chromecast Ultra")),
            _rr("5.4.168.192.in-addr.arpa", lanid.T_PTR, lanid._encode_name("lr-tv.local")),
            _rr("lr-tv.local", lanid.T_A, bytes([192, 168, 4, 5])),
        ])
        out = {}
        lanid.fold_mdns(lanid.parse_message(pkt), "192.168.4.5", out)
        info = lanid._finish_mdns(out)["192.168.4.5"]
        self.assertEqual(info["name"], "Living Room TV")
        self.assertEqual(info["model"], "Chromecast Ultra")
        self.assertEqual(info["hostname"], "lr-tv")
        self.assertEqual(info["services"], ["_googlecast._tcp"])

    def test_generic_instance_names_ignored(self):
        inst = "SpotifyConnect._spotify-connect._tcp.local"
        pkt = self.packet([_rr("_spotify-connect._tcp.local", lanid.T_PTR,
                               lanid._encode_name(inst))])
        out = {}
        lanid.fold_mdns(lanid.parse_message(pkt), "192.168.4.45", out)
        self.assertIsNone(lanid._finish_mdns(out)["192.168.4.45"]["name"])

    def test_malformed_packets_never_raise(self):
        for junk in (b"", b"\x00" * 5, b"\x00" * 12 + b"\xc0\x0c" * 50,
                     struct.pack("!HHHHHH", 0, 0, 0, 1, 0, 0) + b"\x3fabc"):
            lanid.parse_message(junk)

    def test_upnp_description(self):
        xml = ("<root><device><friendlyName>eero</friendlyName>"
               "<manufacturer>eero inc.</manufacturer><modelName>eero Pro 6E</modelName>"
               "</device></root>")
        d = lanid.parse_description(xml)
        self.assertEqual((d["name"], d["manufacturer"], d["model"]),
                         ("eero", "eero inc.", "eero Pro 6E"))


class TestScannerHelpers(unittest.TestCase):
    def test_in_target(self):
        self.assertTrue(scanner.in_target("192.168.4.0/22", "192.168.6.9"))
        self.assertFalse(scanner.in_target("192.168.4.0/24", "192.168.5.9"))
        self.assertTrue(scanner.in_target("192.168.4.1-50", "192.168.4.50"))
        self.assertFalse(scanner.in_target("192.168.4.1-50", "192.168.4.51"))
        self.assertTrue(scanner.in_target("192.168.4.7", "192.168.4.7"))
        self.assertFalse(scanner.in_target("192.168.4.0/24", None))

    def test_parse_neigh(self):
        text = ("192.168.4.1 dev wlp1s0 lladdr d4:3f:32:d3:01:92 REACHABLE\n"
                "192.168.4.9 dev wlp1s0 INCOMPLETE\n"
                "192.168.4.21 dev wlp1s0 lladdr 00:f3:61:71:e3:63 STALE\n"
                "fe80::1 dev wlp1s0 lladdr d4:3f:32:d3:01:92 router REACHABLE\n")
        t = scanner.parse_neigh(text)
        self.assertEqual(t["192.168.4.1"], ("d4:3f:32:d3:01:92", "REACHABLE"))
        self.assertEqual(t["192.168.4.21"][1], "STALE")
        self.assertNotIn("192.168.4.9", t)
        self.assertEqual(len(t), 2)


class TestIdentifyServices(unittest.TestCase):
    def test_services_and_hostnames(self):
        g = identify.guess_type
        self.assertEqual(g(None, None, [], services=["_ipp._tcp"]), "printer")
        self.assertEqual(g(None, None, [], services=["_googlecast._tcp"], model="Google Nest Mini"), "speaker")
        self.assertEqual(g(None, None, [], services=["_googlecast._tcp"], model="Chromecast"), "tv")
        self.assertEqual(g("Amazon Technologies Inc.", "firestick", []), "tv")
        self.assertEqual(g(None, "Johns-iPhone", []), "phone")
        self.assertEqual(g("Amazon Technologies Inc.", "Android", [5555, 8009]), "tv")
        self.assertEqual(g("eero inc.", "eero-0h7k", [], services=["_meshcop._udp"]), "router")


if __name__ == "__main__":
    unittest.main()
