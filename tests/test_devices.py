import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import devices  # noqa: E402
import monitor  # noqa: E402
import oui  # noqa: E402
import storage  # noqa: E402


class TestDevices(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        monitor.DATA_DIR = self.tmp
        monitor.KNOWN_FILE = os.path.join(self.tmp, "known.json")
        monitor.EVENTS_FILE = os.path.join(self.tmp, "events.json")
        devices.DATA_DIR = self.tmp
        devices.LABELS_FILE = os.path.join(self.tmp, "labels.json")
        devices.DEVICE_PORTS_FILE = os.path.join(self.tmp, "device_ports.json")
        storage.DATA_DIR = self.tmp
        storage.SCANS_DIR = os.path.join(self.tmp, "scans")
        oui._DB = {}  # built-in vendor fallback only

    def test_dev_key(self):
        self.assertEqual(devices.dev_key("AA:BB:CC:DD:EE:FF", "1.2.3.4"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(devices.dev_key(None, "192.168.4.5"), "192.168.4.5")

    def test_key_agreement_with_monitor(self):
        # The monitor store and the device store MUST key devices identically,
        # or ports/labels won't line up. (CLAUDE.md invariant.)
        for m, ip in [("AA:BB:CC:DD:EE:FF", "1.2.3.4"), (None, "192.168.4.5"),
                      ("aA:bB:cC:00:11:22", "10.0.0.9"), ("", "192.168.4.7")]:
            self.assertEqual(monitor._key({"mac": m, "ip": ip}),
                             devices.dev_key(m, ip))

    def test_label_roundtrip_and_enrich(self):
        key = "b8:27:eb:00:00:00"
        devices.set_label(key, name="My Pi", notes="lab", type_override="server")
        d = devices.enrich({"ip": "192.168.4.9", "mac": key, "hostname": None,
                            "ports": [{"port": 22}]}, gateway="192.168.4.1")
        self.assertEqual(d["name"], "My Pi")
        self.assertTrue(d["custom_name"])
        self.assertEqual(d["notes"], "lab")
        self.assertEqual(d["type"], "server")      # manual override wins
        self.assertEqual(d["vendor"], "Raspberry Pi")

    def test_enrich_auto_name_and_type(self):
        d = devices.enrich({"ip": "192.168.4.1", "mac": "d4:3f:32:d3:01:92",
                            "hostname": "_gateway", "ports": [{"port": 53}]},
                           gateway="192.168.4.1")
        self.assertEqual(d["type"], "router")
        self.assertEqual(d["name"], "_gateway")
        self.assertEqual(d["open_ports"], [53])

    def test_record_and_load_device_ports(self):
        hosts = [{"ip": "192.168.4.9", "mac": "aa:bb:cc:dd:ee:ff",
                  "ports": [{"port": 22, "service": "ssh"}], "severity": "info"}]
        devices.record_host_ports(hosts)
        store = devices.load_device_ports()
        self.assertIn("aa:bb:cc:dd:ee:ff", store)
        self.assertEqual(store["aa:bb:cc:dd:ee:ff"]["ports"][0]["port"], 22)

    def test_upsert_discovered(self):
        n = devices.upsert_discovered([
            {"ip": "192.168.4.5", "mac": "aa:bb:cc:00:00:01", "vendor": None, "hostname": None},
            {"ip": "192.168.4.6", "mac": "aa:bb:cc:00:00:02", "vendor": None, "hostname": None},
        ])
        self.assertEqual(n, 2)
        known = monitor.load_known()["devices"]
        self.assertEqual(len(known), 2)
        self.assertTrue(all(e["online"] for e in known.values()))

    def test_latest_scan_map_ignores_single_ip(self):
        # CIDR scan (older) + single-IP scan (newer). Fallback must use the CIDR one.
        storage.save_scan({"scan_id": "cidr", "meta": {"target": "192.168.4.0/24"},
                           "saved_at": 1000, "result": {"hosts": [
                               {"ip": "192.168.4.45", "ports": [{"port": 8009}]}]}})
        storage.save_scan({"scan_id": "single", "meta": {"target": "192.168.4.1"},
                           "saved_at": 2000, "result": {"hosts": [
                               {"ip": "192.168.4.1", "ports": [{"port": 53}]}]}})
        m = devices._latest_scan_map()
        self.assertIn("192.168.4.45", m)       # from the CIDR scan
        self.assertNotIn("192.168.4.1", m)     # single-IP scan skipped


if __name__ == "__main__":
    unittest.main()
