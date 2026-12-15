import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import devices  # noqa: E402
import monitor  # noqa: E402
import oui  # noqa: E402
import storage  # noqa: E402


def isolate(tmp):
    """Point every data store at a temp dir."""
    import bluetooth
    import guard
    import nettools
    import settings
    guard.STATE_FILE = os.path.join(tmp, "guard.json")
    bluetooth.STORE_FILE = os.path.join(tmp, "bluetooth.json")
    nettools.LOG_FILE = os.path.join(tmp, "internet_log.json")
    monitor.DATA_DIR = tmp
    monitor.KNOWN_FILE = os.path.join(tmp, "known.json")
    monitor.EVENTS_FILE = os.path.join(tmp, "events.json")
    devices.DATA_DIR = tmp
    devices.LABELS_FILE = os.path.join(tmp, "labels.json")
    devices.DEVICE_PORTS_FILE = os.path.join(tmp, "device_ports.json")
    storage.DATA_DIR = tmp
    storage.SCANS_DIR = os.path.join(tmp, "scans")
    settings.DATA_DIR = tmp
    settings.SETTINGS_FILE = os.path.join(tmp, "settings.json")
    oui._DB = {}  # built-in vendor fallback only


class TestDevices(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        isolate(self.tmp)

    def test_dev_key(self):
        self.assertEqual(devices.dev_key("AA:BB:CC:DD:EE:FF", "1.2.3.4"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(devices.dev_key(None, "192.168.1.5"), "192.168.1.5")

    def test_key_agreement_with_monitor(self):
        # The monitor store and the device store MUST key devices identically,
        # or ports/labels won't line up. (CLAUDE.md invariant.)
        for m, ip in [("AA:BB:CC:DD:EE:FF", "1.2.3.4"), (None, "192.168.1.5"),
                      ("aA:bB:cC:00:11:22", "10.0.0.9"), ("", "192.168.1.7")]:
            self.assertEqual(monitor._key({"mac": m, "ip": ip}),
                             devices.dev_key(m, ip))

    def test_label_roundtrip_and_enrich(self):
        key = "b8:27:eb:00:00:00"
        devices.set_label(key, name="My Pi", notes="lab", type_override="server")
        d = devices.enrich({"ip": "192.168.1.9", "mac": key, "hostname": None,
                            "ports": [{"port": 22}]}, gateway="192.168.1.1")
        self.assertEqual(d["name"], "My Pi")
        self.assertTrue(d["custom_name"])
        self.assertEqual(d["notes"], "lab")
        self.assertEqual(d["type"], "server")      # manual override wins
        self.assertEqual(d["vendor"], "Raspberry Pi")

    def test_enrich_auto_name_and_type(self):
        d = devices.enrich({"ip": "192.168.1.1", "mac": "dc:a6:32:33:44:01",
                            "hostname": "_gateway", "ports": [{"port": 53}]},
                           gateway="192.168.1.1")
        self.assertEqual(d["type"], "router")
        # "_gateway" is nmap's placeholder, not a name: fall back to the vendor.
        self.assertEqual(d["name"], d["vendor"])
        self.assertEqual(d["open_ports"], [53])

    def test_record_and_load_device_ports(self):
        hosts = [{"ip": "192.168.1.9", "mac": "aa:bb:cc:dd:ee:ff",
                  "ports": [{"port": 22, "service": "ssh"}], "severity": "info"}]
        devices.record_host_ports(hosts)
        store = devices.load_device_ports()
        self.assertIn("aa:bb:cc:dd:ee:ff", store)
        self.assertEqual(store["aa:bb:cc:dd:ee:ff"]["ports"][0]["port"], 22)

    def test_latest_scan_map_ignores_single_ip(self):
        # CIDR scan (older) + single-IP scan (newer). Fallback must use the CIDR one.
        storage.save_scan({"scan_id": "cidr", "meta": {"target": "192.168.1.0/24"},
                           "saved_at": 1000, "result": {"hosts": [
                               {"ip": "192.168.1.45", "ports": [{"port": 8009}]}]}})
        storage.save_scan({"scan_id": "single", "meta": {"target": "192.168.1.1"},
                           "saved_at": 2000, "result": {"hosts": [
                               {"ip": "192.168.1.1", "ports": [{"port": 53}]}]}})
        m = devices._latest_scan_map()
        self.assertIn("192.168.1.45", m)       # from the CIDR scan
        self.assertNotIn("192.168.1.1", m)     # single-IP scan skipped

    def test_inventory_ignores_old_scan_hosts(self):
        # A host only present in an old full scan must not appear as an
        # "online" device — the presence store is the source of truth.
        storage.save_scan({"scan_id": "old", "meta": {"target": "192.168.1.0/24"},
                           "saved_at": 1000, "result": {"hosts": [
                               {"ip": "192.168.1.99", "ports": []}]}})
        self.assertEqual(devices.inventory(), [])

    def test_port_freshness_states(self):
        now = time.time()
        monitor.save_known({"seeded": True, "devices": {
            "aa:00:00:00:00:01": {"ip": "192.168.1.5", "mac": "aa:00:00:00:00:01"},
            "aa:00:00:00:00:02": {"ip": "192.168.1.6", "mac": "aa:00:00:00:00:02"},
            "aa:00:00:00:00:03": {"ip": "192.168.1.7", "mac": "aa:00:00:00:00:03"}}})
        devices.save_device_ports({
            "aa:00:00:00:00:01": {"ports": [], "ts": now - 60},
            "aa:00:00:00:00:02": {"ports": [], "ts": now - 3 * 86400}})
        state = {d["key"]: d["ports_state"] for d in devices.inventory()}
        self.assertEqual(state, {"aa:00:00:00:00:01": "fresh",
                                 "aa:00:00:00:00:02": "stale",
                                 "aa:00:00:00:00:03": "never"})

    def test_forget_removes_everywhere(self):
        k = "aa:00:00:00:00:01"
        monitor.save_known({"seeded": True, "devices": {k: {"ip": "192.168.1.5", "mac": k}}})
        devices.save_device_ports({k: {"ports": [], "ts": 1}})
        devices.set_label(k, name="x")
        self.assertTrue(devices.forget(k)["ok"])
        self.assertNotIn(k, monitor.load_known()["devices"])
        self.assertNotIn(k, devices.load_device_ports())
        self.assertNotIn(k, devices.load_labels())

    def test_prune_ghosts_keeps_labelled(self):
        now = time.time()
        old = now - 10 * 86400
        ghost, named, real = "f2:00:00:00:00:01", "f2:00:00:00:00:02", "00:11:22:00:00:03"
        monitor.save_known({"seeded": True, "devices": {
            ghost: {"ip": "192.168.1.5", "mac": ghost, "online": False, "last_seen": old},
            named: {"ip": "192.168.1.6", "mac": named, "online": False, "last_seen": old},
            real: {"ip": "192.168.1.7", "mac": real, "online": False, "last_seen": old}}})
        devices.set_label(named, name="Kid's phone")
        self.assertEqual(devices.prune_ghosts(3, now), [ghost])
        self.assertEqual(set(monitor.load_known()["devices"]), {named, real})

    def test_overview_scores_findings(self):
        k = "aa:00:00:00:00:01"
        monitor.save_known({"seeded": True, "devices": {k: {"ip": "192.168.1.5", "mac": k}}})
        devices.save_device_ports({k: {"ts": time.time(), "severity": "critical", "ports": [
            {"port": 23, "service": "telnet",
             "findings": [{"severity": "critical", "title": "Telnet"}]}]}})
        ov = devices.overview(devices.inventory())
        self.assertEqual(ov["by_severity"]["critical"], 1)
        self.assertEqual(ov["score"], 75)
        self.assertEqual(ov["grade"], "D")     # any critical caps the grade
        self.assertEqual(ov["findings"][0]["port"], 23)

    def test_overview_counts_cve_driven_severity(self):
        k = "aa:00:00:00:00:01"
        monitor.save_known({"seeded": True, "devices": {k: {"ip": "192.168.1.5", "mac": k}}})
        devices.save_device_ports({k: {"ts": time.time(), "severity": "high", "ports": [
            {"port": 443, "service": "https", "severity": "high", "product": "nginx",
             "version": "1.2", "findings": [], "cves": [{"id": "CVE-1", "cvss": 7.5}]}]}})
        ov = devices.overview(devices.inventory())
        self.assertEqual(ov["by_severity"]["high"], 1)
        self.assertIn("nginx 1.2", ov["findings"][0]["title"])

    def test_randomized_mac_gets_readable_name(self):
        d = devices.enrich({"ip": "192.168.1.58", "mac": "f2:00:00:00:00:33"})
        self.assertEqual(d["name"], "Private device (.58)")
        self.assertTrue(d["randomized"])

    def test_reanalyse_applies_current_rules(self):
        k = "aa:00:00:00:00:01"
        devices.save_device_ports({k: {"ts": 1, "severity": "info", "ports": [
            {"port": 23, "service": "telnet", "severity": "info", "findings": [],
             "cves": [{"id": "CVE-1", "cvss": 5.0}]}]}})
        devices.reanalyse_store()
        rec = devices.load_device_ports()[k]
        self.assertEqual(rec["severity"], "critical")
        self.assertEqual(rec["ports"][0]["cves"][0]["id"], "CVE-1")   # kept

    def test_presence_is_clipped_to_24h(self):
        now = time.time()
        d = devices.enrich({"ip": "192.168.1.5", "mac": "aa:00:00:00:00:01", "sessions": [
            [now - 3 * 86400, now - 2 * 86400], [now - 90000, now - 3600], [now - 60, None]]},
            now=now)
        self.assertEqual(len(d["presence"]), 2)
        self.assertEqual(d["presence"][0][0], now - 86400)
        self.assertIsNone(d["presence"][1][1])
        self.assertNotIn("sessions", d)

    def test_uptime(self):
        now = 100_000.0
        self.assertEqual(devices.uptime([[now - 86400, None]], now=now), 1.0)
        self.assertEqual(devices.uptime([[now - 86400, now - 43200]], now=now), 0.5)
        self.assertIsNone(devices.uptime([], now=now))

    def test_csv_export(self):
        k = "aa:00:00:00:00:01"
        monitor.save_known({"seeded": True, "devices": {k: {"ip": "192.168.1.5", "mac": k}}})
        out = devices.devices_csv(devices.inventory())
        self.assertIn("192.168.1.5", out)
        self.assertTrue(out.startswith("name,ip,mac"))

    def test_get_device_falls_back_to_monitor_ports(self):
        # Device known only from a deep monitor sweep (int ports, no scans):
        # the detail view must list the same ports the grid counts.
        monitor.save_known({"seeded": True, "devices": {"aa:bb:cc:00:00:09": {
            "ip": "192.168.1.9", "mac": "aa:bb:cc:00:00:09", "online": True,
            "ports": [80, 443]}}})
        d = devices.get_device("aa:bb:cc:00:00:09")
        self.assertEqual(d["open_ports"], [80, 443])
        self.assertEqual([p["port"] for p in d["ports_detail"]], [80, 443])


if __name__ == "__main__":
    unittest.main()
