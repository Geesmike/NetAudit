import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import storage  # noqa: E402


def _scan(sid, target, ports_by_host, saved_at):
    hosts = []
    for ip, ports in ports_by_host.items():
        hosts.append({"ip": ip, "ports": [
            {"port": p, "protocol": "tcp", "service": s, "severity": sev, "cves": cv}
            for (p, s, sev, cv) in ports]})
    res = {"hosts": hosts, "summary": {}}
    return {"scan_id": sid, "meta": {"target": target, "profile": "standard"},
            "elapsed": 1.0, "result": res, "saved_at": saved_at}


class TestStorage(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        storage.DATA_DIR = self.tmp
        storage.SCANS_DIR = os.path.join(self.tmp, "scans")

    def test_save_list_order(self):
        storage.save_scan(_scan("a", "192.168.4.0/24", {"192.168.4.1": []}, 1000))
        storage.save_scan(_scan("b", "192.168.4.0/24", {"192.168.4.1": []}, 2000))
        ids = [s["scan_id"] for s in storage.list_scans()]
        self.assertEqual(ids, ["b", "a"])  # newest first

    def test_diff_detects_changes(self):
        s1 = _scan("a", "192.168.4.0/24",
                   {"192.168.4.10": [(22, "ssh", "info", []), (80, "http", "low", [])]}, 1000)
        s2 = _scan("b", "192.168.4.0/24",
                   {"192.168.4.10": [(22, "ssh", "info", [{"id": "CVE-9", "cvss": 7.5}]),
                                     (3389, "rdp", "high", [])],
                    "192.168.4.55": [(445, "smb", "high", [])]}, 2000)
        d = storage.diff_scans(s1, s2)
        self.assertTrue(d["changed"])
        self.assertEqual([h["ip"] for h in d["new_hosts"]], ["192.168.4.55"])
        hc = next(h for h in d["host_changes"] if h["ip"] == "192.168.4.10")
        self.assertIn(3389, [p["port"] for p in hc["new_ports"]])
        self.assertIn(80, [p["port"] for p in hc["closed_ports"]])
        self.assertEqual(hc["new_cves"][0]["id"], "CVE-9")

    def test_diff_no_change(self):
        s = _scan("a", "192.168.4.0/24", {"192.168.4.1": [(53, "domain", "info", [])]}, 1)
        d = storage.diff_scans(s, s)
        self.assertFalse(d["changed"])

    def test_latest_two_for_target(self):
        storage.save_scan(_scan("a", "192.168.4.0/24", {"192.168.4.1": []}, 1000))
        storage.save_scan(_scan("b", "192.168.4.0/24", {"192.168.4.1": []}, 2000))
        base, head = storage.latest_two_for_target("192.168.4.0/24")
        self.assertEqual((base["scan_id"], head["scan_id"]), ("a", "b"))


if __name__ == "__main__":
    unittest.main()
