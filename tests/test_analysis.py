import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import analysis  # noqa: E402


def _host(ports):
    return {"ip": "192.168.4.10", "ports": ports}


def _port(num, service, scripts=None, cves=None):
    return {"port": num, "protocol": "tcp", "service": service,
            "cpe": [], "cves": cves or [], "scripts": scripts or []}


class TestHeuristics(unittest.TestCase):
    def test_cleartext_and_db_and_http(self):
        res = {"hosts": [_host([
            _port(23, "telnet"), _port(6379, "redis"), _port(80, "http"),
        ])]}
        analysis.analyse(res, enrich_cve=False)
        sev = {p["port"]: p["severity"] for p in res["hosts"][0]["ports"]}
        self.assertEqual(sev[23], "critical")   # telnet
        self.assertEqual(sev[6379], "critical")  # redis no-auth
        self.assertEqual(sev[80], "low")         # plain http

    def test_cve_folds_into_severity(self):
        res = {"hosts": [_host([
            _port(22, "ssh", cves=[{"id": "CVE-x", "cvss": 7.5}]),
        ])]}
        analysis.analyse(res, enrich_cve=False)
        self.assertEqual(res["hosts"][0]["ports"][0]["severity"], "high")

    def test_script_findings_tls_and_smb(self):
        res = {"hosts": [_host([
            _port(443, "https", scripts=[{"id": "ssl-enum-ciphers",
                                          "output": "TLSv1.0: ..."}]),
            _port(445, "microsoft-ds", scripts=[{"id": "smb2-security-mode",
                                                 "output": "Message signing disabled"}]),
        ])]}
        analysis.analyse(res, enrich_cve=False)
        titles = [f["title"] for p in res["hosts"][0]["ports"] for f in p["findings"]]
        self.assertTrue(any("Weak TLS" in t for t in titles))
        self.assertTrue(any("SMB message signing" in t for t in titles))

    def test_cve_dedup_by_id(self):
        # Same CVE from vulners (already on the port) and CIRCL -> kept once.
        p = _port(22, "ssh", cves=[{"id": "CVE-1", "cvss": 7.5, "source": "vulners"}])
        p["cpe"] = ["cpe:/a:openbsd:openssh:8.0"]
        orig = analysis.cve_lookup_cpe
        analysis.cve_lookup_cpe = lambda cpe, **kw: [
            {"id": "CVE-1", "cvss": 7.8, "summary": "x", "source": "circl"},
            {"id": "CVE-2", "cvss": 5.0, "summary": "y", "source": "circl"}]
        try:
            analysis.analyse({"hosts": [_host([p])]}, enrich_cve=True)
        finally:
            analysis.cve_lookup_cpe = orig
        self.assertEqual([c["id"] for c in p["cves"]], ["CVE-1", "CVE-2"])

    def test_network_adb_flagged(self):
        res = {"hosts": [_host([_port(5555, "adb")])]}
        analysis.analyse(res, enrich_cve=False)
        self.assertEqual(res["hosts"][0]["ports"][0]["severity"], "high")

    def test_summary_counts(self):
        res = {"hosts": [_host([_port(23, "telnet"), _port(80, "http")])]}
        analysis.analyse(res, enrich_cve=False)
        s = res["summary"]
        self.assertEqual(s["open_ports"], 2)
        self.assertEqual(s["by_severity"]["critical"], 1)
        self.assertEqual(s["by_severity"]["low"], 1)


class TestCvss(unittest.TestCase):
    def test_mapping(self):
        self.assertEqual(analysis.cvss_to_severity(9.5), "critical")
        self.assertEqual(analysis.cvss_to_severity(7.0), "high")
        self.assertEqual(analysis.cvss_to_severity(4.0), "medium")
        self.assertEqual(analysis.cvss_to_severity(0.1), "low")
        self.assertEqual(analysis.cvss_to_severity(0), "info")
        self.assertEqual(analysis.cvss_to_severity("bad"), "info")


class TestCveCache(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        analysis.DATA_DIR = self.tmp
        analysis.CVE_CACHE_FILE = os.path.join(self.tmp, "cve_cache.json")
        analysis._CVE_CACHE = {}

    def test_persist_and_reload(self):
        analysis._CVE_CACHE["cpe:/x"] = {"ts": time.time(),
                                         "cves": [{"id": "CVE-1", "cvss": 5}]}
        analysis._save_cve_cache()
        self.assertIn("cpe:/x", analysis._load_cve_cache())

    def test_fresh_cache_hit_no_network(self):
        analysis._CVE_CACHE["cpe:/x"] = {"ts": time.time(),
                                         "cves": [{"id": "CVE-1", "cvss": 5}]}
        got = analysis.cve_lookup_cpe("cpe:/x")
        self.assertEqual(got[0]["id"], "CVE-1")

    def test_expired_offline_serves_stale(self):
        analysis._CVE_CACHE["cpe:/x"] = {"ts": 0,  # expired
                                         "cves": [{"id": "CVE-old", "cvss": 5}]}
        # Force the network fetch to fail.
        orig = analysis.urllib.request.urlopen
        analysis.urllib.request.urlopen = lambda *a, **k: (_ for _ in ()).throw(OSError("offline"))
        try:
            got = analysis.cve_lookup_cpe("cpe:/x", timeout=1)
        finally:
            analysis.urllib.request.urlopen = orig
        self.assertEqual(got[0]["id"], "CVE-old")  # stale, not empty


if __name__ == "__main__":
    unittest.main()
