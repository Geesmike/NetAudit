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

    def test_ssh_weak_algos_flagged(self):
        res = {"hosts": [_host([_port(22, "ssh", scripts=[{"id": "ssh2-enum-algos",
            "output": "kex_algorithms:\n  diffie-hellman-group1-sha1\nmac_algorithms:\n  hmac-md5"}])])]}
        analysis.analyse(res, enrich_cve=False)
        titles = [f["title"] for p in res["hosts"][0]["ports"] for f in p["findings"]]
        self.assertIn("Weak SSH algorithms offered", titles)

    def test_ssh_modern_algos_clean(self):
        res = {"hosts": [_host([_port(22, "ssh", scripts=[{"id": "ssh2-enum-algos",
            "output": "kex: curve25519-sha256\nciphers: chacha20-poly1305@openssh.com\nmacs: hmac-sha2-256"}])])]}
        analysis.analyse(res, enrich_cve=False)
        self.assertEqual(res["hosts"][0]["ports"][0]["findings"], [])

    def test_tls_cert_expired_and_selfsigned(self):
        out = ("Subject: commonName=router.lan\nIssuer: commonName=router.lan\n"
               "This certificate is self-signed.\n"
               "Not valid before: 2019-01-01T00:00:00\nNot valid after:  2020-01-01T00:00:00")
        res = {"hosts": [_host([_port(443, "https", scripts=[{"id": "ssl-cert", "output": out}])])]}
        analysis.analyse(res, enrich_cve=False)
        titles = [f["title"] for p in res["hosts"][0]["ports"] for f in p["findings"]]
        self.assertIn("Self-signed TLS certificate", titles)
        self.assertIn("Expired TLS certificate", titles)
        self.assertEqual(res["hosts"][0]["ports"][0]["severity"], "medium")  # expired wins over self-signed

    def test_tls_cert_valid_future_not_flagged(self):
        out = "Not valid after:  2099-01-01T00:00:00"
        res = {"hosts": [_host([_port(443, "https", scripts=[{"id": "ssl-cert", "output": out}])])]}
        analysis.analyse(res, enrich_cve=False)
        titles = [f["title"] for p in res["hosts"][0]["ports"] for f in p["findings"]]
        self.assertNotIn("Expired TLS certificate", titles)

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


class TestPrioritization(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        analysis.DATA_DIR = self.tmp
        analysis.KEV_CACHE_FILE = os.path.join(self.tmp, "kev_cache.json")
        analysis.EPSS_CACHE_FILE = os.path.join(self.tmp, "epss_cache.json")
        self._orig = analysis.urllib.request.urlopen

    def tearDown(self):
        analysis.urllib.request.urlopen = self._orig

    def _offline(self):
        analysis.urllib.request.urlopen = lambda *a, **k: (_ for _ in ()).throw(OSError("offline"))

    def _seed_kev(self, ids, **meta):
        analysis._write_json(analysis.KEV_CACHE_FILE, {"ts": time.time(),
            "kev": {i: {"due_date": "2025-01-01", "ransomware": meta.get("ransomware", False),
                        "name": "x"} for i in ids}})

    def _seed_epss(self, scores):
        now = time.time()
        analysis._write_json(analysis.EPSS_CACHE_FILE,
            {c: {"ts": now, "epss": v, "percentile": v} for c, v in scores.items()})

    def _res(self, cves):
        return {"hosts": [_host([_port(80, "http", cves=cves)])]}

    def test_fresh_caches_no_network(self):
        self._offline()  # must not touch the network when caches are warm
        self._seed_kev(["CVE-A"])
        self._seed_epss({"CVE-A": 0.9})
        kev = analysis.load_kev()
        epss = analysis.epss_lookup(["CVE-A"])
        self.assertIn("CVE-A", kev)
        self.assertEqual(epss["CVE-A"]["epss"], 0.9)

    def test_kev_bumps_to_critical(self):
        self._offline()
        self._seed_kev(["CVE-A"], ransomware=True)
        self._seed_epss({"CVE-A": 0.0})
        res = self._res([{"id": "CVE-A", "cvss": 4.0}])  # medium by CVSS alone
        analysis.analyse(res, prioritize=True)
        port = res["hosts"][0]["ports"][0]
        self.assertEqual(port["severity"], "critical")
        self.assertTrue(port["cves"][0]["kev"])
        self.assertTrue(port["cves"][0]["kev_ransomware"])
        self.assertEqual(res["summary"]["kev_cves"], 1)

    def test_high_epss_bumps_to_high(self):
        self._offline()
        self._seed_kev([])
        self._seed_epss({"CVE-B": 0.7})
        res = self._res([{"id": "CVE-B", "cvss": 3.0}])  # low by CVSS
        analysis.analyse(res, prioritize=True)
        self.assertEqual(res["hosts"][0]["ports"][0]["severity"], "high")

    def test_priority_sorts_kev_first(self):
        self._offline()
        self._seed_kev(["CVE-LOWSCORE"])
        self._seed_epss({"CVE-LOWSCORE": 0.0, "CVE-HIGHSCORE": 0.0})
        res = self._res([{"id": "CVE-HIGHSCORE", "cvss": 7.0},
                         {"id": "CVE-LOWSCORE", "cvss": 5.0}])
        analysis.analyse(res, prioritize=True)
        # Confirmed exploitation (KEV, +40) lifts the lower-CVSS CVE above a
        # higher-CVSS one nobody is exploiting: 5.0*10+40=90 > 7.0*10=70.
        self.assertEqual(res["hosts"][0]["ports"][0]["cves"][0]["id"], "CVE-LOWSCORE")

    def test_offline_no_cache_is_harmless(self):
        self._offline()
        res = self._res([{"id": "CVE-A", "cvss": 7.5}])
        analysis.analyse(res, prioritize=True)  # must not raise
        port = res["hosts"][0]["ports"][0]
        self.assertEqual(port["severity"], "high")      # unchanged from CVSS
        self.assertFalse(port["cves"][0]["kev"])

    def test_prioritize_off_adds_no_kev_fields(self):
        self._offline()
        self._seed_kev(["CVE-A"])
        res = self._res([{"id": "CVE-A", "cvss": 4.0}])
        analysis.analyse(res, prioritize=False)
        self.assertNotIn("kev", res["hosts"][0]["ports"][0]["cves"][0])


if __name__ == "__main__":
    unittest.main()
