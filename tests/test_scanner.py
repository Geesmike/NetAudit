import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scanner  # noqa: E402


class TestScope(unittest.TestCase):
    def test_private_accepted(self):
        self.assertEqual(scanner.validate_target("192.168.1.0/24"), "192.168.1.0/24")
        self.assertEqual(scanner.validate_target("10.1.2.3"), "10.1.2.3")
        self.assertEqual(scanner.validate_target("127.0.0.1"), "127.0.0.1")
        self.assertEqual(scanner.validate_target("172.16.5.5"), "172.16.5.5")
        self.assertEqual(scanner.validate_target("100.64.0.1"), "100.64.0.1")

    def test_dashed_range(self):
        self.assertEqual(scanner.validate_target("192.168.4.1-50"), "192.168.4.1-50")

    def test_public_and_invalid_rejected(self):
        for t in ["8.8.8.8", "1.1.1.0/24", "172.32.0.1", "example.com", "",
                  "192.168.4.1-abc"]:
            with self.assertRaises(scanner.ScopeError):
                scanner.validate_target(t)

    def test_ipv6_rejected_cleanly(self):
        # Must be ScopeError (-> 400), not TypeError/ValueError (-> 500).
        for t in ["::1", "fe80::1/64", "2001:db8::/32", "fe80::1-5"]:
            with self.assertRaises(scanner.ScopeError):
                scanner.validate_target(t)


class TestBuildCmd(unittest.TestCase):
    def test_core_flags(self):
        cmd = scanner.build_scan_cmd(["192.168.1.5"], "standard", False)
        for flag in ("-sV", "--open", "-Pn"):
            self.assertIn(flag, cmd)
        self.assertIn("192.168.1.5", cmd)
        self.assertNotIn("--script", cmd)

    def test_quick_profile_adds_F(self):
        self.assertIn("-F", scanner.build_scan_cmd(["x"], "quick", False))

    def test_thorough_profile_adds_allports(self):
        cmd = scanner.build_scan_cmd(["x"], "thorough", False)
        self.assertIn("-p-", cmd)

    def test_safe_scripts(self):
        cmd = scanner.build_scan_cmd(["x"], "standard", False, safe_scripts=True)
        self.assertIn("--script", cmd)
        scripts = cmd[cmd.index("--script") + 1]
        self.assertIn("ssl-enum-ciphers", scripts)
        self.assertIn("smb-security-mode", scripts)

    def test_unknown_profile_falls_back(self):
        # should not raise, treated as standard
        cmd = scanner.build_scan_cmd(["x"], "bogus", False)
        self.assertIn("-sV", cmd)


SAMPLE = '''<?xml version="1.0"?><nmaprun>
<host><status state="up"/>
<address addr="192.168.4.10" addrtype="ipv4"/>
<address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="Raspberry Pi"/>
<hostnames><hostname name="pi.local"/></hostnames>
<ports>
 <port protocol="tcp" portid="22"><state state="open"/>
   <service name="ssh" product="OpenSSH" version="8.2p1"><cpe>cpe:/a:openbsd:openssh:8.2p1</cpe></service>
   <script id="vulners"><table><table><elem key="id">CVE-2020-15778</elem><elem key="cvss">6.8</elem><elem key="type">cve</elem></table></table></script>
 </port>
 <port protocol="tcp" portid="443"><state state="open"/>
   <service name="https"/>
   <script id="ssl-enum-ciphers" output="TLSv1.0: ciphers..."/>
 </port>
 <port protocol="tcp" portid="23"><state state="closed"/><service name="telnet"/></port>
</ports></host>
<host><status state="down"/><address addr="192.168.4.99" addrtype="ipv4"/></host>
</nmaprun>'''


class TestParse(unittest.TestCase):
    def setUp(self):
        self.res = scanner.parse_nmap_xml(SAMPLE, "nmap ...")

    def test_only_up_hosts(self):
        self.assertEqual(len(self.res["hosts"]), 1)
        self.assertEqual(self.res["hosts"][0]["ip"], "192.168.4.10")

    def test_identity(self):
        h = self.res["hosts"][0]
        self.assertEqual(h["hostname"], "pi.local")
        self.assertEqual(h["vendor"], "Raspberry Pi")

    def test_only_open_ports(self):
        ports = {p["port"] for p in self.res["hosts"][0]["ports"]}
        self.assertEqual(ports, {22, 443})  # 23 is closed -> excluded

    def test_cpe_and_cve(self):
        p22 = next(p for p in self.res["hosts"][0]["ports"] if p["port"] == 22)
        self.assertIn("cpe:/a:openbsd:openssh:8.2p1", p22["cpe"])
        self.assertEqual(p22["cves"][0]["id"], "CVE-2020-15778")
        self.assertEqual(p22["cves"][0]["cvss"], 6.8)

    def test_script_captured(self):
        p443 = next(p for p in self.res["hosts"][0]["ports"] if p["port"] == 443)
        self.assertEqual(len(p443["scripts"]), 1)
        self.assertEqual(p443["scripts"][0]["id"], "ssl-enum-ciphers")
        self.assertIn("TLSv1.0", p443["scripts"][0]["output"])

    def test_bad_xml(self):
        res = scanner.parse_nmap_xml("not xml at all")
        self.assertTrue(res["error"])
        self.assertEqual(res["hosts"], [])


class TestScanMergeKeepsPortlessHosts(unittest.TestCase):
    """The reason discovery and port-scan are separate: `--open` drops hosts
    with no open ports from nmap output, so scan() must merge onto the full
    discovered list (a port-less device must still appear)."""

    def test_portless_host_not_dropped(self):
        orig_disc = scanner.discover_detailed
        orig_run = scanner.subprocess.run
        scanner.discover_detailed = lambda target: [
            {"ip": "192.168.4.10", "mac": "aa:bb:cc:dd:ee:01", "vendor": None, "hostname": None},
            {"ip": "192.168.4.11", "mac": "aa:bb:cc:dd:ee:02", "vendor": None, "hostname": None},
        ]
        # nmap output includes ONLY the host that has an open port.
        xml = ('<?xml version="1.0"?><nmaprun><host><status state="up"/>'
               '<address addr="192.168.4.10" addrtype="ipv4"/>'
               '<ports><port protocol="tcp" portid="22"><state state="open"/>'
               '<service name="ssh"/></port></ports></host></nmaprun>')
        scanner.subprocess.run = lambda *a, **k: types.SimpleNamespace(
            stdout=xml, stderr="", returncode=0)
        try:
            res = scanner.scan("192.168.4.0/24", use_cve=False)
        finally:
            scanner.discover_detailed = orig_disc
            scanner.subprocess.run = orig_run
        by_ip = {h["ip"]: h for h in res["hosts"]}
        self.assertIn("192.168.4.10", by_ip)
        self.assertIn("192.168.4.11", by_ip)          # port-less host kept
        self.assertEqual([p["port"] for p in by_ip["192.168.4.10"]["ports"]], [22])
        self.assertEqual(by_ip["192.168.4.11"]["ports"], [])


if __name__ == "__main__":
    unittest.main()
