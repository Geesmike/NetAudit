import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import devices  # noqa: E402
import localonly  # noqa: E402

HOST = "127.0.0.1:5000"


def ok(*a):
    return localonly.allowed(*a)[0]


class TestLocalOnly(unittest.TestCase):
    def test_dashboard_and_tools_allowed(self):
        self.assertTrue(ok("POST", HOST, "http://127.0.0.1:5000", "same-origin"))
        self.assertTrue(ok("DELETE", "localhost:5000", "http://localhost:5000", "same-origin"))
        self.assertTrue(ok("POST", HOST, None, None))            # curl
        self.assertTrue(ok("GET", "[::1]:5000", None, None))

    def test_cross_site_writes_refused(self):
        self.assertFalse(ok("POST", HOST, "https://evil.example", "cross-site"))
        self.assertFalse(ok("POST", HOST, "https://evil.example", None))   # old browser
        self.assertFalse(ok("POST", HOST, None, "cross-site"))
        self.assertFalse(ok("POST", HOST, "null", None))                   # sandboxed iframe
        self.assertFalse(ok("POST", HOST, "http://localhost:5000", None))  # other origin
        self.assertFalse(ok("POST", HOST, "http://127.0.0.1:8080", "same-site"))

    def test_cross_site_reads_are_left_to_cors(self):
        self.assertTrue(ok("GET", HOST, "https://evil.example", "cross-site"))

    def test_rebinding_host_refused(self):
        self.assertFalse(ok("GET", "evil.example:5000", None, None))
        self.assertFalse(ok("POST", "evil.example:5000", "http://evil.example:5000", "same-origin"))
        self.assertFalse(ok("GET", "", None, None))
        self.assertFalse(ok("GET", "192.168.1.5:5000", None, None))


class TestRouteDns(unittest.TestCase):
    def test_parse_link_dns(self):
        self.assertEqual(devices.parse_link_dns("Link 2 (wlp1s0): 1.1.1.1 9.9.9.9 fe80::1"),
                         ["1.1.1.1", "9.9.9.9"])
        self.assertEqual(devices.parse_link_dns("Link 2 (wlp1s0):"), [])

    def test_only_the_default_route_link(self):
        out = {("ip", "route", "show", "default"): "default via 192.168.1.1 dev wlp1s0 proto dhcp",
               ("resolvectl", "dns", "wlp1s0"): "Link 2 (wlp1s0): 192.168.1.1",
               ("resolvectl", "dns"): "Link 5 (tailscale0): 100.100.100.100"}
        saved = devices._cmd
        devices._cmd = lambda args, timeout=5: out.get(tuple(args), "")
        try:
            self.assertEqual(devices.route_dns(), ["192.168.1.1"])
        finally:
            devices._cmd = saved


if __name__ == "__main__":
    unittest.main()
