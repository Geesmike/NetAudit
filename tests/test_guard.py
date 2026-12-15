import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import devices  # noqa: E402
import guard  # noqa: E402
import monitor  # noqa: E402
from test_devices import isolate  # noqa: E402

GW = "192.168.1.1"
GW_MAC = "aa:aa:aa:aa:aa:01"
EVIL = "ee:ee:ee:ee:ee:ee"


def neigh(**extra):
    base = {GW: (GW_MAC, "REACHABLE"),
            "192.168.1.10": ("10:00:00:00:00:10", "REACHABLE"),
            "192.168.1.11": ("10:00:00:00:00:11", "STALE")}
    base.update(extra)
    return base


def types(events):
    return [e["type"] for e in events]


class TestGuard(unittest.TestCase):
    def setUp(self):
        self.state = {"networks": {}}
        guard.evaluate(self.state, GW, neigh(), ["192.168.1.1"], now=100)

    def test_first_sighting_pins_silently(self):
        net = self.state["networks"][GW]
        self.assertEqual(net["mac"], GW_MAC)
        self.assertEqual(net["dns"], ["192.168.1.1"])

    def test_quiet_when_nothing_changes(self):
        self.assertEqual(guard.evaluate(self.state, GW, neigh(), ["192.168.1.1"], now=200), [])

    def test_gateway_mac_change_alerts_once(self):
        n = neigh(**{GW: (EVIL, "REACHABLE")})
        self.assertEqual(types(guard.evaluate(self.state, GW, n, None, now=200)),
                         ["gateway_mac_change"])
        self.assertEqual(guard.evaluate(self.state, GW, n, None, now=300), [])
        self.assertEqual(self.state["networks"][GW]["mac"], GW_MAC)   # pin kept
        f = guard.findings(self.state, GW)
        self.assertEqual(f[0]["severity"], "critical")

    def test_restored_mac_clears_pending(self):
        guard.evaluate(self.state, GW, neigh(**{GW: (EVIL, "REACHABLE")}), None, now=200)
        self.assertEqual(types(guard.evaluate(self.state, GW, neigh(), None, now=300)),
                         ["gateway_mac_restored"])
        self.assertEqual(guard.findings(self.state, GW), [])

    def test_host_using_router_mac_is_spoof(self):
        n = neigh(**{"192.168.1.66": (GW_MAC, "REACHABLE")})
        ev = guard.evaluate(self.state, GW, n, None, now=200)
        self.assertEqual(types(ev), ["arp_spoof"])
        self.assertIn("192.168.1.66", ev[0]["detail"])
        self.assertEqual(guard.evaluate(self.state, GW, n, None, now=300), [])  # no repeat

    def test_stale_entries_dont_count(self):
        n = neigh(**{"192.168.1.66": (GW_MAC, "STALE"),
                     "192.168.1.12": ("10:00:00:00:00:10", "STALE")})
        self.assertEqual(guard.evaluate(self.state, GW, n, None, now=200), [])

    def test_shared_mac_alerts_on_growth_only(self):
        n = neigh(**{"192.168.1.12": ("10:00:00:00:00:10", "REACHABLE")})
        self.assertEqual(types(guard.evaluate(self.state, GW, n, None, now=200)), ["mac_multi_ip"])
        self.assertEqual(guard.evaluate(self.state, GW, n, None, now=300), [])
        n["192.168.1.13"] = ("10:00:00:00:00:10", "DELAY")
        self.assertEqual(types(guard.evaluate(self.state, GW, n, None, now=400)), ["mac_multi_ip"])

    def test_range_extender_is_not_spoofing(self):
        ext = "22:22:22:22:22:22"
        n = {GW: (ext, "REACHABLE")}
        n.update({f"192.168.1.{i}": (ext, "REACHABLE") for i in range(10, 16)})
        st = {"networks": {}}
        guard.evaluate(st, GW, n, None, now=100)
        self.assertEqual(guard.evaluate(st, GW, n, None, now=200), [])
        self.assertEqual(st["networks"][GW]["proxy"], ext)

    def test_trusted_extender_roaming_is_quiet(self):
        ext = "22:22:22:22:22:22"
        behind = {GW: (ext, "REACHABLE")}
        behind.update({f"192.168.1.{i}": (ext, "REACHABLE") for i in range(10, 16)})
        ev = guard.evaluate(self.state, GW, behind, None, now=200)
        self.assertEqual(types(ev), ["gateway_mac_change"])     # raised once...
        self.assertIn("extender", ev[0]["detail"])
        net = self.state["networks"][GW]
        net["macs"].append(net.pop("pending"))                   # ...the user trusts it
        for t in (300, 400, 500):                                # then roam back and forth
            self.assertEqual(guard.evaluate(self.state, GW, neigh(), None, now=t), [])
            self.assertEqual(guard.evaluate(self.state, GW, behind, None, now=t + 50), [])

    def test_old_store_without_macs_list(self):
        st = {"networks": {GW: {"mac": GW_MAC, "pending": None, "dns": [], "multi": {}}}}
        self.assertEqual(guard.evaluate(st, GW, neigh(), None, now=200), [])
        self.assertEqual(st["networks"][GW]["macs"], [GW_MAC])

    def test_spoof_survives_a_sweep_without_the_router(self):
        n = neigh(**{"192.168.1.66": (GW_MAC, "REACHABLE")})
        self.assertEqual(types(guard.evaluate(self.state, GW, n, None, now=200)), ["arp_spoof"])
        gone = {k: v for k, v in n.items() if k != GW}
        self.assertEqual(guard.evaluate(self.state, GW, gone, None, now=300), [])
        self.assertTrue(guard.findings(self.state, GW))           # still shown
        self.assertEqual(guard.evaluate(self.state, GW, n, None, now=400), [])  # not re-raised

    def test_empty_table_keeps_shared_macs(self):
        n = neigh(**{"192.168.1.12": ("10:00:00:00:00:10", "REACHABLE")})
        guard.evaluate(self.state, GW, n, None, now=200)
        self.assertEqual(guard.evaluate(self.state, GW, {}, None, now=300), [])
        self.assertEqual(guard.evaluate(self.state, GW, n, None, now=400), [])

    def test_dns_change(self):
        ev = guard.evaluate(self.state, GW, neigh(), ["6.6.6.6"], now=200)
        self.assertEqual(types(ev), ["dns_change"])
        self.assertEqual(guard.evaluate(self.state, GW, neigh(), ["6.6.6.6"], now=300), [])
        self.assertEqual(guard.evaluate(self.state, GW, neigh(), [], now=400), [])  # unknown != changed

    def test_other_network_pins_separately(self):
        other = {"10.0.0.1": ("bb:bb:bb:bb:bb:bb", "REACHABLE")}
        self.assertEqual(guard.evaluate(self.state, "10.0.0.1", other, ["10.0.0.1"], now=200), [])
        self.assertEqual(guard.evaluate(self.state, GW, neigh(), ["192.168.1.1"], now=300), [])

    def test_no_gateway_does_nothing(self):
        self.assertEqual(guard.evaluate(self.state, None, neigh(), None), [])


class TestGuardStore(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())

    def test_check_logs_events_and_accept_repins(self):
        guard.check(GW, neigh(), ["1.1.1.1"])
        ev = guard.check(GW, neigh(**{GW: (EVIL, "REACHABLE")}), ["1.1.1.1"])
        self.assertEqual(types(ev), ["gateway_mac_change"])
        self.assertEqual(monitor.load_events()[-1]["type"], "gateway_mac_change")
        self.assertTrue(guard.status(GW)["findings"])
        self.assertEqual(guard.accept(GW), {"ok": True})
        st = guard.status(GW)
        self.assertEqual(st["gateway_mac"], EVIL)
        self.assertEqual(st["findings"], [])
        # Both MACs are trusted now: the old one coming back is quiet too.
        self.assertEqual(guard.check(GW, neigh(), []), [])

    def test_accept_silences_shared_mac_until_it_grows(self):
        n = neigh(**{"192.168.1.12": ("10:00:00:00:00:10", "REACHABLE")})
        guard.check(GW, neigh(), [])
        guard.check(GW, n, [])
        self.assertEqual(len(guard.status(GW)["findings"]), 1)
        guard.accept(GW)
        guard.check(GW, n, [])
        self.assertEqual(guard.status(GW)["findings"], [])
        n["192.168.1.13"] = ("10:00:00:00:00:10", "REACHABLE")
        guard.check(GW, n, [])
        self.assertEqual(len(guard.status(GW)["findings"]), 1)

    def test_accept_without_state(self):
        self.assertIn("error", guard.accept(GW))

    def test_overview_counts_guard_findings(self):
        guard.check(GW, neigh(), [])
        guard.check(GW, neigh(**{"192.168.1.66": (GW_MAC, "REACHABLE")}), [])
        ov = devices.overview([], guard.status(GW)["findings"])
        self.assertEqual(ov["by_severity"]["critical"], 1)
        self.assertIn(ov["grade"], ("D", "F"))


if __name__ == "__main__":
    unittest.main()
