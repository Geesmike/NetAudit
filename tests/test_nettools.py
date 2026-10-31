import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import devices  # noqa: E402
import engine  # noqa: E402
import monitor  # noqa: E402
import nettools  # noqa: E402
import settings  # noqa: E402
import speedtest  # noqa: E402
from test_devices import isolate  # noqa: E402
from test_live import A, sweep  # noqa: E402

UP = {"ts": 100.0, "state": "ok", "cause": None}
DOWN = {"ts": 200.0, "state": "down", "cause": "isp"}


class TestClassify(unittest.TestCase):
    def test_states(self):
        self.assertEqual(nettools.classify(True, 12.0, True), ("ok", None))
        self.assertEqual(nettools.classify(False, 12.0, True), ("ok", None))   # gateway drops pings
        self.assertEqual(nettools.classify(True, 12.0, False)[0], "degraded")
        self.assertIn("router", nettools.classify(False, None, False)[1])
        self.assertIn("ISP", nettools.classify(True, None, False)[1])


class TestOutageLog(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())

    def test_one_failure_is_not_an_outage(self):
        log = nettools.load_log()
        self.assertIsNone(nettools.fold_check(log, DOWN))
        self.assertIsNone(nettools.fold_check(log, {**UP, "ts": 300.0}))
        self.assertEqual(log["outages"], [])
        self.assertEqual(log["fails"], 0)

    def test_outage_starts_at_first_failure_and_closes_once(self):
        log = nettools.load_log()
        self.assertIsNone(nettools.fold_check(log, DOWN))
        self.assertEqual(nettools.fold_check(log, {**DOWN, "ts": 320.0}), "internet_down")
        self.assertIsNone(nettools.fold_check(log, {**DOWN, "ts": 440.0}))
        self.assertEqual(nettools.fold_check(log, {**UP, "ts": 560.0}), "internet_up")
        self.assertIsNone(nettools.fold_check(log, {**UP, "ts": 680.0}))
        self.assertEqual(log["outages"], [{"start": 200.0, "end": 560.0, "cause": "isp"}])

    def test_watch_persists_and_logs_events(self):
        self.assertEqual(nettools.watch_internet(DOWN), [])
        ev = nettools.watch_internet({**DOWN, "ts": 320.0})
        self.assertEqual([e["type"] for e in ev], ["internet_down"])
        self.assertEqual(ev[0]["label"], "Internet")
        self.assertEqual(monitor.load_events()[-1]["type"], "internet_down")
        self.assertEqual(len(nettools.load_log()["outages"]), 1)


class TestPortChanges(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())
        self.host = {"ip": "192.168.4.5", "mac": "aa:00:00:00:00:01"}

    def record(self, ports, profile="standard"):
        return devices.record_host_ports(
            [{**self.host, "ports": [{"port": p} for p in ports]}], profile)

    def test_first_scan_reports_nothing(self):
        self.assertEqual(self.record([22, 80]), [])

    def test_opened_and_closed(self):
        self.record([22, 80])
        ev = self.record([22, 443])
        self.assertEqual([(e["type"], e["detail"]) for e in ev],
                         [("new_port", "opened 443"), ("closed_port", "closed 80")])
        self.assertEqual(len(monitor.load_events()), 2)

    def test_different_profiles_do_not_compare(self):
        self.record([22, 80, 8080], "standard")
        self.assertEqual(self.record([22], "quick"), [])
        self.assertEqual(self.record([22, 80], "standard"), [])

    def test_empty_scan_is_not_all_ports_closed(self):
        self.record([22, 80])
        self.assertEqual(self.record([]), [])

    def test_waking_device_is_not_a_new_port(self):
        self.record([22, 80])
        self.assertEqual(self.record([]), [])       # asleep
        self.assertEqual(self.record([]), [])       # still asleep
        self.assertEqual(self.record([22, 80]), [])  # back, nothing changed
        self.assertEqual([e["detail"] for e in self.record([22, 80, 443])], ["opened 443"])

    def test_really_new_port_after_sleep_is_reported(self):
        self.record([22])
        self.record([])
        self.assertEqual([e["detail"] for e in self.record([22, 3389])], ["opened 3389"])

    def test_port_on_a_portless_device_is_reported(self):
        self.record([])
        self.assertEqual([e["detail"] for e in self.record([3389])], ["opened 3389"])

    def test_event_uses_the_devices_friendly_name(self):
        sweep([A], ident={A["ip"]: {"name": "Lounge TV"}})
        self.host = {"ip": A["ip"], "mac": A["mac"], "vendor": "Acme"}
        self.record([22])
        self.assertIn("Lounge TV", self.record([22, 80])[0]["label"])

    def test_records_from_before_profiles_count_as_standard(self):
        devices.save_device_ports({self.host["mac"]: {"ports": [{"port": 22}], "ts": 1}})
        self.assertEqual([e["type"] for e in self.record([22, 80])], ["new_port"])


class TestIpConflict(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())

    def test_new_mac_at_silent_online_devices_ip(self):
        sweep([A])
        ev = sweep([{"ip": A["ip"], "mac": "bb:00:00:00:00:09"}])
        self.assertEqual(sorted(e["type"] for e in ev), ["ip_conflict", "new_device"])

    def test_reassigning_an_offline_devices_ip_is_normal(self):
        sweep([A])
        sweep([])
        sweep([])
        ev = sweep([{"ip": A["ip"], "mac": "bb:00:00:00:00:09"}])
        self.assertEqual([e["type"] for e in ev], ["new_device"])

    def test_swapped_addresses_are_not_a_conflict(self):
        b = {"ip": "192.168.4.6", "mac": "aa:00:00:00:00:02"}
        sweep([A, b])
        ev = sweep([{"ip": A["ip"], "mac": b["mac"]}, {"ip": b["ip"], "mac": A["mac"]}])
        self.assertEqual([e["type"] for e in ev], ["ip_change", "ip_change"])


class TestDns(unittest.TestCase):
    def test_invalid_input_never_queries(self):
        for bad in ("", "a b", "bad!name", "x" * 300, "::1", "2001:db8::1"):
            self.assertIn("error", nettools.dns_lookup(bad, servers=["192.0.2.1"]))

    def test_private_reverse_lookup_only_asks_the_router(self):
        saved = nettools.default_gateway, nettools._dns_query, devices.dns_servers
        asked = []
        nettools.default_gateway = lambda: "192.168.4.1"
        devices.dns_servers = lambda: ["203.0.113.53"]
        nettools._dns_query = lambda server, name, qtype: asked.append(server) or {"server": server}
        try:
            nettools.dns_lookup("192.168.4.44")
            self.assertEqual(asked, ["192.168.4.1"])
            asked.clear()
            nettools.dns_lookup("example.com")
            self.assertEqual(asked, ["203.0.113.53"])
        finally:
            nettools.default_gateway, nettools._dns_query, devices.dns_servers = saved

    def test_no_servers(self):
        self.assertIn("error", nettools.dns_lookup("example.com", servers=[]))


class TestTraceroute(unittest.TestCase):
    SAMPLE = """ 1?: [LOCALHOST]                      pmtu 1500
 1:  192.168.4.1                                           3.046ms
 1:  192.168.4.1                                           2.500ms
 2:  no reply
 4:  send failed
 3:  100.64.0.1                                           11.2ms asymm  4
     Too many hops: pmtu 1500
"""

    def test_parse(self):
        self.assertEqual(nettools.parse_tracepath(self.SAMPLE), [
            {"hop": 1, "ip": "192.168.4.1", "ms": 3.046},
            {"hop": 2, "ip": None, "ms": None},
            {"hop": 3, "ip": "100.64.0.1", "ms": 11.2},
            {"hop": 4, "ip": None, "ms": None}])

    def test_timeout_returns_partial_hops(self):
        saved = subprocess.run

        def slow(cmd, **kw):
            raise subprocess.TimeoutExpired(cmd, 1, output=" 1:  192.168.4.1  3.0ms\n")
        subprocess.run = slow
        try:
            res = nettools.traceroute("192.168.4.1")
        finally:
            subprocess.run = saved
        self.assertTrue(res["partial"])
        self.assertEqual(res["hops"][0]["ip"], "192.168.4.1")

    def test_scope_lock(self):
        for bad in ("8.8.8.8", "example.com", "192.168.4.0/24", "192.168.4.1-5", ""):
            self.assertIn("error", nettools.traceroute(bad))

    def test_internet_preset_is_the_only_public_target(self):
        saved = subprocess.run
        seen = []
        subprocess.run = lambda cmd, **kw: seen.append(cmd) or subprocess.CompletedProcess(cmd, 0, stdout="")
        try:
            self.assertEqual(nettools.traceroute("internet")["target"], "1.1.1.1")
        finally:
            subprocess.run = saved
        self.assertEqual(seen[0][-1], "1.1.1.1")


class TestRouterCheck(unittest.TestCase):
    DESC = """<root><device><serviceList>
      <service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
        <controlURL>/l3f</controlURL></service>
      <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>
        <controlURL>/ctl/IPConn</controlURL></service>
    </serviceList></device></root>"""

    def test_find_wan_service(self):
        self.assertEqual(nettools.find_wan_service(self.DESC, "http://192.168.4.1:5000/rootDesc.xml"),
                         ("urn:schemas-upnp-org:service:WANIPConnection:2",
                          "http://192.168.4.1:5000/ctl/IPConn"))
        self.assertIsNone(nettools.find_wan_service("<root/>", "http://192.168.4.1/"))

    def test_parse_mapping(self):
        m = nettools.parse_mapping(
            "<NewExternalPort>32400</NewExternalPort><NewProtocol>TCP</NewProtocol>"
            "<NewInternalPort>32400</NewInternalPort><NewInternalClient>192.168.4.9</NewInternalClient>"
            "<NewEnabled>1</NewEnabled><NewPortMappingDescription>Plex</NewPortMappingDescription>")
        self.assertEqual(m, {"external_port": 32400, "protocol": "TCP", "internal_ip": "192.168.4.9",
                             "internal_port": 32400, "description": "Plex", "enabled": True})

    def test_only_talks_to_the_gateway(self):
        self.assertIsNone(nettools._gateway_http("192.168.4.1", "http://evil.example/x"))
        self.assertIsNone(nettools._gateway_http("192.168.4.1", "http://192.168.4.2/x"))
        self.assertIsNone(nettools._gateway_http("192.168.4.1", "https://192.168.4.1/x"))

    def test_findings(self):
        base = {"igd": True, "external_ip": "203.0.113.5", "mappings": [{
            "external_port": 80, "protocol": "TCP", "internal_ip": "192.168.4.9",
            "internal_port": 80, "description": ""}]}
        found = nettools.router_findings(base)
        self.assertEqual([f["severity"] for f in found], ["low", "medium"])
        self.assertIn("may be reachable", found[1]["advice"])
        # Behind CGNAT the same forward can't honestly be called internet-facing.
        found = nettools.router_findings({**base, "external_ip": "100.64.1.2"})
        self.assertEqual([f["severity"] for f in found], ["low", "low", "info"])
        self.assertIn("probably blocks", found[1]["advice"])
        self.assertEqual(nettools.router_findings({"igd": False, "external_ip": None, "mappings": []}), [])
        off = {**base, "mappings": [{**base["mappings"][0], "enabled": False}]}
        self.assertEqual([f["severity"] for f in nettools.router_findings(off)], ["low"])


class TestScheduledSpeedtest(unittest.TestCase):
    def test_due(self):
        saved = speedtest.load_last
        speedtest.load_last = lambda: {"ts": 1000.0}
        try:
            self.assertFalse(engine.speedtest_due({"speedtest_hours": 0}, now=99999.0))
            self.assertFalse(engine.speedtest_due({"speedtest_hours": 1}, now=2000.0))
            self.assertTrue(engine.speedtest_due({"speedtest_hours": 1}, now=4600.0))
            # A failed attempt holds off the next one like a saved result does.
            self.assertFalse(engine.speedtest_due({"speedtest_hours": 1}, 4000.0, now=4600.0))
        finally:
            speedtest.load_last = saved

    def test_defaults_stay_local(self):
        self.assertFalse(settings.DEFAULTS["internet_watch"])
        self.assertEqual(settings.DEFAULTS["speedtest_hours"], 0)


if __name__ == "__main__":
    unittest.main()
