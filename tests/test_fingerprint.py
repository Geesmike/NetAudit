import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import analysis  # noqa: E402
import devices  # noqa: E402
import fingerprint  # noqa: E402
import identify  # noqa: E402
import lanid  # noqa: E402
import scanner  # noqa: E402
from test_devices import isolate  # noqa: E402


def tlv(tag, *parts):
    body = b"".join(parts)
    ln = bytes([len(body)]) if len(body) < 128 else bytes([0x82]) + struct.pack("!H", len(body))
    return bytes([tag]) + ln + body


def x509_name(cn, org=None):
    def rdn(oid, value):
        return tlv(0x31, tlv(0x30, tlv(0x06, oid), tlv(0x0C, value.encode())))
    return tlv(0x30, rdn(bytes.fromhex("550403"), cn),
               *([rdn(bytes.fromhex("55040a"), org)] if org else []))


def make_cert(subject, issuer, not_after=b"300101000000Z", sans=True):
    exts = b""
    if sans:
        names = tlv(0x30, tlv(0x82, b"cam.local"), tlv(0x87, bytes([192, 168, 4, 9])))
        ext = tlv(0x30, tlv(0x06, bytes.fromhex("551d11")), tlv(0x04, names))
        exts = tlv(0xA3, tlv(0x30, ext))
    tbs = tlv(0x30, tlv(0xA0, tlv(0x02, b"\x02")), tlv(0x02, b"\x01"),
              tlv(0x30, tlv(0x06, b"\x2a")), issuer,
              tlv(0x30, tlv(0x17, b"200101000000Z"), tlv(0x17, not_after)),
              subject, tlv(0x30, tlv(0x05)), exts)
    return tlv(0x30, tbs, tlv(0x30, tlv(0x06, b"\x2a")), tlv(0x03, b"\x00"))


def nbstat_response(entries):
    body = bytes([len(entries)])
    for name, suffix, flags in entries:
        body += name.ljust(15).encode() + bytes([suffix]) + struct.pack("!H", flags)
    body += bytes(6)
    head = struct.pack("!HHHHHH", 1, 0x8400, 0, 1, 0, 0)
    qname = bytes([32]) + b"CK" + b"AA" * 15 + b"\x00"
    return head + qname + struct.pack("!HHIH", 0x21, 1, 0, len(body)) + body


class TestCertificate(unittest.TestCase):
    def test_parses_identity_validity_and_sans(self):
        name = x509_name("Front Door", "Acme Cameras")
        cert = fingerprint.parse_certificate(make_cert(name, name))
        self.assertEqual(cert["subject"], "Front Door")
        self.assertEqual(cert["org"], "Acme Cameras")
        self.assertTrue(cert["self_signed"])
        self.assertEqual(cert["not_after"], "2030-01-01T00:00:00Z")
        self.assertEqual(cert["sans"], ["cam.local", "192.168.4.9"])

    def test_ca_signed_is_not_self_signed(self):
        cert = fingerprint.parse_certificate(make_cert(x509_name("a"), x509_name("CA"), sans=False))
        self.assertFalse(cert["self_signed"])
        self.assertEqual(cert["issuer"], "CA")
        self.assertEqual(cert["sans"], [])

    def test_utctime_century_rule(self):
        cert = fingerprint.parse_certificate(make_cert(x509_name("a"), x509_name("a"), b"990101000000Z"))
        self.assertEqual(cert["not_after"], "1999-01-01T00:00:00Z")

    def test_malformed_returns_none(self):
        der = make_cert(x509_name("a"), x509_name("a"))
        for bad in (b"", b"\x30", b"junk", der[:40]):
            self.assertIsNone(fingerprint.parse_certificate(bad))

    def test_scope_lock(self):
        with self.assertRaises(scanner.ScopeError):
            fingerprint.read_tls_cert("8.8.8.8", 443)
        with self.assertRaises(scanner.ScopeError):
            fingerprint.http_probe("8.8.8.8", 80)

    def test_analysis_flags_expired_and_self_signed(self):
        host = {"ip": "", "ports": [{"port": 443, "service": "https", "tls": {
            "self_signed": True, "not_after": "2001-01-01T00:00:00Z"}}]}
        analysis.analyse({"hosts": [host]}, enrich_cve=False)
        titles = [f["title"] for f in host["ports"][0]["findings"]]
        self.assertIn("Self-signed TLS certificate", titles)
        self.assertIn("Expired TLS certificate", titles)

    def test_valid_cert_adds_no_expiry_finding(self):
        host = {"ip": "", "ports": [{"port": 443, "service": "https", "tls": {
            "self_signed": False, "not_after": "2999-01-01T00:00:00Z"}}]}
        analysis.analyse({"hosts": [host]}, enrich_cve=False)
        titles = [f["title"] for f in host["ports"][0]["findings"]]
        self.assertNotIn("Expired TLS certificate", titles)
        self.assertNotIn("Self-signed TLS certificate", titles)


class TestHttpParsing(unittest.TestCase):
    def test_title_server_realm_redirect(self):
        res = fingerprint.parse_http(401, {
            "server": "lighttpd", "www-authenticate": 'Basic realm="AX1800 Router"',
            "location": "/login"}, "<html><TITLE>\n My Device </TITLE></html>")
        self.assertEqual(res, {"status": 401, "server": "lighttpd", "title": "My Device",
                               "realm": "AX1800 Router", "redirect": "/login"})

    def test_cast_info(self):
        info = fingerprint.parse_cast_info(
            '{"name":"Lounge","device_info":{"model_name":"Chromecast","manufacturer":"Google"}}')
        self.assertEqual(info["name"], "Lounge")
        self.assertEqual(info["model"], "Chromecast")
        self.assertEqual(info["services"], ["_googlecast._tcp"])
        self.assertEqual(fingerprint.parse_cast_info("not json"), {})
        self.assertEqual(fingerprint.parse_cast_info("[1]"), {})
        self.assertEqual(fingerprint.parse_cast_info('{"device_info":"x"}'), {})
        self.assertEqual(fingerprint.parse_cast_info('{"name":5,"device_info":{"model_name":["x"]}}'), {})
        self.assertEqual(fingerprint.parse_cast_info('{"name":"Den","device_info":"x"}')["name"], "Den")

    def test_slow_body_stops_at_the_deadline(self):
        class Drip:
            reads = 0

            def read1(self, n):
                Drip.reads += 1
                return b"x"
        self.assertEqual(fingerprint._read_body(Drip(), 0), b"")
        self.assertEqual(len(fingerprint._read_body(Drip(), float("inf"), limit=3)), 3)

    def test_roku_info(self):
        info = fingerprint.parse_roku_info(
            "<device-info><friendly-device-name>Den</friendly-device-name>"
            "<model-name>Roku Ultra</model-name></device-info>")
        self.assertEqual(info, {"name": "Den", "model": "Roku Ultra", "manufacturer": "Roku"})
        self.assertEqual(fingerprint.parse_roku_info("<html/>"), {})


class TestProbeSelection(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self._tls, self._http = fingerprint.read_tls_cert, fingerprint.http_probe
        fingerprint.read_tls_cert = lambda ip, p: self.calls.append(("tls", p)) or {"subject": "x"}
        fingerprint.http_probe = lambda ip, p, tls=False: self.calls.append(("http", p, tls)) or {"title": "t"}

    def tearDown(self):
        fingerprint.read_tls_cert, fingerprint.http_probe = self._tls, self._http

    def test_only_web_and_tls_ports_are_touched(self):
        host = {"ip": "192.168.4.9", "ports": [
            {"port": 22, "protocol": "tcp", "service": "ssh"},
            {"port": 53, "protocol": "tcp", "service": "domain"},
            {"port": 80, "protocol": "tcp", "service": "http"},
            {"port": 8443, "protocol": "tcp", "service": "https-alt", "tunnel": "ssl"},
            {"port": 8009, "protocol": "tcp", "service": "ajp13"},
        ]}
        fingerprint.probe_host(host)
        self.assertEqual(self.calls, [("http", 80, False), ("tls", 8443), ("http", 8443, True), ("tls", 8009)])
        self.assertEqual(host["ports"][2]["http"], {"title": "t"})
        self.assertNotIn("tls", host["ports"][2])
        self.assertIn("ts", host["probe"])

    def test_a_crashing_probe_never_fails_the_scan(self):
        def boom(ip, p, tls=False):
            raise AttributeError("odd device")
        fingerprint.http_probe = boom
        fingerprint.probe_hosts([{"ip": "192.168.4.9", "ports": [
            {"port": 80, "protocol": "tcp", "service": "http"}]}])

    def test_portless_hosts_are_skipped(self):
        fingerprint.probe_hosts([{"ip": "192.168.4.9", "ports": []}])
        self.assertEqual(self.calls, [])


class TestIdentityProtocols(unittest.TestCase):
    def test_nbstat_query_is_wellformed(self):
        q = lanid.build_nbstat_query()
        self.assertEqual(struct.unpack("!H", q[4:6])[0], 1)
        self.assertEqual(q[12], 32)
        self.assertEqual(q[-4:], struct.pack("!HH", 0x21, 1))

    def test_nbstat_picks_computer_and_workgroup(self):
        data = nbstat_response([("OFFICE-PC", 0x20, 0x0400), ("OFFICE-PC", 0x00, 0x0400),
                                ("WORKGROUP", 0x00, 0x8400), ("__MSBROWSE__", 0x01, 0x8400)])
        self.assertEqual(lanid.parse_nbstat(data), {"name": "OFFICE-PC", "workgroup": "WORKGROUP"})

    def test_nbstat_malformed(self):
        self.assertIsNone(lanid.parse_nbstat(b""))
        self.assertIsNone(lanid.parse_nbstat(nbstat_response([])))
        self.assertIsNone(lanid.parse_nbstat(nbstat_response([("X", 0, 0)])[:50]))

    def test_wsd_types(self):
        match = (b'<s:Envelope><s:Body><d:ProbeMatches><d:ProbeMatch><d:Types>wsdp:Device '
                 b'wprt:PrintDeviceType</d:Types></d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>')
        self.assertEqual(lanid.parse_wsd_match(match), ["_wsd", "_wsd-print"])
        onvif = b"<ProbeMatch><Types>tdn:NetworkVideoTransmitter</Types></ProbeMatch>"
        self.assertEqual(lanid.parse_wsd_match(onvif), ["_onvif", "_wsd"])
        self.assertEqual(lanid.parse_wsd_match(b"<Probe/>"), [])
        self.assertIn(b"<d:Probe/>", lanid.build_wsd_probe())

    def test_identify_merges_all_protocols(self):
        saved = lanid.mdns_scan, lanid.ssdp_scan, lanid.netbios_scan, lanid.wsd_scan
        lanid.mdns_scan = lambda ips, t: {}
        lanid.ssdp_scan = lambda ips, t: {}
        lanid.netbios_scan = lambda ips, t: {"192.168.4.7": {"name": "PC", "workgroup": "HOME"}}
        lanid.wsd_scan = lambda ips, t: {"192.168.4.7": ["_wsd", "_wsd-computer"]}
        try:
            res = lanid.identify(["192.168.4.7"], timeout=0.1)
        finally:
            lanid.mdns_scan, lanid.ssdp_scan, lanid.netbios_scan, lanid.wsd_scan = saved
        self.assertEqual(res["192.168.4.7"]["hostname"], "PC")
        self.assertEqual(res["192.168.4.7"]["workgroup"], "HOME")
        self.assertEqual(res["192.168.4.7"]["services"], ["_netbios", "_wsd", "_wsd-computer"])

    def test_apple_sync_port_means_phone(self):
        self.assertEqual(identify.guess_type("Randomized/private MAC", None, [49152, 62078]), "phone")

    def test_guess_type_from_new_services(self):
        self.assertEqual(identify.guess_type(None, None, [], services=["_onvif"]), "camera")
        self.assertEqual(identify.guess_type(None, None, [], services=["_wsd-print"]), "printer")
        self.assertEqual(identify.guess_type(None, None, [], services=["_wsd-computer"]), "computer")
        self.assertEqual(identify.guess_type(None, None, [], services=["_netbios"]), "computer")
        # A NAS also answers NetBIOS: its name must win over the weak signal.
        self.assertEqual(identify.guess_type(None, "diskstation", [], services=["_netbios"]), "nas")


class TestProbeInEnrich(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())

    def test_probe_supplies_identity_when_nothing_else_does(self):
        rec = {"ports": [{"port": 8008}], "ts": 1, "probe": {
            "name": "Lounge", "model": "Chromecast", "manufacturer": "Google",
            "services": ["_googlecast._tcp"]}}
        d = devices.enrich({"ip": "192.168.4.5", "mac": "f6:00:00:00:00:01"}, port_rec=rec, labels={})
        self.assertEqual((d["name"], d["model"]), ("Lounge", "Chromecast"))
        self.assertEqual(d["type"], "tv")
        self.assertEqual(d["vendor"], "Google")   # beats the private-MAC placeholder
        self.assertTrue(d["randomized"])
        self.assertIn("Google Cast", d["services"])

    def test_mdns_identity_outranks_probe(self):
        rec = {"ports": [], "ts": 1, "probe": {"name": "probe", "model": "probe"}}
        d = devices.enrich({"ip": "192.168.4.5", "mac": None,
                            "ident": {"name": "mdns", "model": "mdns"}}, port_rec=rec, labels={})
        self.assertEqual((d["name"], d["model"]), ("mdns", "mdns"))


if __name__ == "__main__":
    unittest.main()
