import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import identify  # noqa: E402


class TestGuessType(unittest.TestCase):
    def test_gateway_is_router(self):
        self.assertEqual(
            identify.guess_type("eero inc.", "_gateway", [53], "192.168.4.1", "192.168.4.1"),
            "router")

    def test_router_vendor_needs_dns(self):
        # vendor is a router brand but no port 53 -> not classified router
        self.assertNotEqual(
            identify.guess_type("eero inc.", None, [443, 8443], "192.168.4.56", "192.168.4.1"),
            "router")

    def test_printer(self):
        self.assertEqual(identify.guess_type(None, None, [9100], "192.168.4.5"), "printer")

    def test_tv_cast(self):
        self.assertEqual(identify.guess_type("Amazon Technologies Inc.", None, [8009],
                                             "192.168.4.21", "192.168.4.1"), "tv")

    def test_cast_speaker_not_tv(self):
        # Cast speakers answer on 8008/8009 too; the vendor makes them speakers.
        self.assertEqual(identify.guess_type("Sonos, Inc.", None, [8009],
                                             "192.168.4.22"), "speaker")
        self.assertEqual(identify.guess_type("Google, Inc.", "Nest-Mini", [8008, 8009],
                                             "192.168.4.23"), "speaker")

    def test_google_chromecast_is_tv(self):
        self.assertEqual(identify.guess_type("Google, Inc.", "Chromecast-Ultra", [8009],
                                             "192.168.4.24"), "tv")

    def test_camera(self):
        self.assertEqual(identify.guess_type("Hikvision", None, [554], "192.168.4.7"), "camera")

    def test_nas(self):
        self.assertEqual(identify.guess_type("Synology", None, [5000], "192.168.4.8"), "nas")

    def test_phone_randomized(self):
        self.assertEqual(identify.guess_type("Randomized/private MAC", None, [],
                                             "192.168.4.50"), "phone")

    def test_computer_by_ports(self):
        self.assertEqual(identify.guess_type(None, None, [445, 139], "192.168.4.9"), "computer")

    def test_unknown(self):
        self.assertEqual(identify.guess_type(None, None, [], "192.168.4.99"), "unknown")

    def test_describe_has_icon(self):
        d = identify.describe("router")
        self.assertEqual(d["type"], "router")
        self.assertTrue(d["icon"])
        self.assertTrue(d["type_label"])


if __name__ == "__main__":
    unittest.main()
