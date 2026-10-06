import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import oui  # noqa: E402


class TestOui(unittest.TestCase):
    def setUp(self):
        # Force the built-in fallback table (no dependence on a downloaded DB).
        oui._DB = {}

    def test_normalize_and_prefix(self):
        self.assertEqual(oui.oui_prefix("b8:27:eb:12:34:56"), "B827EB")
        self.assertEqual(oui.oui_prefix("B8-27-EB-12-34-56"), "B827EB")

    def test_locally_administered(self):
        self.assertTrue(oui.is_locally_administered("4e:54:eb:43:0a:5b"))   # 0x4e & 2 = 2
        self.assertFalse(oui.is_locally_administered("d4:3f:32:d3:01:92"))  # 0xd4 & 2 = 0
        self.assertFalse(oui.is_locally_administered("b8:27:eb:00:00:00"))

    def test_vendor_builtin(self):
        self.assertEqual(oui.vendor("b8:27:eb:00:00:00"), "Raspberry Pi")

    def test_vendor_randomized(self):
        self.assertEqual(oui.vendor("4e:54:eb:43:0a:5b"), "Randomized/private MAC")

    def test_vendor_none(self):
        self.assertIsNone(oui.vendor(None))
        self.assertIsNone(oui.vendor("00:00:00:00:00:00"))  # not in builtin


if __name__ == "__main__":
    unittest.main()
