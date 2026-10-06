import os
import sys
import tempfile
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import speedtest  # noqa: E402


class TestSpeedtest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        speedtest.DATA_DIR = self.tmp
        speedtest.LAST_FILE = os.path.join(self.tmp, "speedtest_last.json")

    def test_mbps(self):
        self.assertEqual(speedtest._mbps(1_000_000, 1.0), 8.0)
        self.assertIsNone(speedtest._mbps(0, 1.0))
        self.assertIsNone(speedtest._mbps(100, 0))

    def test_latency_ping_parse(self):
        sample = types.SimpleNamespace(
            stdout="rtt min/avg/max/mdev = 16.022/18.378/19.669/1.668 ms")
        orig = speedtest.subprocess.run
        speedtest.subprocess.run = lambda *a, **k: sample
        try:
            res = speedtest._latency_ping()
        finally:
            speedtest.subprocess.run = orig
        self.assertEqual(res["latency_ms"], 18.4)
        self.assertEqual(res["jitter_ms"], 1.7)

    def test_latency_ping_unparseable(self):
        sample = types.SimpleNamespace(stdout="no stats here")
        orig = speedtest.subprocess.run
        speedtest.subprocess.run = lambda *a, **k: sample
        try:
            self.assertIsNone(speedtest._latency_ping())
        finally:
            speedtest.subprocess.run = orig

    def test_run_offline_sets_error(self):
        orig = speedtest._connect
        speedtest._connect = lambda timeout=20: (_ for _ in ()).throw(OSError("offline"))
        try:
            res = speedtest.run()
        finally:
            speedtest._connect = orig
        self.assertIn("error", res)

    def test_run_all_none_not_saved(self):
        class DummyConn:
            def close(self):
                pass
        patches = {
            "_connect": speedtest._connect, "_latency_ping": speedtest._latency_ping,
            "_latency": speedtest._latency, "_download": speedtest._download,
            "_upload": speedtest._upload,
        }
        speedtest._connect = lambda timeout=20: DummyConn()
        speedtest._latency_ping = lambda *a, **k: None
        speedtest._latency = lambda conn, samples=5: {"latency_ms": None, "jitter_ms": None}
        speedtest._download = lambda conn, **k: None
        speedtest._upload = lambda conn, **k: None
        try:
            res = speedtest.run()
        finally:
            for k, v in patches.items():
                setattr(speedtest, k, v)
        self.assertIn("error", res)
        self.assertFalse(os.path.exists(speedtest.LAST_FILE))  # all-None not persisted


if __name__ == "__main__":
    unittest.main()
