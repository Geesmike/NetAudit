"""Scan scheduling (hours, pause), device mute/ignore, alert categories."""
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import devices  # noqa: E402
import engine  # noqa: E402
import monitor  # noqa: E402
import settings  # noqa: E402
from test_devices import isolate  # noqa: E402


def at(hour, minute=0):
    """An epoch time at local `hour:minute` today."""
    lt = time.localtime()
    return time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, hour, minute, 0, 0, 0, -1))


def mask(*hours):
    return sum(1 << h for h in hours)


def ev(etype, key="aa:bb:cc:dd:ee:01"):
    return {"ts": 1.0, "type": etype, "key": key, "ip": "192.168.1.5", "label": "x", "detail": ""}


class TestSweepWindow(unittest.TestCase):
    def test_always_when_hours_off(self):
        self.assertEqual(engine.sweep_window({"use_hours": False}, at(3)), (True, None, ""))

    def test_inside_and_outside_hours(self):
        s = {"use_hours": True, "scan_hours": mask(*range(8, 23))}
        self.assertTrue(engine.sweep_window(s, at(12, 30))[0])
        ok, resume, why = engine.sweep_window(s, at(3, 40))
        self.assertFalse(ok)
        self.assertEqual(resume, at(8))
        self.assertEqual(why, "outside scan hours")

    def test_resume_wraps_past_midnight(self):
        s = {"use_hours": True, "scan_hours": mask(6)}
        ok, resume, _ = engine.sweep_window(s, at(23, 10))
        self.assertFalse(ok)
        self.assertAlmostEqual(resume - at(23), 7 * 3600, delta=3600)   # 06:00 next day (DST ±1 h)

    def test_empty_mask_never_runs(self):
        self.assertEqual(engine.sweep_window({"use_hours": True, "scan_hours": 0}, at(12))[0], False)

    def test_pause_wins(self):
        now = at(12)
        ok, resume, why = engine.sweep_window({"paused_until": now + 600, "use_hours": False}, now)
        self.assertEqual((ok, resume, why), (False, now + 600, "paused"))
        self.assertTrue(engine.sweep_window({"paused_until": now - 1}, now)[0])


class TestLoop(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())

    def run_loop_once(self, eng):
        """One pass of _loop: stop as soon as it starts waiting."""
        stop = mock.Mock()
        # while-check, post-sweep check, then the next while-check ends it.
        stop.is_set.side_effect = [False, False, True]
        eng._kick = mock.Mock()
        eng._kick.wait.side_effect = lambda t: setattr(self, "waited", t)
        eng._loop(stop)

    def test_paused_loop_holds_and_scan_now_overrides(self):
        settings.update({"paused_until": time.time() + 3600})
        eng = engine.LiveEngine(lambda: "192.168.1.0/24")
        eng.sweep_once = mock.Mock()
        self.run_loop_once(eng)
        eng.sweep_once.assert_not_called()
        self.assertEqual(eng.hold["reason"], "paused")
        self.assertLessEqual(self.waited, 300)            # re-checks, doesn't sleep an hour
        eng._forced = True
        self.run_loop_once(eng)
        eng.sweep_once.assert_called_once()
        self.assertIsNone(eng.hold)
        self.assertFalse(eng._forced)

    def test_restart_doesnt_resweep_a_fresh_scan(self):
        eng = engine.LiveEngine(lambda: "192.168.1.0/24")
        eng.sweep_once = mock.Mock()
        eng.last_check = time.time() - 10
        eng._kick = mock.Mock()
        stop = mock.Mock()
        stop.is_set.return_value = True               # stop right after the initial wait
        eng._loop(stop)
        eng.sweep_once.assert_not_called()
        self.assertGreater(eng._kick.wait.call_args[0][0], 100)

    def test_status_mode(self):
        eng = engine.LiveEngine(lambda: "192.168.1.0/24")
        self.assertEqual(eng.status()["mode"], "watch")
        settings.update({"use_hours": True})
        self.assertEqual(eng.status()["mode"], "hours")
        settings.update({"live": False})
        self.assertEqual(eng.status()["mode"], "manual")


class TestMuteIgnore(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())
        self.key = "aa:bb:cc:dd:ee:01"

    def test_flags_roundtrip_and_keep_name(self):
        devices.set_label(self.key, name="Kid's tablet")
        self.assertEqual(devices.set_flags(self.key, quiet=True)["quiet"], True)
        devices.set_flags(self.key, ignore=True)
        lab = devices.load_labels()[self.key]
        self.assertEqual(lab, {"name": "Kid's tablet", "quiet": True, "ignore": True})
        devices.set_label(self.key, name="Tablet")            # renaming keeps the flags
        self.assertTrue(devices.load_labels()[self.key]["ignore"])
        devices.set_flags(self.key, quiet=False, ignore=False)
        self.assertEqual(devices.load_labels()[self.key], {"name": "Tablet"})
        devices.set_label(self.key, name="")
        self.assertNotIn(self.key, devices.load_labels())

    def test_mute_drops_only_presence(self):
        devices.set_flags(self.key, quiet=True)
        kept = devices.filter_events([ev("device_online"), ev("device_offline"), ev("ip_change"),
                                      ev("new_port"), ev("mac_change")])
        self.assertEqual([e["type"] for e in kept], ["new_port", "mac_change"])

    def test_ignore_drops_all_but_network_alerts(self):
        devices.set_flags(self.key, ignore=True)
        kept = devices.filter_events([ev("new_port"), ev("device_online"), ev("mac_multi_ip"),
                                      ev("arp_spoof"), ev("gateway_mac_change"),
                                      ev("new_port", key="other")])
        self.assertEqual([e["type"] for e in kept], ["arp_spoof", "gateway_mac_change", "new_port"])

    def test_filter_applies_to_the_log(self):
        devices.set_flags(self.key, quiet=True)
        monitor.add_events([ev("device_offline"), ev("new_port")])
        self.assertEqual([e["type"] for e in monitor.load_events()], ["new_port"])

    def test_filter_applies_to_sweeps(self):
        from test_live import A, sweep
        sweep([A])                                    # baseline
        devices.set_flags(A["mac"].lower(), quiet=True)
        sweep([])
        events = sweep([])                            # second miss -> offline, muted
        self.assertEqual([e for e in events if e["type"] == "device_offline"], [])
        self.assertEqual(monitor.load_events(), [])

    def test_ignored_device_out_of_overview_and_port_rotation(self):
        devices.set_flags(self.key, ignore=True)
        self.assertEqual(devices.enrich({"mac": self.key, "ip": "192.168.1.5"})["ignored"], True)
        devs = [{"key": self.key, "name": "x", "ip": "1", "online": True, "is_new": False,
                 "ignored": True,
                 "randomized": False, "ports_state": "never", "open_ports": [22]}]
        ov = devices.overview(devs)
        self.assertEqual((ov["total"], ov["ignored"], ov["open_ports"]), (0, 1, 0))
        known = {"devices": {self.key: {"ip": "192.168.1.5", "online": True}}}
        eng = engine.LiveEngine(lambda: "192.168.1.0/24")
        with mock.patch.object(engine.monitor, "load_known", return_value=known):
            self.assertIsNone(eng.pick_port_candidate(settings.load()))


class TestAlertCategories(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())

    def test_presence_off_by_default(self):
        got = monitor.alertable([ev("device_online"), ev("new_device"), ev("arp_spoof"),
                                 ev("internet_down"), ev("test")])
        self.assertEqual([e["type"] for e in got], ["new_device", "arp_spoof", "internet_down", "test"])

    def test_switches(self):
        settings.update({"alert_presence": True, "alert_new": False, "alert_security": False})
        got = monitor.alertable([ev("device_offline"), ev("new_device"), ev("dns_change")])
        self.assertEqual([e["type"] for e in got], ["device_offline"])

    def test_dispatch_respects_categories_for_desktop_and_sinks(self):
        sunk = []
        monitor.SINKS.append(sunk.extend)
        try:
            with mock.patch.object(monitor, "notify_events") as ne:
                monitor.dispatch([ev("device_offline")], desktop=True)
                ne.assert_not_called()
                monitor.dispatch([ev("new_device")], desktop=True)
                ne.assert_called_once()
        finally:
            monitor.SINKS.remove(sunk.extend)
        self.assertEqual([e["type"] for e in sunk], ["new_device"])


if __name__ == "__main__":
    unittest.main()
