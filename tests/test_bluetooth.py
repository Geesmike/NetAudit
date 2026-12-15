import json
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import bluetooth  # noqa: E402
import devices  # noqa: E402
import engine  # noqa: E402
import monitor  # noqa: E402
import settings  # noqa: E402
from test_devices import isolate  # noqa: E402

T0 = 1_000_000.0
LATER = T0 + bluetooth.LEARN_SECS + 1


def stable(address="c0:23:8d:00:00:01", rssi=-60, name="Headphones", mine=False):
    return {"address": address, "kind": "stable", "name": name, "rssi": rssi,
            "company": None, "icon": None, "mine": mine}


def phones(count, rssi=-60):
    return [{"address": f"4a:00:00:00:00:{i:02x}", "kind": "rotating", "name": None,
             "rssi": rssi, "company": "Apple", "icon": None, "mine": False} for i in range(count)]


def objects(**device):
    props = {"Address": "00:11:22:00:00:01", "AddressType": "public", "RSSI": -65, **device}
    wrapped = {k: {"type": "x", "data": v} for k, v in props.items()}
    return {"/org/bluez/hci0": {"org.bluez.Adapter1": {"Powered": {"type": "b", "data": True}}},
            "/org/bluez/hci0/dev_1": {"org.bluez.Device1": wrapped}}


class TestParsing(unittest.TestCase):
    def test_reads_a_heard_device(self):
        heard = bluetooth.parse_heard(objects(Name="Dishwasher", ManufacturerData={"117": []}))
        self.assertEqual(heard, [{"address": "00:11:22:00:00:01", "kind": "stable", "name": "Dishwasher",
                                  "rssi": -65, "company": "Samsung", "icon": None, "mine": False}])

    def test_cached_device_without_rssi_was_not_heard(self):
        obj = objects()
        del obj["/org/bluez/hci0/dev_1"]["org.bluez.Device1"]["RSSI"]
        self.assertEqual(bluetooth.parse_heard(obj), [])

    def test_paired_trusted_or_connected_is_mine(self):
        for flag in ("Paired", "Bonded", "Connected", "Trusted"):
            self.assertTrue(bluetooth.parse_heard(objects(**{flag: True}))[0]["mine"])

    def test_address_kinds(self):
        self.assertEqual(bluetooth.address_kind("00:11:22:00:00:01", "public"), "stable")
        self.assertEqual(bluetooth.address_kind("c1:00:00:00:00:01", "random"), "stable")   # static
        self.assertEqual(bluetooth.address_kind("4a:00:00:00:00:01", "random"), "rotating")  # resolvable
        self.assertEqual(bluetooth.address_kind("0a:00:00:00:00:01", "random"), "rotating")  # non-resolvable
        self.assertEqual(bluetooth.address_kind("zz", "random"), "rotating")

    def test_hostile_names_are_cleaned(self):
        self.assertEqual(bluetooth.clean_name("a\x00b\nc"), "abc")
        self.assertEqual(len(bluetooth.clean_name("x" * 500)), 64)
        self.assertIsNone(bluetooth.clean_name(5))
        self.assertIsNone(bluetooth.clean_name("\x01"))

    def test_adapter_problems(self):
        self.assertIsNone(bluetooth.adapter_problem(objects()))
        self.assertIn("service", bluetooth.adapter_problem(None))
        self.assertIn("no Bluetooth", bluetooth.adapter_problem({}))
        off = {"/h": {"org.bluez.Adapter1": {"Powered": {"data": False}}}}
        self.assertIn("off", bluetooth.adapter_problem(off))


class TestStableDevices(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())
        self.store = {"seeded_at": T0}

    def merge(self, heard, now=LATER, wifi=()):
        return bluetooth.merge_scan(self.store, heard, list(wifi), -70, now)

    def test_first_hour_learns_silently(self):
        store = {}
        self.assertEqual(bluetooth.merge_scan(store, [stable()], [], -70, T0), [])
        self.assertTrue(store["devices"][stable()["address"]]["alerted"])
        self.assertEqual(bluetooth.merge_scan(store, [stable()], [], -70, LATER), [])

    def test_new_close_device_alerts_exactly_once(self):
        ev = self.merge([stable()])
        self.assertEqual([e["type"] for e in ev], ["bt_new_device"])
        self.assertEqual(ev[0]["label"], "Bluetooth: Headphones")
        self.assertEqual(self.merge([stable()], LATER + 120), [])

    def test_far_device_alerts_only_when_it_comes_close(self):
        self.assertEqual(self.merge([stable(rssi=-90)]), [])
        self.assertEqual(len(self.merge([stable(rssi=-65)], LATER + 120)), 1)

    def test_threshold_is_inclusive(self):
        self.assertEqual(len(self.merge([stable(rssi=-70)])), 1)

    def test_paired_devices_do_not_alert(self):
        self.assertEqual(self.merge([stable(mine=True)]), [])

    def test_device_already_on_wifi_does_not_alert(self):
        d = stable(address="00:11:22:00:10:85")
        self.assertEqual(self.merge([d], wifi=["00:11:22:00:10:81"]), [])
        self.assertEqual(self.store["devices"][d["address"]]["wifi_mac"], "00:11:22:00:10:81")

    def test_label_cannot_start_like_an_option(self):
        ev = self.merge([stable(name="--icon=/etc/passwd")])
        self.assertFalse(ev[0]["label"].startswith("-"))

    def test_nameless_device_uses_its_address_and_keeps_a_later_name(self):
        ev = self.merge([stable(name=None)])
        self.assertIn(stable()["address"], ev[0]["label"])
        self.merge([stable(name="Buds")], LATER + 60)
        self.merge([stable(name=None)], LATER + 120)
        self.assertEqual(self.store["devices"][stable()["address"]]["name"], "Buds")

    def test_old_devices_are_forgotten(self):
        self.merge([stable()])
        self.merge([], LATER + bluetooth.KEEP_SECS + 1)
        self.assertEqual(self.store["devices"], {})


class TestRotatingDevices(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())
        self.store = {"seeded_at": T0}
        self.now = LATER

    def scan(self, count, rssi=-60):
        self.now += 120
        return bluetooth.merge_scan(self.store, phones(count, rssi), [], -70, self.now)

    def settle(self, count=1):
        for _ in range(bluetooth.CROWD_MIN_SCANS):
            self.assertEqual(self.scan(count), [])

    def test_never_stored(self):
        self.scan(3)
        self.assertEqual(self.store["devices"], {})
        self.assertNotIn("4a:00", json.dumps(self.store))

    def test_no_alert_until_usual_is_known(self):
        self.assertEqual(self.scan(9), [])
        self.assertEqual(self.scan(9), [])

    def test_walking_past_does_not_alert_when_listening_constantly(self):
        self.settle()
        for _ in range(4):      # 40 s of back-to-back scans, then gone
            self.now += 10
            self.assertEqual(bluetooth.merge_scan(self.store, phones(3), [], -70, self.now), [])
        self.now += 10
        self.assertEqual(bluetooth.merge_scan(self.store, phones(1), [], -70, self.now), [])
        self.assertIsNone(self.store["busy_since"])

    def test_staying_alerts_when_listening_constantly(self):
        self.settle()
        events = []
        for _ in range(8):
            self.now += 10
            events += bluetooth.merge_scan(self.store, phones(3), [], -70, self.now)
        self.assertEqual([e["type"] for e in events], ["bt_crowd"])

    def test_scan_rate_does_not_change_what_is_usual(self):
        self.settle()
        before = len(self.store["counts"])
        for _ in range(9):      # 90 s of back-to-back scans is less than one sample
            self.now += 10
            bluetooth.merge_scan(self.store, phones(1), [], -70, self.now)
        self.assertEqual(len(self.store["counts"]), before)
        self.now += 20
        bluetooth.merge_scan(self.store, phones(1), [], -70, self.now)
        self.assertEqual(len(self.store["counts"]), before + 1)

    def test_needs_two_busy_scans_and_alerts_once(self):
        self.settle()
        self.assertEqual(self.scan(3), [])
        ev = self.scan(3)
        self.assertEqual([e["type"] for e in ev], ["bt_crowd"])
        self.assertEqual(ev[0]["detail"], "3 close by, usually 1")
        self.assertEqual(self.scan(3), [])

    def test_one_busy_scan_is_ignored(self):
        self.settle()
        self.assertEqual(self.scan(3), [])
        self.assertEqual(self.scan(1), [])
        self.assertEqual(self.scan(3), [])

    def test_alerts_again_after_things_calm_down(self):
        self.settle()
        self.scan(3)
        self.assertEqual(len(self.scan(3)), 1)
        self.scan(1)
        self.scan(3)
        self.assertEqual(len(self.scan(3)), 1)

    def test_one_extra_phone_is_not_a_crowd(self):
        self.settle()
        self.assertEqual(self.scan(2) + self.scan(2), [])

    def test_far_phones_do_not_count(self):
        self.settle()
        self.assertEqual(self.scan(5, rssi=-90) + self.scan(5, rssi=-90), [])
        self.assertEqual(self.store["close_now"], 0)

    def test_history_is_capped(self):
        self.store["counts"] = [1] * bluetooth.CROWD_WINDOW
        self.scan(1)
        self.assertEqual(len(self.store["counts"]), bluetooth.CROWD_WINDOW)


class TestWifiLink(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())

    def test_same_hardware(self):
        self.assertTrue(bluetooth.same_hardware("00:11:22:00:10:85", "00:11:22:00:10:81"))
        self.assertFalse(bluetooth.same_hardware("00:11:22:00:11:85", "00:11:22:00:10:81"))
        self.assertFalse(bluetooth.same_hardware("00:12:22:00:10:81", "00:11:22:00:10:81"))
        self.assertFalse(bluetooth.same_hardware("junk", "00:11:22:00:10:81"))

    def test_names_only_a_nameless_wifi_device(self):
        bluetooth.save_store({"devices": {"00:11:22:00:10:85": {"name": "Dishwasher"}}})
        found = [{"ip": "192.168.1.94", "mac": "00:11:22:00:10:81"},
                 {"ip": "192.168.1.95", "mac": "00:11:22:00:10:82"},
                 {"ip": "192.168.1.96", "mac": "aa:00:00:00:00:01"},
                 {"ip": "192.168.1.97", "mac": None}]
        ident = {"192.168.1.95": {"name": "Named"}}
        bluetooth.link_wifi(found, ident)
        self.assertEqual(ident["192.168.1.94"]["name"], "Dishwasher")
        self.assertEqual(ident["192.168.1.95"]["name"], "Named")
        self.assertNotIn("192.168.1.96", ident)
        self.assertNotIn("192.168.1.97", ident)


class TestTypeFromName(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())

    def test_linked_name_sets_the_type(self):
        d = devices.enrich({"ip": "192.168.1.94", "mac": "00:11:22:00:10:81",
                            "ident": {"name": "Dishwasher"}}, labels={})
        self.assertEqual((d["name"], d["type"]), ("Dishwasher", "iot"))


class TestSummary(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())

    def save(self, **device):
        bluetooth.save_store({"seeded_at": T0, "last_scan": LATER + 1000,
                              "devices": {"a": {"first_seen": LATER, "last_seen": LATER, **device}}})

    def test_recent_device_counts_as_heard_between_scans(self):
        self.save(last_seen=LATER + 980)
        self.assertTrue(bluetooth.summary(now=LATER + 1000)["devices"][0]["heard_now"])

    def test_old_device_is_gone(self):
        self.save()
        self.assertFalse(bluetooth.summary(now=LATER + 1000)["devices"][0]["heard_now"])

    def test_new_means_after_learning_and_within_a_day(self):
        self.save()
        self.assertTrue(bluetooth.summary(now=LATER + 10)["devices"][0]["is_new"])
        self.assertFalse(bluetooth.summary(now=LATER + 90000)["devices"][0]["is_new"])
        self.save(first_seen=T0 + 5)
        self.assertFalse(bluetooth.summary(now=T0 + 10)["devices"][0]["is_new"])

    def test_not_scanning_when_idle(self):
        self.assertFalse(bluetooth.summary()["scanning"])


class TestConstantListening(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())
        self.engine = engine.LiveEngine(target_resolver=lambda: "192.168.1.0/24")
        self.scans = threading.Semaphore(0)
        self.saved = bluetooth.watch

        def watch(macs, rssi, seconds=bluetooth.SCAN_SECS):
            self.seconds = seconds
            self.scans.release()
            return {"error": None, "events": []}
        bluetooth.watch = watch

    def tearDown(self):
        self.engine._bt_stop.set()
        if self.engine._bt_thread:
            self.engine._bt_thread.join(3)
        bluetooth.watch = self.saved

    def sync(self, **changes):
        self.engine.sync_bluetooth(settings.update(changes))

    def test_off_unless_both_settings_are_on(self):
        self.sync(bluetooth_watch=False, bluetooth_constant=True)
        self.assertIsNone(self.engine._bt_thread)
        self.sync(bluetooth_watch=True, bluetooth_constant=False)
        self.assertIsNone(self.engine._bt_thread)

    def test_keeps_scanning_with_short_scans_until_turned_off(self):
        self.sync(bluetooth_watch=True, bluetooth_constant=True)
        self.assertTrue(self.scans.acquire(timeout=3))
        self.assertTrue(self.scans.acquire(timeout=3))
        self.assertEqual(self.seconds, bluetooth.CONSTANT_SECS)
        thread = self.engine._bt_thread
        self.sync(bluetooth_constant=False)
        thread.join(3)
        self.assertFalse(thread.is_alive())

    def test_resync_keeps_one_loop(self):
        self.sync(bluetooth_watch=True, bluetooth_constant=True)
        thread = self.engine._bt_thread
        self.sync()
        self.assertIs(self.engine._bt_thread, thread)

    def test_can_restart_after_stopping(self):
        self.sync(bluetooth_watch=True, bluetooth_constant=True)
        first = self.engine._bt_thread
        self.sync(bluetooth_constant=False)
        self.sync(bluetooth_constant=True)
        self.assertIsNot(self.engine._bt_thread, first)
        self.assertTrue(self.engine._bt_thread.is_alive())

    def test_crash_does_not_end_the_loop(self):
        def boom(macs, rssi, seconds=0):
            self.scans.release()
            raise RuntimeError("x")
        bluetooth.watch = boom
        saved, engine.BT_RETRY_SECS = engine.BT_RETRY_SECS, 0.01
        try:
            self.sync(bluetooth_watch=True, bluetooth_constant=True)
            self.assertTrue(self.scans.acquire(timeout=3))
            self.assertTrue(self.scans.acquire(timeout=3))
        finally:
            engine.BT_RETRY_SECS = saved

    def test_sweep_leaves_bluetooth_to_the_constant_loop(self):
        # guard off: it would read this machine's real ARP table and resolvers.
        settings.update({"bluetooth_watch": True, "bluetooth_constant": True, "auto_ports": False,
                         "guard": False})
        calls = []
        saved = engine.scanner.discover_detailed, engine.lanid.identify
        engine.scanner.discover_detailed = lambda t: []
        engine.lanid.identify = lambda ips: {}
        self.engine._bluetooth_scan = lambda *a, **k: calls.append(a)
        try:
            self.engine.sweep_once()
            self.assertIsNone(self.engine.last_error)
            self.assertEqual(calls, [])
            settings.update({"bluetooth_constant": False})
            self.engine.sweep_once()
            self.assertEqual(len(calls), 1)
        finally:
            engine.scanner.discover_detailed, engine.lanid.identify = saved


class TestWatch(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())
        self.saved = bluetooth.scan

    def tearDown(self):
        bluetooth.scan = self.saved

    def test_events_reach_the_log(self):
        bluetooth.save_store({"seeded_at": 1.0})
        bluetooth.scan = lambda s: ([stable()], None)
        res = bluetooth.watch([], -70)
        self.assertEqual(monitor.load_events()[-1]["type"], "bt_new_device")
        self.assertIsNone(res["error"])
        self.assertTrue(bluetooth.summary()["devices"][0]["heard_now"])

    def test_error_is_reported_and_keeps_the_store(self):
        bluetooth.save_store({"seeded_at": 1.0, "devices": {"a": {"last_seen": 5, "name": "x"}}})
        bluetooth.scan = lambda s: ([], "Bluetooth is turned off.")
        res = bluetooth.watch([], -70)
        self.assertEqual(res["error"], "Bluetooth is turned off.")
        self.assertEqual(bluetooth.summary()["last_error"], "Bluetooth is turned off.")
        self.assertIn("a", bluetooth.load_store()["devices"])

    def test_lock_is_released_after_a_crash(self):
        def boom(s):
            raise RuntimeError("x")
        bluetooth.scan = boom
        with self.assertRaises(RuntimeError):
            bluetooth.watch([], -70)
        bluetooth.scan = lambda s: ([], None)
        self.assertIsNone(bluetooth.watch([], -70)["error"])

    def test_off_by_default(self):
        self.assertFalse(settings.DEFAULTS["bluetooth_watch"])
        self.assertFalse(settings.DEFAULTS["bluetooth_constant"])

    def test_rssi_setting_is_clamped(self):
        self.assertEqual(settings.update({"bluetooth_min_rssi": -500})["bluetooth_min_rssi"], -100)
        self.assertEqual(settings.update({"bluetooth_min_rssi": 0})["bluetooth_min_rssi"], -30)


if __name__ == "__main__":
    unittest.main()
