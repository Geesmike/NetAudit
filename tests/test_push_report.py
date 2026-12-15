import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import engine  # noqa: E402
import monitor  # noqa: E402
import push  # noqa: E402
import report  # noqa: E402
import settings  # noqa: E402
from test_devices import isolate  # noqa: E402

EV = {"ts": 1.0, "type": "new_device", "ip": "192.168.1.9", "label": "192.168.1.9 · phone",
      "detail": "new device", "key": "x"}


class TestPush(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())

    def test_valid_url(self):
        self.assertTrue(push.valid_url("https://ntfy.sh/topic"))
        self.assertTrue(push.valid_url("http://192.168.1.5:8123/api/webhook/x"))
        for bad in ("", "ftp://x", "file:///etc/passwd", "javascript:alert(1)", "https://"):
            self.assertFalse(push.valid_url(bad), bad)

    def test_select_filters_noise(self):
        evs = [EV, {**EV, "type": "device_online"}, {**EV, "type": "ip_change"}]
        self.assertEqual([e["type"] for e in push.select(evs)], ["new_device", "device_online"])

    def test_payload_shapes(self):
        r = push.build_request("https://ntfy.sh/mytopic", [EV])
        self.assertEqual(r.data.decode(), "• 192.168.1.9 · phone: new device")
        self.assertEqual(r.get_header("Priority"), "urgent")
        self.assertIn("New device", r.get_header("Title"))
        d = json.loads(push.build_request("https://discord.com/api/webhooks/1/x", [EV]).data)
        self.assertIn("content", d)
        s = json.loads(push.build_request("https://hooks.slack.com/services/x", [EV]).data)
        self.assertIn("text", s)
        g = json.loads(push.build_request("http://192.168.1.5/hook", [EV, EV]).data)
        self.assertEqual(len(g["events"]), 2)
        self.assertIn("(2)", g["title"])

    def test_long_batches_are_truncated(self):
        _, body, _ = push.compose([EV] * 25)
        self.assertIn("15 more", body)

    def test_dispatch_needs_url(self):
        with mock.patch.object(push, "send") as send:
            push.dispatch([EV])
            send.assert_not_called()

    def test_dispatch_sends_in_background(self):
        settings.update({"webhook_url": "https://ntfy.sh/t"})
        with mock.patch.object(push, "send", return_value={"ok": True}) as send, \
                mock.patch.object(push.threading, "Thread") as th:
            th.side_effect = lambda target, daemon: mock.Mock(start=target)
            # Categories were already applied by monitor.dispatch; push only
            # drops types it has no message for.
            push.dispatch([EV, {**EV, "type": "device_offline"}, {**EV, "type": "closed_port"}])
            send.assert_called_once()
            self.assertEqual(len(send.call_args[0][1]), 2)

    def test_monitor_dispatch_calls_sinks_without_desktop(self):
        got = []
        monitor.SINKS.append(got.extend)
        try:
            with mock.patch.object(monitor, "notify_events") as ne:
                monitor.dispatch([EV], desktop=False)
                ne.assert_not_called()
                monitor.dispatch([], desktop=True)
                ne.assert_not_called()
        finally:
            monitor.SINKS.remove(got.extend)
        self.assertEqual(got, [EV])

    def test_settings_keep_types(self):
        s = settings.update({"audit_hours": "99999", "webhook_url": "  https://x.y/z ",
                             "guard": "no"})
        self.assertEqual(s["audit_hours"], 24 * 30)
        self.assertEqual(s["webhook_url"], "https://x.y/z")
        self.assertFalse(s["guard"])


class TestPushFailures(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())
        settings.update({"webhook_url": "https://ntfy.sh/t"})
        push._LAST["result"] = None

    def run_dispatch(self, result):
        with mock.patch.object(push, "send", return_value=result), \
                mock.patch.object(push.threading, "Thread") as th, \
                mock.patch.object(push.monitor, "notify") as notify:
            th.side_effect = lambda target, daemon: mock.Mock(start=target)
            push.dispatch([EV])
            return notify

    def test_failure_is_recorded_and_notified_once(self):
        self.assertTrue(self.run_dispatch({"error": "HTTP 404"}).called)
        self.assertEqual(push.last_result()["error"], "HTTP 404")
        self.assertEqual(push.last_result()["count"], 1)
        self.assertFalse(self.run_dispatch({"error": "HTTP 404"}).called)   # same streak
        self.assertFalse(self.run_dispatch({"ok": True}).called)
        self.assertTrue(self.run_dispatch({"error": "timeout"}).called)     # new streak


class TestAuditDue(unittest.TestCase):
    def test_due(self):
        s = {"audit_hours": 0}
        self.assertFalse(engine.audit_due(s, 0, now=10 ** 9))
        s = {"audit_hours": 24}
        self.assertTrue(engine.audit_due(s, 0, now=10 ** 9))
        self.assertFalse(engine.audit_due(s, 10 ** 9 - 3600, now=10 ** 9))
        self.assertTrue(engine.audit_due(s, 10 ** 9 - 86400, now=10 ** 9))


class TestScheduledAudit(unittest.TestCase):
    def setUp(self):
        isolate(tempfile.mkdtemp())
        settings.update({"audit_hours": 24, "auto_ports": False, "guard": False,
                         "bluetooth_watch": False})
        self.runs = []
        self.eng = engine.LiveEngine(lambda: "192.168.1.0/24",
                                     audit_runner=lambda t, sc: self.runs.append((t, sc)))
        self.patches = [mock.patch.object(engine.scanner, "discover_detailed", lambda t: []),
                        mock.patch.object(engine.lanid, "identify", lambda ips: {})]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def test_history_read_once_and_scripts_opt_in(self):
        with mock.patch.object(engine, "last_audit_time", return_value=0) as lat:
            self.eng.sweep_once()
            self.eng.sweep_once()
            self.eng.sweep_once()
        self.assertEqual(lat.call_count, 1)
        self.assertEqual(self.runs, [("192.168.1.0/24", False)])   # once, no NSE scripts

    def test_recent_manual_scan_defers_audit(self):
        import time as _t
        self.eng.note_audit("192.168.1.0/24", _t.time())
        self.eng.sweep_once()
        self.assertEqual(self.runs, [])


def dev(key, ip, ports, **kw):
    d = {"key": key, "name": kw.pop("name", key), "ip": ip, "open_ports": ports,
         "online": True, "type": "phone", "custom_name": True, "randomized": False,
         "ports_state": "fresh", "first_seen": 0, "vendor": None}
    d.update(kw)
    return d


class TestReport(unittest.TestCase):
    NOW = 10 ** 9

    def test_exposure_groups_by_category(self):
        expo = report.exposure([dev("a", "192.168.1.2", [22, 445, 23]),
                                dev("b", "192.168.1.3", [22, 9999])])
        cats = {c["category"]: c for c in expo}
        self.assertEqual(set(cats), {"remote", "files"})
        ssh = next(s for s in cats["remote"]["services"] if s["port"] == 22)
        self.assertEqual([d["ip"] for d in ssh["devices"]], ["192.168.1.2", "192.168.1.3"])
        self.assertEqual(cats["remote"]["device_count"], 2)
        self.assertTrue(next(s for s in cats["remote"]["services"] if s["port"] == 23)["risky"])

    def test_hygiene(self):
        devs = [dev("a", "1", [], type="unknown", custom_name=False),
                dev("b", "2", [], first_seen=self.NOW - 100, ports_state="never"),
                dev("c", "3", [], randomized=True, online=False, ports_state="never")]
        h = report.hygiene(devs, baseline=self.NOW - 1000, now=self.NOW)
        self.assertEqual([d["key"] for d in h["unknown"]], ["a"])
        self.assertEqual([d["key"] for d in h["new_week"]], ["b"])
        self.assertEqual([d["key"] for d in h["never_scanned"]], ["b"])   # online only
        self.assertEqual(h["randomized"], 1)
        self.assertEqual(h["labelled_pct"], 67)

    def test_actions_group_and_rank(self):
        ov = {"findings": [
            {"severity": "medium", "title": "Unencrypted HTTP", "name": "a", "ip": "1", "port": 80},
            {"severity": "medium", "title": "Unencrypted HTTP", "name": "b", "ip": "2", "port": 80},
            {"severity": "critical", "title": "Telnet service", "name": "a", "ip": "1", "port": 23},
        ]}
        g = {"findings": [{"severity": "critical", "title": "Router MAC changed", "advice": "x",
                           "source": "guard"}]}
        acts = report.actions(ov, [], report.hygiene([], None, self.NOW), g, None)
        self.assertEqual([a["severity"] for a in acts], ["critical", "critical", "medium"])
        http = next(a for a in acts if a["title"] == "Unencrypted HTTP")
        self.assertEqual(len(http["where"]), 2)

    def test_internet_summary_clips_to_week(self):
        log = {"state": "ok", "outages": [
            {"start": self.NOW - 8 * 86400, "end": self.NOW - 7 * 86400 + 60},
            {"start": self.NOW - 600, "end": None},
            {"start": self.NOW - 30 * 86400, "end": self.NOW - 29 * 86400}]}
        s = report.internet_summary(log, self.NOW)
        self.assertEqual(s["outages_week"], 2)
        self.assertEqual(s["downtime_week_s"], 660)
        self.assertTrue(s["watching"])

    def test_build(self):
        devs = [dev("a", "192.168.1.2", [23])]
        ov = {"grade": "D", "score": 75, "by_severity": {"critical": 1, "high": 0, "medium": 0},
              "findings": [], "cves": 0, "open_ports": 1}
        evs = [{**EV, "ts": self.NOW - 10}, {**EV, "type": "device_online", "ts": self.NOW - 5},
               {**EV, "ts": self.NOW - 30 * 86400}]
        r = report.build(devs, ov, {"findings": []}, evs, {}, [], now=self.NOW)
        self.assertEqual(r["grade"], "D")
        self.assertEqual(len(r["events_week"]), 1)
        self.assertEqual(r["event_counts"], {"new_device": 1})
        self.assertTrue(any("Telnet" in a["title"] for a in r["actions"]))
        json.dumps(r)   # must be serialisable for /api/report


if __name__ == "__main__":
    unittest.main()
