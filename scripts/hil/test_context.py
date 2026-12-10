import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from hil.context import Context


class RestoreIntentTest(unittest.TestCase):
    def setUp(self):
        self.ctx = Context(SimpleNamespace(serial="offline-test"))
        self.desired = True
        self.autostart = False
        self.ctx.xl = Mock(side_effect=self.xl)
        self.ctx.close_routes = Mock()
        adb = patch("hil.context.run", side_effect=self.adb)
        self.addCleanup(adb.stop)
        adb.start()

    def adb(self, *args, **kwargs):
        return SimpleNamespace(returncode=0, stdout="device" if args[-1] == "get-state" else "1")

    def xl(self, command, data=None):
        if command in ("start", "stop"):
            self.desired = command == "start"
        if command == "configure":
            self.autostart = json.loads(data)["autostart"]
        return {
            "desired_running": self.desired, "settings": {"autostart": self.autostart},
            "state": "running" if self.desired else "stopped", "xray_pid": int(self.desired),
            **dict.fromkeys(("guard_ipv4", "guard_ipv6", "capture", "policy_routing",
                            "listener_guard", "listeners"), self.desired),
        }

    def test_restores_original_stop_and_autostart(self):
        self.ctx.original_intent = False, True
        self.ctx.close()
        self.assertEqual((self.desired, self.autostart), (False, True))
        self.ctx.close_routes.assert_called_once()

    def test_restores_original_start_and_disabled_autostart(self):
        self.desired, self.autostart = False, True
        self.ctx.original_intent = True, False
        self.ctx.close()
        self.assertEqual((self.desired, self.autostart), (True, False))
        self.ctx.close_routes.assert_called_once()

    def test_checks_readback_and_removes_route_after_restore_failure(self):
        self.ctx.original_intent = False, True
        self.ctx.xl.side_effect = lambda cmd, data=None: self.xl("status" if cmd == "stop" else cmd, data)
        with self.assertRaisesRegex(RuntimeError, "readback mismatch"):
            self.ctx.close()
        self.assertTrue(self.autostart)
        self.ctx.close_routes.assert_called_once()


class TrafficTest(unittest.TestCase):
    def setUp(self):
        self.ctx = Context(SimpleNamespace(serial="offline-test", egress="198.51.100.4", dns="192.0.2.8"))
        self.ctx.scenario = "reboot_running"
        self.ctx.hop, self.ctx.iface = "192.0.2.1", "en0"
        self.route = {"gateway": self.ctx.hop, "interface": self.ctx.iface}
        self.ctx.route = Mock(return_value=self.route)

    def test_tcp_failure_categories_and_metrics(self):
        cases = (
            (28, "000", "", "TCP timeout"),
            (60, "000", "", "TLS error"),
            (0, "503", "", "HTTP error"),
            (0, "200", "ip=198.51.100.5\n", "wrong egress IP"),
        )
        for code, status, body, reason in cases:
            with self.subTest(reason=reason):
                result = SimpleNamespace(returncode=code,
                                         stdout=body + f"\nHIL_CURL {status} 0.020000 0.040000 0.050000",
                                         stderr="curl: test network error\nAuthorization: Bearer secret")
                with patch("hil.context.run", return_value=result), self.assertRaisesRegex(RuntimeError, reason) as raised:
                    self.ctx.traffic(phase="baseline")
                error = str(raised.exception)
                for detail in ("reboot_running/baseline TCP", "actual next hop=192.0.2.1",
                               "actual interface=en0", f"exit={code}", "curl: test network error",
                               "connect=0.020000s", "TLS complete=0.040000s", "total=0.050000s"):
                    self.assertIn(detail, error)
                self.assertNotIn("secret", error)

    def test_route_change_after_probe_retains_probe_details(self):
        self.ctx.route.side_effect = [self.route, {"gateway": "192.0.2.2", "interface": "en1"}]
        result = SimpleNamespace(returncode=0, stdout="ip=198.51.100.4\n\nHIL_CURL 200 0.02 0.04 0.05", stderr="")
        with patch("hil.context.run", return_value=result), self.assertRaisesRegex(RuntimeError, "wrong test route") as raised:
            self.ctx.traffic()
        for detail in ("expected next hop=192.0.2.1", "actual next hop=192.0.2.2", "expected interface=en0",
                       "actual interface=en1", "actual egress IP=198.51.100.4", "exit=0"):
            self.assertIn(detail, str(raised.exception))

    def test_dns_errors_and_strict_kill_switch_probes(self):
        tcp = SimpleNamespace(returncode=0, stdout="ip=198.51.100.4\n\nHIL_CURL 200 0.02 0.04 0.05", stderr="")
        tcp_timeout = SimpleNamespace(returncode=28, stdout="\nHIL_CURL 000 0.00 0.00 5.00", stderr="")
        dns_timeout = SimpleNamespace(returncode=9, stdout=";; no servers could be reached", stderr="")
        dns_wrong = SimpleNamespace(returncode=0, stdout="192.0.2.9\n", stderr="")
        cases = (
            (False, (tcp, dns_timeout), "DNS timeout"),
            (False, (tcp, dns_wrong), "wrong DNS answer"),
            (True, (tcp_timeout, dns_wrong), "unexpected DNS response with Kill Switch active"),
            (True, (tcp,), "unexpected TCP response with Kill Switch active"),
        )
        for blocked, results, reason in cases:
            with self.subTest(reason=reason):
                with patch("hil.context.run", side_effect=results), self.assertRaisesRegex(RuntimeError, reason) as raised:
                    self.ctx.traffic(blocked)
                if reason != cases[-1][2]:
                    self.assertIn("expected DNS=192.0.2.8", str(raised.exception))
                    expected = "unavailable" if "timeout" in reason else "192.0.2.9"
                    self.assertIn(f"actual DNS={expected}", str(raised.exception))
        with patch("hil.context.run", side_effect=(tcp_timeout, dns_timeout)):
            self.ctx.traffic(blocked=True)

    def test_low_latency_respects_saved_value_and_stopped_gateway(self):
        self.ctx.settings = {"low_latency": True}
        status = {"settings": {"low_latency": True}, "low_latency": "inactive"}
        self.ctx.check_low_latency(status, running=False)
        with self.assertRaisesRegex(RuntimeError, "expected verified"):
            self.ctx.check_low_latency(status)
        status["low_latency"] = "verified"
        self.ctx.check_low_latency(status)
        self.ctx.settings["low_latency"] = False
        with self.assertRaisesRegex(RuntimeError, "setting changed"):
            self.ctx.check_low_latency(status)
        status["settings"]["low_latency"] = False
        self.ctx.check_low_latency(status)
