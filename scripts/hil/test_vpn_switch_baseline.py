from contextlib import redirect_stdout
import io
import json
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from hil.tests import vpn_switch_baseline as baseline
from hil.tests.vpn_switching import PROTECTION, Sample
from hil.vpn_session import Selection


class VPNSwitchBaselineTest(unittest.TestCase):
    def test_summary_uses_start_order_and_successful_request_latencies(self):
        expected = "192.0.2.1"
        extra = "198.51.100.1"
        samples = [Sample("TCP", i, i + i / 1024, expected, None) for i in range(1, 101)]
        samples.extend([
            Sample("TCP", 3.25, 4.5, None, "TCP timeout"),
            Sample("TCP", 3.5, 3.6, extra, None),
            Sample("TCP", 5.5, 6.75, None, "TCP timeout"),
            Sample("TCP", 101, 102, extra, "TCP timeout"),
        ])
        result = baseline.summarize(samples[::-1], expected)
        self.assertEqual(result["successful_requests"], 100)
        self.assertEqual(result["failed_requests"], 4)
        self.assertAlmostEqual(result["error_percent"], 100 * 4 / 104)
        self.assertEqual(result["mean_ms"], 50.5 * 1000 / 1024)
        self.assertEqual(result["p95_ms"], 95 * 1000 / 1024)
        self.assertEqual(result["p99_ms"], 99 * 1000 / 1024)
        self.assertEqual(result["max_ms"], 100 * 1000 / 1024)
        self.assertEqual(result["max_consecutive_failures"], 2)
        self.assertEqual(result["unexpected_egress_ips"], [extra])

    def test_timeouts_do_not_shorten_measurement(self):
        ctx = MagicMock()
        endpoint = SimpleNamespace(profile="primary", egress="192.0.2.1")
        ctx.xl.return_value = dict.fromkeys(PROTECTION, True) | {
            "state": "running", "running_profile": endpoint.profile, "running_chain": "",
            "xray_pid": 10, "switching": False,
        }
        now = 0

        def sleep(seconds):
            nonlocal now
            now += seconds

        clock = SimpleNamespace(monotonic=lambda: now, sleep=sleep)
        with patch.object(baseline, "time", clock), patch.object(baseline, "LANProbes") as probe_class, \
             redirect_stdout(io.StringIO()) as output:
            probe_class.return_value.__enter__.return_value.read.return_value = [
                Sample("TCP", 0, 1.2, None, "TCP timeout"),
                Sample("UDP", 119.75, 120.75, None, "DNS timeout"),
                Sample("TCP", 120, 120.1, endpoint.egress, None),
            ]
            self.assertEqual(baseline.measure(ctx, Selection("primary", False), endpoint, 10), [])
        self.assertEqual(now, 120)
        report = json.loads(output.getvalue().split(" ", 1)[1])
        for protocol in ("TCP", "UDP"):
            self.assertEqual(report["protocols"][protocol]["failed_requests"], 1)
            self.assertEqual(report["protocols"][protocol]["error_percent"], 100)
            self.assertIsNone(report["protocols"][protocol]["p95_ms"])
        self.assertEqual({call.args for call in ctx.xl.call_args_list}, {("status",)})

    def test_guard_failure_exits_restoring_session(self):
        ctx = MagicMock()
        endpoint = SimpleNamespace(profile="primary", egress="192.0.2.1")
        session = ctx.vpn_switch_session.return_value
        session.__enter__.return_value.endpoints = [endpoint]
        ctx.xl.return_value = dict.fromkeys(PROTECTION, True) | {
            "state": "running", "running_profile": endpoint.profile, "running_chain": "",
            "xray_pid": 10, "switching": False, "guard_ipv6": False,
        }
        with patch.object(baseline, "prepare_running", return_value={"xray_pid": 10}):
            with self.assertRaisesRegex(RuntimeError, "LAN protection was interrupted"):
                baseline.run_test(ctx)
        self.assertIs(session.__exit__.call_args.args[0], RuntimeError)
