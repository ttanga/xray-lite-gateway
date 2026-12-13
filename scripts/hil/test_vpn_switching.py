from dataclasses import replace
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from hil.tests.vpn_switching import (PROTECTION, SCENARIOS, Sample, check_switch_cleanup, exercise,
                                     needs_tail_confirmation, verify_failures, verify_running, verify_target, verify_traffic, xray_processes)
from hil.vpn_session import Selection

OLD = "192.0.2.1"
NEW = "192.0.2.2"


def trace(protocol, ticks, failed=()):
    timeout = "TCP timeout" if protocol == "TCP" else "DNS timeout"
    return [Sample(protocol, tick, tick + (1 if tick in failed else 0.125),
                   (OLD if tick < 3 else NEW) if protocol == "TCP" and tick not in failed else None,
                   timeout if tick in failed else None) for tick in ticks]


class VPNSwitchTrafficTest(unittest.TestCase):
    def test_probe_generator_errors_never_count_as_cutover_outage(self):
        samples = trace("TCP", [0, 0.25, 0.5])
        samples[1] = replace(samples[1], error="probe generator: all TCP workers occupied")
        with self.assertRaisesRegex(RuntimeError, "INCONCLUSIVE: probe generator"):
            verify_failures("TCP", samples, (0.25, 0.5))

    def test_xray_inventory_excludes_api_helpers_and_keeps_stray_instances(self):
        ctx = Mock()
        ctx.pid.return_value = "100 101 102 103 104"
        ctx.root.side_effect = ["xray\0run\0-config\0stdin:\0", "xray\0api\0statsquery\0",
                                "xray\0run\0-test\0", "", "xray\0run\0-config\0other.json\0"]
        self.assertEqual(xray_processes(ctx), ["100", "104"])

    def verify(self, samples, target=NEW):
        verify_traffic(samples, OLD, target, start=1.25, ack=1.5, prepared=2.75, hold_required=target is None,
                       finish_seen=3.25, cutover=(2.75, 3.25) if target else None)

    def test_nominal_chain_reversals_never_fault_the_preferred_endpoint(self):
        scenario = next(s for s in SCENARIOS if s.NAME == "vpn_switch_chain_to_chain")
        primary, backup, blocked = (SimpleNamespace(profile=p) for p in ("primary", "backup", "blocked"))
        session = Mock(endpoints=[primary, backup, blocked])
        session.chains.return_value = ("normal", "reverse", "fallback")
        ctx = Mock(a=SimpleNamespace(switch_repetitions=4))
        ctx.vpn_switch_session.return_value.__enter__ = Mock(return_value=session)
        ctx.vpn_switch_session.return_value.__exit__ = Mock(return_value=False)
        with patch("hil.tests.vpn_switching.prepare_running"), patch("hil.tests.vpn_switching.exercise") as switch:
            scenario.run_test(ctx)
        runs = [call.args for call in switch.call_args_list]
        self.assertEqual([(old.name, target.name, ep.profile, faults) for _, _, old, _, target, ep, faults in runs],
                         [("normal", "reverse", "backup", []), ("reverse", "normal", "primary", [])] * 2)

    def test_target_mismatch_distinguishes_fallback_and_priority_inversion(self):
        running = {"running_chain": "reverse", "running_profile": "primary",
                   "chains": {"reverse": ["backup", "primary"]}}
        for outcome, message in (("deadline exceeded", "selected healthy fallback"),
                                 ("available", "lost priority")):
            with self.subTest(outcome=outcome), self.assertRaisesRegex(RuntimeError, message):
                verify_target(running | {"switch_timing": {"candidates": [
                    {"profile": "primary", "outcome": "available"}, {"profile": "backup", "outcome": outcome},
                ]}}, Selection("reverse", True), SimpleNamespace(profile="backup"))

    def test_cleanup_is_checked_when_switch_assertion_fails(self):
        before = dict.fromkeys(PROTECTION, True) | {
            "state": "running", "running_profile": "old", "running_chain": "", "xray_pid": 42,
        }
        ctx = Mock()
        ctx.xl.return_value = before
        session = Mock(endpoints=[], firewall=Mock(owned=False))
        session.command.side_effect = RuntimeError("the original switch assertion")
        endpoint = SimpleNamespace(profile="old", egress=OLD)
        old, new = Selection("old", False), Selection("new", False)
        with patch("hil.tests.vpn_switching.LANProbes") as probes, \
                patch("hil.tests.vpn_switching.time.sleep"), \
                patch("hil.tests.vpn_switching.resource_snapshot", return_value={"pids": ["42"]}), \
                patch("hil.tests.vpn_switching.check_switch_cleanup", return_value=(None, None, "unavailable")) as check, \
                patch("hil.tests.vpn_switching.report_switch") as report:
            probes.return_value = Mock()
            probes.return_value.__enter__ = Mock()
            probes.return_value.__exit__ = Mock(return_value=False)
            with self.assertRaisesRegex(RuntimeError, "the original switch assertion"):
                exercise(ctx, session, old, endpoint, new, SimpleNamespace(egress=NEW), [])
        check.assert_called_once()
        session.firewall.verify_absent.assert_called_once()
        self.assertIsNone(report.call_args.args[8])
        self.assertEqual(report.call_args.args[14], "the original switch assertion")

    def test_cleanup_readback_error_is_distinct_from_leftover_resources(self):
        with patch("hil.tests.vpn_switching.resource_snapshot", side_effect=RuntimeError):
            clean, _, _ = check_switch_cleanup(Mock(), {}, {}, {})
        self.assertIsNone(clean)
        with patch("hil.tests.vpn_switching.resource_snapshot", return_value={"pids": ["42"]}):
            clean, _, _ = check_switch_cleanup(Mock(), {}, {"switching": False, "switch_cleanup_pending": True}, {})
        self.assertIs(clean, False)

    def test_isolated_timeouts_before_during_and_after_switch(self):
        ticks = [i / 4 for i in range(21)]
        for protocol in ("TCP", "UDP"):
            for tick in (0.5, 1.75, 3.0, 3.5):
                with self.subTest(protocol=protocol, tick=tick):
                    tcp = trace("TCP", ticks, [tick] if protocol == "TCP" else [])
                    udp = trace("UDP", ticks, [tick] if protocol == "UDP" else [])
                    self.verify(tcp + udp)

    def test_rejected_target_can_have_an_isolated_timeout(self):
        ticks = [i / 4 for i in range(21)]
        tcp = [replace(s, egress=OLD) if s.egress else s for s in trace("TCP", ticks, [1.75])]
        self.verify(tcp + trace("UDP", ticks), target=None)

    def test_consecutive_failures_outside_cutover_are_inconclusive(self):
        samples = trace("UDP", [0, 0.25, 0.5, 0.75], [0.25, 0.5])
        with self.assertRaisesRegex(RuntimeError, r"INCONCLUSIVE: UDP had 2 consecutive failures"):
            verify_failures("UDP", samples, (2, 3))

    def test_cutover_gap_at_limit_passes_and_over_limit_fails(self):
        for protocol in ("TCP", "UDP"):
            with self.subTest(protocol=protocol):
                samples = trace(protocol, [0, 0.25, 0.5, 1.5], [0.25, 0.5])
                verify_failures(protocol, samples, (0.25, 1))
                samples[-1] = replace(samples[-1], start=1.51)
                with self.assertRaisesRegex(RuntimeError, rf"FAIL: {protocol} gap 1.510s"):
                    verify_failures(protocol, samples, (0.25, 1))

    def test_tail_confirmation_preserves_original_timeout(self):
        samples = trace("UDP", [0, 0.25], [0.25])
        self.assertTrue(needs_tail_confirmation(samples))
        extended = samples + trace("UDP", [1.25, 1.5])
        self.assertFalse(needs_tail_confirmation(extended))
        verify_failures("UDP", extended, None)
        self.assertEqual(sum(bool(s.error) for s in extended), 1)

    def test_tail_confirmation_does_not_hide_other_failures(self):
        self.assertFalse(needs_tail_confirmation(trace("UDP", [0, 0.25, 0.5], [0.25, 0.5])))
        samples = trace("TCP", [0, 0.25], [0.25])
        samples.append(replace(samples[-1], protocol="UDP", error="probe generator: missed launch"))
        self.assertFalse(needs_tail_confirmation(samples))
        with self.assertRaisesRegex(RuntimeError, "INCONCLUSIVE"):
            verify_failures("TCP", trace("TCP", [0, 0.25, 2], [0.25]), None)

    def test_unbounded_failure_is_inconclusive(self):
        samples = trace("TCP", [0, 0.25], [0.25])
        with self.assertRaisesRegex(RuntimeError, "INCONCLUSIVE: TCP failures lack"):
            verify_failures("TCP", samples, None)

    def test_unexpected_or_premature_egress_fails(self):
        ticks = [i / 4 for i in range(21)]
        for address in ("203.0.113.1", NEW):
            with self.subTest(egress=address):
                tcp = trace("TCP", ticks)
                tcp[2] = replace(tcp[2], egress=address, error="TCP timeout")
                with self.assertRaisesRegex(RuntimeError, "FAIL: unexpected .*egress"):
                    self.verify(tcp + trace("UDP", ticks))

    def test_unexpected_second_address_on_failed_request_is_detected(self):
        ticks = [i / 4 for i in range(21)]
        tcp = trace("TCP", ticks)
        tcp[12] = replace(tcp[12], error="TCP timeout", details={"actual egress IP": NEW + ",203.0.113.1"})
        with self.assertRaisesRegex(RuntimeError, "possible direct leak"):
            self.verify(tcp + trace("UDP", ticks))

    def test_missing_protection_fails_even_with_running_status(self):
        running = dict.fromkeys(PROTECTION, True) | {
            "state": "running", "running_profile": "old", "running_chain": "",
        }
        for protection in PROTECTION:
            with self.subTest(protection=protection):
                with self.assertRaisesRegex(RuntimeError, "FAIL: Gateway or LAN protection"):
                    verify_running(running | {protection: False}, Selection("old", False),
                                   SimpleNamespace(profile="old"))
