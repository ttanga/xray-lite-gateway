from dataclasses import replace
from types import SimpleNamespace
import unittest

from hil.tests.vpn_switching import PROTECTION, Sample, verify_failures, verify_running, verify_traffic
from hil.vpn_session import Selection

OLD = "192.0.2.1"
NEW = "192.0.2.2"


def trace(protocol, ticks, failed=()):
    timeout = "TCP timeout" if protocol == "TCP" else "DNS timeout"
    return [Sample(protocol, tick, tick + (1 if tick in failed else 0.125),
                   (OLD if tick < 3 else NEW) if protocol == "TCP" and tick not in failed else None,
                   timeout if tick in failed else None) for tick in ticks]


class VPNSwitchTrafficTest(unittest.TestCase):
    def verify(self, samples, target=NEW):
        verify_traffic(samples, OLD, target, start=1.25, ack=1.5, prepared=2.75, held_until=None,
                       finish_seen=3.25, cutover=(2.75, 3.25) if target else None)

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

    def test_missing_protection_fails_even_with_running_status(self):
        running = dict.fromkeys(PROTECTION, True) | {
            "state": "running", "running_profile": "old", "running_chain": "",
        }
        for protection in PROTECTION:
            with self.subTest(protection=protection):
                with self.assertRaisesRegex(RuntimeError, "FAIL: Gateway or LAN protection"):
                    verify_running(running | {protection: False}, Selection("old", False),
                                   SimpleNamespace(profile="old"))
