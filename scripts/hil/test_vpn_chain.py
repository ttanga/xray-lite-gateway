from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from dataclasses import replace
import importlib.util
import io
import json
from pathlib import Path
import signal
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from hil.context import Context
from hil.tests import vpn_chain_failover, vpn_chain_restart_cleanup, vpn_switching
from hil.vpn_chain import CHAIN, CREATE, HOOK, VPNFirewall, VpnChain, early_standby, verify_prepared_failover
from hil.vpn_session import VPNSession, read_rollback


CONFIG = {
    "serial": "testPixel",
    "expected_egress": "203.0.113.1",
    "vpn_chain": {
        "pixel_next_hop": "192.168.1.2",
        "client_interface": "en0",
        "primary": {"profile": "primary", "ip": "192.0.2.1", "port": 443, "egress": "203.0.113.1"},
        "backup": {"profile": "backup", "ip": "192.0.2.2", "port": 443, "egress": "203.0.113.2"},
    },
}
FOREIGN = "-A OUTPUT -d 192.0.2.30/32 -j ACCEPT"


class FirewallFixture:
    def __init__(self):
        self.rules = [FOREIGN]
        self.reads = 0
        self.refuse_delete = False
        self.after_install = None

    def root(self, command, data=None, *, isolate=False):
        if command == "iptables -w 5 -t filter -S":
            self.reads += 1
            return "\n".join(self.rules)
        assert command == "iptables-restore --noflush --wait=5"
        assert isolate
        for edit in data.splitlines()[1:-1]:
            if edit.startswith("-I OUTPUT 1"):
                self.rules.insert(0, HOOK)
            elif edit.startswith("-D"):
                if not self.refuse_delete:
                    self.rules.remove("-A" + edit[2:])
            elif edit.startswith("-X"):
                if not self.refuse_delete:
                    self.rules.remove(CREATE)
            else:
                self.rules.append(edit)
        if HOOK in self.rules and self.after_install:
            notify, self.after_install = self.after_install, None
            notify()


class VPNChainTest(unittest.TestCase):
    def setUp(self):
        self.chain = replace(VpnChain.from_config(CONFIG, CONFIG["serial"]), name="hil")

    def test_preflight_rejects_wrong_serial_endpoint_and_route(self):
        config = deepcopy(CONFIG)
        with self.assertRaisesRegex(RuntimeError, "USB Pixel serial"):
            VpnChain.from_config(config, "otherPixel")
        config["vpn_chain"]["backup"]["ip"] = self.chain.primary.ip
        with self.assertRaisesRegex(RuntimeError, "share one IP:port"):
            VpnChain.from_config(config, CONFIG["serial"])
        status = {
            "active_chain": "hil", "chains": {"hil": ["primary", "backup"]},
            "profile_ports": {"primary": 443, "backup": 443}, "active_probe_failures": 0,
            "profile_servers": {"primary": "example.org", "backup": self.chain.backup.ip},
            "hil_profile_ops": True, "profiles": ["primary", "backup"],
            "desired_running": True, "running_chain": "hil", "selection_pending": False,
        }
        ctx = Context(SimpleNamespace(serial=CONFIG["serial"]))
        ctx.root = Mock()
        with self.assertRaisesRegex(RuntimeError, "literal IPv4"):
            self.chain.verify_selection(status)
        status["profile_servers"]["primary"] = self.chain.backup.ip
        with self.assertRaisesRegex(RuntimeError, "share one IP:port"):
            self.chain.verify_selection(status)
        status["profile_servers"]["primary"] = "example.org"
        ctx.route = Mock(return_value={"gateway": "192.168.1.1", "interface": "en0"})
        with self.assertRaisesRegex(RuntimeError, "test host route"):
            self.chain.preflight(ctx, status)
        ctx.root.assert_not_called()

    def test_early_standby_timeout_reports_checks_and_routes_without_credentials(self):
        ctx = Mock(vpn_chain=self.chain, base="/test/bin/")
        before = {"state": "running", "running_profile": "primary", "xray_pid": 200,
                  "active_probe_failures": 0, "failover_events": [], "edit_link": "secret"}
        checking = {**before, "active_probe_failures": 1,
                    "profile_health": {"primary": "unavailable", "backup": "checking"}}
        unavailable = {**checking, "profile_health": {"primary": "unavailable", "backup": "unavailable"},
                       "profile_probe_kinds": {"primary": "active", "backup": "standby"},
                       "profile_checked": {"primary": "2026-12-10T10:00:00Z", "backup": "2026-12-10T10:00:05Z"}}
        ctx.xl.side_effect = [checking, unavailable]
        ctx.root.side_effect = [
            json.dumps({"rules": [{"ruleTag": "health-1-1", "tag": "vpn-1-1"}], "edit_link": "secret"}),
            "health-1-1.sock\nsecret",
        ]

        def time_out(callback, seconds, label):
            self.assertEqual((seconds, label), (35, "standby probe after first primary failure"))
            self.assertIsNone(callback())
            self.assertIsNone(callback())
            raise RuntimeError("FAIL: timeout")

        ctx.wait_for.side_effect = time_out
        with redirect_stdout(io.StringIO()) as output, self.assertRaisesRegex(RuntimeError, "FAIL: timeout"):
            early_standby(ctx, before, 200)
        self.assertNotIn("secret", output.getvalue())
        diagnostic = json.loads(output.getvalue().split(" ", 1)[1])
        self.assertEqual(diagnostic["observations"][1]["status"]["profile_health"]["backup"], "checking")
        self.assertEqual(diagnostic["observations"][2]["status"]["profile_probe_kinds"]["backup"], "standby")
        self.assertEqual(diagnostic["xray"], {"rules": {"health-1-1": "vpn-1-1"}, "health_sockets": ["health-1-1.sock"]})

    def test_prepared_failover_requires_first_failure_snapshot_and_cache_evidence(self):
        ctx = Mock(vpn_chain=self.chain)
        ctx.wait_for.side_effect = lambda callback, *_: callback()
        early = "2026-12-10T10:00:01.123456789Z"
        ctx.xl.return_value = {
            "state": "running", "running_profile": "primary", "active_probe_failures": 1, "xray_pid": 200,
            "profile_checked": {"primary": "2026-12-10T10:00:00.1Z", "backup": early},
            "profile_probe_kinds": {"primary": "active", "backup": "standby"},
            "profile_health": {"primary": "unavailable", "backup": "available"},
        }
        before = {"failover_events": []}
        self.assertEqual(early_standby(ctx, before, 200), early)
        ctx.xl.return_value["profile_probe_kinds"]["backup"] = "manual"
        self.assertIsNone(early_standby(ctx, before, 200))
        threshold = "2026-12-10T10:00:30Z"
        after = {**ctx.xl.return_value,
                 "failover_events": [{"time": threshold, "chain": "hil", "profile": "primary",
                                     "reason": "profile_failed"}], "edit_link": "secret"}
        failover = {"chain": "hil", "time": threshold}
        with redirect_stdout(io.StringIO()) as output, self.assertRaisesRegex(RuntimeError, "did not report consuming"):
            verify_prepared_failover(before, after, failover, "primary", early)
        self.assertNotIn("secret", output.getvalue())
        diagnostic = json.loads(output.getvalue().split(" ", 1)[1])
        self.assertEqual(diagnostic["matched_profile_failed"], after["failover_events"][0])
        self.assertEqual(diagnostic["failover_event"], failover)
        self.assertEqual(diagnostic["early_standby_at"], early)
        self.assertEqual(diagnostic["profile_checked"]["backup"], early)
        failover["prepared_at"] = early
        with redirect_stdout(io.StringIO()), self.assertRaisesRegex(RuntimeError, "unexpected standby result"):
            verify_prepared_failover(before, after, failover, "primary", early)
        failover["prepared_at"] = "2026-12-10T10:00:17Z"
        with redirect_stdout(io.StringIO()):
            verify_prepared_failover(before, after, failover, "primary", early)
        failover.update(time="2026-12-10T10:00:35Z", prepared_at="2026-12-10T10:00:34Z")
        with redirect_stdout(io.StringIO()):
            verify_prepared_failover(before, after, failover, "primary", early)
        for applied, prepared in (("34", "35"), ("37", "36")):
            with self.subTest(applied=applied, prepared=prepared):
                failover.update(time=f"2026-12-10T10:00:{applied}Z", prepared_at=f"2026-12-10T10:00:{prepared}Z")
                with redirect_stdout(io.StringIO()), self.assertRaisesRegex(RuntimeError, "unexpected standby result"):
                    verify_prepared_failover(before, after, failover, "primary", early)

    def test_restart_does_not_let_runner_remove_fault_before_readback(self):
        fixture = FirewallFixture()
        ctx = Mock(vpn_chain=self.chain, target="1.1.1.1")
        ctx.vpn_fault = VPNFirewall(ctx)
        ctx.root.side_effect = fixture.root
        before = {"running_profile": "primary", "xray_pid": 10, "lan": {"address": self.chain.pixel_next_hop}}
        status = {**before, "state": "running", "xray_pid": 11, "guard_ipv4": True, "guard_ipv6": True}

        def xl(command):
            if command == "restart":
                self.assertIn(HOOK, fixture.rules)
                self.assertIn(self.chain.primary.rule, fixture.rules)
                fixture.rules[:] = [FOREIGN]
            return status

        ctx.xl.side_effect = xl
        ctx.ready.return_value = status
        ctx.route.return_value = {"gateway": self.chain.pixel_next_hop, "interface": "en0",
                                  "destination": "1.1.1.1", "flags": "<HOST>"}
        with patch.object(vpn_chain_restart_cleanup, "baseline", return_value=before), \
             patch.object(VpnChain, "verify_selection"), redirect_stdout(io.StringIO()):
            vpn_chain_restart_cleanup.run_test(ctx)
        self.assertFalse(ctx.vpn_fault.owned)
        self.assertEqual(fixture.rules, [FOREIGN])
        ctx.ready.assert_called_once_with(old=10, verify_low_latency=True)
        ctx.traffic.assert_called_once_with(phase="restart-recovered", expected_egress=self.chain.primary.egress)

    def test_cleanup_leaves_unowned_rule_in_chain_and_reports_it(self):
        fixture = FirewallFixture()
        firewall = VPNFirewall(fixture)
        firewall.block(self.chain.primary)
        foreign = f"-A {CHAIN} -d 192.0.2.30/32 -j ACCEPT"
        fixture.rules.append(foreign)
        with self.assertRaisesRegex(RuntimeError, "HIL rules remain") as error:
            firewall.close()
        self.assertIn(foreign, str(error.exception))
        self.assertEqual(fixture.rules, [FOREIGN, CREATE, foreign])


class RunnerTest(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).parents[1] / "hil-regression.py"
        spec = importlib.util.spec_from_file_location("hil_runner", path)
        self.runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.runner)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.config = Path(directory.name) / "hil.json"
        self.config.write_text(json.dumps(CONFIG))
        self.out = io.StringIO()
        self.errors = io.StringIO()

    def main(self, *args):
        with patch("sys.argv", ["hil-regression.py", "--config", str(self.config), *args]), \
             redirect_stdout(self.out), redirect_stderr(self.errors):
            return self.runner.main()

    def test_discovery_and_configuration_gate(self):
        with patch.object(self.runner, "Context") as context:
            self.assertEqual(self.main("--list", "--group", "vpn-chain"), 0)
            self.assertIn("vpn_chain_failover vpn-chain disruptive", self.out.getvalue())
            self.assertIn("vpn_chain_restart_cleanup vpn-chain disruptive", self.out.getvalue())
            with self.assertRaises(SystemExit):
                self.main("--only", "vpn_chain_failover")
            self.assertIn("--disruptive required", self.errors.getvalue())
            self.config.write_text(json.dumps({"expected_egress": CONFIG["expected_egress"]}))
            with self.assertRaises(SystemExit):
                self.main("--only", "vpn_chain_failover", "--disruptive")
            self.assertIn("require vpn_chain config", self.errors.getvalue())
            context.assert_not_called()
            with patch("hil.tests.baseline.run_test") as baseline:
                # full still reaches a legacy test and skips both VPN cases with no configuration.
                import hil.tests.baseline as legacy
                only_these = {legacy.NAME, vpn_chain_failover.NAME, vpn_chain_restart_cleanup.NAME}
                other = [p.stem for p in (Path(self.runner.__file__).parent / "hil/tests").glob("*.py")
                         if not p.name.startswith("_") and p.stem not in only_these | {"vpn_switching"}]
                other += [scenario.NAME for scenario in vpn_switching.SCENARIOS]
                self.assertEqual(self.main("full", "--disruptive", "--exclude", ",".join(other)), 0)
            baseline.assert_called_once()
            self.assertIn("SKIP vpn_chain_failover (vpn_chain config required)", self.out.getvalue())
            self.assertIn("SKIP vpn_chain_restart_cleanup (vpn_chain config required)", self.out.getvalue())

    def test_cleanup_after_success_failure_timeout_and_signals(self):
        for outcome in (None, RuntimeError("probe failed"), subprocess.TimeoutExpired("adb", 1),
                        signal.SIGINT, signal.SIGTERM, "refused"):
            with self.subTest(outcome=outcome):
                fixture = FirewallFixture()
                ctx = Context(SimpleNamespace(serial=CONFIG["serial"]))
                ctx.root = fixture.root
                ctx.discover = Mock()
                ctx.prepare_test_route = Mock()
                ctx.prepare_vpn_chain = Mock()
                ctx.vpn_fault = VPNFirewall(ctx)
                ctx.restore_intent = Mock()
                ctx.close_routes = Mock()
                fixture.refuse_delete = outcome == "refused"
                if isinstance(outcome, signal.Signals):
                    fixture.after_install = lambda: signal.raise_signal(outcome)
                elif isinstance(outcome, subprocess.TimeoutExpired):
                    def timeout():
                        raise outcome
                    fixture.after_install = timeout

                def scenario(_):
                    ctx.vpn_fault.block(VpnChain.from_config(CONFIG, CONFIG["serial"]).primary)
                    if isinstance(outcome, RuntimeError):
                        raise outcome

                with patch.object(self.runner, "Context", return_value=ctx), \
                     patch.object(vpn_chain_failover, "run_test", side_effect=scenario):
                    self.assertEqual(self.main("--only", "vpn_chain_failover", "--disruptive"), int(outcome is not None))
                ctx.restore_intent.assert_called_once()
                ctx.close_routes.assert_called_once()
                self.assertGreaterEqual(fixture.reads, 3)
                if fixture.refuse_delete:
                    self.assertIn("HIL rules remain", self.errors.getvalue())
                    self.assertIn(HOOK, self.errors.getvalue())
                    self.assertIn(CREATE, self.errors.getvalue())
                else:
                    self.assertEqual(fixture.rules, [FOREIGN])

    def test_recovery_targets_recorded_serial_and_propagates_rollback_failure(self):
        pending = self.config.with_suffix(".pending.json")
        data = {"serial": CONFIG["serial"]}
        with patch.object(self.runner, "read_rollback", return_value=data), \
             patch.object(self.runner, "verify_usb") as verify, \
             patch.object(self.runner, "Context") as context, \
             patch.object(self.runner, "VPNSession") as session, \
             patch.object(vpn_chain_failover, "run_test") as scenario:
            session.return_value.close.side_effect = RuntimeError("device disconnected")
            self.assertEqual(self.main("--recover-vpn-chain", str(pending)), 1)
            self.assertIn(str(pending), self.errors.getvalue())
            self.assertIn("device disconnected", self.errors.getvalue())
            verify.assert_called_once_with(CONFIG["serial"])
            scenario.assert_not_called()
            context.return_value.discover.assert_not_called()
            verify.reset_mock()
            self.assertEqual(self.main("--recover-vpn-chain", str(pending), "--serial", "other"), 1)
            verify.assert_not_called()


class SessionTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.ctx = Context(SimpleNamespace(serial=CONFIG["serial"], config=Path(directory.name) / "hil.json"))
        self.source = VpnChain.from_config(CONFIG, CONFIG["serial"])
        self.firewall = FirewallFixture()
        self.ctx.root = Mock(side_effect=self.firewall.root)
        self.ctx.wait_android = Mock()
        self.ctx.ready = Mock(side_effect=lambda **_: self.xl("status"))
        self.ctx.validate_source = Mock()
        self.ctx.xl = Mock(side_effect=self.xl)
        self.ctx.route = Mock(return_value={"gateway": self.source.pixel_next_hop, "interface": "en0",
                                            "destination": self.ctx.target, "flags": "<HOST>"})
        self.profiles = {"primary": ("one.example.test", 443), "backup": ("two.example.test", 8443)}
        self.chains = {"original": ["primary", "backup"]}
        self.active_chain, self.active_profile = "original", ""
        self.stored_profile = "primary"
        self.running_chain, self.running_profile = "original", "primary"
        self.desired = self.autostart = True
        self.pid = 10
        self.events = []
        self.fail_command = None

    def xl(self, command, data=None):
        req = json.loads(data) if data else {}
        if command != "status":
            self.events.append(command)
        if command == "clone-profile":
            self.profiles[req["name"]] = req["server"], req["port"]
        if command == "chains":
            self.assertTrue(req["create_only"])
            self.chains[req["name"]] = req["profiles"]
        if command == "select":
            self.active_chain = req["name"] if req["chain"] else ""
            self.active_profile = "" if req["chain"] else req["name"]
            if not req["chain"]:
                self.stored_profile = req["name"]
            if self.active_chain == "original" or self.active_profile == "primary":
                self.assertEqual(self.firewall.rules, [FOREIGN])
        if command in ("start", "restart"):
            self.running_chain = self.active_chain
            self.running_profile = self.chains[self.running_chain][0] if self.running_chain else self.active_profile
            self.desired = True
            self.pid += 1
        if command == "stop":
            self.desired = False
            self.pid = 0
            self.running_chain = self.running_profile = ""
        if command == "delete-chain":
            self.assertNotIn(req["name"], (self.active_chain, self.running_chain))
            del self.chains[req["name"]]
        if command == "delete":
            self.assertNotIn(req["name"], (self.active_profile, self.running_profile))
            del self.profiles[req["name"]]
        if command == "configure":
            self.autostart = req["autostart"]
        if command == self.fail_command:
            self.fail_command = None
            raise subprocess.TimeoutExpired(command, 1)
        return {
            "active_chain": self.active_chain, "active_profile": self.active_profile,
            "stored_profile": self.stored_profile, "switching": False,
            "running_chain": self.running_chain, "running_profile": self.running_profile,
            "profiles": list(self.profiles), "chains": self.chains.copy(), "desired_running": self.desired,
            "profile_servers": {name: endpoint[0] for name, endpoint in self.profiles.items()},
            "profile_ports": {name: endpoint[1] for name, endpoint in self.profiles.items()},
            "settings": {"autostart": self.autostart}, "state": "running" if self.desired else "stopped",
            "selection_pending": self.desired and (self.running_chain != self.active_chain or
                                                   not self.running_chain and self.running_profile != self.active_profile),
            "lan": {"address": self.source.pixel_next_hop}, "xray_pid": self.pid,
            "hil_profile_ops": True, "active_probe_failures": 0,
            **dict.fromkeys(("capture", "policy_routing", "listener_guard"), self.desired),
        }

    def begin(self):
        status = self.xl("status")
        self.source.preflight(self.ctx, status)
        session = VPNSession.begin(self.ctx, self.source, status)
        self.ctx.configure_autostart(False)
        return session

    def test_standalone_primary_transitions_to_legacy_chain_and_switching(self):
        self.stored_profile = "backup"
        self.ctx.a.vpn_chain = self.source
        with redirect_stdout(io.StringIO()):
            status = self.xl("status")
            session = VPNSession.begin(self.ctx, self.source, status, preserve_stored=True)
            self.ctx.vpn_session, self.ctx.vpn_fault = session, session.firewall
            self.ctx.configure_autostart(False)
            session.select_primary("primary", status)
            self.assertEqual((self.running_chain, self.running_profile), ("", "primary"))
            self.assertEqual(read_rollback(session.path)["stored_profile"], "backup")

            self.ctx.prepare_vpn_chain()
            self.assertEqual(self.running_chain, self.ctx.vpn_chain.name)
            self.assertEqual(self.running_profile, self.ctx.vpn_chain.primary.profile)
            self.assertEqual(self.ctx.vpn_session.path, session.path)

            with self.ctx.vpn_switch_session() as switching:
                self.assertEqual((self.active_chain, self.stored_profile), ("original", "backup"))
                self.assertEqual(switching.data["stored_profile"], "backup")
                self.assertFalse(set(session.data["created"]) & (set(self.chains) | set(self.profiles)))
                switching.command("select", name=switching.endpoints[0].profile, chain=False)
                self.ctx.xl("restart")

        self.assertEqual((self.active_chain, self.running_chain, self.stored_profile),
                         ("original", "original", "backup"))
        self.assertTrue(self.desired and self.autostart)
        self.assertEqual(set(self.profiles), {"primary", "backup"})
        self.assertEqual(set(self.chains), {"original"})
        self.assertFalse(session.path.exists())

    def test_replays_selection_only_journal_and_restores_original_stop(self):
        status = self.xl("stop")
        session = VPNSession.begin(self.ctx, None, status)
        session.select_primary("primary", status)
        self.assertFalse(self.desired)
        self.xl("start")
        self.ctx.wait_android.side_effect = RuntimeError("device disconnected")
        with self.assertRaisesRegex(RuntimeError, "rollback pending"):
            session.close()
        record = read_rollback(session.path)
        self.ctx.wait_android.side_effect = None
        with redirect_stdout(io.StringIO()):
            VPNSession(self.ctx, session.path, record).close()
        self.assertEqual((self.active_chain, self.stored_profile), ("original", "primary"))
        self.assertEqual((self.pid, self.desired, self.autostart), (0, False, True))
        self.assertFalse(session.path.exists())

    def test_rolls_back_after_partial_creation_with_lost_reply(self):
        for failed in ("clone-profile", "chains"):
            with self.subTest(failed=failed), redirect_stdout(io.StringIO()):
                session = self.begin()
                self.fail_command = failed
                with self.assertRaises(subprocess.TimeoutExpired):
                    session.prepare(self.source)
                self.assertTrue(read_rollback(session.path)["created"])
                self.assertEqual(session.path.stat().st_mode & 0o777, 0o600)
                session.close()
                self.assertEqual(self.active_chain, "original")
                self.assertEqual((self.pid, self.desired, self.autostart), (10, True, True))
                self.assertEqual(set(self.profiles), {"primary", "backup"})
                self.assertEqual(set(self.chains), {"original"})
                self.assertFalse(session.path.exists())

    def test_lost_device_leaves_replayable_journal_and_cleans_firewall_first(self):
        session = self.begin()
        session.prepare(self.source)
        self.assertEqual(self.active_chain, self.ctx.vpn_chain.name)
        session.firewall.block(self.ctx.vpn_chain.primary)
        self.ctx.root.side_effect = RuntimeError("device disconnected")
        events = list(self.events)
        with self.assertRaisesRegex(RuntimeError, "rollback pending"):
            session.close()
        self.assertEqual(self.events, events)
        saved = read_rollback(session.path)
        self.assertEqual(saved["firewall"], [self.ctx.vpn_chain.primary.profile])
        self.assertNotIn("example.test", session.path.read_text())
        self.ctx.root.side_effect = self.firewall.root
        with redirect_stdout(io.StringIO()):
            VPNSession(self.ctx, session.path, saved).close()
        self.assertEqual(self.firewall.rules, [FOREIGN])
        self.assertEqual(self.running_chain, "original")
        self.assertEqual(self.events[len(events):], ["select", "restart", "configure", "delete-chain", "delete", "delete"])
        self.assertFalse(session.path.exists())

    def test_switching_rollback_removes_all_journaled_objects(self):
        self.xl("stop")
        status = self.xl("status")
        session = VPNSession.begin(self.ctx, self.source, status, switching=True)
        session.prepare(self.source)
        _primary, _backup, blocked = session.endpoints
        session.firewall.block(blocked)
        self.xl("select", json.dumps({"name": blocked.profile, "chain": False}))
        saved = read_rollback(session.path)
        with redirect_stdout(io.StringIO()):
            VPNSession(self.ctx, session.path, saved).close()
        self.assertEqual(set(self.profiles), {"primary", "backup"})
        self.assertEqual(set(self.chains), {"original"})
        self.assertEqual((self.active_chain, self.active_profile), ("original", ""))
        self.assertEqual(self.firewall.rules, [FOREIGN])
        self.assertFalse(session.path.exists())

    def test_restores_original_single_profile_and_stopped_gateway(self):
        self.active_chain, self.active_profile = "", "primary"
        self.xl("stop")
        session = self.begin()
        session.prepare(self.source)
        with redirect_stdout(io.StringIO()):
            session.close()
        self.assertEqual((self.active_chain, self.active_profile), ("", "primary"))
        self.assertEqual((self.pid, self.desired, self.autostart), (0, False, True))
        self.assertEqual(set(self.profiles), {"primary", "backup"})
        self.assertFalse(session.path.exists())


if __name__ == "__main__":
    unittest.main()
