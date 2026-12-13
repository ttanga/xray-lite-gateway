from contextlib import ExitStack, redirect_stderr, redirect_stdout
from copy import deepcopy
import importlib
import importlib.util
import io
import json
from pathlib import Path
import signal
import subprocess
import tempfile
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from hil.context import Context, LAN_CHANGE_REJECTED
from hil.vpn_chain import Endpoint, VpnChain
from hil.vpn_session import read_rollback, rollback_path


class EnvironmentTest(unittest.TestCase):
    def setUp(self):
        self.local, self.iface, self.gateway = "10.0.0.50", "en0", "10.0.0.138"
        self.lan = {"interface": "wlan0", "address": "10.0.0.49", "subnet": "10.0.0.0/24",
                    "upstream": self.gateway}
        self.original = {"schema": 1, "autostart": True, "low_latency": True,
                         "lan": {"interface": "wlan0", "source": "10.0.0.43/32",
                                 "destination": "1.1.1.1/32", "port": 15080}}
        self.settings = deepcopy(self.original)
        self.desired = self.guarded = True
        self.error = LAN_CHANGE_REJECTED
        self.active_chain, self.stored_profile = "", "primary"
        self.plan = self.lan
        self.host_route = self.lan["address"], self.iface
        self.events = []
        self.after_configure = self.after_add = self.after_select = None

    def context(self, args):
        ctx = Context(args)
        ctx.xl = self.xl
        ctx.root = self.root
        ctx.traffic = Mock()
        ctx.pid = Mock(return_value="")
        return ctx

    def run_command(self, *cmd, **kwargs):
        if cmd == ("sudo", "-n", "-v"):
            return SimpleNamespace(returncode=0)
        if cmd[0] == "adb":
            return SimpleNamespace(returncode=0, stdout="device" if cmd[-1] == "get-state" else "1")
        if cmd == ("ipconfig", "getifaddr", self.iface):
            self.events.append(("discover", self.local))
            return SimpleNamespace(stdout=self.local)
        if cmd[:4] == ("route", "-n", "get", "-inet"):
            route = f"gateway: {self.gateway}\ninterface: {self.iface}\n"
            if cmd[-1] == "1.1.1.1" and self.host_route:
                hop, iface = self.host_route
                route = f"destination: 1.1.1.1\ngateway: {hop}\ninterface: {iface}\nflags: <UP,GATEWAY,HOST,STATIC>\n"
            return SimpleNamespace(stdout=route)
        if cmd[:4] == ("sudo", "-n", "route", "-n"):
            action, hop = cmd[4], cmd[-1]
            self.events.append((action, hop))
            if action == "delete":
                self.assertEqual(self.host_route[0], hop)
                self.host_route = None
            elif action == "add":
                self.assertIsNone(self.host_route)
                self.assertTrue(self.guarded)
                self.host_route = hop, self.iface
                if self.after_add:
                    notify, self.after_add = self.after_add, None
                    notify()
            return SimpleNamespace(returncode=0, stderr="")
        self.fail(f"unexpected command {cmd}")

    def root(self, cmd):
        if cmd == "iptables -w 5 -t filter -S":
            return ""
        if cmd == "ip -4 route get " + self.local:
            return f"{self.local} dev {self.lan['interface']} src {self.lan['address']} uid 0\n    cache"
        if cmd == "ip -4 route show table all":
            return f"default via {self.lan['upstream']} dev {self.lan['interface']} table wlan\n"
        if cmd == "ip -4 -o addr show dev " + self.lan["interface"]:
            return f"24: {self.lan['interface']} inet {self.lan['address']}/{self.lan['subnet'].split('/')[1]} scope global"
        self.fail(f"unexpected Android command {cmd}")

    def xl(self, command, data=None):
        if command != "status":
            self.events.append((command, None))
        if command == "configure":
            updated = json.loads(data)
            if updated["lan"] != self.settings["lan"]:
                self.assertFalse(self.guarded)
            self.settings = updated
            self.error = ""
            if self.after_configure:
                notify, self.after_configure = self.after_configure, None
                notify()
        if command == "cleanup":
            self.assertIsNone(self.host_route)
            self.desired = self.guarded = False
            self.plan = None
            self.error = ""
        if command == "start":
            self.desired = self.guarded = True
            self.plan = self.lan
        if command == "stop":
            self.desired = False
        if command == "select":
            self.assertFalse(self.desired)
            selection = json.loads(data)
            if selection["chain"]:
                self.active_chain = selection["name"]
            else:
                self.active_chain, self.stored_profile = "", selection["name"]
            if self.after_select:
                notify, self.after_select = self.after_select, None
                notify()
        if command == "shutdown":
            self.assertFalse(self.desired)
            self.guarded = True  # Relaunch on the next status read reinstalls the guards.
            self.plan = self.lan
        profile = "" if self.active_chain else self.stored_profile
        return {"desired_running": self.desired, "settings": deepcopy(self.settings), "lan": self.plan,
                "state": "error" if self.error else "running" if self.desired else "stopped",
                "last_error": self.error, "gateway_version": "offline-test", "xray_pid": int(self.desired),
                "active_chain": self.active_chain, "active_profile": profile, "stored_profile": self.stored_profile,
                "running_chain": self.active_chain if self.desired else "",
                "running_profile": (profile or "backup") if self.desired else "",
                "selection_pending": False, "profiles": ["primary", "backup"],
                "chains": {"Home VPN": ["primary", "backup"]},
                "guard_ipv4": self.guarded, "guard_ipv6": self.guarded,
                **dict.fromkeys(("capture", "policy_routing", "listener_guard", "listeners"), self.desired)}

    def mock_commands(self, stack):
        stack.enter_context(patch("hil.context.sys.platform", "darwin"))
        stack.enter_context(patch("hil.context.run", side_effect=self.run_command))
        stack.enter_context(patch("hil.context.sp.run", return_value=SimpleNamespace(returncode=0)))

    def test_sudo_refresh_runs_through_route_cleanup_and_stops(self):
        ctx = self.context(SimpleNamespace(serial="offline-test"))
        refreshed = Event()
        calls = []

        def validation(*cmd, **_):
            self.assertEqual(cmd, ("sudo", "-n", "-v"))
            calls.append(cmd)
            if len(calls) > 1:
                refreshed.set()

        def rollback():
            self.assertTrue(ctx.sudo_worker.is_alive())
            self.assertTrue(refreshed.wait(1))
            raise RuntimeError("route restoration failed")

        ctx.close_routes = rollback
        with patch("hil.context.sp.run", return_value=SimpleNamespace(returncode=0)) as sudo, \
                patch("hil.context.run", side_effect=validation), patch("hil.context.SUDO_REFRESH_SECONDS", 0.01):
            ctx.start_sudo()
            with self.assertRaisesRegex(RuntimeError, "route restoration failed"):
                ctx.close()
            sudo.assert_called_once_with(["sudo", "-v"])
        self.assertTrue(ctx.sudo_stop.is_set())
        self.assertFalse(ctx.sudo_worker.is_alive())

    def run_main(self, *selection, scenario=None, settings=None):
        script = Path(__file__).resolve().parents[1] / "hil-regression.py"
        spec = importlib.util.spec_from_file_location("hil_regression", script)
        runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner)
        seen = Mock(side_effect=scenario)
        with ExitStack() as stack:
            config = Path(stack.enter_context(tempfile.TemporaryDirectory())) / "hil.json"
            if settings:
                config.write_text(json.dumps(settings))
            argv = [str(script), "--config", str(config), "--egress", "192.0.2.8", *selection]
            stack.enter_context(patch("sys.argv", argv))
            stack.enter_context(patch.object(runner, "Context", side_effect=self.context))
            stack.enter_context(patch("hil.vpn_chain.verify_usb"))
            for path in (script.parent / "hil/tests").glob("*.py"):
                if not path.name.startswith("_"):
                    module = importlib.import_module("hil.tests." + path.stem)
                    if hasattr(module, "run_test"):
                        stack.enter_context(patch.object(module, "run_test", seen))
            self.mock_commands(stack)
            stack.enter_context(redirect_stdout(io.StringIO()))
            errors = stack.enter_context(redirect_stderr(io.StringIO()))
            result = runner.main()
            self.assertFalse(rollback_path(config).exists(), errors.getvalue())
            return result, seen, errors.getvalue()

    def test_full_group_and_isolated_use_same_initialization(self):
        def scenario(ctx):
            self.assertEqual(ctx.local, self.local)
            self.assertEqual(ctx.observed_lan, self.lan)
            self.assertEqual(self.settings["lan"]["source"], self.local + "/32")
            self.assertTrue(self.guarded)
            if ctx.scenario == "baseline":
                self.assertEqual(self.host_route, (self.lan["address"], self.iface))
            self.assertEqual(sum(event == ("cleanup", None) for event in self.events), 1)
            self.assertEqual(self.events.count(("discover", self.local)), 1)

        for selection in (("full",), ("--group", "quick"), ("--only", "baseline"), ("--only", "api_auth")):
            with self.subTest(selection=selection):
                self.setUp()
                result, seen, errors = self.run_main(*selection, scenario=scenario)
                self.assertEqual(result, 0, errors)
                self.assertGreater(seen.call_count, 0)
                self.assertEqual(self.events[:5], [
                    ("discover", self.local), ("delete", self.lan["address"]),
                    ("cleanup", None), ("configure", None), ("start", None),
                ])
                # Route restoration verifies the original next hop without rediscovering the LAN.
                self.assertEqual(self.events.count(("discover", self.local)), 1)
                self.assertEqual(self.events[-1], ("add", self.lan["address"]))
                self.assert_restored()

    def test_vpn_preflight_reuses_initial_discovery(self):
        primary = Endpoint("primary", "192.0.2.2", 443, "192.0.2.8")
        backup = Endpoint("backup", "192.0.2.3", 443, "192.0.2.9")
        chain = VpnChain("10.0.0.99", "en9", primary, backup)
        args = SimpleNamespace(serial="offline-test", egress=primary.egress, dns="192.0.2.1",
                               vpn_chain=chain, legacy_vpn_chain=False)
        ctx = self.context(args)
        with ExitStack() as stack, redirect_stdout(io.StringIO()):
            self.mock_commands(stack)
            stack.enter_context(patch.object(VpnChain, "verify_device"))
            stack.enter_context(patch.object(VpnChain, "verify_controller"))
            stack.enter_context(patch("hil.vpn_chain.VPNFirewall.verify_absent"))
            ctx.discover()
            ctx.prepare_test_route(start=False)
            self.assertEqual(self.events.count(("discover", self.local)), 1)
            self.assertEqual((args.vpn_chain.pixel_next_hop, args.vpn_chain.client_interface),
                             (self.lan["address"], self.iface))
            ctx.close()
        self.assert_restored()

    def test_ordinary_modes_select_primary_once_and_restore_original_chain(self):
        def scenario(ctx):
            self.assertEqual((self.active_chain, self.stored_profile), ("", "primary"))
            self.assertEqual(self.events.count(("select", None)), 1)
            self.assertEqual(self.events.count(("discover", self.local)), 1)
            record = read_rollback(rollback_path(ctx.a.config))
            self.assertEqual(record["selection"], {"name": "Home VPN", "chain": True})
            self.assertEqual(record["stored_profile"], "backup")
            self.assertEqual(record["endpoints"], [])

        for selection in (("full",), ("--group", "quick"), ("--only", "reboot_stopped", "--disruptive")):
            with self.subTest(selection=selection):
                self.setUp()
                self.active_chain, self.stored_profile = "Home VPN", "backup"
                settings = {"primary_profile": "primary"} if selection[0] == "full" else {
                    "vpn_chain": {"primary": {"profile": "primary", "egress": "192.0.2.8"}}
                }
                result, seen, errors = self.run_main(*selection, scenario=scenario, settings=settings)
                self.assertEqual(result, 0, errors)
                self.assertGreater(seen.call_count, 0)
                self.assertEqual((self.active_chain, self.stored_profile), ("Home VPN", "backup"))
                self.assert_restored()

    def test_primary_selection_is_restored_after_failure_and_interruption(self):
        def fail(_ctx):
            raise RuntimeError("scenario failed")

        for interrupt in (None, signal.SIGINT, signal.SIGTERM):
            with self.subTest(interrupt=interrupt):
                self.setUp()
                self.active_chain, self.stored_profile = "Home VPN", "backup"
                if interrupt:
                    self.after_select = lambda: signal.raise_signal(interrupt)
                result, seen, errors = self.run_main("--only", "baseline", scenario=fail,
                                                     settings={"primary_profile": "primary"})
                self.assertEqual(result, 1, errors)
                self.assertIn(interrupt.name if interrupt else "scenario failed", errors)
                self.assertEqual(seen.call_count, int(interrupt is None))
                self.assertEqual((self.active_chain, self.stored_profile), ("Home VPN", "backup"))
                self.assert_restored()

    def assert_restored(self):
        self.assertEqual(self.settings, self.original)
        self.assertTrue(self.desired and self.guarded)
        self.assertEqual(self.host_route, (self.lan["address"], self.iface))

    def test_restores_lan_intent_and_route_after_failure_or_interrupt(self):
        def fail(_=None):
            raise RuntimeError("simulated failure")

        def timeout():
            raise subprocess.TimeoutExpired("route add", 1)

        for interruption in (None, signal.SIGINT, signal.SIGTERM, "configure", "route"):
            with self.subTest(interruption=interruption):
                self.setUp()
                if isinstance(interruption, signal.Signals):
                    self.after_configure = lambda: signal.raise_signal(interruption)
                elif interruption == "configure":
                    self.after_configure = fail
                elif interruption == "route":
                    self.after_add = timeout
                result, seen, errors = self.run_main("--only", "baseline", scenario=fail)
                self.assertEqual(result, 1, errors)
                self.assertIn(interruption.name if isinstance(interruption, signal.Signals)
                              else "timed out" if interruption == "route" else "simulated failure", errors)
                self.assertEqual(seen.call_count, int(interruption is None))
                self.assert_restored()

    def test_compatible_lan_needs_no_cleanup_or_restart(self):
        for error in ("", LAN_CHANGE_REJECTED):
            with self.subTest(error=error):
                self.setUp()
                self.original["autostart"] = False
                self.original["lan"]["source"] = "10.0.0.0/24"
                self.settings = deepcopy(self.original)
                self.error = error
                result, _, errors = self.run_main("--only", "baseline")
                self.assertEqual(result, 0, errors)
                self.assertEqual([name for name, _ in self.events if name != "discover"],
                                 ["configure"] if error else [])
                self.assertEqual(self.events.count(("discover", self.local)), 1)
                self.assert_restored()

    def test_refresh_rediscovers_subnet_upstream_interfaces_and_addresses(self):
        self.settings["lan"] = {**self.settings["lan"], "source": "", "interface": ""}
        original = deepcopy(self.settings)
        self.host_route = None
        self.error = ""
        ctx = self.context(SimpleNamespace(serial="offline-test", egress="192.0.2.8", dns="192.0.2.9"))
        with ExitStack() as stack, redirect_stdout(io.StringIO()):
            self.mock_commands(stack)
            ctx.discover()
            ctx.prepare_test_route()
            self.local, self.iface, self.gateway = "10.0.1.7", "en5", "10.0.1.1"
            self.lan = {"interface": "wlan1", "address": "10.0.1.4", "subnet": "10.0.1.0/24",
                        "upstream": self.gateway}
            self.settings["lan"]["source"] = "10.0.0.50/32"
            self.error = "source must belong to the observed LAN subnet"
            ctx.refresh_environment(recovery=True)
            ctx.refresh_route()
            self.assertEqual(ctx.observed_lan, self.lan)
            self.assertEqual(ctx.default, (self.gateway, self.iface))
            self.assertEqual(self.host_route, (self.lan["address"], self.iface))
            self.assertEqual(self.settings["lan"]["source"], "10.0.1.7/32")
            self.assertIn(("delete", "10.0.0.49"), self.events)
            self.assertEqual([ip for name, ip in self.events if name == "discover"], ["10.0.0.50", "10.0.1.7"])
            ctx.close()
            self.assertIsNone(self.host_route)
            self.assertEqual(self.settings, original)

    def test_startup_detaches_route_to_previous_pixel_with_compatible_lan(self):
        self.settings["lan"]["source"] = self.local + "/32"
        self.settings["autostart"] = False
        self.error = ""
        self.lan = {**self.lan, "address": "10.0.0.51"}
        ctx = self.context(SimpleNamespace(serial="offline-test", egress="192.0.2.8", dns="192.0.2.9"))
        with ExitStack() as stack, redirect_stdout(io.StringIO()):
            self.mock_commands(stack)
            ctx.discover()
            self.assertEqual(ctx.original_route, ("10.0.0.49", "en0"))
            self.assertIsNone(self.host_route)
            self.plan = self.lan  # The Controller's network monitor observes the new address.
            ctx.prepare_test_route()
            self.assertEqual(self.host_route, ("10.0.0.51", "en0"))
            with self.assertRaisesRegex(RuntimeError, "original host route no longer points to the protected Pixel"):
                ctx.close()
        self.assertEqual([event for event in self.events if event[0] != "discover"],
                         [("delete", "10.0.0.49"), ("add", "10.0.0.51"), ("delete", "10.0.0.51")])
        self.assertIsNone(self.host_route)

    def test_unrecognized_static_route_is_left_in_place(self):
        self.settings["lan"]["source"] = self.local + "/32"
        self.settings["autostart"] = False
        self.error = ""
        self.host_route = ("10.0.0.99", "en0")
        result, seen, errors = self.run_main("--only", "baseline")
        self.assertEqual(result, 1, errors)
        self.assertIn("foreign host route", errors)
        seen.assert_not_called()
        self.assertEqual(self.host_route, ("10.0.0.99", "en0"))
        self.assertEqual(self.events, [("discover", "10.0.0.50")])

    def test_stopped_gateway_keeps_guards_and_restores_route_without_start(self):
        self.desired = False
        result, _, errors = self.run_main("--only", "api_auth")
        self.assertEqual(result, 0, errors)
        self.assertEqual(self.settings, self.original)
        self.assertFalse(self.desired)
        self.assertTrue(self.guarded)
        self.assertEqual(self.host_route, (self.lan["address"], self.iface))
        self.assertNotIn(("start", None), self.events)

    def test_original_route_stays_detached_if_pixel_address_no_longer_matches(self):
        def scenario(ctx):
            self.lan = {**self.lan, "address": "10.0.0.51"}
            self.plan = self.lan
            before = self.events.copy()
            try:
                ctx.refresh_route(ctx.xl("status"))
            finally:
                self.assertEqual(self.events, before)

        result, _, errors = self.run_main("--only", "baseline", scenario=scenario)
        self.assertEqual(result, 1, errors)
        self.assertIn("STOP baseline INVALID: Gateway does not match the discovered LAN", errors)
        self.assertIn("original host route no longer points to the protected Pixel", errors)
        self.assertEqual(self.settings, self.original)
        self.assertTrue(self.desired and self.guarded)
        self.assertIsNone(self.host_route)

    def test_missing_route_fails_next_scenario_without_repair(self):
        def drop_route(_ctx):
            self.host_route = None

        result, seen, errors = self.run_main("--only", "baseline,kill_switch", scenario=drop_route)
        self.assertEqual(result, 1, errors)
        self.assertIn("STOP kill_switch kill_switch/baseline route: wrong test route", errors)
        seen.assert_called_once()
        self.assertEqual(self.events.count(("add", self.lan["address"])), 2)  # Setup and rollback only.
        self.assert_restored()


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
        self.ready = {"state": "running", "xray_pid": 42, **dict.fromkeys(
            ("guard_ipv4", "guard_ipv6", "listener_guard", "capture", "policy_routing", "listeners"), True)}
        self.ctx.xl = Mock(return_value=self.ready)
        self.tcp_ok = SimpleNamespace(returncode=0, stdout="ip=198.51.100.4\n\nHIL_CURL 200 0.02 0.04 0.05", stderr="")
        self.udp_ok = SimpleNamespace(returncode=0, stdout="192.0.2.8\n", stderr="")
        self.tcp_timeout = SimpleNamespace(returncode=28, stdout="\nHIL_CURL 000 0.00 0.00 5.00", stderr="")
        self.udp_timeout = SimpleNamespace(returncode=9, stdout=";; no servers could be reached", stderr="")

    def test_twenty_requests_per_protocol_and_timeout_limits(self):
        cases = (((), None), ((3,), None), ((3, 9), None),
                 ((3, 4), "consecutive timeouts"), ((3, 9, 16), "exceeded the timeout budget"))
        for protocol in ("TCP", "UDP"):
            for missing, error in cases:
                with self.subTest(protocol=protocol, missing=missing):
                    tcp = [self.tcp_timeout if protocol == "TCP" and i in missing else self.tcp_ok for i in range(20)]
                    udp = [self.udp_timeout if protocol == "UDP" and i in missing else self.udp_ok for i in range(20)]
                    with patch("hil.context.run", side_effect=[self.tcp_ok, self.udp_ok, *tcp, *udp]) as probe, \
                            redirect_stdout(io.StringIO()) as log:
                        if error:
                            with self.assertRaisesRegex(RuntimeError, f"{protocol} .*{error}"):
                                self.ctx.traffic()
                        else:
                            self.ctx.traffic()
                    self.assertEqual([call.args[0] for call in probe.call_args_list],
                                     ["curl", "env"] + ["curl"] * 20 + ["env"] * 20)
                    tcp_stats, udp_stats = log.getvalue().splitlines()
                    checked, other = (tcp_stats, udp_stats) if protocol == "TCP" else (udp_stats, tcp_stats)
                    self.assertIn(f"requests=20 successes={20 - len(missing)} timeouts={len(missing)} "
                                  f"loss={5 * len(missing):.1f}%", checked)
                    streak = 2 if missing == (3, 4) else int(bool(missing))
                    self.assertIn(f"max_consecutive_timeouts={streak}", checked)
                    self.assertIn("requests=20 successes=20 timeouts=0 loss=0.0%", other)
                    self.assertIn("recovery_timeouts=0", checked)

    def test_recovery_timeouts_are_separate_from_measured_losses(self):
        now = 0
        responses = iter([(self.tcp_timeout, 5), (self.tcp_ok, 0.25),
                          (self.udp_timeout, 3), (self.udp_ok, 0.25)] +
                         [(self.tcp_ok, 0.25)] * 20 + [(self.udp_ok, 0.25)] * 20)

        def run_probe(*args, **kwargs):
            nonlocal now
            result, duration = next(responses)
            now += duration
            return result

        with patch("hil.context.run", side_effect=run_probe), patch("hil.context.time.monotonic", lambda: now), \
                redirect_stdout(io.StringIO()) as log:
            self.ctx.traffic()
        tcp, udp = log.getvalue().splitlines()
        for report, elapsed in ((tcp, 5.25), (udp, 3.25)):
            self.assertIn("requests=20 successes=20 timeouts=0 loss=0.0%", report)
            self.assertIn(f"recovery={elapsed:.3f}s recovery_timeouts=1", report)

    def test_each_recovery_window_expires_without_starting_measurement(self):
        for protocol, timeouts, last_budget in (("TCP", 2, 5), ("UDP", 4, 1)):
            with self.subTest(protocol=protocol):
                now = 0

                def run_probe(*args, timeout, **kwargs):
                    nonlocal now
                    if protocol == "UDP" and args[0] == "curl":
                        now += 0.25
                        return self.tcp_ok
                    duration = 5 if protocol == "TCP" else 3
                    now += min(timeout, duration)
                    if timeout < duration:
                        raise subprocess.TimeoutExpired(args, timeout)
                    return self.tcp_timeout if protocol == "TCP" else self.udp_timeout

                with patch("hil.context.run", side_effect=run_probe) as probe, \
                        patch("hil.context.time.monotonic", lambda: now), redirect_stdout(io.StringIO()) as log, \
                        self.assertRaisesRegex(RuntimeError, f"{protocol}.*recovery window expired"):
                    self.ctx.traffic()
                self.assertEqual(probe.call_count, timeouts + int(protocol == "UDP"))
                self.assertEqual(probe.call_args.kwargs["timeout"], last_budget)
                report = next(line for line in log.getvalue().splitlines() if f" {protocol} " in line)
                self.assertIn("requests=0", report)
                self.assertIn(f"recovery=failed@10.000s recovery_timeouts={timeouts}", report)

    def test_protection_loss_stops_on_first_timeout(self):
        self.ctx.xl.side_effect = [self.ready, self.ready | {"guard_ipv6": False}]
        with patch("hil.context.run", return_value=self.tcp_timeout) as probe, redirect_stdout(io.StringIO()), \
                self.assertRaisesRegex(RuntimeError, "LAN protection is not ready"):
            self.ctx.traffic()
        probe.assert_called_once()

    def test_wrong_egress_in_timed_out_request_stops_the_series(self):
        wrong = SimpleNamespace(returncode=28, stdout="ip=198.51.100.5\n\nHIL_CURL 200 0.02 0.04 5.00", stderr="")
        with patch("hil.context.run", side_effect=[self.tcp_ok, self.udp_ok, wrong]) as probe, \
                redirect_stdout(io.StringIO()) as log, redirect_stderr(io.StringIO()), \
                self.assertRaisesRegex(RuntimeError, "wrong egress IP"):
            self.ctx.traffic()
        self.assertEqual(probe.call_count, 3)
        self.assertIn("TCP requests=1 successes=0 timeouts=0", log.getvalue())

    def test_tcp_failure_categories_and_metrics(self):
        cases = (
            (60, "000", "", "TLS error"),
            (0, "503", "", "HTTP error"),
            (0, "200", "ip=198.51.100.5\n", "wrong egress IP"),
        )
        for code, status, body, reason in cases:
            with self.subTest(reason=reason):
                result = SimpleNamespace(returncode=code,
                                         stdout=body + f"\nHIL_CURL {status} 0.020000 0.040000 0.050000",
                                         stderr="curl: test network error\nAuthorization: Bearer secret")
                with patch("hil.context.run", return_value=result), redirect_stderr(io.StringIO()), \
                     redirect_stdout(io.StringIO()), \
                     self.assertRaisesRegex(RuntimeError, reason) as raised:
                    self.ctx.traffic(phase="baseline")
                error = str(raised.exception)
                for detail in ("reboot_running/baseline TCP", "actual next hop=192.0.2.1",
                               "actual interface=en0", f"exit={code}", "curl: test network error",
                               "connect=0.020000s", "TLS complete=0.040000s", "total=0.050000s"):
                    self.assertIn(detail, error)
                self.assertNotIn("secret", error)

    def test_wrong_egress_captures_allowlisted_status_and_preserves_failure(self):
        self.ctx.scenario = "reboot_stopped"
        checked = "2026-12-12T12:00:00Z"
        event = {"time": checked, "chain": "home", "profile": "backup", "reason": "failover"}
        diagnostic_status = {
            "state": "running", "active_chain": "home", "running_chain": "home", "running_profile": "backup",
            "chains": {"home": ["primary", "backup"]}, "profile_health": {"primary": "unavailable"},
            "profile_checked": {"primary": checked}, "profile_probe_kinds": {"primary": "candidate"},
            "guard_ipv4": True, "guard_ipv6": True, "capture": True,
            "failover_events": [{**event, "extra": "private-event"}],
            "edit_link": "private-link", "profile_servers": {"primary": "private-endpoint"},
        }
        result = SimpleNamespace(returncode=0, stdout="ip=198.51.100.5\n\nHIL_CURL 200 0.02 0.04 0.05", stderr="")
        for status_error in (None, RuntimeError("private-error")):
            with self.subTest(status_error=bool(status_error)):
                self.ctx.xl.reset_mock(side_effect=True)
                self.ctx.xl.side_effect = [self.ready, status_error or diagnostic_status]
                with patch("hil.context.run", return_value=result) as probe, redirect_stderr(io.StringIO()) as log, \
                     redirect_stdout(io.StringIO()), \
                     self.assertRaisesRegex(RuntimeError, "wrong egress IP"):
                    self.ctx.traffic()
                log = log.getvalue()
                self.assertTrue(log.startswith("HIL_EGRESS_DIAGNOSTICS "))
                self.assertNotIn("private-", log)
                snapshot = json.loads(log.split(" ", 1)[1])
                self.assertEqual((snapshot["scenario"], snapshot["phase"]), ("reboot_stopped", "recovered"))
                self.assertEqual([entry.args for entry in self.ctx.xl.call_args_list], [("status",), ("status",)])
                probe.assert_called_once()
                if status_error:
                    self.assertEqual(snapshot["status_error"], "RuntimeError")
                else:
                    self.assertEqual(snapshot["running_profile"], "backup")
                    self.assertEqual(snapshot["chain_members"], {"home": ["primary", "backup"]})
                    self.assertEqual(snapshot["profile_checked"], {"primary": checked})
                    self.assertTrue(snapshot["guard_ipv4"] and snapshot["guard_ipv6"])
                    self.assertEqual(snapshot["failover_events"], [event])

    def test_route_change_after_probe_retains_probe_details(self):
        self.ctx.route.side_effect = [self.route, {"gateway": "192.0.2.2", "interface": "en1"}]
        result = SimpleNamespace(returncode=0, stdout="ip=198.51.100.4\n\nHIL_CURL 200 0.02 0.04 0.05", stderr="")
        with patch("hil.context.run", return_value=result), redirect_stdout(io.StringIO()), \
                self.assertRaisesRegex(RuntimeError, "wrong test route") as raised:
            self.ctx.traffic()
        for detail in ("expected next hop=192.0.2.1", "actual next hop=192.0.2.2", "expected interface=en0",
                       "actual interface=en1", "actual egress IP=198.51.100.4", "exit=0"):
            self.assertIn(detail, str(raised.exception))

    def test_dns_errors_and_strict_kill_switch_probes(self):
        tcp = SimpleNamespace(returncode=0, stdout="ip=198.51.100.4\n\nHIL_CURL 200 0.02 0.04 0.05", stderr="")
        tcp_timeout = SimpleNamespace(returncode=28, stdout="\nHIL_CURL 000 0.00 0.00 5.00", stderr="")
        dns_timeout = self.udp_timeout
        dns_wrong = SimpleNamespace(returncode=0, stdout="192.0.2.9\n", stderr="")
        cases = (
            (False, (tcp, dns_wrong), "wrong DNS answer"),
            (True, (tcp_timeout, dns_wrong), "unexpected DNS response with Kill Switch active"),
            (True, (tcp,), "unexpected TCP response with Kill Switch active"),
        )
        for blocked, results, reason in cases:
            with self.subTest(reason=reason):
                with patch("hil.context.run", side_effect=results) as probe, redirect_stdout(io.StringIO()), \
                        self.assertRaisesRegex(RuntimeError, reason) as raised:
                    self.ctx.traffic(blocked)
                self.assertEqual(probe.call_count, len(results))
                if reason != cases[-1][2]:
                    self.assertIn("expected DNS=192.0.2.8", str(raised.exception))
                    self.assertIn("actual DNS=192.0.2.9", str(raised.exception))
        self.ctx.xl.reset_mock()
        with patch("hil.context.run", side_effect=(tcp_timeout, dns_timeout)) as probe, \
                redirect_stdout(io.StringIO()) as log:
            self.ctx.traffic(blocked=True)
        self.assertEqual(probe.call_count, 2)
        self.assertEqual(log.getvalue(), "")
        self.ctx.xl.assert_not_called()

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
