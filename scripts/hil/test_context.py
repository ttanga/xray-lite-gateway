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
