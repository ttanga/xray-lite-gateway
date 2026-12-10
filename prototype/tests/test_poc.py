import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[1]
DUMMY_UUID = "00000000-0000-4000-8000-000000000001"


class GatewayTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.data = self.root / "data"
        self.data.mkdir(mode=0o700)
        (self.data / "core").mkdir()
        (self.data / "profiles").mkdir()
        (self.root / "proc").mkdir()
        self.profile = self.data / "profiles/primary.conf"
        self.write_profile("vless-tls", self.profile)
        self.lan = self.data / "lan.conf"
        shutil.copyfile(REPO / "config/examples/lan.conf", self.lan)
        sysnet = self.root / "net"
        (sysnet / "ipv4/conf/wlan0").mkdir(parents=True)
        (sysnet / "ipv4/ip_forward").write_text("0\n")
        (sysnet / "ipv4/conf/wlan0/forwarding").write_text("0\n")
        self.kernel = self.root / "kernel.json"
        self.initial = {
            "iptables:filter": {"FORWARD": ["-j ACCEPT"], "INPUT": ["-p icmp -j ACCEPT"]},
            "ip6tables:filter": {"FORWARD": ["-j ACCEPT"]},
            "iptables:mangle": {"INPUT": [], "PREROUTING": ["-p icmp -j RETURN"]},
            "iptables:nat": {"POSTROUTING": []},
            "routes": ["192.168.50.0/24 dev wlan0 table wlan0 scope link"],
            "rules": ["0: from all lookup local", "15000: from all fwmark 0x0/0x10000 lookup wlan0"],
        }
        self.kernel.write_text(json.dumps(self.initial))
        tools = self.root / "bin"
        tools.mkdir()
        fake = self.root / "fake_android.py"
        shutil.copyfile(REPO / "tests/fake_android.py", fake)
        fake.chmod(0o700)
        for name in ("ip", "iptables", "ip6tables", "iptables-restore", "ip6tables-restore", "ss",
                     "flock", "setsid", "pidof", "ps", "stat", "id", "sleep"):
            (tools / name).symlink_to(fake)
        (self.data / "core/xray").symlink_to(fake)
        self.env = dict(os.environ, FAKE_ANDROID=str(self.root), PATH=f"{tools}:{os.environ['PATH']}",
                        XRAY_LITE_HOME=str(self.data), XRAY_LITE_PROC=str(self.root / "proc"),
                        XRAY_LITE_SYSNET=str(sysnet))
        self.addCleanup(self.terminate_fixture)

    def terminate_fixture(self):
        child = self.root / "child.pid"
        if child.exists():
            pid = int(child.read_text())
            if (self.root / "proc" / str(pid)).exists():
                os.kill(pid, signal.SIGTERM)

    def write_profile(self, example, path):
        text = (REPO / f"config/examples/{example}.conf").read_text()
        text = text.replace("REPLACE_WITH_YOUR_UUID", DUMMY_UUID)
        text = text.replace("REPLACE_WITH_SERVER_PUBLIC_KEY", "A" * 43).replace("REPLACE_WITH_SERVER_SHORT_ID", "00")
        path.write_text(text)
        path.chmod(0o600)

    def cli(self, *args, ok=True):
        result = subprocess.run(["sh", str(REPO / "bin/xray-lite"), *args], env=self.env,
                                text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode == 0, ok, result.stdout + result.stderr)
        self.assertNotIn(DUMMY_UUID, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def state(self):
        return json.loads(self.kernel.read_text())

    def test_plan_is_read_only_and_scoped(self):
        self.cli("preflight")
        self.assertIn("network=unconfigured", self.cli("status"))
        plan = self.cli("plan")
        self.assertIn("PREROUTING 1 -s 192.168.50.10/32 -d 198.51.100.20/32 -i wlan0", plan)
        for dest in ("192.168.50.0/24", "192.168.8.2/32", "192.168.8.255/32", "224.0.0.0/4", "240.0.0.0/4"):
            self.assertIn(f"-d {dest} -j RETURN", plan)
            self.assertLess(plan.index(f"-d {dest} -j RETURN"), plan.index("-j TPROXY"))
        self.assertNotIn("OUTPUT", plan)
        self.assertIn("-p tcp -j TPROXY", plan)
        self.assertIn("-p udp -j TPROXY", plan)
        self.assertEqual(self.state(), self.initial)
        self.assertFalse((self.data / "run").exists())

    def test_lifecycle_preserves_and_recovers_protection(self):
        self.cli("start")
        self.assertIn("check=ok", self.cli("check"))
        log = self.root / "mutations"
        events = log.read_text().splitlines()
        self.assertIn("iptables:filter -N XLG_FORWARD", events[0])
        self.assertIn("ip6tables:filter -N XLG_FORWARD", events[1])
        self.assertIn("iptables:mangle -N XLG_CAPTURE", events[-1])
        self.cli("start")
        self.assertEqual(log.read_text().splitlines(), events)

        changed = self.state()
        changed["iptables:mangle"]["PREROUTING"].pop(0)
        changed["rules"].pop()
        self.kernel.write_text(json.dumps(changed))
        self.cli("check", ok=False)
        for backend in ("iptables:filter", "ip6tables:filter"):
            self.assertEqual(self.state()[backend]["FORWARD"][0], "-i wlan0 -j XLG_FORWARD")
        self.cli("start")
        self.cli("check")

        self.cli("stop")
        snapshot = self.state()
        self.cli("stop")
        self.assertEqual(self.state(), snapshot)
        self.assertEqual(snapshot["iptables:mangle"], self.initial["iptables:mangle"])
        self.assertEqual(snapshot["routes"], self.initial["routes"])
        self.assertEqual(snapshot["rules"], self.initial["rules"])
        self.assertEqual(snapshot["iptables:filter"]["XLG_FORWARD"], ["-j DROP"])
        self.assertEqual(snapshot["ip6tables:filter"]["XLG_FORWARD"], ["-j DROP"])
        self.cli("start")
        self.cli("cleanup")
        self.cli("cleanup")
        self.assertEqual(self.state(), self.initial)
        self.assertIn("Released owned rules", self.cli("logs"))

    def test_invalid_config_and_failed_launch_remain_blocked(self):
        self.profile.write_text("UUID=malformed\n")
        self.cli("start", ok=False)
        self.assertEqual(self.state()["iptables:filter"]["XLG_FORWARD"], ["-j DROP"])
        self.assertEqual(self.state()["iptables:mangle"], self.initial["iptables:mangle"])
        self.write_profile("vless-tls", self.profile)
        (self.root / "fail-launch").touch()
        self.assertIn("did not start", self.cli("start", ok=False))
        self.assertEqual(self.state()["iptables:filter"]["XLG_FORWARD"], ["-j DROP"])
        self.cli("stop")
        self.cli("cleanup")
        self.assertEqual(self.state(), self.initial)

    def test_conflicts_leave_foreign_resources_alone(self):
        conflict = self.state()
        conflict["rules"].append("8020: from all lookup wlan0")
        self.kernel.write_text(json.dumps(conflict))
        self.assertIn("Conflicting IPv4 rule", self.cli("start", ok=False))
        self.assertEqual(self.state(), conflict)
        conflict = self.state()
        conflict["rules"].pop()
        conflict["iptables:mangle"]["P6A_GW_PREROUTING"] = []
        self.kernel.write_text(json.dumps(conflict))
        self.assertIn("Pixel Gateway", self.cli("start", ok=False))
        self.assertEqual(self.state(), conflict)

        self.kernel.write_text(json.dumps(self.initial))
        self.cli("start")
        self.cli("stop")
        conflict = self.state()
        conflict["iptables:filter"]["XLG_FORWARD"].append("-p tcp -j ACCEPT")
        self.kernel.write_text(json.dumps(conflict))
        self.assertIn("Conflicting iptables chain", self.cli("cleanup", ok=False))
        self.assertEqual(self.state(), conflict)

    @unittest.skipUnless(shutil.which("xray"), "host Xray is optional for native JSON validation")
    def test_native_xray_validates_tls_and_reality_examples(self):
        for example in ("vless-tls", "vless-reality"):
            self.write_profile(example, self.profile)
            render = subprocess.run(["sh", "-ec", '''
                DATA=$2 proxy_port=15080
                require_private() { :; }
                die() { printf '%s\\n' "$*" >&2; exit 1; }
                . "$1/lib/ingress/lan.sh"
                . "$1/lib/xray/core.sh"
                load_profile primary
                render_xray
            ''', "render", str(REPO), str(self.data)], capture_output=True, check=True)
            result = subprocess.run(["xray", "run", "-test", "-config", "stdin:"], input=render.stdout, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stdout.decode() + result.stderr.decode())


if __name__ == "__main__":
    unittest.main()
