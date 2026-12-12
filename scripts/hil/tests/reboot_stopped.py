import time

from hil.context import require

NAME = "reboot_stopped"
GROUPS = ["recovery", "lifecycle"]
ORDER = 10
DISRUPTIVE = True
NEEDS_ROUTE = True

def run_test(ctx):
    require(ctx.a.disruptive and ":" not in ctx.a.serial, "INVALID: USB and --disruptive required")
    ctx.configure_autostart(True)
    ctx.xl("stop")
    ctx.boot()
    ctx.wait_for(lambda: bool(ctx.pid("xray-lite")), 90, "boot stopped controller")
    time.sleep(35)
    require(ctx.pid("xray-lite") and not ctx.pid("xray"), "FAIL: unexpected processes after stopped boot")
    before = ctx.xl("status")
    require(not before["desired_running"] and before["settings"]["autostart"], "FAIL: stopped boot settings lost")
    ctx.refresh_environment(recovery=True)
    ctx.guards()
    require("XLG2_CAPTURE" not in ctx.root("iptables -t mangle -S"), "FAIL: capture rules after stopped boot")
    require("lookup 27222" not in ctx.root("ip -4 rule show") and
            "table 27222" not in ctx.root("ip -4 route show table all"), "FAIL: VPN policy routes after stopped boot")
    s = ctx.xl("status")
    require(not s["desired_running"] and s["settings"]["autostart"], "FAIL: stopped boot settings lost")
    require(s["guard_ipv4"] and s["guard_ipv6"], "FAIL: incomplete guards after stopped boot")
    require(not any(s[k] for k in ("xray_pid", "capture", "policy_routing", "listener_guard")),
            "FAIL: active Xray or VPN networking after stopped boot")
    ctx.check_low_latency(s, running=False)
    ctx.refresh_route(s, phase="blocked")
    ctx.traffic(blocked=True)
    require(not ctx.pid("xray"), "FAIL: Xray started during stopped traffic probes")
    ctx.xl("start")
    ctx.refresh_route(ctx.ready(verify_low_latency=True))
    ctx.traffic()
    ctx.configure_autostart(False)
