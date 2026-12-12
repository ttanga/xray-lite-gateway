from hil.context import require

NAME = "reboot_running"
GROUPS = ["recovery","lifecycle"]
ORDER = 9
DISRUPTIVE = True
NEEDS_ROUTE = True

def run_test(ctx):
    require(ctx.a.disruptive and ":" not in ctx.a.serial, "INVALID: USB and --disruptive required")
    require(ctx.xl("status")["desired_running"], "INVALID: Desired Start required")
    ctx.configure_autostart(True)
    ctx.boot()
    ctx.wait_for(lambda: bool(ctx.pid("xray-lite")), 90, "boot Controller")
    ctx.refresh_environment(recovery=True)
    ctx.wait_for(lambda: bool(ctx.pid("xray-lite")) and bool(ctx.pid("xray")), 90, "boot running processes")
    s = ctx.ready(verify_low_latency=True)
    require(s["desired_running"] and s["settings"]["autostart"], "FAIL: running boot settings lost")
    ctx.refresh_route(s)
    ctx.traffic()
    ctx.configure_autostart(False)
