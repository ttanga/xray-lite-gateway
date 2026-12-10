from hil.context import require, run
import time

NAME = "controller_autostart"
GROUPS = ["recovery","lifecycle"]
ORDER = 7
DISRUPTIVE = False
NEEDS_ROUTE = True

def run_test(ctx):
    ctx.configure_autostart(True)
    old = ctx.pid("xray-lite")
    require(old.isdigit() and ctx.root("readlink /proc/" + old + "/exe") == ctx.base + "xray-lite", "INVALID: controller identity")
    ctx.root("kill -9 " + old)
    ctx.wait_for(lambda: bool(ctx.pid("xray-lite")) and ctx.pid("xray-lite") != old and bool(ctx.pid("xray")), 90, "autostart processes")
    ctx.refresh_route(ctx.ready(verify_low_latency=True))
    ctx.traffic()
    ctx.configure_autostart(False)
