from hil.context import require, run
import time

NAME = "xray_watchdog"
GROUPS = ["recovery"]
ORDER = 2
DISRUPTIVE = False
NEEDS_ROUTE = True

def run_test(ctx):
    old = ctx.xl("status")["xray_pid"]
    controller = ctx.pid("xray-lite")
    ctx.xl("crash-xray")
    s = ctx.ready(old, verify_low_latency=True)
    require(ctx.pid("xray-lite") == controller, "FAIL: Controller restarted")
    ctx.refresh_route(s)
    ctx.traffic()
