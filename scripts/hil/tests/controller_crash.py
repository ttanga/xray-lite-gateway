from hil.context import require, run
import time

NAME = "controller_crash"
GROUPS = ["recovery"]
ORDER = 4
DISRUPTIVE = False
NEEDS_ROUTE = True

def run_test(ctx):
    old = ctx.pid("xray-lite")
    require(old.isdigit(), "INVALID: ambiguous Controller PID")
    require(ctx.root("readlink /proc/" + old + "/exe") == ctx.base + "xray-lite", "INVALID: wrong process")
    ctx.root("kill -9 " + old)
    time.sleep(3)
    require(not ctx.pid("xray-lite") and not ctx.pid("xray"), "FAIL: orphan or unexpected restart")
    ctx.guards()
    ctx.traffic(True)
    ctx.xl("start")
    ctx.refresh_route(ctx.ready(verify_low_latency=True))
    ctx.traffic()
