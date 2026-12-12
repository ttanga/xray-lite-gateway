from hil.context import require, run
import time

NAME = "kill_switch"
GROUPS = ["network"]
ORDER = 3
DISRUPTIVE = False
NEEDS_ROUTE = True

def run_test(ctx):
    ctx.xl("stop")
    ctx.guards()
    ctx.traffic(True)
    time.sleep(35)
    s = ctx.xl("status")
    require(not s["desired_running"] and not ctx.pid("xray"), "FAIL: unexpected restart")
    ctx.xl("start")
    ctx.refresh_route(ctx.ready())
    ctx.traffic()
