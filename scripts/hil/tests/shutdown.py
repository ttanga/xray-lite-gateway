from hil.context import require, run
import time

NAME = "shutdown"
GROUPS = ["lifecycle"]
ORDER = 11
DISRUPTIVE = False
NEEDS_ROUTE = True

def run_test(ctx):
    ctx.configure_autostart(True)
    ctx.xl("shutdown")
    time.sleep(35)
    require(not ctx.pid("xray-lite") and not ctx.pid("xray"), "FAIL: administrative pause ignored")
    ctx.guards()
    ctx.traffic(True)
    ctx.xl("start")
    ctx.refresh_route(ctx.ready(verify_low_latency=True))
    ctx.traffic()
    ctx.configure_autostart(False)
