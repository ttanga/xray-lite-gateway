from hil.context import require, run
import time

NAME = "reboot"
GROUPS = ["recovery","lifecycle"]
ORDER = 9
DISRUPTIVE = True
NEEDS_ROUTE = True

def run_test(ctx):
    require(ctx.a.disruptive and ":" not in ctx.a.serial, "INVALID: USB and --disruptive required")
    ctx.configure_autostart(True)
    ctx.boot()
    ctx.wait_for(lambda: bool(ctx.pid("xray-lite")) and bool(ctx.pid("xray")), 90, "boot running processes")
    ctx.ready()
    ctx.refresh_route()
    ctx.traffic()
    ctx.xl("stop")
    ctx.boot()
    ctx.wait_for(lambda: bool(ctx.pid("xray-lite")), 90, "boot stopped controller")
    time.sleep(35)
    require(not ctx.pid("xray"), "FAIL: Xray started after stopped boot")
    ctx.guards()
    require(not ctx.xl("status")["desired_running"], "FAIL: stopped intent lost")
    ctx.xl("start")
    ctx.ready()
    ctx.refresh_route()
    ctx.traffic()
    ctx.configure_autostart(False)
