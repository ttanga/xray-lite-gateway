from hil.context import require, run
import time

NAME = "android_activity"
GROUPS = ["lifecycle"]
ORDER = 5
DISRUPTIVE = False
NEEDS_ROUTE = True

def run_test(ctx):
    before = (ctx.pid("xray-lite"), ctx.pid("xray"))
    run(*ctx.adb, "shell", "am", "force-stop", "org.xraylite.gateway")
    time.sleep(5)
    require(before == (ctx.pid("xray-lite"), ctx.pid("xray")), "FAIL: app stop affected daemon")
    ctx.traffic()
