from hil.context import require, run
import time

NAME = "wifi_recovery"
GROUPS = ["recovery"]
ORDER = 8
DISRUPTIVE = True
NEEDS_ROUTE = True

def run_test(ctx):
    require(ctx.a.disruptive, "INVALID: --disruptive required")
    require(":" not in ctx.a.serial, "INVALID: USB ADB required")
    require(ctx.xl("status")["lan"]["interface"].startswith("wlan"), "INVALID: active Wi-Fi LAN required")
    try:
        ctx.root("svc wifi disable")
        ctx.wait_for(lambda: ctx.xl("status").get("waiting_network"), 60, "waiting network")
        ctx.guards()
    finally:
        ctx.root("svc wifi enable")
    ctx.refresh_environment(recovery=True)
    ctx.refresh_route(ctx.ready(verify_low_latency=True))
    ctx.traffic()
