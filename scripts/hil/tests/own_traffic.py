from hil.context import require, run
import time

NAME = "own_traffic"
GROUPS = ["network"]
ORDER = 6
DISRUPTIVE = False
NEEDS_ROUTE = True

def run_test(ctx):
    def probe():
        ctx.root("ping -c 2 -W 3 1.1.1.1")
    probe()
    ctx.xl("stop")
    ctx.guards()
    probe()
    ctx.xl("start")
    ctx.ready()
    ctx.traffic()
