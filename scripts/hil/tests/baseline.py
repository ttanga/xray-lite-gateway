from hil.context import require, run
import time

NAME = "baseline"
GROUPS = ["network","quick"]
ORDER = 0
DISRUPTIVE = False
NEEDS_ROUTE = True

def run_test(ctx):
    ctx.traffic(phase="baseline")
