from hil.context import require, run
import time

NAME = "api_auth"
GROUPS = ["quick"]
ORDER = 1
DISRUPTIVE = False
NEEDS_ROUTE = False

def run_test(ctx):
    listeners = ctx.root("ss -lnt")
    lines = [x for x in listeners.splitlines() if ":18739" in x]
    require(len(lines) == 1 and "127.0.0.1:18739" in lines[0], "FAIL: API bind")
    port = run(*ctx.adb, "forward", "tcp:0", "tcp:18739").stdout.strip()
    require(port.isdigit(), "INVALID: ADB forward")
    try:
        for headers in ([], ["-H", "Authorization: Bearer invalid"]):
            r = run("curl", "--noproxy", "*", "-sS", "--max-time", "5", "-o", "/dev/null",
                    "-w", "%{http_code}", "-H", "Host: 127.0.0.1:18739", *headers,
                    "http://127.0.0.1:" + port + "/v1/status")
            require(r.stdout == "401", "FAIL: API authentication")
    finally:
        run(*ctx.adb, "forward", "--remove", "tcp:" + port)
