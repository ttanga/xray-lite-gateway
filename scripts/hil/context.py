import ipaddress
import json
import re
import shlex
import subprocess as sp
import sys
import time

def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)

def run(*cmd, check=True, timeout=20, data=None):
    r = sp.run(cmd, input=data, text=True, capture_output=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"{cmd[0]} exit {r.returncode}: {r.stderr.strip()}")
    return r

class Context:
    def __init__(ctx, args):
        ctx.a = args
        ctx.adb = ["adb", "-s", args.serial]
        ctx.base = "/data/adb/xray-lite/product/bin/"
        ctx.target = "1.1.1.1"
        ctx.owned = False
        ctx.hop = ctx.iface = ""
        ctx.default = None
        ctx.original_autostart = None

    def default_route(ctx):
        out = run("route", "-n", "get", "-inet", "default").stdout
        fields = dict(re.findall(r"^\s*(\w+):\s*(.+)$", out, re.M))
        return fields.get("gateway"), fields.get("interface")

    def validate_source(ctx):
        ctx.local = run("ipconfig", "getifaddr", ctx.iface).stdout.strip()
        lan = ctx.settings["lan"]
        for address, key in ((ctx.local, "source"), (ctx.target, "destination")):
            require(ipaddress.ip_address(address) in ipaddress.ip_network(lan.get(key) or "0.0.0.0/0", strict=False), "INVALID: address outside " + key)

    def discover(ctx):
        require(sys.platform == "darwin", "INVALID: host adapter not implemented for " + sys.platform)
        ipaddress.IPv4Address(ctx.a.egress)
        require(sp.run(["sudo", "-v"]).returncode == 0, "INVALID: sudo")
        require(run(*ctx.adb, "get-state").stdout.strip() == "device", "INVALID: ADB")
        s = ctx.xl("status")
        require(s.get("state") == "running" and s.get("desired_running"), "INVALID: start Gateway first")
        ctx.original_autostart = s["settings"]["autostart"]
        ctx.settings = s["settings"]
        ctx.version = s["gateway_version"]
        ctx.hop = str(ipaddress.IPv4Address(s["lan"]["address"]))
        ctx.default = ctx.default_route()
        ctx.iface = ctx.route().get("interface", "")
        require(bool(ctx.iface), "INVALID: no interface")
        ctx.validate_source()
        ctx.configure_autostart(False)
        print("Controller", ctx.version, "Pixel", ctx.hop, "Host", ctx.local, "Default", ctx.default, flush=True)

    def close(ctx):
        try:
            ctx.restore_autostart()
        finally:
            ctx.close_routes()

    def restore_autostart(ctx):
        if ctx.original_autostart is not None:
            ctx.configure_autostart(ctx.original_autostart)
            print("RESTORED Autostart:", ctx.original_autostart, flush=True)

    def close_routes(ctx):
        if ctx.owned:
            ctx.verify()
            run("sudo", "-n", "route", "-n", "delete", "-inet", "-host", ctx.target, ctx.hop)
            ctx.owned = False
        if ctx.default is not None:
            require(ctx.default_route() == ctx.default, "INVALID: default route changed")

    def root(ctx, cmd, data=None):
        return run(*ctx.adb, "shell", "-T", "su -c " + shlex.quote(cmd), data=data).stdout.strip()

    def xl(ctx, cmd, data=None):
        s = json.loads(ctx.root(ctx.base + "xray-lite " + cmd + " --json", data))
        require(s.get("ok"), s.get("message", cmd))
        return s

    def route(ctx, *extra):
        out = run("route", "-n", "get", "-inet", *extra, ctx.target).stdout
        return dict(re.findall(r"^\s*(\w+):\s*(.+)$", out, re.M))

    def verify(ctx):
        r = ctx.route()
        require(r.get("gateway") == ctx.hop and r.get("interface") == ctx.iface,
                "INVALID: wrong next hop: " + str(r))

    def prepare(ctx):
        r = ctx.route()
        if r.get("gateway") != ctx.hop:
            flags = r.get("flags", "")
            if "HOST" in flags and not ("WASCLONED" in flags and "IFSCOPE" in flags):
                raise RuntimeError("INVALID: foreign host route")
            result = run("sudo", "-n", "route", "-n", "add", "-inet", "-host", ctx.target, ctx.hop, check=False)
            ctx.owned = ctx.owned or result.returncode == 0
            r = ctx.route()
            if r.get("gateway") != ctx.hop:
                flags = r.get("flags", "")
                require(r.get("destination") == ctx.target and r.get("interface") == ctx.iface
                        and all(x in flags for x in ("HOST", "IFSCOPE", "WASCLONED")),
                        "INVALID: cannot safely remove route")
                old = str(ipaddress.IPv4Address(r["gateway"]))
                require(old != ctx.hop, "INVALID: unexpected clone")
                run("sudo", "-n", "route", "-n", "delete", "-inet", "-host",
                    "-ifscope", ctx.iface, ctx.target, old)
        ctx.verify()

    def traffic(ctx, blocked=False):
        ctx.verify()
        r = run("curl", "--noproxy", "*", "-4sS", "--max-time", "5",
                "https://" + ctx.target + "/cdn-cgi/trace", check=False)
        ctx.verify()
        if blocked:
            require(r.returncode == 28 and not r.stdout, "FAIL/INVALID: TCP not a clean timeout")
        else:
            require(r.returncode == 0 and "ip=" + ctx.a.egress in r.stdout.splitlines(), "FAIL: TCP egress")
        ctx.verify()
        r = run("dig", "@" + ctx.target, "example.com", "A", "+notcp", "+ignore",
                "+time=3", "+tries=1", "+short", check=False)
        ctx.verify()
        if blocked:
            require(r.returncode == 9 and "no servers could be reached" in r.stdout + r.stderr,
                    "FAIL/INVALID: UDP not a clean timeout")
        else:
            require(r.returncode == 0 and set(r.stdout.split()) == set(ctx.a.dns.split(",")), "FAIL: UDP answer")

    def pid(ctx, name):
        if name != "xray-lite":
            return ctx.root("pidof " + name + " || true")
        matches = []
        for pid in ctx.root("pidof xray-lite || true").split():
            require(pid.isdigit(), "INVALID: malformed PID")
            exe = ctx.root("readlink /proc/" + pid + "/exe || true")
            args = ctx.root("cat /proc/" + pid + "/cmdline 2>/dev/null || true").split("\x00")
            if exe == ctx.base + "xray-lite" and len(args) > 1 and args[1] == "_serve":
                matches.append(pid)
        require(len(matches) <= 1, "INVALID: multiple Controller processes")
        return matches[0] if matches else ""

    def guards(ctx):
        for tool in ("iptables", "ip6tables"):
            require("-j XLG2_FORWARD" in ctx.root(tool + " -S FORWARD"), "FAIL: missing guard hook")
            require("-j DROP" in ctx.root(tool + " -S XLG2_FORWARD"), "FAIL: missing DROP")

    def ready(ctx, old=0):
        end = time.monotonic() + 60
        while time.monotonic() < end:
            s = ctx.xl("status")
            if s.get("state") == "running" and s.get("xray_pid", 0) not in (0, old):
                require(all(s.get(k) for k in ("guard_ipv4","guard_ipv6","capture","policy_routing","listeners")), "FAIL: incomplete readiness")
                return s
            time.sleep(2)
        raise RuntimeError("FAIL: recovery timeout")

    def wait_for(ctx, fn, seconds, label):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if fn():
                return
            time.sleep(2)
        raise RuntimeError("FAIL: timeout: " + label)

    def configure_autostart(ctx, enabled):
        settings = ctx.xl("status")["settings"]
        if settings["autostart"] == enabled:
            return
        settings["autostart"] = enabled
        ctx.xl("configure", json.dumps(settings))
        require(ctx.xl("status")["settings"]["autostart"] == enabled, "FAIL: autostart setting")

    def refresh_route(ctx):
        new = str(ipaddress.IPv4Address(ctx.xl("status")["lan"]["address"]))
        if new != ctx.hop:
            require(ctx.owned, "INVALID: Pixel IP changed; existing route is not owned by runner")
            ctx.verify()
            run("sudo", "-n", "route", "-n", "delete", "-inet", "-host", ctx.target, ctx.hop)
            ctx.owned = False
            ctx.hop = new
        ctx.validate_source()
        ctx.prepare()

    def boot(ctx):
        old = ctx.root("cat /proc/sys/kernel/random/boot_id")
        run(*ctx.adb, "reboot")
        run(*ctx.adb, "wait-for-device", timeout=180)
        def booted():
            r = run(*ctx.adb, "shell", "getprop", "sys.boot_completed", check=False)
            return r.returncode == 0 and r.stdout.strip() == "1" and ctx.root("cat /proc/sys/kernel/random/boot_id") != old
        ctx.wait_for(booted, 180, "Android boot")
