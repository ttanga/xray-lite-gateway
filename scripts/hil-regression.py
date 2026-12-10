#!/usr/bin/env python3
"""macOS USB-ADB HIL. Run with --help. No third-party dependencies."""
import argparse
import ipaddress
import json
import re
import shlex
import subprocess as sp
import sys
import time

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("mode", choices=["quick", "full", "recovery"], default="full", nargs="?")
p.add_argument("--serial", default="27081JEGR16707")
p.add_argument("--egress", required=True)
p.add_argument("--dns", default="104.20.23.154,172.66.147.243")
p.add_argument("--only", choices=["watchdog", "stop-start", "controller-crash", "activity", "own-traffic", "autostart", "wifi-recovery", "reboot", "shutdown"])
p.add_argument("--disruptive", action="store_true", help="Permit Wi-Fi changes and reboot on USB test device")
a = p.parse_args()
target = "1.1.1.1"
base = "/data/adb/xray-lite/product/bin/"
adb = ["adb", "-s", a.serial]
owned = False
hop = iface = ""
stage = "preflight"

def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)

def run(*cmd, check=True, timeout=20, data=None):
    r = sp.run(cmd, input=data, text=True, capture_output=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"{cmd[0]} exit {r.returncode}: {r.stderr.strip()}")
    return r

def root(cmd, data=None):
    return run(*adb, "shell", "-T", "su -c " + shlex.quote(cmd), data=data).stdout.strip()

def xl(cmd, data=None):
    s = json.loads(root(base + "xray-lite " + cmd + " --json", data))
    require(s.get("ok"), s.get("message", cmd))
    return s

def route(*extra):
    out = run("route", "-n", "get", "-inet", *extra, target).stdout
    return dict(re.findall(r"^\s*(\w+):\s*(.+)$", out, re.M))

def verify():
    r = route()
    require(r.get("gateway") == hop and r.get("interface") == iface,
            "INVALID: wrong next hop: " + str(r))

def prepare():
    global owned
    r = route()
    if r.get("gateway") != hop:
        flags = r.get("flags", "")
        if "HOST" in flags and not ("WASCLONED" in flags and "IFSCOPE" in flags):
            raise RuntimeError("INVALID: foreign host route")
        result = run("sudo", "-n", "route", "-n", "add", "-inet", "-host", target, hop, check=False)
        owned = result.returncode == 0
        r = route()
        if r.get("gateway") != hop:
            flags = r.get("flags", "")
            require(r.get("destination") == target and r.get("interface") == iface
                    and all(x in flags for x in ("HOST", "IFSCOPE", "WASCLONED")),
                    "INVALID: cannot safely remove route")
            old = str(ipaddress.IPv4Address(r["gateway"]))
            require(old != hop, "INVALID: unexpected clone")
            run("sudo", "-n", "route", "-n", "delete", "-inet", "-host",
                "-ifscope", iface, target, old)
    verify()

def traffic(blocked=False):
    verify()
    r = run("curl", "--noproxy", "*", "-4sS", "--max-time", "5",
            "https://" + target + "/cdn-cgi/trace", check=False)
    verify()
    if blocked:
        require(r.returncode == 28 and not r.stdout, "FAIL/INVALID: TCP not a clean timeout")
    else:
        require(r.returncode == 0 and "ip=" + a.egress in r.stdout.splitlines(), "FAIL: TCP egress")
    verify()
    r = run("dig", "@" + target, "example.com", "A", "+notcp", "+ignore",
            "+time=3", "+tries=1", "+short", check=False)
    verify()
    if blocked:
        require(r.returncode == 9 and "no servers could be reached" in r.stdout + r.stderr,
                "FAIL/INVALID: UDP not a clean timeout")
    else:
        require(r.returncode == 0 and set(r.stdout.split()) == set(a.dns.split(",")), "FAIL: UDP answer")

def pid(name):
    return root("pidof " + name + " || true")

def guards():
    for tool in ("iptables", "ip6tables"):
        require("-j XLG2_FORWARD" in root(tool + " -S FORWARD"), "FAIL: missing guard hook")
        require("-j DROP" in root(tool + " -S XLG2_FORWARD"), "FAIL: missing DROP")

def ready(old=0):
    end = time.monotonic() + 60
    while time.monotonic() < end:
        s = xl("status")
        if s.get("state") == "running" and s.get("xray_pid", 0) not in (0, old):
            require(all(s.get(k) for k in ("guard_ipv4","guard_ipv6","capture","policy_routing","listeners")), "FAIL: incomplete readiness")
            return s
        time.sleep(2)
    raise RuntimeError("FAIL: recovery timeout")

def step(name, fn):
    global stage
    stage = name
    print("START", name, flush=True)
    fn()
    print("PASS ", name, flush=True)

def api():
    listeners = root("ss -lnt")
    lines = [x for x in listeners.splitlines() if ":18739" in x]
    require(len(lines) == 1 and "127.0.0.1:18739" in lines[0], "FAIL: API bind")
    port = run(*adb, "forward", "tcp:0", "tcp:18739").stdout.strip()
    require(port.isdigit(), "INVALID: ADB forward")
    try:
        for headers in ([], ["-H", "Authorization: Bearer invalid"]):
            r = run("curl", "--noproxy", "*", "-sS", "--max-time", "5", "-o", "/dev/null",
                    "-w", "%{http_code}", "-H", "Host: 127.0.0.1:18739", *headers,
                    "http://127.0.0.1:" + port + "/v1/status")
            require(r.stdout == "401", "FAIL: API authentication")
    finally:
        run(*adb, "forward", "--remove", "tcp:" + port)

def watchdog():
    old = xl("status")["xray_pid"]
    controller = pid("xray-lite")
    xl("crash-xray")
    ready(old)
    require(pid("xray-lite") == controller, "FAIL: Controller restarted")
    traffic()

def stop_start():
    xl("stop")
    guards()
    traffic(True)
    time.sleep(35)
    s = xl("status")
    require(not s["desired_running"] and not pid("xray"), "FAIL: unexpected restart")
    xl("start")
    ready()
    traffic()

def controller_crash():
    old = pid("xray-lite")
    require(old.isdigit(), "INVALID: ambiguous Controller PID")
    require(root("readlink /proc/" + old + "/exe") == base + "xray-lite", "INVALID: wrong process")
    root("kill -9 " + old)
    time.sleep(3)
    require(not pid("xray-lite") and not pid("xray"), "FAIL: orphan or unexpected restart")
    guards()
    traffic(True)
    xl("start")
    ready()
    traffic()

def wait_for(fn, seconds, label):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if fn():
            return
        time.sleep(2)
    raise RuntimeError("FAIL: timeout: " + label)

def configure_autostart(enabled):
    settings = xl("status")["settings"]
    settings["autostart"] = enabled
    xl("configure", json.dumps(settings))
    require(xl("status")["settings"]["autostart"] == enabled, "FAIL: autostart setting")

def refresh_route():
    global hop, owned
    new = str(ipaddress.IPv4Address(xl("status")["lan"]["address"]))
    if new != hop:
        require(owned, "INVALID: Pixel IP changed; existing route is not owned by runner")
        verify()
        run("sudo", "-n", "route", "-n", "delete", "-inet", "-host", target, hop)
        owned = False
        hop = new
    prepare()

def activity():
    before = (pid("xray-lite"), pid("xray"))
    run(*adb, "shell", "am", "force-stop", "org.xraylite.gateway")
    time.sleep(5)
    require(before == (pid("xray-lite"), pid("xray")), "FAIL: app stop affected daemon")
    traffic()

def own_traffic():
    def probe():
        root("ping -c 2 -W 3 1.1.1.1")
    probe()
    xl("stop")
    guards()
    probe()
    xl("start")
    ready()
    traffic()

def autostart():
    configure_autostart(True)
    old = pid("xray-lite")
    require(old.isdigit() and root("readlink /proc/" + old + "/exe") == base + "xray-lite", "INVALID: controller identity")
    root("kill -9 " + old)
    wait_for(lambda: bool(pid("xray-lite")) and pid("xray-lite") != old and bool(pid("xray")), 90, "autostart processes")
    ready()
    refresh_route()
    traffic()
    configure_autostart(False)

def wifi_recovery():
    require(a.disruptive, "INVALID: --disruptive required")
    require(":" not in a.serial, "INVALID: USB ADB required")
    root("svc wifi disable")
    try:
        wait_for(lambda: xl("status").get("waiting_network"), 60, "waiting network")
        guards()
    finally:
        root("svc wifi enable")
    ready()
    refresh_route()
    traffic()

def boot():
    old = root("cat /proc/sys/kernel/random/boot_id")
    run(*adb, "reboot")
    run(*adb, "wait-for-device", timeout=180)
    def booted():
        r = run(*adb, "shell", "getprop", "sys.boot_completed", check=False)
        return r.returncode == 0 and r.stdout.strip() == "1" and root("cat /proc/sys/kernel/random/boot_id") != old
    wait_for(booted, 180, "Android boot")

def reboot_test():
    require(a.disruptive and ":" not in a.serial, "INVALID: USB and --disruptive required")
    configure_autostart(True)
    boot()
    wait_for(lambda: bool(pid("xray-lite")) and bool(pid("xray")), 90, "boot running processes")
    ready()
    refresh_route()
    traffic()
    xl("stop")
    boot()
    wait_for(lambda: bool(pid("xray-lite")), 90, "boot stopped controller")
    time.sleep(35)
    require(not pid("xray"), "FAIL: Xray started after stopped boot")
    guards()
    require(not xl("status")["desired_running"], "FAIL: stopped intent lost")
    xl("start")
    ready()
    refresh_route()
    traffic()
    configure_autostart(False)

def shutdown_test():
    configure_autostart(True)
    xl("shutdown")
    time.sleep(35)
    require(not pid("xray-lite") and not pid("xray"), "FAIL: administrative pause ignored")
    guards()
    traffic(True)
    xl("start")
    ready()
    traffic()
    configure_autostart(False)

try:
    require(sys.platform == "darwin", "INVALID: macOS required")
    ipaddress.IPv4Address(a.egress)
    run("sudo", "-v")
    require(run(*adb, "get-state").stdout.strip() == "device", "INVALID: ADB")
    s = xl("status")
    require(s.get("state") == "running" and s.get("desired_running"), "INVALID: start Gateway first")
    require(not s["settings"]["autostart"], "INVALID: disable Autostart for this suite")
    hop = str(ipaddress.IPv4Address(s["lan"]["address"]))
    iface = route().get("interface", "")
    require(bool(iface), "INVALID: no interface")
    local = run("ipconfig", "getifaddr", iface).stdout.strip()
    require(ipaddress.ip_address(local) in ipaddress.ip_network(s["settings"]["lan"]["source"], strict=False), "INVALID: Mac outside source CIDR")
    require(ipaddress.ip_address(target) in ipaddress.ip_network(s["settings"]["lan"]["destination"], strict=False), "INVALID: target outside destination CIDR")
    print("Controller", s["gateway_version"], "Pixel", hop, "Mac", local, flush=True)
    step("route preparation", prepare)
    step("TCP/UDP baseline", traffic)
    step("API authentication", api)
    tests = {"watchdog": watchdog, "stop-start": stop_start, "controller-crash": controller_crash,
             "activity": activity, "own-traffic": own_traffic, "autostart": autostart,
             "wifi-recovery": wifi_recovery, "reboot": reboot_test, "shutdown": shutdown_test}
    selected = ([a.only] if a.only else [] if a.mode == "quick" else
                ["watchdog", "controller-crash", "autostart", "wifi-recovery", "reboot"] if a.mode == "recovery"
                else list(tests))
    for name in selected:
        if name in ("wifi-recovery", "reboot") and not a.disruptive:
            if a.only:
                raise RuntimeError("INVALID: --disruptive required")
            print("SKIP:", name, "(requires --disruptive)", flush=True)
            continue
        step(name, tests[name])
    print("SKIP: IPv6 independent DROP, Low Latency, visual UI, own IPv6/HTTPS")
    print("ALL SELECTED CHECKS PASSED", flush=True)
except (Exception, KeyboardInterrupt) as e:
    print("STOP:", stage, str(e), file=sys.stderr)
    sys.exit(1)
finally:
    if owned:
        try:
            verify()
            run("sudo", "-n", "route", "-n", "delete", "-inet", "-host", target, hop)
        except Exception as e:
            print("Route cleanup failed:", e, file=sys.stderr)
            sys.exit(1)
