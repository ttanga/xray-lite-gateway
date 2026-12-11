from contextlib import contextmanager
import ipaddress
import json
import re
import shlex
import signal
import subprocess as sp
import sys
import time

_interrupts_deferred = False

def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)

def run(*cmd, check=True, timeout=20, data=None, isolate=False):
    r = sp.run(cmd, input=data, text=True, capture_output=True, timeout=timeout, start_new_session=isolate)
    if check and r.returncode:
        raise RuntimeError(f"{cmd[0]} exit {r.returncode}: {r.stderr.strip()}")
    return r

def ipv4_or_none(value):
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError:
        return None

def network_error(output):
    # Report tool errors, never the raw HTTP body, DNS output or Controller data.
    lines = [line for line in output.splitlines() if line.strip() and not re.search(
        r"(?i)vless://|authorization|bearer\s|token\s*[:=]|password\s*[:=]|://\S+@", line
    )]
    return " / ".join(lines)[:500] or None

@contextmanager
def defer_interrupts():
    global _interrupts_deferred
    if _interrupts_deferred:
        yield
        return
    pending = []
    signals = (signal.SIGINT, signal.SIGTERM)
    handlers = {sig: signal.signal(sig, lambda signum, _: pending.append(signum)) for sig in signals}
    _interrupts_deferred = True
    try:
        yield
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
        _interrupts_deferred = False
    if pending:
        raise KeyboardInterrupt(signal.Signals(pending[0]).name)

class Context:
    def __init__(ctx, args):
        ctx.a = args
        ctx.adb = ["adb", "-s", args.serial]
        ctx.base = "/data/adb/xray-lite/product/bin/"
        ctx.target = "1.1.1.1"
        ctx.owned = False
        ctx.hop = ctx.iface = ""
        ctx.default = None
        ctx.original_intent = None
        ctx.scenario = "environment"
        ctx.vpn_chain = ctx.vpn_session = None
        ctx.vpn_fault = None

    def default_route(ctx):
        out = run("route", "-n", "get", "-inet", "default").stdout
        fields = dict(re.findall(r"^\s*(\w+):\s*(.+)$", out, re.M))
        return fields.get("gateway"), fields.get("interface")

    def validate_source(ctx, iface=None):
        ctx.local = run("ipconfig", "getifaddr", iface or ctx.iface).stdout.strip()
        lan = ctx.settings["lan"]
        for address, key in ((ctx.local, "source"), (ctx.target, "destination")):
            require(ipaddress.ip_address(address) in ipaddress.ip_network(lan.get(key) or "0.0.0.0/0", strict=False), "INVALID: address outside " + key)

    def discover(ctx):
        require(sys.platform == "darwin", "INVALID: host adapter not implemented for " + sys.platform)
        ipaddress.IPv4Address(ctx.a.egress)
        for answer in ctx.a.dns.split(","):
            ipaddress.IPv4Address(answer)
        require(run(*ctx.adb, "get-state").stdout.strip() == "device", "INVALID: ADB")
        chain = getattr(ctx.a, "vpn_chain", None)
        if chain:
            chain.verify_device(ctx)
        s = ctx.xl("status")
        require(not s["desired_running"] or s["state"] == "running", "INVALID: Gateway with Desired Start is not ready")
        ctx.settings = s["settings"]
        ctx.version = s["gateway_version"]
        ctx.default = ctx.default_route()
        if chain:
            chain.preflight(ctx, s)
        require(sp.run(["sudo", "-v"]).returncode == 0, "INVALID: sudo")
        if chain and getattr(ctx.a, "legacy_vpn_chain", True):
            from hil.vpn_session import VPNSession
            with defer_interrupts():
                ctx.vpn_session = VPNSession.begin(ctx, chain, s)
                ctx.vpn_fault = ctx.vpn_session.firewall
        ctx.original_intent = s["desired_running"], s["settings"]["autostart"]
        ctx.configure_autostart(False)

    def prepare_vpn_chain(ctx):
        ctx.vpn_session.prepare(ctx.a.vpn_chain)

    @contextmanager
    def vpn_switch_session(ctx):
        from hil.vpn_session import VPNSession
        source = ctx.a.vpn_chain
        with defer_interrupts():
            if ctx.vpn_session:
                ctx.vpn_session.close()
                ctx.vpn_session = ctx.vpn_fault = None
            status = ctx.xl("status")
            # Discover disabled Autostart before the first scenario if there
            # was no legacy session. Preserve the intent from before Discover.
            if ctx.original_intent is not None:
                desired, autostart = ctx.original_intent
                status = {**status, "desired_running": desired,
                          "settings": {**status["settings"], "autostart": autostart}}
            source.preflight(ctx, status)
            session = VPNSession.begin(ctx, source, status, switching=True)
            ctx.vpn_session, ctx.vpn_fault = session, session.firewall
        try:
            ctx.configure_autostart(False)
            session.prepare(source)
            yield session
        finally:
            with defer_interrupts():
                session.close()
                ctx.vpn_session = ctx.vpn_fault = None

    def prepare_test_route(ctx):
        if not ctx.hop:
            s = ctx.xl("status")
            if not s["desired_running"]:
                ctx.xl("start")
                s = ctx.ready()
            ctx.refresh_route(s, phase="baseline")
            print("Controller", ctx.version, "Pixel", ctx.hop, "Host", ctx.local, "Default", ctx.default, flush=True)
        else:
            ctx.prepare()

    def close(ctx):
        errors = []
        actions = [ctx.restore_intent, ctx.close_routes]
        if ctx.vpn_session:
            actions[0] = ctx.vpn_session.close
        elif ctx.vpn_fault:
            actions.insert(0, ctx.vpn_fault.close)
        for action in actions:
            try:
                action()
            except (Exception, KeyboardInterrupt) as e:
                errors.append(str(e))
        require(not errors, "\n".join(errors))

    def wait_android(ctx):
        run(*ctx.adb, "wait-for-device", timeout=60)
        require(run(*ctx.adb, "get-state").stdout.strip() == "device", "RESTORE: ADB device unavailable")
        def android_ready():
            r = run(*ctx.adb, "shell", "getprop", "sys.boot_completed", check=False)
            return r.returncode == 0 and r.stdout.strip() == "1"
        ctx.wait_for(android_ready, 90, "Android boot before restoring settings")

    def restore_intent(ctx, *, wait=True, apply_selection=False):
        if ctx.original_intent is None:
            return
        desired, autostart = ctx.original_intent
        if wait:
            ctx.wait_android()
        try:
            s = ctx.xl("status")
            if desired:
                if apply_selection and s.get("selection_pending"):
                    ctx.wait_switch(ctx.xl("restart"))
                    ctx.ready()
                elif not s["desired_running"] or s["state"] != "running":
                    ctx.xl("start")
                    ctx.ready()
            elif s["desired_running"] or any(s[k] for k in ("xray_pid", "capture", "policy_routing", "listener_guard")):
                ctx.xl("stop")
        finally:
            ctx.configure_autostart(autostart)
        ctx.verify_intent(ctx.xl("status"))
        print(f"RESTORED desired_running={desired} autostart={autostart}", flush=True)

    def verify_intent(ctx, s):
        desired, autostart = ctx.original_intent
        require(s["desired_running"] == desired and s["settings"]["autostart"] == autostart,
                "RESTORE: Desired/Autostart readback mismatch")
        if desired:
            require(s["state"] == "running", "RESTORE: Gateway did not resume")
        else:
            require(not any(s[k] for k in ("xray_pid", "capture", "policy_routing", "listener_guard")),
                    "RESTORE: Gateway did not stop")

    def close_routes(ctx):
        if ctx.owned:
            ctx.verify()
            run("sudo", "-n", "route", "-n", "delete", "-inet", "-host", ctx.target, ctx.hop)
            ctx.owned = False
        if ctx.default is not None:
            require(ctx.default_route() == ctx.default, "INVALID: default route changed")

    def root(ctx, cmd, data=None, *, isolate=False):
        return run(*ctx.adb, "shell", "-T", "su -c " + shlex.quote(cmd), data=data, isolate=isolate).stdout.strip()

    def xl(ctx, cmd, data=None):
        command = ctx.base + "xray-lite " + cmd + " --json"
        if cmd in ("status", "check", "preflight"):
            s = json.loads(ctx.root(command, data))
        else:
            with defer_interrupts():
                s = json.loads(ctx.root(command, data, isolate=True))
        require(s.get("ok"), s.get("message", cmd))
        return s

    def route(ctx, *extra):
        out = run("route", "-n", "get", "-inet", *extra, ctx.target).stdout
        return dict(re.findall(r"^\s*(\w+):\s*(.+)$", out, re.M))

    def verify(ctx):
        r = ctx.route()
        require(r.get("gateway") == ctx.hop and r.get("interface") == ctx.iface,
                "INVALID: wrong next hop: " + str(r))

    def probe_route(ctx):
        try:
            return ctx.route(), None
        except (RuntimeError, OSError, sp.TimeoutExpired) as e:
            return {}, str(e)

    def prepare(ctx, phase="baseline"):
        r, error = ctx.probe_route()
        if error:
            ctx.traffic_failure(phase, "route", "wrong test route", r, error=error)
        if r.get("gateway") != ctx.hop:
            flags = r.get("flags", "")
            if "HOST" in flags and not ("WASCLONED" in flags and "IFSCOPE" in flags):
                ctx.traffic_failure(phase, "route", "wrong test route", r, error="foreign host route")
            result = run("sudo", "-n", "route", "-n", "add", "-inet", "-host", ctx.target, ctx.hop, check=False)
            ctx.owned = ctx.owned or result.returncode == 0
            r, error = ctx.probe_route()
            if error:
                ctx.traffic_failure(phase, "route", "wrong test route", r, error=error)
            if r.get("gateway") != ctx.hop:
                flags = r.get("flags", "")
                if (r.get("destination") != ctx.target or r.get("interface") != ctx.iface
                        or not all(x in flags for x in ("HOST", "IFSCOPE", "WASCLONED"))):
                    ctx.traffic_failure(phase, "route", "wrong test route", r,
                                        error=result.stderr or "cannot safely remove route")
                old = str(ipaddress.IPv4Address(r["gateway"]))
                require(old != ctx.hop, "INVALID: unexpected clone")
                result = run("sudo", "-n", "route", "-n", "delete", "-inet", "-host",
                             "-ifscope", ctx.iface, ctx.target, old, check=False)
                if result.returncode:
                    ctx.traffic_failure(phase, "route", "wrong test route", r, error=result.stderr)
        ctx.verify_probe_route(phase, "route")

    def traffic_failure(ctx, phase, protocol, reason, route, details=None, error=None):
        fields = {
            "expected next hop": ctx.hop,
            "actual next hop": route.get("gateway"),
            "expected interface": ctx.iface,
            "actual interface": route.get("interface"),
            "expected egress IP": ctx.a.egress,
            "actual egress IP": None,
            "exit": None,
            "network error": None,
            "elapsed": None,
        }
        if protocol in ("TCP", "route"):
            fields.update(dict.fromkeys(("connect", "TLS complete", "total", "HTTP")))
        if protocol in ("UDP", "route"):
            fields.update({"expected DNS": ctx.a.dns, "actual DNS": None})
        fields.update(details or {})
        if error:
            fields["network error"] = " / ".join(filter(None, (
                fields["network error"], network_error(error)
            )))
        values = "; ".join(f"{key}={value if value is not None and value != '' else 'unavailable'}"
                           for key, value in fields.items())
        raise RuntimeError(f"{ctx.scenario}/{phase} {protocol}: {reason}; {values}")

    def verify_probe_route(ctx, phase, protocol, details=None):
        route, error = ctx.probe_route()
        if error or route.get("gateway") != ctx.hop or route.get("interface") != ctx.iface:
            ctx.traffic_failure(phase, protocol, "wrong test route", route, details, error)
        return route

    def traffic(ctx, blocked=False, *, phase="recovered", expected_egress=None):
        if blocked:
            phase = "blocked"
        probes = (
            ("TCP", ("curl", "-q", "--noproxy", "*", "-4sS", "--max-time", "5", "--write-out",
                     "\nHIL_CURL %{http_code} %{time_connect} %{time_appconnect} %{time_total}",
                     "https://" + ctx.target + "/cdn-cgi/trace"), ctx.tcp_result),
            ("UDP", ("dig", "@" + ctx.target, "example.com", "A", "+notcp", "+ignore",
                     "+time=3", "+tries=1", "+short"), ctx.udp_result),
        )
        egress = None
        for protocol, command, interpret in probes:
            details = {"actual egress IP": egress, "expected egress IP": expected_egress or ctx.a.egress}
            ctx.verify_probe_route(phase, protocol, details)
            start = time.monotonic()
            try:
                result = run(*command, check=False)
            except (OSError, sp.TimeoutExpired) as e:
                details["elapsed"] = f"{time.monotonic() - start:.3f}s"
                route = ctx.verify_probe_route(phase, protocol, details)
                ctx.traffic_failure(phase, protocol, "probe could not complete", route, details, str(e))
            details.update({"exit": result.returncode, "elapsed": f"{time.monotonic() - start:.3f}s"})
            reason = interpret(result, blocked, details)
            route = ctx.verify_probe_route(phase, protocol, details)
            if reason:
                ctx.traffic_failure(phase, protocol, reason, route, details)
            egress = details["actual egress IP"]

    def tcp_result(ctx, result, blocked, details):
        body, separator, metrics = result.stdout.rpartition("\nHIL_CURL ")
        if not separator:
            body = result.stdout
        fields = re.fullmatch(r"(\d{3}) (\d+\.\d+) (\d+\.\d+) (\d+\.\d+)\s*", metrics)
        ips = [ip for line in body.splitlines() if line.startswith("ip=")
               if (ip := ipv4_or_none(line[3:]))]
        details.update({"actual egress IP": ",".join(ips), "network error": network_error(result.stderr)})
        if fields:
            http, connect, tls, total = fields.groups()
            details.update({"HTTP": http if http != "000" else None,
                            "connect": f"{connect}s" if float(connect) else None,
                            "TLS complete": f"{tls}s" if float(tls) else None, "total": f"{total}s"})
        if blocked:
            if body or (fields and (http != "000" or float(connect) or float(tls))):
                return "unexpected TCP response with Kill Switch active"
            if result.returncode != 28 or not fields:
                return "Kill Switch TCP probe did not produce a clean timeout"
            return None
        if result.returncode == 28:
            return "TCP timeout"
        if result.returncode in (35, 51, 53, 54, 58, 59, 60, 64, 66, 77, 80, 82, 83, 90, 91, 98):
            return "TLS error"
        if result.returncode == 22 or (fields and http != "000" and not http.startswith("2")):
            return "HTTP error"
        if result.returncode != 0:
            return "TCP probe error"
        if not fields or http == "000":
            return "HTTP status unavailable"
        if ips != [details["expected egress IP"]]:
            return "wrong egress IP"
        return None

    def udp_result(ctx, result, blocked, details):
        answers = result.stdout.split()
        dns = [line.strip() for line in result.stdout.splitlines()
               if ipv4_or_none(line.strip()) or re.fullmatch(r"(?:[A-Za-z0-9_-]{1,63}\.)+", line.strip())]
        details["actual DNS"] = ",".join(dns) or ("no answers" if result.returncode == 0 else None)
        timeout = result.returncode == 9 and "no servers could be reached" in result.stdout + result.stderr
        messages = [line for line in result.stdout.splitlines() if line.startswith(";;")]
        details["network error"] = network_error("\n".join([result.stderr, *messages]))
        if blocked:
            if dns or result.returncode == 0:
                return "unexpected DNS response with Kill Switch active"
            return None if timeout else "Kill Switch UDP probe did not produce a clean timeout"
        if timeout:
            return "DNS timeout"
        if result.returncode != 0:
            return "DNS probe error"
        if set(answers) != set(ctx.a.dns.split(",")):
            return "wrong DNS answer"
        return None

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

    def check_low_latency(ctx, status, *, running=True):
        expected = ctx.settings["low_latency"]
        saved = status["settings"].get("low_latency")
        require(saved is expected, f"FAIL: Low Latency setting changed (expected {expected}, got {saved})")
        if running and expected:
            mode = status.get("low_latency", "unavailable")
            require(mode == "verified", f"FAIL: Low Latency after recovery (expected verified, got {mode})")

    def ready(ctx, old=0, *, verify_low_latency=False):
        end = time.monotonic() + 60
        while time.monotonic() < end:
            s = ctx.xl("status")
            if s.get("state") == "running" and s.get("xray_pid", 0) not in (0, old):
                require(all(s.get(k) for k in ("guard_ipv4","guard_ipv6","capture","policy_routing","listeners")), "FAIL: incomplete readiness")
                if verify_low_latency:
                    ctx.check_low_latency(s)
                return s
            time.sleep(2)
        raise RuntimeError("FAIL: recovery timeout")

    def wait_switch(ctx, status, *, allow_failure=False):
        if status.get("switching"):
            def finished():
                current = ctx.xl("status")
                return current if not current["switching"] else None
            status = ctx.wait_for(finished, 30, "VPN switch")
        if not allow_failure:
            require(not status.get("switch_error"), status.get("switch_error"))
        return status

    def wait_for(ctx, fn, seconds, label):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if result := fn():
                return result
            time.sleep(2)
        raise RuntimeError("FAIL: timeout: " + label)

    def configure_autostart(ctx, enabled):
        settings = ctx.xl("status")["settings"]
        if settings["autostart"] == enabled:
            return
        settings["autostart"] = enabled
        ctx.xl("configure", json.dumps(settings))
        require(ctx.xl("status")["settings"]["autostart"] == enabled, "FAIL: autostart setting")

    def refresh_route(ctx, status=None, *, phase="recovered"):
        if status is None:
            status = ctx.xl("status")
        new = str(ipaddress.IPv4Address(status["lan"]["address"]))
        if not ctx.hop:
            ctx.hop = new
            route, error = ctx.probe_route()
            ctx.iface = route.get("interface", "")
            if error or not ctx.iface:
                ctx.traffic_failure(phase, "route", "wrong test route", route, error=error or "no interface")
        elif new != ctx.hop:
            route = ctx.verify_probe_route(phase, "route")
            if not ctx.owned:
                ctx.traffic_failure(phase, "route", "wrong test route", route,
                                    error=f"Pixel address changed to {new}; existing route is not owned by runner")
            run("sudo", "-n", "route", "-n", "delete", "-inet", "-host", ctx.target, ctx.hop)
            ctx.owned = False
            ctx.hop = new
        ctx.validate_source()
        ctx.prepare(phase)

    def boot(ctx):
        old = ctx.root("cat /proc/sys/kernel/random/boot_id")
        run(*ctx.adb, "reboot")
        run(*ctx.adb, "wait-for-device", timeout=180)
        def booted():
            r = run(*ctx.adb, "shell", "getprop", "sys.boot_completed", check=False)
            return r.returncode == 0 and r.stdout.strip() == "1" and ctx.root("cat /proc/sys/kernel/random/boot_id") != old
        ctx.wait_for(booted, 180, "Android boot")
