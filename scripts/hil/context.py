from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
import ipaddress
import json
import re
import shlex
import signal
import subprocess as sp
import sys
from threading import Event, Thread
import time

_interrupts_deferred = False
LAN_CHANGE_REJECTED = "remove the client route and use cleanup before changing LAN settings"
SUDO_REFRESH_SECONDS = 30
TRAFFIC_RECOVERY_SECONDS = 10
TRAFFIC_REQUESTS = 20
TRAFFIC_TIMEOUT_BUDGET = 2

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
        ctx.route_prepared = False
        ctx.hop = ctx.iface = ""
        ctx.local = None
        ctx.default = None
        ctx.original_intent = None
        ctx.original_lan = ctx.original_route = None
        ctx.original_guards = ctx.lan_cleanup = False
        ctx.scenario = "environment"
        ctx.vpn_chain = ctx.vpn_session = None
        ctx.vpn_fault = None
        ctx.sudo_stop = Event()
        ctx.sudo_worker = None
        ctx.sudo_error = None

    def start_sudo(ctx):
        # sudo may scope its timestamp to the terminal or parent PID. Invoke
        # every validation from the same process as the privileged commands.
        def refresh():
            while not ctx.sudo_stop.wait(SUDO_REFRESH_SECONDS):
                try:
                    run("sudo", "-n", "-v", timeout=5)
                except (RuntimeError, OSError, sp.TimeoutExpired):
                    if ctx.sudo_error is None:
                        ctx.sudo_error = "HIL sudo credential refresh failed"
                        print(ctx.sudo_error, file=sys.stderr, flush=True)

        with defer_interrupts():
            require(sp.run(["sudo", "-v"]).returncode == 0, "INVALID: sudo")
            run("sudo", "-n", "-v", timeout=5)
            worker = Thread(target=refresh, name="hil-sudo", daemon=True)
            worker.start()
            ctx.sudo_worker = worker

    def check_sudo(ctx):
        require(ctx.sudo_error is None, ctx.sudo_error)

    def stop_sudo(ctx):
        if ctx.sudo_worker is not None:
            ctx.sudo_stop.set()
            ctx.sudo_worker.join()
        ctx.check_sudo()

    def default_route(ctx):
        out = run("route", "-n", "get", "-inet", "default").stdout
        fields = dict(re.findall(r"^\s*(\w+):\s*(.+)$", out, re.M))
        return fields.get("gateway"), fields.get("interface")

    def validate_source(ctx):
        lan = ctx.settings["lan"]
        for address, key in ((ctx.local, "source"), (ctx.target, "destination")):
            require(ipaddress.ip_address(address) in ipaddress.ip_network(lan.get(key) or "0.0.0.0/0", strict=False), "INVALID: address outside " + key)

    def pixel_peer(ctx, local):
        peer = ctx.root(f"ip -4 route get {local}").partition("\n")[0]
        device = re.search(r"\bdev ([\w.-]+)(?:\s|$)", peer, re.ASCII)
        source = re.search(r"\bsrc ([0-9.]+)\b", peer)
        require(device and source and "via" not in peer.split(), "INVALID: Mac is not on-link from Pixel")
        return device[1], ipaddress.IPv4Address(source[1])

    def observe_network(ctx):
        gateway, iface = ctx.default_route()
        require(ipv4_or_none(gateway) and iface, "INVALID: no Mac IPv4 default route")
        local = ipaddress.IPv4Address(run("ipconfig", "getifaddr", iface).stdout.strip())
        device, hop = ctx.pixel_peer(local)
        upstreams = set(re.findall(r"^default via ([0-9.]+) dev " + re.escape(device) + r"(?:\s|$)",
                                  ctx.root("ip -4 route show table all"), re.M))
        require(len(upstreams) == 1, "INVALID: expected one IPv4 upstream on Pixel LAN")
        upstream = ipaddress.IPv4Address(upstreams.pop())
        addresses = ctx.root("ip -4 -o addr show dev " + shlex.quote(device))
        subnets = {ipaddress.IPv4Interface(cidr).network for cidr in
                   re.findall(r"\binet (" + re.escape(str(hop)) + r"/\d+)\b", addresses)}
        subnets = {net for net in subnets if local in net and upstream in net}
        require(len(subnets) == 1 and gateway != str(hop) and local not in (hop, upstream) and hop != upstream,
                "INVALID: no shared IPv4 LAN with an on-link upstream")
        return (gateway, iface), str(local), {
            "interface": device, "address": str(hop), "subnet": str(subnets.pop()), "upstream": str(upstream),
        }

    def discover(ctx):
        from hil.vpn_chain import VPNFirewall, verify_usb
        from hil.vpn_session import Selection, VPNSession

        require(sys.platform == "darwin", "INVALID: host adapter not implemented for " + sys.platform)
        ipaddress.IPv4Address(ctx.a.egress)
        for answer in ctx.a.dns.split(","):
            ipaddress.IPv4Address(answer)
        require(run(*ctx.adb, "get-state").stdout.strip() == "device", "INVALID: ADB")
        chain = getattr(ctx.a, "vpn_chain", None)
        if chain:
            chain.verify_device(ctx)
        s = ctx.xl("status")
        ctx.settings = s["settings"]
        ctx.version = s["gateway_version"]
        primary = None
        if getattr(ctx.a, "needs_primary", False):
            require(not s["selection_pending"] and not s.get("switching"),
                    "INVALID: apply the saved Gateway selection before HIL")
            profile = ctx.a.primary_profile or s["active_profile"]
            require(profile, "INVALID: set primary_profile or vpn_chain.primary.profile for ordinary HIL")
            require(profile in s["profiles"], "INVALID: configured primary profile does not exist")
            if Selection.from_status(s) != Selection(profile, False):
                primary = profile
                if not chain:
                    verify_usb(ctx.a.serial)
        if chain:
            chain.verify_controller(s)
        if chain or primary:
            VPNFirewall(ctx).verify_absent()
        ctx.start_sudo()
        current = ctx.refresh_environment(s, disable_autostart=True)
        if chain:
            chain = ctx.a.vpn_chain
            current = ctx.prepare_test_route(current, start=False)
            chain.preflight(ctx, ctx.intent_status(current))
        legacy = chain if getattr(ctx.a, "legacy_vpn_chain", True) else None
        if legacy or primary:
            with defer_interrupts():
                ctx.vpn_session = VPNSession.begin(ctx, legacy, ctx.intent_status(current),
                                                   preserve_stored=bool(primary))
                ctx.vpn_fault = ctx.vpn_session.firewall
        if primary:
            ctx.vpn_session.select_primary(primary, current)
        print("Controller", ctx.version, "Pixel", ctx.hop, "Host", ctx.local, "Default", ctx.default,
              "LAN", ctx.observed_lan, flush=True)

    def intent_status(ctx, status):
        desired, autostart = ctx.original_intent
        return {**status, "desired_running": desired,
                "settings": {**status["settings"], "autostart": autostart}}

    def network_when_available(ctx):
        try:
            return ctx.observe_network()
        except (RuntimeError, ValueError, OSError, sp.TimeoutExpired):
            return None

    def refresh_environment(ctx, status=None, *, disable_autostart=False, recovery=False):
        if recovery:
            default, local, observed = ctx.wait_for(ctx.network_when_available, 60, "Mac and Pixel IPv4 LAN")
        else:
            default, local, observed = ctx.observe_network()
        if status is None:
            status = ctx.xl("status")
        hop, iface = observed["address"], default[1]
        settings = status["settings"]
        lan = settings["lan"].copy()
        saved = status.get("lan") or {}
        device = lan["interface"] or saved.get("interface")
        if (device and device != observed["interface"]) or (
                not device and not observed["interface"].startswith("wlan")):
            lan["interface"] = observed["interface"]
        subnet = ipaddress.IPv4Network(observed["subnet"])
        if lan["source"]:
            source = ipaddress.IPv4Network(lan["source"])
            if not source.subnet_of(subnet) or ipaddress.IPv4Address(local) not in source:
                lan["source"] = local + "/32"
        if lan["destination"] and ipaddress.IPv4Address(ctx.target) not in ipaddress.IPv4Network(lan["destination"]):
            lan["destination"] = ctx.target + "/32"
        new_settings = {**settings, "lan": lan, "autostart": settings["autostart"] and not disable_autostart}
        changed = lan != settings["lan"]
        rejected = status.get("last_error") == LAN_CHANGE_REJECTED
        if disable_autostart:
            require(changed or rejected or not status["desired_running"] or status["state"] == "running",
                    "INVALID: Gateway with Desired Start is not ready")
            ctx.original_intent = status["desired_running"], settings["autostart"]
            ctx.original_lan = settings["lan"].copy()
            ctx.original_guards = status["guard_ipv4"] or status["guard_ipv6"]
        ctx.local = local
        with defer_interrupts():
            previous = (ctx.hop or saved.get("address"), ctx.iface or iface)
            if changed:
                ctx.cleanup_lan({previous, (hop, iface), (saved.get("address"), iface)})
            elif previous[0] and previous != (hop, iface):
                # At startup the controller's saved plan can still identify
                # the old Pixel next hop even when LAN settings need no edit.
                ctx.detach_test_route({previous})
            ctx.default, ctx.observed_lan = default, observed
            ctx.hop, ctx.iface = hop, iface
            # Startup and explicit network recovery can require a new host route.
            ctx.route_prepared = False
            # A rejected live LAN edit leaves a sticky error even when the saved plan works.
            if new_settings != settings or rejected:
                current = ctx.xl("configure", json.dumps(new_settings))
                require(current["settings"] == new_settings, "FAIL: test settings readback mismatch")
            else:
                current = status
        if changed and status["desired_running"]:
            ctx.xl("start")
            current = ctx.ready()
        elif changed and (recovery or status["guard_ipv4"] or status["guard_ipv6"]):
            current = ctx.restore_stopped_guards()
        ctx.settings = {**ctx.settings, "lan": current["settings"]["lan"]}
        ctx.validate_source()
        for owner, name in ((ctx.a, "vpn_chain"), (ctx, "vpn_chain")):
            chain = getattr(owner, name, None)
            if chain and (chain.pixel_next_hop, chain.client_interface) != (hop, iface):
                setattr(owner, name, replace(chain, pixel_next_hop=hop, client_interface=iface))
        return current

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
                status = ctx.intent_status(status)
            source.preflight(ctx, status)
            session = VPNSession.begin(ctx, source, status, switching=True)
            ctx.vpn_session, ctx.vpn_fault = session, session.firewall
        def restore():
            with defer_interrupts():
                session.close()
                ctx.vpn_session = ctx.vpn_fault = ctx.vpn_chain = None
        try:
            ctx.configure_autostart(False)
            session.prepare(source)
            yield session
        except (Exception, KeyboardInterrupt) as error:
            try:
                restore()
            except (Exception, KeyboardInterrupt) as cleanup_error:
                raise RuntimeError(f"{error}\nScenario rollback: {cleanup_error}") from error
            raise
        else:
            restore()

    def prepare_test_route(ctx, status=None, *, start=True):
        return ctx.refresh_route(status, phase="baseline", start=start)

    def close(ctx):
        errors = []
        actions = []
        if ctx.vpn_session:
            actions.append(ctx.vpn_session.close)
        elif ctx.vpn_fault:
            actions.append(ctx.vpn_fault.close)
        if ctx.lan_cleanup:
            actions.append(ctx.restore_lan)
        elif not ctx.vpn_session:
            actions.append(ctx.restore_intent)
        actions.append(ctx.close_routes)
        actions.append(ctx.stop_sudo)
        for action in actions:
            try:
                action()
            except (Exception, KeyboardInterrupt) as e:
                errors.append(str(e))
        require(not errors, "\n".join(errors))

    def restore_stopped_guards(ctx):
        # A newly launched Controller installs stopped guards without starting Xray.
        ctx.xl("shutdown")
        ctx.wait_for(lambda: not ctx.pid("xray-lite"), 30, "Controller shutdown")
        s = ctx.xl("status")
        require(not s["desired_running"] and not s["xray_pid"] and s["guard_ipv4"] and s["guard_ipv6"],
                "RESTORE: stopped Gateway guards did not resume")
        return s

    def restore_lan(ctx):
        ctx.wait_android()
        status = ctx.xl("status")
        settings = status["settings"]
        if settings["lan"] != ctx.original_lan:
            saved = status.get("lan") or {}
            ctx.cleanup_lan({(ctx.hop, ctx.iface), (saved.get("address"), ctx.iface)})
            expected = {**settings, "lan": ctx.original_lan}
            require(ctx.xl("configure", json.dumps(expected))["settings"] == expected,
                    "RESTORE: LAN settings readback mismatch")
        ctx.restore_intent(wait=False)
        if not ctx.original_intent[0] and ctx.original_guards:
            s = ctx.xl("status")
            if not (s["guard_ipv4"] and s["guard_ipv6"]):
                ctx.restore_stopped_guards()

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
            ctx.detach_test_route({(ctx.hop, ctx.iface)})
        if ctx.original_route:
            hop, iface = ctx.original_route
            route = ctx.route()
            if not (ctx.is_test_host_route(route) and (route["gateway"], route["interface"]) == (hop, iface)):
                s = ctx.xl("status")
                default = ctx.default_route()
                interface, address = ctx.pixel_peer(ctx.local)
                require(s["settings"]["lan"] == ctx.original_lan and s["guard_ipv4"] and s["guard_ipv6"]
                        and (s.get("lan") or {}).get("interface") == interface
                        and (str(address), default[1]) == (hop, iface),
                        "RESTORE: original host route no longer points to the protected Pixel")
                ctx.hop, ctx.iface = hop, iface
                ctx.prepare("restore")
                route = ctx.route()
                require(ctx.is_test_host_route(route) and (route["gateway"], route["interface"]) == (hop, iface),
                        "RESTORE: original host route readback mismatch")
                ctx.owned = False
        if ctx.default is not None:
            require(ctx.default_route() == ctx.default, "INVALID: default route changed")

    def is_test_host_route(ctx, route):
        flags = set(re.findall(r"[A-Z]+", route.get("flags", "")))
        return (route.get("destination") == ctx.target and {"HOST", "GATEWAY", "STATIC"} <= flags
                and not flags.intersection({"IFSCOPE", "WASCLONED", "REJECT", "BLACKHOLE"}))

    def cleanup_lan(ctx, peers):
        require(ctx.default_route()[0] not in {hop for hop, _ in peers},
                "INVALID: Mac default route uses Pixel")
        ctx.detach_test_route(peers)
        ctx.lan_cleanup = True
        ctx.xl("cleanup")

    def detach_test_route(ctx, peers):
        peers = {(hop, iface) for hop, iface in peers if hop}
        route = ctx.route()
        peer = route.get("gateway"), route.get("interface")
        hops = {hop for hop, _ in peers}
        if peer[0] not in hops:
            ctx.owned = False
            return
        require(peer in peers and ctx.is_test_host_route(route), "INVALID: cannot safely detach test host route")
        if not ctx.owned:
            require(ctx.original_route in (None, peer), "INVALID: pre-existing test host route changed")
            ctx.original_route = peer
        run("sudo", "-n", "route", "-n", "delete", "-inet", "-host", ctx.target, peer[0])
        ctx.owned = False
        require(ctx.route().get("gateway") not in hops, "INVALID: client route still uses Pixel")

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
            try:
                with defer_interrupts():
                    result = run("sudo", "-n", "route", "-n", "add", "-inet", "-host", ctx.target, ctx.hop, check=False)
                    ctx.owned = ctx.owned or result.returncode == 0
            except (KeyboardInterrupt, sp.TimeoutExpired):
                # The route command may have applied the change before it stopped.
                route, _ = ctx.probe_route()
                if (ctx.is_test_host_route(route) and route["gateway"] == ctx.hop
                        and route["interface"] == ctx.iface):
                    ctx.owned = True
                raise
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

    def report_egress_failure(ctx, phase):
        snapshot = {"scenario": ctx.scenario, "phase": phase, "at": datetime.now(timezone.utc).isoformat()}
        try:
            status = ctx.xl("status")
            # Keep the snapshot limited to state and health metadata. Raw status
            # can include endpoint details or free-form error messages.
            keys = ("state", "desired_running", "xray_pid", "stored_profile", "active_profile",
                    "running_profile", "active_chain", "running_chain", "selection_pending", "switching",
                    "profile_health", "profile_checked", "profile_probe_kinds", "active_probe_failures",
                    "guard_ipv4", "guard_ipv6", "listener_guard", "capture", "policy_routing", "listeners")
            snapshot.update({key: status[key] for key in keys if key in status})
            chains = status.get("chains") or {}
            snapshot["chain_members"] = {name: chains[name] for name in
                                         (status.get("active_chain"), status.get("running_chain")) if name in chains}
            event_keys = ("time", "chain", "profile", "reason", "prepared_at")
            snapshot["failover_events"] = [
                {key: event[key] for key in event_keys if key in event}
                for event in status.get("failover_events") or ()
            ]
        except Exception as error:
            snapshot["status_error"] = type(error).__name__
        print("HIL_EGRESS_DIAGNOSTICS", json.dumps(snapshot), file=sys.stderr, flush=True)

    def traffic(ctx, blocked=False, *, phase="recovered", expected_egress=None):
        if blocked:
            phase = "blocked"
        probes = (
            ("TCP", ("curl", "-q", "--noproxy", "*", "-4sS", "--max-time", "5", "--write-out",
                     "\nHIL_CURL %{http_code} %{time_connect} %{time_appconnect} %{time_total}",
                     "https://" + ctx.target + "/cdn-cgi/trace"), ctx.tcp_result),
            ("UDP", ("env", "-u", "HOME", "dig", "-4", "@" + ctx.target, "example.com", "A", "+notcp", "+ignore",
                     "+time=3", "+tries=1", "+short"), ctx.udp_result),
        )
        timeout_reason = {"TCP": "TCP timeout", "UDP": "DNS timeout"}
        stats = {protocol: {"requests": 0, "successes": 0, "timeouts": 0, "max_streak": 0,
                            "recovery_timeouts": 0, "recovery": "n/a"} for protocol, _, _ in probes}
        egress = None
        expected = expected_egress or ctx.a.egress

        def probe(protocol, command, interpret, deadline=None):
            nonlocal egress
            details = {"actual egress IP": egress, "expected egress IP": expected}
            route = ctx.verify_probe_route(phase, protocol, details)
            start = time.monotonic()
            options = {"timeout": deadline - start} if deadline is not None else {}
            if deadline is not None and start >= deadline:
                ctx.traffic_failure(phase, protocol, "recovery window expired", route, details)
            if not blocked and deadline is None:
                stats[protocol]["requests"] += 1
            hit_deadline = False
            try:
                result = run(*command, check=False, **options)
            except (OSError, sp.TimeoutExpired) as e:
                if deadline is None or not isinstance(e, sp.TimeoutExpired):
                    details["elapsed"] = f"{time.monotonic() - start:.3f}s"
                    route = ctx.verify_probe_route(phase, protocol, details)
                    ctx.traffic_failure(phase, protocol, "probe could not complete", route, details, str(e))
                # A capped subprocess can still have returned evidence of a wrong response.
                hit_deadline = True
                result = sp.CompletedProcess(command, 28 if protocol == "TCP" else 9,
                                             (e.stdout or b"").decode(errors="replace"),
                                             (e.stderr or b"").decode(errors="replace"))
            details.update({"exit": None if hit_deadline else result.returncode,
                            "elapsed": f"{time.monotonic() - start:.3f}s"})
            reason = interpret(result, blocked, details)
            route = ctx.verify_probe_route(phase, protocol, details)
            if not blocked:
                if protocol == "TCP" and details["actual egress IP"] and details["actual egress IP"] != expected:
                    reason = "wrong egress IP"
                elif protocol == "TCP" and (http := details.get("HTTP")) and not http.startswith("2"):
                    reason = "HTTP error"
                elif protocol == "UDP" and (hit_deadline or reason == "DNS timeout"):
                    answers = details.get("actual DNS")
                    reason = ("wrong DNS answer" if answers and set(answers.split(",")) != set(ctx.a.dns.split(","))
                              else "DNS timeout")
            if reason == "wrong egress IP":
                ctx.report_egress_failure(phase)
            if reason and (blocked or reason != timeout_reason[protocol]):
                ctx.traffic_failure(phase, protocol, reason, route, details)
            if reason is None:
                egress = details["actual egress IP"]
            return reason, route, details

        if blocked:
            for protocol, command, interpret in probes:
                probe(protocol, command, interpret)
            return

        def check_protection():
            status = ctx.xl("status")
            require(status.get("state") == "running" and status.get("xray_pid")
                    and all(status.get(key) for key in ("guard_ipv4", "guard_ipv6", "listener_guard",
                                                        "capture", "policy_routing", "listeners")),
                    f"FAIL: {ctx.scenario}/{phase} Gateway or LAN protection is not ready")

        try:
            check_protection()
            for protocol, command, interpret in probes:
                counts = stats[protocol]
                start = time.monotonic()
                deadline = start + TRAFFIC_RECOVERY_SECONDS
                recovered = False
                try:
                    while True:
                        reason, route, details = probe(protocol, command, interpret, deadline)
                        if reason:
                            counts["recovery_timeouts"] += 1
                        now = time.monotonic()
                        if now > deadline or (reason and now == deadline):
                            cause = f"{reason}: " if reason else ""
                            ctx.traffic_failure(phase, protocol, cause + "recovery window expired", route, details)
                        if reason is None:
                            recovered = True
                            break
                        check_protection()
                finally:
                    elapsed = time.monotonic() - start
                    counts["recovery"] = f"{elapsed:.3f}s" if recovered else f"failed@{elapsed:.3f}s"

            failures = []
            for protocol, command, interpret in probes:
                counts = stats[protocol]
                streak = 0
                for _ in range(TRAFFIC_REQUESTS):
                    reason, _, _ = probe(protocol, command, interpret)
                    if reason is None:
                        counts["successes"] += 1
                        streak = 0
                    else:
                        counts["timeouts"] += 1
                        streak += 1
                        counts["max_streak"] = max(counts["max_streak"], streak)
                        check_protection()
                if counts["max_streak"] >= 2:
                    failures.append(f"{protocol} had {counts['max_streak']} consecutive timeouts")
                if counts["timeouts"] > TRAFFIC_TIMEOUT_BUDGET:
                    failures.append(f"{protocol} exceeded the timeout budget ({counts['timeouts']}/{TRAFFIC_REQUESTS})")
            check_protection()
            require(not failures, f"FAIL: {ctx.scenario}/{phase} " + ", ".join(failures))
        finally:
            for protocol, counts in stats.items():
                requests, timeouts = counts["requests"], counts["timeouts"]
                loss = f"{100 * timeouts / requests:.1f}%" if requests else "n/a"
                print(f"HIL_TRAFFIC {ctx.scenario}/{phase} {protocol} requests={requests} "
                      f"successes={counts['successes']} timeouts={timeouts} loss={loss} "
                      f"max_consecutive_timeouts={counts['max_streak']} recovery={counts['recovery']} "
                      f"recovery_timeouts={counts['recovery_timeouts']}", flush=True)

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

    def refresh_route(ctx, status=None, *, phase="recovered", start=True):
        s = ctx.xl("status") if status is None else status
        require(s["settings"]["lan"] == ctx.settings["lan"], "INVALID: Gateway LAN settings changed during HIL")
        if phase == "baseline" and not s["desired_running"] and start:
            ctx.xl("start")
            s = ctx.ready()
        if (phase == "baseline" and not ctx.route_prepared and not s["desired_running"]
                and not (s["guard_ipv4"] and s["guard_ipv6"])):
            s = ctx.restore_stopped_guards()
        if phase == "blocked" or (phase == "baseline" and not s["desired_running"]):
            require(not s["desired_running"] and not s["xray_pid"]
                    and s["guard_ipv4"] and s["guard_ipv6"]
                    and (s.get("lan") or {}).get("interface") == ctx.observed_lan["interface"],
                    "INVALID: stopped Gateway lacks guards on the observed LAN")
        else:
            def ready_on_lan(current):
                lan = current.get("lan") or {}
                return (current["state"] == "running" and current["guard_ipv4"] and current["guard_ipv6"]
                        and all(lan.get(key) == value for key, value in ctx.observed_lan.items()))
            if not ctx.route_prepared and not ready_on_lan(s):
                def current_on_lan():
                    current = ctx.xl("status")
                    return current if ready_on_lan(current) else None
                s = ctx.wait_for(current_on_lan, 60, "Gateway on the observed LAN")
            require(ready_on_lan(s),
                    f"INVALID: Gateway does not match the discovered LAN {ctx.observed_lan}; "
                    f"state={s['state']}, LAN={s.get('lan')}")
        if ctx.route_prepared:
            ctx.verify_probe_route(phase, "route")
        else:
            ctx.prepare(phase)
            ctx.route_prepared = True
        return s

    def boot(ctx):
        old = ctx.root("cat /proc/sys/kernel/random/boot_id")
        run(*ctx.adb, "reboot")
        run(*ctx.adb, "wait-for-device", timeout=180)
        def booted():
            r = run(*ctx.adb, "shell", "getprop", "sys.boot_completed", check=False)
            return r.returncode == 0 and r.stdout.strip() == "1" and ctx.root("cat /proc/sys/kernel/random/boot_id") != old
        ctx.wait_for(booted, 180, "Android boot")
