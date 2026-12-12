from dataclasses import dataclass, replace
from datetime import datetime, timezone
import ipaddress
import json
import re
import shlex
import subprocess

from hil.context import defer_interrupts, require, run


CHAIN = "XLG2_HIL_VPN"
HOOK = f"-A OUTPUT -j {CHAIN}"
CREATE = f"-N {CHAIN}"
GUARDS = ("guard_ipv4", "guard_ipv6")
HEALTH_INTERVAL = 15  # Controller standby result lifetime, in seconds.
HEALTH_TIMEOUT = 5


@dataclass(frozen=True)
class Endpoint:
    profile: str
    ip: str
    port: int
    egress: str

    @classmethod
    def from_config(cls, data):
        address = str(ipaddress.IPv4Address(data["ip"]))
        port = data["port"]
        require(type(port) is int and 1 <= port <= 65535, "endpoint port must be in 1..65535")
        profile = data["profile"]
        require(isinstance(profile, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", profile),
                "invalid VPN profile name")
        return cls(profile, address, port, str(ipaddress.IPv4Address(data["egress"])))

    @property
    def rule(self):
        return f"-A {CHAIN} -d {self.ip}/32 -p tcp -m tcp --dport {self.port} -j DROP"


@dataclass(frozen=True)
class VpnChain:
    pixel_next_hop: str
    client_interface: str
    primary: Endpoint
    backup: Endpoint
    name: str = ""

    @classmethod
    def from_config(cls, config, serial):
        require(serial == config.get("serial") and re.fullmatch(r"[A-Za-z0-9]+", serial),
                "set the authorized USB Pixel serial in config; --serial must match it")
        data = config["vpn_chain"]
        primary = Endpoint.from_config(data["primary"])
        backup = Endpoint.from_config(data["backup"])
        require(primary.profile != backup.profile, "primary and backup profiles must differ")
        require((primary.ip, primary.port) != (backup.ip, backup.port), "VPN profiles share one IP:port")
        require(primary.egress != backup.egress, "primary and backup egress IPs must differ")
        iface = data.get("client_interface", "")
        require(isinstance(iface, str) and (not iface or re.fullmatch(r"[A-Za-z0-9]+", iface)),
                "invalid macOS interface")
        hop = data.get("pixel_next_hop", "")
        return cls(str(ipaddress.IPv4Address(hop)) if hop else "", iface, primary, backup)

    def verify_device(self, ctx):
        verify_usb(ctx.a.serial)
        require(ctx.pid("xray-lite"), "INVALID: start Controller before VPN chain HIL")

    def verify_selection(self, status, *, running=True):
        members = [self.primary.profile, self.backup.profile]
        require(status.get("active_chain") == self.name and status.get("chains", {}).get(self.name) == members,
                "INVALID: selected VPN chain must contain the configured primary and backup in order")
        require("profile_ports" in status and "active_probe_failures" in status,
                "INVALID: Controller lacks VPN chain HIL diagnostics")
        actual = []
        for profile in members:
            address = (status.get("profile_servers") or {}).get(profile, "")
            port = status["profile_ports"].get(profile)
            try:
                actual.append((str(ipaddress.IPv4Address(address)), port))
            except ipaddress.AddressValueError:
                raise RuntimeError(f"INVALID: {profile} must use an unambiguous literal IPv4 endpoint") from None
        require(actual[0] != actual[1], "INVALID: selected VPN profiles share one IP:port")
        for endpoint, address in zip((self.primary, self.backup), actual):
            require(address == (endpoint.ip, endpoint.port),
                    f"INVALID: {endpoint.profile} endpoint differs from the configured test IP:port")
        if running and status["desired_running"]:
            require(status.get("running_chain") == self.name and not status.get("selection_pending"),
                    "INVALID: running VPN chain differs from selection")

    def verify_route(self, ctx, status):
        route = ctx.route()
        require(route.get("gateway") == self.pixel_next_hop and route.get("interface") == self.client_interface
                and route.get("destination") == ctx.target and "HOST" in route.get("flags", ""),
                f"INVALID: test host route for {ctx.target} must use {self.pixel_next_hop} on {self.client_interface}")
        lan = status.get("lan")
        if lan:
            require(lan["address"] == self.pixel_next_hop, "INVALID: Pixel LAN address changed")
        else:
            addresses = ctx.root("ip -4 -o addr show")
            require(self.pixel_next_hop in re.findall(r"\binet ([0-9.]+)/", addresses),
                    "INVALID: configured next hop is missing from Pixel")

    def verify_controller(self, status):
        require(status.get("hil_profile_ops") and "profile_ports" in status and "active_probe_failures" in status,
                "INVALID: Controller lacks VPN chain HIL profile operations or diagnostics")
        require(all(endpoint.profile in status["profiles"] for endpoint in (self.primary, self.backup)),
                "INVALID: both source profiles must exist on Pixel")
        require(len(status["profiles"]) <= 30 and len(status["chains"]) < 32,
                "INVALID: Controller needs space for two test profiles and one test chain")
        require(not status["desired_running"] or not status["selection_pending"],
                "INVALID: apply the saved Gateway selection before HIL")

    def preflight(self, ctx, status):
        self.verify_controller(status)
        self.verify_route(ctx, status)
        ctx.validate_source()
        VPNFirewall(ctx).verify_absent()

    def temporary(self, name):
        return replace(self, name=name, primary=replace(self.primary, profile=name + "-primary"),
                       backup=replace(self.backup, profile=name + "-backup"))


def verify_usb(serial):
    usb = run("adb", "-d", "get-serialno", check=False)
    require(usb.returncode == 0 and usb.stdout.strip() == serial,
            "INVALID: expected the configured Pixel as the only USB ADB device")


class VPNFirewall:
    def __init__(self, ctx, record_attempt=None):
        self.ctx = ctx
        self.owned = False
        self.attempted = set()
        self.blocked = set()
        self.record_attempt = record_attempt

    def read(self):
        # Read the full table to see OUTPUT, the chain body and any other references.
        output = self.ctx.root("iptables -w 5 -t filter -S")
        rules = []
        first_output = None
        for line in output.splitlines():
            words = shlex.split(line)
            if len(words) < 2:
                continue
            if first_output is None and words[:2] == ["-A", "OUTPUT"]:
                first_output = line
            if words[1] == CHAIN or any(flag in ("-j", "-g") and target == CHAIN
                                        for flag, target in zip(words, words[1:])):
                rules.append(line)
        return rules, first_output

    def verify_absent(self):
        try:
            rules, _ = self.read()
        except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as e:
            raise RuntimeError(f"cannot verify OUTPUT/{CHAIN}; remaining rules unknown: {e}") from e
        require(not rules, f"HIL rules remain in filter/OUTPUT or {CHAIN}: " + " | ".join(rules))

    def apply(self, edits):
        self.ctx.root("iptables-restore --noflush --wait=5", "*filter\n" + "\n".join(edits) + "\nCOMMIT\n",
                      isolate=True)

    def verify_blocked(self):
        rules, first_output = self.read()
        expected = {CREATE, HOOK, *self.blocked}
        require(len(rules) == len(expected) and set(rules) == expected and first_output == HOOK,
                f"unexpected HIL firewall readback: {rules}")

    def block(self, endpoint):
        with defer_interrupts():
            edits = [endpoint.rule]
            if not self.owned:
                self.verify_absent()
                edits = [CREATE, endpoint.rule, f"-I OUTPUT 1 -j {CHAIN}"]
            else:
                self.verify_blocked()
            if self.record_attempt:
                self.record_attempt(endpoint.profile)
            self.owned = True
            self.attempted.add(endpoint.rule)
            self.apply(edits)
            self.blocked.add(endpoint.rule)
            self.verify_blocked()

    def unblock(self, endpoint):
        with defer_interrupts():
            self.verify_blocked()
            self.apply(["-D" + endpoint.rule[2:]])
            self.blocked.remove(endpoint.rule)
            self.verify_blocked()

    def close(self):
        if not self.owned:
            return
        with defer_interrupts():
            try:
                rules, _ = self.read()
                owned_rules = {HOOK, *self.attempted}
                edits = ["-D" + rule[2:] for rule in sorted(owned_rules) if rule in rules]
                if CREATE in rules and len(rules) == len(edits) + 1:
                    edits.append(f"-X {CHAIN}")
                if edits:
                    self.apply(edits)
            finally:
                self.verify_absent()
            if self.record_attempt:
                self.record_attempt(None)
            self.owned = False
            self.attempted.clear()
            self.blocked.clear()


def check_guards(ctx, status):
    require(all(status.get(key) for key in GUARDS), "FAIL: incomplete FORWARD protection")
    ctx.guards()


def baseline(ctx):
    chain = ctx.vpn_chain
    s = ctx.xl("status")
    chain.verify_selection(s)
    chain.verify_route(ctx, s)
    ctx.vpn_fault.verify_absent()
    ctx.hop, ctx.iface = chain.pixel_next_hop, chain.client_interface
    ctx.validate_source()
    require(s["state"] == "running" and s["running_profile"] == chain.primary.profile and s["capture"]
            and s["xray_pid"] > 0 and s["active_probe_failures"] == 0,
            "INVALID: baseline requires running capture on a healthy primary profile")
    check_guards(ctx, s)
    ctx.traffic(phase="primary-baseline", expected_egress=chain.primary.egress)
    current = ctx.xl("status")
    require_pid(current, s["xray_pid"])
    chain.verify_selection(current)
    require(current["state"] == "running" and current["running_profile"] == chain.primary.profile
            and current["active_probe_failures"] == 0, "INVALID: primary changed during baseline probes")
    print(f"VPN primary baseline: {chain.primary.profile}, egress={chain.primary.egress}, Xray PID={s['xray_pid']}",
          flush=True)
    return current


def require_pid(status, pid):
    require(status["xray_pid"] == pid, f"FAIL: Xray PID changed from {pid} to {status['xray_pid']}")


def event_key(event):
    return tuple(event.get(key) for key in ("time", "chain", "profile", "reason"))


def wait_transition(ctx, before, reason, profile, pid):
    previous = {event_key(e) for e in before["failover_events"]}
    state = "running" if profile else "waiting_vpn"

    def transitioned():
        s = ctx.xl("status")
        require_pid(s, pid)
        if reason == "failover" and s["state"] == "waiting_vpn":
            require(not s["capture"] and all(s.get(key) for key in GUARDS),
                    "FAIL: LAN protection was interrupted while waiting for standby")
        event = next((e for e in reversed(s["failover_events"]) if event_key(e) not in previous
                      and e["chain"] == ctx.vpn_chain.name and e["reason"] == reason
                      and e.get("profile", "") == profile), None)
        if event and s["state"] == state and s["running_profile"] == profile and s["capture"] == bool(profile):
            return s, event
        return None

    return ctx.wait_for(transitioned, 90, f"{reason}: {state} {profile}")


def moment(value):
    # Go emits up to nine fractional digits; Python 3.9 accepts six.
    value = re.sub(r"\.(\d+)Z$", lambda m: "." + m[1][:6].ljust(6, "0") + "Z", value)
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def standby_routes(ctx):
    run_dir = ctx.base.removesuffix("bin/") + "run"
    binary = shlex.quote(ctx.base + "xray")
    server = shlex.quote("unix://" + run_dir + "/route.sock")
    result = {}
    try:
        rules = json.loads(ctx.root(f"{binary} api lsrules -s {server} -t 2 -json"))["rules"]
        result["rules"] = {rule["ruleTag"]: rule["tag"] for rule in rules
                           if re.fullmatch(r"lan|health-(?:[01]-)?\d+", rule["ruleTag"])
                           and re.fullmatch(r"block|vpn-(?:[01]-)?\d+", rule["tag"])}
    except (RuntimeError, OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError):
        result["rules_error"] = "Xray route readback unavailable"
    try:
        names = ctx.root("ls -1 " + shlex.quote(run_dir)).splitlines()
        result["health_sockets"] = [name for name in names if re.fullmatch(r"health-(?:[01]-)?\d+\.sock", name)]
    except (RuntimeError, OSError, subprocess.TimeoutExpired):
        result["sockets_error"] = "Xray runtime listing unavailable"
    return result


def early_standby(ctx, before, pid):
    chain = ctx.vpn_chain
    primary, backup = chain.primary.profile, chain.backup.profile
    old_times = before.get("profile_checked") or {}
    observed = []

    def record(status):
        snapshot = {key: status.get(key) for key in
                    ("active_probe_failures", "profile_health", "profile_checked", "profile_probe_kinds",
                     "running_profile", "state", "xray_pid", "failover_events")}
        if not observed or snapshot != observed[-1]["status"]:
            observed.append({"at": datetime.now(timezone.utc).isoformat(), "status": snapshot})

    def prepared():
        s = ctx.xl("status")
        record(s)
        require_pid(s, pid)
        require(s["running_profile"] == primary and s["active_probe_failures"] <= 1,
                "FAIL: no successful standby probe observed after the first primary failure")
        checked = s.get("profile_checked") or {}
        kinds = s.get("profile_probe_kinds") or {}
        health = s.get("profile_health") or {}
        if (s["state"] == "running" and s["active_probe_failures"] == 1 and kinds.get(primary) == "active"
                and kinds.get(backup) == "standby" and health.get(primary) == "unavailable"
                and health.get(backup) == "available" and checked.get(primary) != old_times.get(primary)
                and checked.get(backup) != old_times.get(backup) and moment(checked[primary]) <= moment(checked[backup])):
            return checked[backup]
        return None

    record(before)
    try:
        return ctx.wait_for(prepared, 35, "standby probe after first primary failure")
    except (RuntimeError, OSError, subprocess.TimeoutExpired):
        print("VPN_CHAIN_STANDBY_DIAGNOSTICS", json.dumps({
            "profiles_in_handler_order": [primary, backup],
            "observations": observed,
            "xray": standby_routes(ctx),
        }), flush=True)
        raise


def verify_prepared_failover(before, after, event, primary, early):
    previous = {event_key(e) for e in before["failover_events"]}
    failures = [e for e in after["failover_events"] if event_key(e) not in previous
                and e["chain"] == event["chain"] and e["reason"] == "profile_failed"]
    failed = next((e for e in reversed(failures)
                   if e.get("profile") == primary and moment(e["time"]) <= moment(event["time"])), None)
    used = event.get("prepared_at")
    age = None
    try:
        require(failed and used, "FAIL: failover did not report consuming a standby probe at the failure threshold")
        used_at, failed_at, applied_at = moment(used), moment(failed["time"]), moment(event["time"])
        # Concurrent standby can finish after the third active failure.
        # A completion after the threshold must still predate route activation.
        age = (failed_at - used_at).total_seconds()
        waited = (used_at - failed_at).total_seconds()
        fresh = (0 < age <= HEALTH_INTERVAL or
                 0 <= waited <= HEALTH_TIMEOUT and 0 <= (applied_at - used_at).total_seconds() <= HEALTH_INTERVAL)
        require(moment(early) <= used_at <= applied_at and fresh,
                f"FAIL: failover used an unexpected standby result ({used}, age {age:.3f}s)")
    except RuntimeError:
        print("VPN_CHAIN_PREPARED_FAILOVER_DIAGNOSTICS", json.dumps({
            "profile_failed_events": failures,
            "matched_profile_failed": failed,
            "failover_event": event,
            "early_standby_at": early,
            "prepared_age_seconds": age,
            "active_probe_failures": after.get("active_probe_failures"),
            "profile_health": after.get("profile_health"),
            "profile_checked": after.get("profile_checked"),
            "profile_probe_kinds": after.get("profile_probe_kinds"),
        }), flush=True)
        raise
    print(f"Standby probe completed at {early} after first failure; failover used {used} (age {age:.3f}s)",
          flush=True)
