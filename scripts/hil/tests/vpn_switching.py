"""Exercise live VPN changes with overlapping LAN TCP and UDP probes."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
import json
import re
import shlex
import socket
import subprocess
from threading import BoundedSemaphore, Event, Lock, Thread
import time

from hil.context import defer_interrupts, ipv4_or_none, require, run
from hil.vpn_chain import check_guards, moment, require_pid
from hil.vpn_session import Selection

CADENCE = 0.25
CONTROL_CADENCE = 2.0
HOLD = 1.25
CUTOVER_BUDGET = 1.5
PROTECTION = ("guard_ipv4", "guard_ipv6", "listener_guard", "policy_routing", "capture", "listeners")


@dataclass(frozen=True)
class Scenario:
    NAME: str
    old: str
    target: str
    GROUPS = ("vpn_switching",)
    ORDER: int
    DISRUPTIVE = True
    NEEDS_ROUTE = False
    NEEDS_VPN_CHAIN = True
    VPN_SWITCHING = True

    def run_test(self, ctx):
        with ctx.vpn_switch_session() as session:
            primary, backup, blocked = session.endpoints
            normal, reverse, fallback = session.chains()
            selections = {
                "primary": (Selection(primary.profile, False), primary),
                "backup": (Selection(backup.profile, False), backup),
                "normal": (Selection(normal, True), primary),
                "reverse": (Selection(reverse, True), backup),
                "fallback": (Selection(fallback, True), backup),
                "blocked": (Selection(blocked.profile, False), None),
                "exhausted": (Selection(fallback, True), None),
            }
            old, old_ep = selections[self.old]
            prepare_running(ctx, session, old, old_ep)
            if self.NAME == "vpn_switch_chain_to_chain":
                targets = ["reverse" if i % 2 == 0 else "normal" for i in range(ctx.a.switch_repetitions)]
            else:
                targets = (self.target, "exhausted") if self.target == "blocked" else (self.target,)
            for key in targets:
                target, target_ep = selections[key]
                faults = {
                    "blocked": [blocked], "exhausted": [blocked, backup], "fallback": [blocked],
                }.get(key, [])
                exercise(ctx, session, old, old_ep, target, target_ep, faults)
                if target_ep:
                    old, old_ep = target, target_ep


SCENARIOS = (
    Scenario("vpn_switch_profile_to_chain", "backup", "normal", 20),
    Scenario("vpn_switch_chain_to_profile", "normal", "backup", 21),
    Scenario("vpn_switch_chain_to_chain", "normal", "reverse", 22),
    Scenario("vpn_switch_profile_to_profile", "primary", "backup", 23),
    Scenario("vpn_switch_unavailable_target", "primary", "blocked", 24),
    Scenario("vpn_switch_chain_fallback", "primary", "fallback", 25),
)


@dataclass(frozen=True)
class Sample:
    protocol: str
    start: float
    end: float
    egress: str | None
    error: str | None
    scheduled: float | None = None
    details: dict | None = None


class LANProbes:
    def __init__(self, ctx, endpoints=()):
        self.ctx = ctx
        self.samples = []
        self.lock = Lock()
        self.stop = Event()
        self.worker = Thread(target=self.collect)
        self.endpoints = endpoints
        self.controls = []

    def __enter__(self):
        self.worker.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.worker.join()

    def read(self):
        with self.lock:
            return sorted(self.samples, key=lambda s: s.start)

    def finish_measurement(self):
        """Drain in-flight probes, then collect one bounded tail if needed."""
        self.stop.set()
        self.worker.join()
        if not needs_tail_confirmation(self.read()):
            return
        self.stop.clear()
        self.worker = Thread(target=self.collect)
        self.worker.start()
        try:
            time.sleep(HOLD)
        finally:
            self.stop.set()
            self.worker.join()

    def collect(self):
        slots = {protocol: BoundedSemaphore(8) for protocol in ("TCP", "UDP")}
        with ThreadPoolExecutor(max_workers=16) as pool, ThreadPoolExecutor(max_workers=2) as control:
            tick = time.monotonic()
            next_control = tick
            pending_controls = []
            while not self.stop.wait(max(0, tick - time.monotonic())):
                now = time.monotonic()
                if now - tick >= CADENCE:
                    with self.lock:
                        self.samples.extend(Sample(p, now, now, None, "probe generator: missed launch", tick)
                                            for p in slots)
                    tick = now
                for protocol in ("TCP", "UDP"):
                    slot = slots[protocol]
                    if slot.acquire(blocking=False):
                        pool.submit(self.probe, protocol, tick, slot)
                    else:
                        with self.lock:
                            self.samples.append(Sample(protocol, now, now, None,
                                                       f"probe generator: all {protocol} workers occupied", tick))
                if self.endpoints and now >= next_control and all(p.done() for p in pending_controls):
                    pending_controls = [control.submit(self.control_probe, endpoint) for endpoint in self.endpoints]
                    next_control = now + CONTROL_CADENCE
                tick += CADENCE

    def probe(self, protocol, tick, slot):
        try:
            self.record_probe(protocol, tick)
        finally:
            slot.release()

    def record_probe(self, protocol, tick):
        ctx = self.ctx
        start = time.monotonic()
        egress, details = None, {}
        try:
            if start - tick >= CADENCE:
                error = "probe generator: worker started late"
            elif protocol == "TCP":
                result = run("curl", "-q", "--noproxy", "*", "-4sS", "--max-time", "1.2", "--write-out",
                             "\nHIL_CURL %{http_code} %{time_connect} %{time_appconnect} %{time_total}",
                             f"https://{ctx.target}/cdn-cgi/trace", check=False, timeout=2)
                ips = [ipv4_or_none(line[3:]) for line in result.stdout.splitlines() if line.startswith("ip=")]
                egress = next((ip for ip in ips if ip), None)
                details["expected egress IP"] = egress
                error = ctx.tcp_result(result, False, details)
            else:
                result = run("env", "-u", "HOME", "dig", "-4", "@" + ctx.target,
                             "example.com", "A", "+notcp", "+ignore",
                             "+time=1", "+tries=1", "+short", check=False, timeout=2)
                error = ctx.udp_result(result, False, details)
        except (OSError, subprocess.TimeoutExpired) as exc:
            error = f"probe generator: {type(exc).__name__}"
        except Exception as exc:
            error = f"probe generator: unexpected {type(exc).__name__}"
        with self.lock:
            self.samples.append(Sample(protocol, start, time.monotonic(), egress, error, tick, details))

    def control_probe(self, endpoint):
        start = time.monotonic()
        outcome = "connected"
        try:
            # Connect from the Mac's ordinary route, independently of the
            # LAN capture and the Pixel's scenario-specific OUTPUT rule.
            route = run("route", "-n", "get", "-inet", endpoint.ip, timeout=1).stdout
            fields = dict(re.findall(r"^\s*(\w+):\s*(.+)$", route, re.M))
            if (fields.get("gateway"), fields.get("interface")) != self.ctx.default:
                outcome = "ordinary Mac route unavailable"
            else:
                with socket.create_connection((endpoint.ip, endpoint.port), timeout=1,
                                              source_address=(self.ctx.local, 0)):
                    pass
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            outcome = type(exc).__name__
        with self.lock:
            self.controls.append({"profile": endpoint.profile, "start": start,
                                  "end": time.monotonic(), "outcome": outcome})


def verify_running(status, selection, endpoint):
    require(status["state"] == "running" and all(status.get(key) for key in PROTECTION),
            "FAIL: Gateway or LAN protection was interrupted")
    require(status["running_chain"] == (selection.name if selection.chain else "")
            and status["running_profile"] == endpoint.profile,
            "FAIL: running VPN differs from the expected selection")


def prepare_running(ctx, session, selection, endpoint):
    start = session.command("select", **asdict(selection), apply=True)
    if not start["desired_running"]:
        start = ctx.xl("start")
    ctx.wait_switch(start)
    status = ctx.ready(verify_low_latency=True)
    verify_running(status, selection, endpoint)
    ctx.vpn_chain.verify_route(ctx, status)
    ctx.hop, ctx.iface = ctx.vpn_chain.pixel_next_hop, ctx.vpn_chain.client_interface
    ctx.validate_source()
    check_guards(ctx, status)
    return status


def resource_snapshot(ctx):
    run_dir = ctx.base.removesuffix("bin/") + "run"
    binary = ctx.base + "xray"
    server = shlex.quote("unix://" + run_dir + "/route.sock")
    # Only emit the handler tags. The outbound API also returns serialized
    # settings and those must never reach the report.
    tags = r"""sed -n 's/^[[:space:]]*"tag":[[:space:]]*"\([^"]*\)".*/\1/p'"""
    handlers = {}
    for command, flags in (("lsi", " -isOnlyTags=true"), ("lso", "")):
        text = ctx.root(f"set -o pipefail; {binary} api {command} -s {server} -t 2{flags} | {tags}")
        handlers[command] = set(text.splitlines())
    sockets = ctx.root("ls -1 " + shlex.quote(run_dir)).splitlines()
    rules = json.loads(ctx.root(f"{binary} api lsrules -json -s {server} -t 2"))["rules"]
    return {
        "pids": xray_processes(ctx),
        "inbounds": handlers["lsi"],
        "outbounds": handlers["lso"],
        "sockets": {name for name in sockets if name.startswith("health-") or name.startswith("route.sock")},
        "rules": {rule["ruleTag"]: rule["tag"] for rule in rules},
        "rule_count": len(rules),
    }


def xray_processes(ctx):
    pids = []
    for pid in ctx.pid("xray").split():
        require(pid.isascii() and pid.isdigit(), "invalid Xray PID")
        args = ctx.root(f"cat /proc/{pid}/cmdline 2>/dev/null || true").split("\0")
        if args[0] and args[1:2] != ["api"] and "-test" not in args:
            pids.append(pid)
    return sorted(pids)


def verify_resources(before, after, members, changed, index, pid):
    require(after["pids"] == before["pids"] == [str(pid)], "FAIL: stray or replaced Xray process")
    probes = after["inbounds"] - {"lan"}
    require(len(probes) == members and all(tag.startswith("health-") for tag in probes),
            "FAIL: unexpected Xray probe inbounds were left behind")
    require(after["inbounds"] == probes | {"lan"}
            and after["outbounds"] == {"block", *("vpn-" + tag.removeprefix("health-") for tag in probes)},
            "FAIL: unexpected Xray outbound resources")
    expected = {tag + ".sock" for tag in probes} | {"route.sock"}
    require(expected <= after["sockets"] <= expected | {name + ".lock" for name in expected},
            "FAIL: unexpected Xray socket or lock files")
    require(after["rule_count"] == len(probes) + 1 and set(after["rules"]) == probes | {"lan"}
            and all(after["rules"][tag] == "vpn-" + tag.removeprefix("health-") for tag in probes)
            and after["rules"]["lan"] in after["outbounds"] - {"block"}
            and after["rules"]["lan"].endswith(f"-{index}"),
            "FAIL: unexpected Xray routing rules")
    if changed:
        require(not before["inbounds"].intersection(probes), "FAIL: old Xray inbounds remain")
    else:
        require(after == before, "FAIL: failed switching changed Xray resources or the LAN route")


def failure_runs(samples):
    """Group failed requests in launch order and bound gaps by adjacent successes."""
    first = None
    for i, sample in enumerate(samples):
        if sample.error and first is None:
            first = i
        elif not sample.error and first is not None:
            yield samples[first:i], sample.start - samples[max(0, first - 1)].start, first > 0
            first = None
    if first is not None:
        run = samples[first:]
        yield run, max(sample.end for sample in run) - samples[max(0, first - 1)].start, False


def needs_tail_confirmation(samples):
    """Only extend a measurement with an unresolved trailing network timeout."""
    if any(generator_failed(s) for s in samples):
        return False
    for protocol in ("TCP", "UDP"):
        lane = sorted((s for s in samples if s.protocol == protocol), key=lambda s: s.start)
        if (len(lane) >= 2 and not lane[-2].error
                and lane[-1].error in ("TCP timeout", "DNS timeout")):
            return True
    return False


def verify_failures(protocol, samples, cutover):
    generator_error = next((s.error for s in samples if generator_failed(s)), None)
    require(not generator_error, f"INCONCLUSIVE: {generator_error}")
    for run, gap, bounded in failure_runs(samples):
        during_cutover = cutover is not None and all(cutover[0] <= sample.start <= cutover[1] for sample in run)
        if gap > CUTOVER_BUDGET:
            result = "FAIL" if during_cutover else "INCONCLUSIVE"
            raise RuntimeError(f"{result}: {protocol} gap {gap:.3f}s exceeded {CUTOVER_BUDGET}s"
                               + ("" if during_cutover else " outside the measured cutover window"))
        require(bounded, f"INCONCLUSIVE: {protocol} failures lack a successful neighboring request")
        if during_cutover:
            continue
        require(len(run) == 1, f"INCONCLUSIVE: {protocol} had {len(run)} consecutive failures outside cutover")
        require(run[0].error in ("TCP timeout", "DNS timeout"),
                f"FAIL: {protocol} probe error outside cutover: {run[0].error}")


def observed_egress(sample):
    addresses = (sample.details or {}).get("actual egress IP", "")
    return set(filter(None, addresses.split(","))) | ({sample.egress} if sample.egress else set())


def generator_failed(sample):
    return bool(sample.error and sample.error.startswith("probe generator:"))


def verify_traffic(samples, old_egress, new_egress, start, ack, prepared, hold_required, finish_seen, cutover):
    allowed = {old_egress, new_egress}
    require(not any(observed_egress(s) - allowed for s in samples),
            "FAIL: unexpected egress IP (possible direct leak)")
    long_preparation = prepared - ack >= 1.0
    require(not hold_required or long_preparation, "FAIL: fault did not hold preparation for at least one second")
    for protocol in ("TCP", "UDP"):
        lane = [s for s in samples if s.protocol == protocol]
        baseline = [s for s in lane if s.end <= start]
        before_cutover = [s for s in lane if s.end <= prepared]
        held = [s for s in before_cutover if s.start >= ack]
        final = [s for s in lane if s.start >= finish_seen]
        for phase, probes, expected in (("before cutover", before_cutover, old_egress),
                                        ("after switching", final, new_egress or old_egress)):
            require(not any(observed_egress(s) - {expected} for s in probes),
                    f"FAIL: unexpected {protocol} egress during {phase}")
        verify_failures(protocol, lane, cutover)
        phases = [("baseline", baseline), ("after switching", final)]
        if long_preparation:
            phases.append(("held preparation", held))
        for phase, probes in phases:
            require(sum(not s.error for s in probes) >= 2,
                    f"INCONCLUSIVE: fewer than two successful {protocol} probes during {phase}")


def verify_target(status, selection, endpoint):
    if (selection.chain and status["running_chain"] == selection.name
            and status["running_profile"] != endpoint.profile):
        candidates = (status.get("switch_timing") or {}).get("candidates", [])
        outcomes = {probe["profile"]: probe["outcome"] for probe in candidates}
        expected = outcomes.get(endpoint.profile, "unobserved")
        actual = status["running_profile"]
        members = status["chains"][selection.name]
        if (actual in members and endpoint.profile in members
                and members.index(actual) < members.index(endpoint.profile)):
            raise RuntimeError(f"FAIL: higher-priority member {actual} ran; expected {endpoint.profile}")
        if expected == "available":
            raise RuntimeError(f"FAIL: available expected member {endpoint.profile} lost priority to {actual}")
        if outcomes.get(actual) == "available" and expected != "unobserved":
            raise RuntimeError(f"FAIL: target selected healthy fallback {actual}; "
                               f"expected {endpoint.profile} ({expected})")
    verify_running(status, selection, endpoint)


def elapsed(stamps, phase):
    if phase + "_ms" in stamps:
        return stamps[phase + "_ms"] / 1000
    if phase + "_at" in stamps:
        return (moment(stamps[phase + "_at"]) - moment(stamps["started_at"])).total_seconds()
    return None


def check_switch_cleanup(ctx, before, after, stamps):
    try:
        resources = resource_snapshot(ctx)
    except (Exception, KeyboardInterrupt) as exc:
        return None, None, f"Xray resource readback unavailable ({type(exc).__name__})"
    if not after or after.get("switching"):
        return None, resources, "Xray switch completion could not be verified"
    try:
        require(not after["switch_cleanup_pending"], "Xray cleanup still pending")
        chain = after["running_chain"]
        members = after["chains"][chain] if chain else [after["running_profile"]]
        verify_resources(before, resources, len(members), "cutover_at" in stamps,
                         members.index(after["running_profile"]), after["xray_pid"])
    except (RuntimeError, IndexError, KeyError, ValueError) as exc:
        return False, resources, str(exc)
    return True, resources, None


def exercise(ctx, session, old, old_ep, target, target_ep, faults):
    before = ctx.xl("status")
    verify_running(before, old, old_ep)
    resources = resource_snapshot(ctx)
    stamps, windows, snapshots = {}, {}, []
    start, ack, after = None, None, {}
    validation_error = traffic_error = None
    epoch = time.time() - time.monotonic()
    probes = LANProbes(ctx, session.endpoints[:2])

    status_fields = (*PROTECTION, "state", "running_profile", "running_chain", "active_profile",
                     "active_chain", "stored_profile", "xray_pid", "switching", "switch_error",
                     "switch_cleanup_pending", "profile_health", "profile_checked", "profile_probe_kinds",
                     "profile_latency_ms", "active_probe_failures", "failover_events")

    def snapshot(status):
        snapshots.append({key: status.get(key) for key in status_fields}
                         | {"observed_at": epoch + time.monotonic()})

    try:
        for endpoint in faults:
            session.firewall.block(endpoint)
        with probes:
            time.sleep(HOLD)
            start = time.monotonic()
            after = session.command("select", **asdict(target), apply=True)
            ack = time.monotonic()
            snapshot(after)
            require(after["switching"], "FAIL: no controller preparation state")
            require_pid(after, before["xray_pid"])
            verify_running(after, old, old_ep)
            require(Selection.from_status(after) == old, "FAIL: selection persisted before cutover")
            deadline = ack + 25
            while after["switching"]:
                require(time.monotonic() < deadline, "FAIL: timed out waiting for VPN switch")
                time.sleep(0.1)
                after = ctx.xl("status")
                snapshot(after)
                require_pid(after, before["xray_pid"])
                if after["switching"]:
                    verify_running(after, old, old_ep)
                    require(Selection.from_status(after) == old, "FAIL: selection changed during preparation")
            stamps = after.get("switch_timing") or {}
            finish_seen = time.monotonic()
            time.sleep(HOLD)
            probes.finish_measurement()

        settled = ctx.xl("status")
        snapshot(settled)
        try:
            preparation = elapsed(stamps, "prepared")
            require(preparation is not None and preparation >= 0, "FAIL: invalid controller preparation timestamp")
            prepared = start + preparation
            cutover_elapsed = elapsed(stamps, "cutover")
            require(cutover_elapsed is None or cutover_elapsed >= preparation, "FAIL: invalid controller cutover timestamp")
            cutover = (prepared, ack + cutover_elapsed + 0.001) if cutover_elapsed is not None else None
            windows = {
                "acknowledged_at": epoch + ack,
                "earliest_preparation_completion": epoch + prepared,
                "cutover_window": [epoch + bound for bound in cutover] if cutover else None,
                "completion_observed_at": epoch + finish_seen,
            }
            verify_traffic(probes.read(), old_ep.egress, target_ep.egress if target_ep else None,
                           start, ack, prepared, bool(faults), finish_seen, cutover)
        except RuntimeError as exc:
            traffic_error = str(exc)

        require(not after["switch_cleanup_pending"], "FAIL: Xray cleanup still pending")
        actual, actual_ep = (target, target_ep) if target_ep else (old, old_ep)
        verify_target(after, actual, actual_ep)
        require(Selection.from_status(after) == actual and not after["selection_pending"],
                "FAIL: durable selection differs from the running VPN")
        if target_ep:
            require(not after.get("switch_error") and stamps.get("cutover_at"), "FAIL: switch error or missing cutover")
        else:
            require("no target VPN channel" in after.get("switch_error", "") and "cutover_at" not in stamps,
                    "FAIL: unavailable VPN was applied or no error was reported")
            require(after["stored_profile"] == before["stored_profile"], "FAIL: stored profile changed")
        require_pid(settled, before["xray_pid"])
        verify_running(settled, actual, actual_ep)
        require(not settled["switching"] and Selection.from_status(settled) == actual,
                "FAIL: VPN changed during final traffic checks")
        check_guards(ctx, settled)
        ctx.vpn_chain.verify_route(ctx, settled)
        require(traffic_error is None, traffic_error)
    except (Exception, KeyboardInterrupt) as exc:
        validation_error = str(exc)
        raise
    finally:
        with defer_interrupts():
            if start is not None:
                try:
                    after = ctx.xl("status")
                    snapshot(after)
                    stamps = after.get("switch_timing") or stamps
                except (Exception, KeyboardInterrupt) as exc:
                    snapshots.append({"status_error": type(exc).__name__})
            else:
                after = before
            if stamps == before.get("switch_timing"):
                stamps = {}
            cleanup_ok, remaining, resource_error = check_switch_cleanup(ctx, resources, after, stamps)
            firewall_error = None
            try:
                if session.firewall.owned:
                    session.firewall.close()
                else:
                    session.firewall.verify_absent()
            except (Exception, KeyboardInterrupt) as exc:
                firewall_error = str(exc)
            report_switch(probes, old, old_ep, target, target_ep, epoch, start, stamps,
                          cleanup_ok, resources, remaining, resource_error, firewall_error,
                          snapshots, validation_error, windows, traffic_error)
            if validation_error is None:
                require(resource_error is None and firewall_error is None,
                        "FAIL: " + " / ".join(error for error in (resource_error, firewall_error) if error))


def report_switch(probes, old, old_ep, target, target_ep, epoch, start, timing, cleanup_ok,
                  before, after, resource_error, firewall_error, snapshots, validation_error, windows, traffic_error):
    samples = probes.read()
    requests = [s for s in samples if not generator_failed(s)]
    allowed = {old_ep.egress} | ({target_ep.egress} if target_ep else set())
    new = next((s for s in samples if target_ep and s.egress == target_ep.egress and not s.error), None)
    def wire_resources(resources):
        return {key: sorted(val) if isinstance(val, set) else val for key, val in resources.items()} if resources else None

    report = {
        "old": asdict(old), "target": asdict(target), "old_egress": old_ep.egress,
        "new_egress": target_ep.egress if target_ep else None,
        "requested_at": epoch + start if start is not None else None,
        "controller_timing": timing,
        "measurement_windows": windows,
        "preparation_seconds": elapsed(timing, "prepared"),
        "total_seconds": elapsed(timing, "finished"),
        "first_new_egress_at": epoch + new.end if new else None,
        "max_outage_seconds": {
            p: max((gap for _, gap, _ in failure_runs([s for s in requests if s.protocol == p])), default=0.0)
            for p in ("TCP", "UDP")
        },
        "successful_requests": sum(not s.error for s in requests),
        "failed_requests": sum(bool(s.error) for s in requests),
        "probe_generator_errors": len(samples) - len(requests),
        "direct_leaks_or_unexpected_egress": sum(bool(observed_egress(s) - allowed) for s in samples),
        "resources_clean": cleanup_ok,
        "resource_check_error": resource_error,
        "firewall_cleanup_error": firewall_error,
        "resources_before": wire_resources(before),
        "resources_after": wire_resources(after),
        "validation_error": validation_error,
        "traffic_validation_error": traffic_error,
        "status_samples": snapshots,
        "lan_samples": [{**asdict(s), "start": epoch + s.start, "end": epoch + s.end,
                         "scheduled": epoch + s.scheduled if s.scheduled is not None else None} for s in samples],
        "endpoint_controls": [{**s, "start": epoch + s["start"], "end": epoch + s["end"]}
                              for s in probes.controls],
    }
    print("VPN_SWITCH_REPORT", json.dumps(report), flush=True)
