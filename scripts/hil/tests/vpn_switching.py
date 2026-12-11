"""Exercise live VPN changes with overlapping LAN TCP and UDP probes."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
import json
import shlex
from threading import Event, Lock, Thread
import time

from hil.context import ipv4_or_none, require, run
from hil.vpn_chain import check_guards, moment, require_pid
from hil.vpn_session import Selection

CADENCE = 0.25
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
            targets = (self.target, "exhausted") if self.target == "blocked" else (self.target,)
            for key in targets:
                target, target_ep = selections[key]
                faults = {
                    "blocked": [blocked], "exhausted": [blocked, backup], "fallback": [blocked],
                }.get(key, [target_ep])
                exercise(ctx, session, old, old_ep, target, target_ep, faults,
                         release_fault=key not in ("fallback", "blocked", "exhausted"))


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


class LANProbes:
    def __init__(self, ctx):
        self.ctx = ctx
        self.samples = []
        self.lock = Lock()
        self.stop = Event()
        self.worker = Thread(target=self.collect)

    def __enter__(self):
        self.worker.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.worker.join()

    def read(self):
        with self.lock:
            return sorted(self.samples, key=lambda s: s.start)

    def collect(self):
        with ThreadPoolExecutor(max_workers=12) as pool:
            while not self.stop.is_set():
                for protocol in ("TCP", "UDP"):
                    pool.submit(self.probe, protocol)
                self.stop.wait(CADENCE)

    def probe(self, protocol):
        ctx = self.ctx
        start = time.monotonic()
        egress, details = None, {}
        try:
            if protocol == "TCP":
                result = run("curl", "-q", "--noproxy", "*", "-4sS", "--max-time", "1.2", "--write-out",
                             "\nHIL_CURL %{http_code} %{time_connect} %{time_appconnect} %{time_total}",
                             f"https://{ctx.target}/cdn-cgi/trace", check=False, timeout=2)
                ips = [ipv4_or_none(line[3:]) for line in result.stdout.splitlines() if line.startswith("ip=")]
                egress = next((ip for ip in ips if ip), None)
                details["expected egress IP"] = egress
                error = ctx.tcp_result(result, False, details)
            else:
                result = run("dig", "@" + ctx.target, "example.com", "A", "+notcp", "+ignore",
                             "+time=1", "+tries=1", "+short", check=False, timeout=2)
                error = ctx.udp_result(result, False, details)
        except Exception as exc:
            error = str(exc)
        with self.lock:
            self.samples.append(Sample(protocol, start, time.monotonic(), egress, error))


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
        text = ctx.root(f"set -o pipefail; {binary} api {command} -s {server}{flags} | {tags}")
        handlers[command] = set(text.splitlines())
    sockets = ctx.root("ls -1 " + shlex.quote(run_dir)).splitlines()
    rules = json.loads(ctx.root(f"{binary} api lsrules -json -s {server}"))["rules"]
    return {
        "pids": sorted(ctx.pid("xray").split()),
        "inbounds": handlers["lsi"],
        "outbounds": handlers["lso"],
        "sockets": {name for name in sockets if name.startswith("health-") or name.startswith("route.sock")},
        "rules": {rule["ruleTag"]: rule["tag"] for rule in rules},
    }


def verify_resources(before, after, members, changed):
    require(after["pids"] == before["pids"], "FAIL: stray or replaced Xray process")
    probes = after["inbounds"] - {"lan"}
    require(len(probes) == members and all(tag.startswith("health-") for tag in probes),
            "FAIL: unexpected Xray probe inbounds were left behind")
    require(after["inbounds"] == probes | {"lan"}
            and after["outbounds"] == {"block", *("vpn-" + tag.removeprefix("health-") for tag in probes)},
            "FAIL: unexpected Xray outbound resources")
    expected = {tag + ".sock" for tag in probes} | {"route.sock"}
    require(expected <= after["sockets"] <= expected | {name + ".lock" for name in expected},
            "FAIL: unexpected Xray socket or lock files")
    require(set(after["rules"]) == probes | {"lan"}
            and all(after["rules"][tag] == "vpn-" + tag.removeprefix("health-") for tag in probes)
            and after["rules"]["lan"] in after["outbounds"] - {"block"},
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


def verify_failures(protocol, samples, cutover):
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


def verify_traffic(samples, old_egress, new_egress, start, ack, prepared, held_until, finish_seen, cutover):
    allowed = {old_egress, new_egress}
    require(not any(s.egress and s.egress not in allowed for s in samples),
            "FAIL: unexpected egress IP (possible direct leak)")
    guaranteed_end = min(held_until or prepared, prepared)
    require(guaranteed_end - ack >= 1.0, "FAIL: target preparation was not held for at least one second")
    for protocol in ("TCP", "UDP"):
        lane = [s for s in samples if s.protocol == protocol]
        baseline = [s for s in lane if s.end <= start]
        before_cutover = [s for s in lane if s.end <= prepared]
        held = [s for s in before_cutover if s.start >= ack and s.end <= guaranteed_end]
        final = [s for s in lane if s.start >= finish_seen]
        for phase, probes, expected in (("before cutover", before_cutover, old_egress),
                                        ("after switching", final, new_egress or old_egress)):
            require(not any(s.egress and s.egress != expected for s in probes),
                    f"FAIL: unexpected {protocol} egress during {phase}")
        verify_failures(protocol, lane, cutover)
        for phase, probes in (("baseline", baseline), ("held preparation", held), ("after switching", final)):
            require(sum(not s.error for s in probes) >= 2,
                    f"INCONCLUSIVE: fewer than two successful {protocol} probes during {phase}")


def exercise(ctx, session, old, old_ep, target, target_ep, faults, *, release_fault):
    before = ctx.xl("status")
    verify_running(before, old, old_ep)
    resources = resource_snapshot(ctx)
    stamps, windows, snapshots = {}, {}, []
    start, ack, held_until, after = None, None, None, {}
    cleanup_ok = False
    validation_error = None
    epoch = time.time() - time.monotonic()
    probes = LANProbes(ctx)

    def snapshot(status):
        snapshots.append({key: status.get(key) for key in (*PROTECTION, "state", "running_profile",
                         "running_chain", "active_profile", "active_chain", "stored_profile",
                         "xray_pid", "switching", "switch_error", "switch_cleanup_pending")}
                         | {"observed_at": time.time()})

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
            release_at = ack + HOLD
            deadline = ack + 25
            while after["switching"]:
                require(time.monotonic() < deadline, "FAIL: timed out waiting for VPN switch")
                if release_fault and held_until is None and time.monotonic() >= release_at:
                    verify_running(after, old, old_ep)
                    held_until = time.monotonic()
                    session.firewall.unblock(faults[0])
                time.sleep(0.1)
                after = ctx.xl("status")
                snapshot(after)
                require_pid(after, before["xray_pid"])
                if after["switching"]:
                    verify_running(after, old, old_ep)
                    require(Selection.from_status(after) == old, "FAIL: selection changed during preparation")
            stamps = after.get("switch_timing") or {}
            finish_seen = time.monotonic()
            require(not after["switch_cleanup_pending"], "FAIL: Xray cleanup still pending")
            actual, actual_ep = (target, target_ep) if target_ep else (old, old_ep)
            verify_running(after, actual, actual_ep)
            require(Selection.from_status(after) == actual and not after["selection_pending"],
                    "FAIL: durable selection differs from the running VPN")
            if target_ep:
                require(not after.get("switch_error") and stamps.get("cutover_at"), "FAIL: switch error or missing cutover")
            else:
                require("no target VPN channel" in after.get("switch_error", "") and "cutover_at" not in stamps,
                        "FAIL: unavailable VPN was applied or no error was reported")
                require(after["stored_profile"] == before["stored_profile"], "FAIL: stored profile changed")
            check_guards(ctx, after)
            ctx.vpn_chain.verify_route(ctx, after)
            time.sleep(HOLD)
            after_resources = resource_snapshot(ctx)
            member_count = len(after["chains"][actual.name]) if actual.chain else 1
            verify_resources(resources, after_resources, member_count, bool(target_ep))
            cleanup_ok = True

        settled = ctx.xl("status")
        snapshot(settled)
        require_pid(settled, before["xray_pid"])
        verify_running(settled, actual, actual_ep)
        require(not settled["switching"] and Selection.from_status(settled) == actual,
                "FAIL: VPN changed during final traffic checks")
        started = moment(stamps["started_at"])
        prepared = start + (moment(stamps["prepared_at"]) - started).total_seconds()
        cutover = None
        if target_ep:
            latest_cutover = ack + (moment(stamps["cutover_at"]) - started).total_seconds()
            cutover = (prepared, latest_cutover + CADENCE)
        windows = {
            "acknowledged_at": epoch + ack,
            "guaranteed_preparation_until": epoch + min(held_until or prepared, prepared),
            "cutover_window": [epoch + bound for bound in cutover] if cutover else None,
            "completion_observed_at": epoch + finish_seen,
        }
        verify_traffic(probes.read(), old_ep.egress, target_ep.egress if target_ep else None,
                       start, ack, prepared, held_until, finish_seen, cutover)
    except (Exception, KeyboardInterrupt) as exc:
        validation_error = str(exc)
        raise
    finally:
        try:
            session.firewall.close()
        except (Exception, KeyboardInterrupt) as exc:
            validation_error = f"FAIL: firewall cleanup: {exc}"
            raise
        finally:
            report_switch(probes.read(), old, old_ep, target, target_ep,
                          epoch, start, stamps or after.get("switch_timing") or {},
                          cleanup_ok, snapshots, validation_error, windows)


def report_switch(samples, old, old_ep, target, target_ep, epoch, start, timing, cleanup_ok, snapshots,
                  validation_error, windows):
    allowed = {old_ep.egress} | ({target_ep.egress} if target_ep else set())
    new = next((s for s in samples if target_ep and s.egress == target_ep.egress and not s.error), None)
    started = moment(timing["started_at"]) if "started_at" in timing else None
    report = {
        "old": asdict(old), "target": asdict(target), "old_egress": old_ep.egress,
        "new_egress": target_ep.egress if target_ep else None,
        "requested_at": epoch + start if start is not None else None,
        "controller_timing": timing,
        "measurement_windows": windows,
        "preparation_seconds": (moment(timing["prepared_at"]) - started).total_seconds()
        if started and "prepared_at" in timing else None,
        "total_seconds": (moment(timing["finished_at"]) - started).total_seconds()
        if started and "finished_at" in timing else None,
        "first_new_egress_at": epoch + new.end if new else None,
        "max_outage_seconds": {
            p: max((gap for _, gap, _ in failure_runs([s for s in samples if s.protocol == p])), default=0.0)
            for p in ("TCP", "UDP")
        },
        "successful_requests": sum(not s.error for s in samples),
        "failed_requests": sum(bool(s.error) for s in samples),
        "direct_leaks_or_unexpected_egress": sum(bool(s.egress and s.egress not in allowed) for s in samples),
        "resources_clean": cleanup_ok,
        "validation_error": validation_error,
        "status_samples": snapshots,
        "lan_samples": [{**asdict(s), "start": epoch + s.start, "end": epoch + s.end} for s in samples],
    }
    print("VPN_SWITCH_REPORT", json.dumps(report), flush=True)
