"""Measure LAN probe variability while each VPN serves traffic on its own."""
import json
import math
from statistics import mean
import time

from hil.context import require
from hil.tests.vpn_switching import LANProbes, generator_failed, observed_egress, prepare_running, verify_running
from hil.vpn_chain import check_guards, require_pid
from hil.vpn_session import Selection

NAME = "vpn_switch_baseline"
GROUPS = ("vpn_switching",)
ORDER = 19
DISRUPTIVE = True
NEEDS_ROUTE = False
NEEDS_VPN_CHAIN = True
VPN_SWITCHING = True
DURATION = 120
STATUS_INTERVAL = 2


def summarize(samples, expected_egress):
    latencies = []
    unexpected_ips = set()
    longest_failure_run = failure_run = 0
    requests = [sample for sample in samples if not generator_failed(sample)]
    for sample in sorted(requests, key=lambda sample: sample.start):
        unexpected = observed_egress(sample) - {expected_egress}
        unexpected_ips.update(unexpected)
        if sample.error or unexpected:
            failure_run += 1
            longest_failure_run = max(longest_failure_run, failure_run)
        else:
            failure_run = 0
            latencies.append((sample.end - sample.start) * 1000)

    latencies.sort()
    successes = len(latencies)
    failures = len(requests) - successes
    return {
        "successful_requests": successes,
        "failed_requests": failures,
        "error_percent": 100 * failures / len(requests) if requests else None,
        "probe_generator_errors": len(samples) - len(requests),
        "mean_ms": mean(latencies) if successes else None,
        "p95_ms": latencies[math.ceil(0.95 * successes) - 1] if successes else None,
        "p99_ms": latencies[math.ceil(0.99 * successes) - 1] if successes else None,
        "max_ms": latencies[-1] if successes else None,
        "max_consecutive_failures": longest_failure_run,
        "unexpected_egress_ips": sorted(unexpected_ips),
    }


def measure(ctx, selection, endpoint, pid):
    def verify():
        status = ctx.xl("status")
        require_pid(status, pid)
        verify_running(status, selection, endpoint)
        require(not status["switching"], "FAIL: Gateway switched VPN during baseline")
        return status

    verify()
    start = time.monotonic()
    deadline = start + DURATION
    with LANProbes(ctx) as probes:
        while (remaining := deadline - time.monotonic()) > 0:
            time.sleep(min(STATUS_INTERVAL, remaining))
            if time.monotonic() < deadline:
                verify()
    status = verify()
    check_guards(ctx, status)
    ctx.vpn_chain.verify_route(ctx, status)

    observed = [sample for sample in probes.read() if start <= sample.start < deadline]
    reports = {}
    for protocol in ("TCP", "UDP"):
        samples = [sample for sample in observed if sample.protocol == protocol]
        require(samples, f"FAIL: no {protocol} probes recorded for {endpoint.profile}")
        reports[protocol] = summarize(samples, endpoint.egress)
    print("VPN_SWITCH_BASELINE_REPORT", json.dumps({
        "profile": endpoint.profile,
        "expected_egress": endpoint.egress,
        "duration_seconds": DURATION,
        "xray_pid": pid,
        "protocols": reports,
    }), flush=True)
    require(not any(generator_failed(s) for s in observed),
            "INCONCLUSIVE: probe generator failed during baseline")
    return reports["TCP"]["unexpected_egress_ips"]


def run_test(ctx):
    unexpected_ips = set()
    with ctx.vpn_switch_session() as session:
        pid = None
        for endpoint in session.endpoints[:2]:
            selection = Selection(endpoint.profile, False)
            status = prepare_running(ctx, session, selection, endpoint)
            if pid is None:
                pid = status["xray_pid"]
            require_pid(status, pid)
            unexpected_ips.update(measure(ctx, selection, endpoint, pid))
    require(not unexpected_ips, f"FAIL: unexpected VPN egress IPs: {', '.join(sorted(unexpected_ips))}")
