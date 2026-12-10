from hil.context import require
from hil.vpn_chain import baseline, check_guards, early_standby, event_key, require_pid

NAME = "vpn_chain_transient_failure"
GROUPS = ["vpn-chain"]
ORDER = 11
DISRUPTIVE = True
NEEDS_ROUTE = False  # The VPN-chain baseline verifies the preconfigured route.
NEEDS_VPN_CHAIN = True


def run_test(ctx):
    chain, firewall = ctx.vpn_chain, ctx.vpn_fault
    primary = chain.primary
    start = baseline(ctx)
    pid = start["xray_pid"]
    previous_events = {event_key(event) for event in start["failover_events"]}

    def assert_primary(status):
        require_pid(status, pid)
        require(status["state"] == "running" and status["capture"]
                and status["running_profile"] == primary.profile,
                "FAIL: transient primary failure changed the active route")
        require(not any(event_key(event) not in previous_events
                        for event in status["failover_events"]),
                "FAIL: transient primary failure produced a new chain transition")
        check_guards(ctx, status)

    require(start["active_probe_failures"] == 0, "INVALID: primary already has failed probes")
    firewall.block(primary)
    early_standby(ctx, start, pid)
    failed = ctx.xl("status")
    assert_primary(failed)
    require(failed["active_probe_failures"] == 1, "FAIL: expected exactly one failed primary probe")
    failed_at = failed["profile_checked"][primary.profile]
    firewall.unblock(primary)

    def recovered():
        status = ctx.xl("status")
        assert_primary(status)
        require(status["active_probe_failures"] <= 1,
                "FAIL: primary did not recover before its next failed probe")
        return (status["active_probe_failures"] == 0
                and status["profile_health"].get(primary.profile) == "available"
                and status["profile_probe_kinds"].get(primary.profile) == "active"
                and status["profile_checked"].get(primary.profile) != failed_at)

    ctx.wait_for(recovered, 35, "primary recovered after one failed probe")
    chain.verify_route(ctx, ctx.xl("status"))
    ctx.traffic(phase="transient-primary-recovered", expected_egress=primary.egress)
    assert_primary(ctx.xl("status"))
    firewall.close()
    print(f"VPN transient failure: standby checked, primary recovered without switching, Xray PID={pid}",
          flush=True)
