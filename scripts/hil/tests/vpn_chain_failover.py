from hil.context import require
from hil.vpn_chain import (baseline, check_guards, early_standby, require_pid,
                           verify_prepared_failover, wait_transition)

NAME = "vpn_chain_failover"
GROUPS = ["vpn-chain"]
ORDER = 12
DISRUPTIVE = True
NEEDS_ROUTE = False  # The scenario checks its own route and primary egress before injecting faults.
NEEDS_VPN_CHAIN = True


def run_test(ctx):
    chain, firewall = ctx.a.vpn_chain, ctx.vpn_fault
    primary, backup = chain.primary, chain.backup
    start = baseline(ctx)
    pid = start["xray_pid"]

    def check_traffic(status, endpoint, phase):
        check_guards(ctx, status)
        chain.verify_route(ctx, status)
        ctx.traffic(phase=phase, expected_egress=endpoint.egress)
        current = ctx.xl("status")
        require_pid(current, pid)
        chain.verify_selection(current)
        require(current["running_profile"] == endpoint.profile and current["capture"],
                f"FAIL: {endpoint.profile} did not stay active through {phase} traffic probes")
        print(f"VPN {phase}: {endpoint.profile}, egress={endpoint.egress}, Xray PID={pid}", flush=True)
        return current

    chain.verify_route(ctx, start)
    firewall.block(primary)
    early = early_standby(ctx, start, pid)
    s, event = wait_transition(ctx, start, "failover", backup.profile, pid)
    verify_prepared_failover(start, s, event, primary.profile, early)
    before = check_traffic(s, backup, "failover")

    firewall.block(backup)
    s, _ = wait_transition(ctx, before, "exhausted", "", pid)
    check_guards(ctx, s)
    require("XLG2_CAPTURE" not in ctx.root("iptables -w 5 -t mangle -S").split(),
            "FAIL: IPv4 capture rules remain with the VPN chain exhausted")
    chain.verify_route(ctx, s)
    ctx.traffic(blocked=True)
    before = ctx.xl("status")
    require_pid(before, pid)
    require(before["state"] == "waiting_vpn" and not before["capture"],
            "FAIL: capture resumed while both endpoints were blocked")
    print(f"VPN exhausted: waiting_vpn, TCP/UDP blocked, next hop={ctx.hop}, Xray PID={pid}", flush=True)

    firewall.unblock(backup)
    s, _ = wait_transition(ctx, before, "restored", backup.profile, pid)
    before = check_traffic(s, backup, "restored")

    firewall.unblock(primary)
    s, _ = wait_transition(ctx, before, "failback", primary.profile, pid)
    check_traffic(s, primary, "failback")
    firewall.close()
    require_pid(ctx.xl("status"), pid)
