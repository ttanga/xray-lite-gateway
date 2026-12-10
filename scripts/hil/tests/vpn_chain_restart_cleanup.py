from hil.context import require
from hil.vpn_chain import baseline, check_guards, require_pid

NAME = "vpn_chain_restart_cleanup"
GROUPS = ["vpn-chain"]
ORDER = 13
DISRUPTIVE = True
NEEDS_ROUTE = False
NEEDS_VPN_CHAIN = True


def run_test(ctx):
    chain, firewall = ctx.a.vpn_chain, ctx.vpn_fault
    before = baseline(ctx)
    chain.verify_route(ctx, before)
    firewall.block(chain.primary)
    # Only Restart may remove the installed fault before this readback.
    restarting = ctx.xl("restart")
    firewall.verify_absent()
    check_guards(ctx, restarting)
    after = ctx.ready(old=before["xray_pid"], verify_low_latency=True)
    chain.verify_selection(after)
    require(after["running_profile"] == before["running_profile"],
            "FAIL: Restart did not restore the original VPN profile")
    check_guards(ctx, after)
    chain.verify_route(ctx, after)
    ctx.traffic(phase="restart-recovered", expected_egress=chain.primary.egress)
    current = ctx.xl("status")
    require_pid(current, after["xray_pid"])
    require(current["state"] == "running" and current["running_profile"] == before["running_profile"],
            "FAIL: original profile did not stay active through Restart traffic probes")
    firewall.close()
    print(f"VPN restart: HIL firewall removed, egress={chain.primary.egress}, "
          f"Xray PID={before['xray_pid']} → {after['xray_pid']}", flush=True)
