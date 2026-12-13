#!/usr/bin/env python3
"""Discover and run independent HIL scenarios."""
import argparse
import importlib
import json
import os
from pathlib import Path
import signal
import sys
import time
from hil.context import Context, defer_interrupts
from hil.vpn_chain import VpnChain, verify_usb
from hil.vpn_session import VPNSession, read_rollback, rollback_path

def status_label(label, stream):
    colors = {"START": 96, "PASS": 92, "FAIL": 91, "FAILED": 91,
              "STOP": 91, "ERROR": 91, "SKIP": 93, "WARNING": 93,
              "INCONCLUSIVE": 93, "RESTORED": 95, "CLEANUP": 95}
    key = label.split("=", 1)[0].rstrip(":").upper()
    color = colors.get(key)
    if key == "FAILED" and label == "FAILED=0":
        color = 92
    if color and stream.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb":
        return f"\033[1;{color}m{label}\033[0m"
    return label


def status_print(label, *args, file=None, **kwargs):
    stream = sys.stdout if file is None else file
    print(status_label(label, stream), *args, file=stream, **kwargs)


def interrupt(signum, _frame):
    raise KeyboardInterrupt(signal.Signals(signum).name)

def recover(args):
    path = args.recover_vpn_chain
    try:
        with defer_interrupts():
            data = read_rollback(path)
            if args.serial and args.serial != data["serial"]:
                raise RuntimeError("--serial differs from rollback record")
            args.serial = data["serial"]
            verify_usb(args.serial)
            VPNSession(Context(args), path, data).close()
    except (Exception, KeyboardInterrupt) as e:
        print(f"VPN recovery failed for {path}: {e}", file=sys.stderr)
        return 1
    print(f"VPN rollback completed: {path}", flush=True)
    return 0

def main():
    tests = {}
    for path in sorted((Path(__file__).parent / "hil/tests").glob("*.py")):
        if path.name.startswith("_"):
            continue
        test = importlib.import_module("hil.tests." + path.stem)
        for scenario in getattr(test, "SCENARIOS", (test,)):
            if scenario.NAME in tests:
                raise RuntimeError("Duplicate test " + scenario.NAME)
            tests[scenario.NAME] = scenario
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", nargs="?", choices=["quick", "full", "recovery"], default="full")
    p.add_argument("--list", action="store_true")
    p.add_argument("--all", action="store_true")
    p.add_argument("--only")
    p.add_argument("--exclude", default="")
    p.add_argument("--group")
    p.add_argument("--config", type=Path, default=Path.home() / ".config/xray-lite-gateway/hil.json")
    p.add_argument("--serial")
    p.add_argument("--egress")
    p.add_argument("--dns")
    p.add_argument("--disruptive", action="store_true")
    p.add_argument("--switch-repetitions", type=int, default=1,
                   help="number of alternating switches in vpn_switch_chain_to_chain")
    p.add_argument("--recover-vpn-chain", type=Path, metavar="JOURNAL",
                   help="finish a recorded VPN rollback without running scenarios")
    a = p.parse_args()
    if a.switch_repetitions < 1:
        p.error("--switch-repetitions must be positive")
    if a.recover_vpn_chain:
        if a.list or a.only or a.group or a.all or a.exclude or a.mode != "full" or a.switch_repetitions != 1:
            p.error("--recover-vpn-chain must be used without scenario selection")
        return recover(a)
    ordered = sorted(tests.values(), key=lambda t: (t.ORDER, t.NAME))
    only = a.only.split(",") if a.only else []
    exclude = a.exclude.split(",") if a.exclude else []
    unknown = set(only + exclude) - tests.keys()
    if unknown:
        p.error("unknown tests: " + ", ".join(sorted(unknown)))
    group = a.group or (a.mode if a.mode != "full" and not a.all else None)
    selected = [t for t in ordered if t.NAME not in exclude and
                (t.NAME in only if only else not group or group in t.GROUPS)]
    if not selected:
        p.error("no tests selected")
    if a.list:
        for t in selected:
            print(t.NAME, ",".join(t.GROUPS), "disruptive" if t.DISRUPTIVE else "")
        return 0
    if (only or group == "vpn_switching") and any(t.DISRUPTIVE for t in selected) and not a.disruptive:
        p.error("--disruptive required")
    config = json.loads(a.config.read_text()) if a.config.exists() else {}
    a.serial = a.serial or config.get("serial", "27081JEGR16707")
    pending = rollback_path(a.config)
    if pending.exists() or pending.is_symlink():
        p.error(f"VPN rollback pending; use --recover-vpn-chain '{pending}'")
    chain_selected = any(getattr(t, "NEEDS_VPN_CHAIN", False) for t in selected)
    a.needs_primary = any(t.NEEDS_ROUTE and not getattr(t, "NEEDS_VPN_CHAIN", False)
                          and (a.disruptive or not t.DISRUPTIVE) for t in selected)
    a.legacy_vpn_chain = any(getattr(t, "NEEDS_VPN_CHAIN", False) and
                             not getattr(t, "VPN_SWITCHING", False) for t in selected)
    a.vpn_chain = None
    if chain_selected and a.disruptive:
        if "vpn_chain" in config:
            try:
                a.vpn_chain = VpnChain.from_config(config, a.serial)
            except (KeyError, TypeError, ValueError, RuntimeError) as e:
                p.error(f"invalid vpn_chain config: {e}")
        elif only or group in ("vpn-chain", "vpn_switching"):
            p.error("VPN chain scenarios require vpn_chain config")
    chain_config = config.get("vpn_chain")
    primary = chain_config.get("primary") if isinstance(chain_config, dict) else None
    primary = primary if isinstance(primary, dict) else {}
    a.primary_profile = config.get("primary_profile", primary.get("profile"))
    if a.needs_primary and a.primary_profile is not None and (
            not isinstance(a.primary_profile, str) or not a.primary_profile):
        p.error("primary_profile must name an existing standalone VPN profile")
    a.egress = a.egress or config.get("expected_egress")
    if not a.egress:
        if a.needs_primary and a.primary_profile == primary.get("profile"):
            a.egress = primary.get("egress")
        if not a.egress and a.vpn_chain and not a.needs_primary:
            a.egress = a.vpn_chain.primary.egress
    a.dns = a.dns or config.get("dns", "104.20.23.154,172.66.147.243")
    if not a.egress:
        p.error("--egress or expected_egress in config required")
    ctx = Context(a)
    handlers = {sig: signal.signal(sig, interrupt) for sig in (signal.SIGINT, signal.SIGTERM)}
    stage = "environment"
    failed = False
    passed = skipped = 0
    try:
        ctx.discover()
        for t in selected:
            stage = t.NAME
            if t.DISRUPTIVE and not a.disruptive:
                status_print("SKIP", stage, "(--disruptive required)", flush=True)
                skipped += 1
                continue
            if getattr(t, "NEEDS_VPN_CHAIN", False) and not a.vpn_chain:
                status_print("SKIP", stage, "(vpn_chain config required)", flush=True)
                skipped += 1
                continue
            ctx.check_sudo()
            start = time.monotonic()
            ctx.scenario = stage
            status_print("START", stage, flush=True)
            needs_chain = getattr(t, "NEEDS_VPN_CHAIN", False)
            if t.NEEDS_ROUTE or needs_chain:
                ctx.prepare_test_route(start=t.NEEDS_ROUTE)
            if needs_chain and not getattr(t, "VPN_SWITCHING", False):
                ctx.prepare_vpn_chain()
            if t.NEEDS_ROUTE and t.NAME != "baseline":
                ctx.traffic(phase="baseline")
            t.run_test(ctx)
            ctx.check_sudo()
            status_print("PASS", stage, f"{time.monotonic()-start:.1f}s", flush=True)
            passed += 1
    except (Exception, KeyboardInterrupt) as e:
        status_print("STOP", stage, str(e), file=sys.stderr)
        failed = True
    finally:
        try:
            with defer_interrupts():
                ctx.close()
        except (Exception, KeyboardInterrupt) as e:
            status_print("Cleanup:", e, file=sys.stderr)
            failed = True
        finally:
            for sig, handler in handlers.items():
                signal.signal(sig, handler)
    print(" ".join(status_label(label, sys.stdout) for label in
                   (f"PASS={passed}", f"SKIP={skipped}", f"FAILED={int(failed)}")))
    return int(failed)

if __name__ == "__main__":
    sys.exit(main())
