#!/usr/bin/env python3
"""Discover and run independent HIL scenarios."""
import argparse
import importlib
import json
from pathlib import Path
import signal
import sys
import time
from hil.context import Context

def interrupt(signum, _frame):
    raise KeyboardInterrupt(signal.Signals(signum).name)

def main():
    tests = {}
    for path in sorted((Path(__file__).parent / "hil/tests").glob("*.py")):
        if path.name.startswith("_"):
            continue
        test = importlib.import_module("hil.tests." + path.stem)
        if test.NAME in tests:
            raise RuntimeError("Duplicate test " + test.NAME)
        tests[test.NAME] = test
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
    a = p.parse_args()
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
    if only and any(t.DISRUPTIVE for t in selected) and not a.disruptive:
        p.error("--disruptive required")
    config = json.loads(a.config.read_text()) if a.config.exists() else {}
    a.serial = a.serial or config.get("serial", "27081JEGR16707")
    a.egress = a.egress or config.get("expected_egress")
    a.dns = a.dns or config.get("dns", "104.20.23.154,172.66.147.243")
    if not a.egress:
        p.error("--egress or expected_egress in config required")
    ctx = Context(a)
    signal.signal(signal.SIGTERM, interrupt)
    stage = "environment"
    failed = False
    passed = skipped = 0
    try:
        ctx.discover()
        for t in selected:
            stage = t.NAME
            if t.DISRUPTIVE and not a.disruptive:
                print("SKIP", stage, "(--disruptive required)", flush=True)
                skipped += 1
                continue
            start = time.monotonic()
            ctx.scenario = stage
            print("START", stage, flush=True)
            if t.NEEDS_ROUTE:
                ctx.prepare_test_route()
                if t.NAME != "baseline":
                    ctx.traffic(phase="baseline")
            t.run_test(ctx)
            print("PASS", stage, f"{time.monotonic()-start:.1f}s", flush=True)
            passed += 1
    except (Exception, KeyboardInterrupt) as e:
        print("STOP", stage, str(e), file=sys.stderr)
        failed = True
    finally:
        try:
            ctx.close()
        except (Exception, KeyboardInterrupt) as e:
            print("Cleanup:", e, file=sys.stderr)
            failed = True
    print(f"PASS={passed} SKIP={skipped} FAILED={int(failed)}")
    return int(failed)

if __name__ == "__main__":
    sys.exit(main())
