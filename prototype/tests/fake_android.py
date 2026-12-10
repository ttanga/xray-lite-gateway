#!/usr/bin/env python3
"""Local stand-ins for Android commands. All writes stay in the test directory."""

import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import sys
import time


command = Path(sys.argv[0]).name
args = sys.argv[1:]
root = Path(os.environ["FAKE_ANDROID"])
state_path = root / "kernel.json"
state = json.loads(state_path.read_text())


def save(action):
    state_path.write_text(json.dumps(state))
    with (root / "mutations").open("a") as log:
        log.write(action + "\n")


def ip():
    if args == ["-o", "link", "show", "dev", "wlan0"]:
        print("2: wlan0: <UP,LOWER_UP> mtu 1500")
    elif args == ["-4", "-o", "addr", "show"]:
        print("1: lo inet 127.0.0.1/8 scope host lo")
        print("2: wlan0 inet 192.168.50.2/24 brd 192.168.50.255 scope global wlan0")
        print("3: eth0 inet 192.168.8.2/24 brd 192.168.8.255 scope global eth0")
    elif args == ["-4", "route", "get", "192.168.50.10"]:
        print("192.168.50.10 dev wlan0 table wlan0 src 192.168.50.2")
    elif args == "-4 route get 198.51.100.20 from 192.168.50.10 iif wlan0 mark 0x20000000".split():
        print("local 198.51.100.20 from 192.168.50.10 dev lo table 27222 mark 0x20000000 iif wlan0")
    elif args == ["-4", "rule", "show"]:
        print("\n".join(state["rules"]))
    elif args == ["-4", "route", "show", "table", "all"]:
        print("\n".join(state["routes"]))
    elif args[1:3] == ["rule", "add"] or args[1:3] == ["rule", "del"]:
        assert args[3:] == "pref 8020 iif wlan0 fwmark 0x20000000/0x20000000 lookup 27222".split()
        change(state["rules"], "8020: from all fwmark 0x20000000/0x20000000 iif wlan0 lookup 27222")
    elif args[1:3] == ["route", "add"] or args[1:3] == ["route", "del"]:
        assert args[3:] == "local 0.0.0.0/0 dev lo table 27222".split()
        change(state["routes"], "local default dev lo table 27222 scope host")
    else:
        raise AssertionError(args)


def change(entries, entry):
    if args[2] == "add":
        assert entry not in entries
        entries.append(entry)
    else:
        entries.remove(entry)
    save(" ".join(args))


def restore():
    table_line, *lines, commit = sys.stdin.read().strip().splitlines()
    assert commit == "COMMIT"
    key = command.removesuffix("-restore") + ":" + table_line[1:]
    chains = state[key]
    for line in lines:
        operation, chain, *rest = shlex.split(line)
        if operation == "-N":
            assert chain not in chains
            chains[chain] = []
        elif operation == "-I":
            assert rest[0] == "1"
            chains[chain].insert(0, " ".join(rest[1:]))
        elif operation == "-A":
            chains[chain].append(" ".join(rest))
        elif operation == "-D":
            chains[chain].remove(" ".join(rest))
        elif operation == "-X":
            assert not chains[chain]
            assert all(rule.split()[-1] != chain for rules in chains.values() for rule in rules)
            del chains[chain]
        else:
            raise AssertionError(line)
    if "--test" not in args:
        save(key + " " + "; ".join(lines))


def listen():
    for directory in (root / "proc").iterdir():
        if (directory / "exe").exists():
            print("udp UNCONN 0 0 127.0.0.1:15080 0.0.0.0:*")
            print("tcp LISTEN 0 0 127.0.0.1:15080 0.0.0.0:*")


def start_core():
    if (root / "fail-launch").exists():
        return
    assert args[:2] == ["sh", "-c"]
    proc_root, record, executable, config, profile = args[-5:]
    pid = os.getpid()
    directory = Path(proc_root) / str(pid)
    directory.mkdir()
    try:
        (directory / "stat").write_text(f"{pid} (xray) S " + "0 " * 18 + "10\n")
        (directory / "exe").symlink_to(Path(executable).resolve())
        (directory / "cmdline").write_bytes("\0".join((executable, "run", "-config", config, "")).encode())
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        (root / "child.pid").write_text(str(pid))
        Path(record).write_text(f"{pid} 10 {profile}\n")
        while True:
            time.sleep(1)
    finally:
        shutil.rmtree(directory)


if command == "ip":
    ip()
elif command in {"iptables", "ip6tables"}:
    if args == ["-V"]:
        print("iptables v1.8.11 (legacy)")
    else:
        assert args[:3] == ["-w", "5", "-t"] and args[4:] == ["-S"]
        chains = state[command + ":" + args[3]]
        for chain in chains:
            print(f"-N {chain}" if chain.startswith(("XLG_", "P6A_")) else f"-P {chain} ACCEPT")
        for chain, rules in chains.items():
            for rule in rules:
                print(f"-A {chain} {rule}")
elif command.endswith("tables-restore"):
    restore()
elif command == "id":
    print("0")
elif command == "stat":
    p = Path(args[-1])
    print(f"{p.stat().st_mode & 0o777:o}:0")
elif command == "pidof":
    sys.exit(1)
elif command == "ps":
    print("ARGS")
elif command == "ss":
    listen()
elif command == "setsid":
    start_core()
elif command == "sleep":
    time.sleep(0.12)
elif command == "xray":
    if args == ["version"]:
        print("Xray offline fixture")
    else:
        assert args[:3] == ["run", "-test", "-config"]
        cfg = json.loads(sys.stdin.read() if args[-1] == "stdin:" else Path(args[-1]).read_text())
        assert cfg["inbounds"][0]["settings"]["followRedirect"] is True
        assert [out["protocol"] for out in cfg["outbounds"]] == ["vless"]
elif command == "flock":
    assert args == ["-n", "-x", "9"]
else:
    raise AssertionError(command)
