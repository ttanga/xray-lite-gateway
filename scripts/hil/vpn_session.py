from dataclasses import asdict, dataclass
import json
import os
import re
import secrets
import tempfile
import unicodedata

from hil.context import require
from hil.vpn_chain import Endpoint, VPNFirewall


@dataclass(frozen=True)
class Selection:
    name: str
    chain: bool

    @classmethod
    def from_status(cls, status):
        chain = status["active_chain"]
        return cls(chain or status["active_profile"], bool(chain))


def rollback_path(config):
    return config.with_name(config.name + ".vpn-rollback.json")


def read_rollback(path):
    data = json.loads(path.read_text())
    require(data["version"] == 1 and re.fullmatch(r"[A-Za-z0-9]+", data["serial"]),
            "invalid rollback version or serial")
    name = data["chain"]
    require(name is None or re.fullmatch(r"hil-[0-9a-f]{24}", name), "invalid rollback test chain name")
    endpoints = [Endpoint.from_config(entry) for entry in data["endpoints"]]
    profiles = [name + "-primary", name + "-backup"] if name else []
    chains = {name} if name else set()
    if data.get("switching"):
        require(name, "invalid rollback switching chain")
        profiles.append(name + "-blocked")
        chains.update((name + "-reverse", name + "-fallback"))
    if name is None or data.get("switching") or "stored_profile" in data:
        require(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", data["stored_profile"])
                and data["stored_profile"] not in profiles, "invalid rollback stored profile")
    require([entry.profile for entry in endpoints] == profiles, "invalid rollback test profiles")
    original = Selection(**data["selection"])
    if original.chain:
        valid_name = (0 < len(original.name) <= 128 and original.name == original.name.strip()
                      and all(unicodedata.category(ch) != "Cc" for ch in original.name))
    else:
        valid_name = re.fullmatch(r"[A-Za-z0-9_-]{1,64}", original.name)
    require(type(original.chain) is bool and valid_name
            and original.name not in chains.union(profiles), "invalid original Gateway selection")
    for key in ("desired", "autostart"):
        require(type(data[key]) is bool, f"invalid rollback field {key}")
    require(set(data["created"]) <= chains.union(profiles) and set(data["firewall"]) <= set(profiles),
            "invalid rollback ownership records")
    return data


class VPNSession:
    def __init__(self, ctx, path, data):
        self.ctx, self.path, self.data = ctx, path, data
        self.test_selection = self.selection = Selection(**data["selection"])
        self.endpoints = [Endpoint.from_config(entry) for entry in data["endpoints"]]
        self.firewall = VPNFirewall(ctx, lambda name: self.record("firewall", name))
        self.firewall.attempted.update(ep.rule for ep in self.endpoints if ep.profile in data["firewall"])
        self.firewall.owned = bool(self.firewall.attempted)
        self.prepared = False

    @classmethod
    def begin(cls, ctx, source, status, *, switching=False, preserve_stored=False):
        path = rollback_path(ctx.a.config)
        temporary = source.temporary("hil-" + secrets.token_hex(12)) if source else None
        endpoints = [temporary.primary, temporary.backup] if temporary else []
        name = temporary.name if temporary else None
        chains = {name} if name else set()
        if switching:
            require("switching" in status and status.get("stored_profile"),
                    "INVALID: Controller lacks VPN switching support")
            require(len(status["profiles"]) <= 29 and len(status["chains"]) <= 29,
                    "INVALID: VPN switching needs room for three profiles and three chains")
            backup = temporary.backup
            port = next(p for p in (1, 2, 3) if (backup.ip, p) not in
                        {(ep.ip, ep.port) for ep in endpoints})
            endpoints.append(Endpoint(temporary.name + "-blocked", backup.ip, port, backup.egress))
            chains.update((temporary.name + "-reverse", temporary.name + "-fallback"))
        require(not chains.intersection(status["chains"]) and all(ep.profile not in status["profiles"] for ep in endpoints),
                "INVALID: generated VPN chain or profile name already exists")
        selection = Selection.from_status(status)
        require(selection.name, "INVALID: no original Gateway selection to restore")
        data = {
            "version": 1, "serial": ctx.a.serial, "selection": asdict(selection),
            "desired": status["desired_running"], "autostart": status["settings"]["autostart"],
            "chain": name, "endpoints": [asdict(ep) for ep in endpoints], "created": [], "firewall": [],
        }
        if preserve_stored or switching or not temporary:
            data["stored_profile"] = status["stored_profile"]
        if switching:
            data["switching"] = True
        session = cls(ctx, path, data)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w") as handle:
                session.write(handle, data)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        ctx.vpn_chain = temporary
        return session

    @staticmethod
    def write(handle, data):
        json.dump(data, handle, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())

    def record(self, kind, name):
        entries = self.data[kind]
        if name in entries or (name is None and not entries):
            return
        updated = {**self.data, kind: [] if name is None else [*entries, name]}
        pending = tempfile.NamedTemporaryFile(mode="w", dir=self.path.parent, delete=False)
        try:
            with pending:
                self.write(pending, updated)
            os.replace(pending.name, self.path)
        finally:
            if os.path.exists(pending.name):
                os.unlink(pending.name)
        self.data = updated

    def command(self, command, **data):
        return self.ctx.xl(command, json.dumps(data))

    def select_primary(self, profile, status):
        ctx = self.ctx
        target = Selection(profile, False)
        # Selecting while stopped persists the standalone profile without a
        # live-switch health probe. Stop retains both FORWARD guards.
        if status["desired_running"]:
            ctx.xl("stop")
        selected = self.command("select", **asdict(target))
        require(Selection.from_status(selected) == target and not selected["selection_pending"],
                "FAIL: standalone primary selection readback mismatch")
        if status["desired_running"]:
            ctx.xl("start")
            running = ctx.ready()
            require(running["running_profile"] == profile and not running["running_chain"],
                    "FAIL: standalone primary is not running")
        self.test_selection = target

    def prepare(self, source):
        if self.prepared:
            return
        ctx = self.ctx
        status = ctx.xl("status")
        source.verify_route(ctx, status)
        require(Selection.from_status(status) == self.test_selection, "INVALID: Gateway selection changed before HIL")
        self.firewall.verify_absent()
        sources = [source.primary, source.backup]
        if self.data.get("switching"):
            sources.append(source.backup)
        for old, clone in zip(sources, self.endpoints):
            self.record("created", clone.profile)
            self.command("clone-profile", name=clone.profile, source=old.profile, server=clone.ip, port=clone.port)
        name = self.data["chain"]
        for chain, members in self.chains().items():
            self.record("created", chain)
            self.command("chains", name=chain, profiles=members, create_only=True)
        if self.data.get("switching"):
            self.prepared = True
            return
        selected = self.command("select", name=name, chain=True)
        ctx.vpn_chain.verify_selection(selected, running=False)
        status = ctx.xl("restart")
        status = ctx.wait_switch(status)
        status = ctx.ready(verify_low_latency=True)
        ctx.vpn_chain.verify_selection(status)
        ctx.vpn_chain.verify_route(ctx, status)
        self.prepared = True

    def close(self):
        ctx = self.ctx
        try:
            if self.firewall.owned:
                self.firewall.close()
            else:
                self.firewall.verify_absent()
            ctx.wait_android()
            status = ctx.xl("status")
            stored = self.data.get("stored_profile")
            if stored is not None:
                if status["desired_running"] or status["xray_pid"]:
                    ctx.xl("stop")
                status = self.command("select", name=stored, chain=False)
                if self.selection.chain:
                    status = self.command("select", **asdict(self.selection))
                require(status["stored_profile"] == stored, "RESTORE: stored profile readback mismatch")
            else:
                status = ctx.wait_switch(status, allow_failure=True)
                if Selection.from_status(status) != self.selection:
                    if not self.data["desired"] and status["desired_running"]:
                        ctx.xl("stop")
                    status = self.command("select", **asdict(self.selection))
            require(Selection.from_status(status) == self.selection, "RESTORE: Gateway selection readback mismatch")
            ctx.original_intent = self.data["desired"], self.data["autostart"]
            ctx.restore_intent(wait=False, apply_selection=True)
            status = self.remove_objects(ctx.xl("status"))
            require(Selection.from_status(status) == self.selection, "RESTORE: Gateway selection changed during cleanup")
            ctx.verify_intent(status)
            expected_state = "running" if self.data["desired"] else "stopped"
            require(status["state"] == expected_state and not status["selection_pending"],
                    "RESTORE: Gateway state or applied selection differs from the original")
            self.path.unlink()
        except (Exception, KeyboardInterrupt) as e:
            raise RuntimeError(f"{e}\nVPN rollback pending: {self.path}") from e

    def chains(self):
        name = self.data["chain"]
        if name is None:
            return {}
        profiles = [ep.profile for ep in self.endpoints]
        chains = {name: profiles[:2]}
        if self.data.get("switching"):
            chains[name + "-reverse"] = profiles[1::-1]
            chains[name + "-fallback"] = [profiles[2], profiles[1]]
        return chains

    def remove_objects(self, status):
        created = set(self.data["created"])
        for name, members in self.chains().items():
            if name in created and name in status["chains"]:
                require(status["chains"][name] == members,
                        "RESTORE: temporary VPN chain has unexpected members")
                status = self.command("delete-chain", name=name)
        for endpoint in self.endpoints:
            if endpoint.profile in created and endpoint.profile in status["profiles"]:
                require(status["profile_servers"].get(endpoint.profile) == endpoint.ip
                        and status["profile_ports"].get(endpoint.profile) == endpoint.port,
                        "RESTORE: temporary VPN profile has an unexpected endpoint")
                status = self.command("delete", name=endpoint.profile)
        status = self.ctx.xl("status")
        remaining = created & (set(status["profiles"]) | set(status["chains"]))
        require(not remaining, f"RESTORE: test profiles or chain remain: {', '.join(sorted(remaining))}")
        return status
