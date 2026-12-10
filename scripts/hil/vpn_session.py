from dataclasses import asdict, dataclass
import json
import os
import re
import secrets
import tempfile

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
    require(re.fullmatch(r"hil-[0-9a-f]{24}", name), "invalid rollback test chain name")
    endpoints = [Endpoint.from_config(entry) for entry in data["endpoints"]]
    profiles = [name + "-primary", name + "-backup"]
    require([entry.profile for entry in endpoints] == profiles, "invalid rollback test profiles")
    original = Selection(**data["selection"])
    require(type(original.chain) is bool and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", original.name)
            and original.name not in [name, *profiles], "invalid original Gateway selection")
    for key in ("desired", "autostart"):
        require(type(data[key]) is bool, f"invalid rollback field {key}")
    require(set(data["created"]) <= {name, *profiles} and set(data["firewall"]) <= set(profiles),
            "invalid rollback ownership records")
    return data


class VPNSession:
    def __init__(self, ctx, path, data):
        self.ctx, self.path, self.data = ctx, path, data
        self.selection = Selection(**data["selection"])
        self.endpoints = [Endpoint.from_config(entry) for entry in data["endpoints"]]
        self.firewall = VPNFirewall(ctx, lambda name: self.record("firewall", name))
        self.firewall.attempted.update(ep.rule for ep in self.endpoints if ep.profile in data["firewall"])
        self.firewall.owned = bool(self.firewall.attempted)
        self.prepared = False

    @classmethod
    def begin(cls, ctx, source, status):
        path = rollback_path(ctx.a.config)
        temporary = source.temporary("hil-" + secrets.token_hex(12))
        endpoints = (temporary.primary, temporary.backup)
        require(temporary.name not in status["chains"] and all(ep.profile not in status["profiles"] for ep in endpoints),
                "INVALID: generated VPN chain or profile name already exists")
        selection = Selection.from_status(status)
        require(selection.name, "INVALID: no original Gateway selection to restore")
        data = {
            "version": 1, "serial": ctx.a.serial, "selection": asdict(selection),
            "desired": status["desired_running"], "autostart": status["settings"]["autostart"],
            "chain": temporary.name, "endpoints": [asdict(ep) for ep in endpoints], "created": [], "firewall": [],
        }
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

    def prepare(self, source):
        if self.prepared:
            return
        ctx = self.ctx
        status = ctx.xl("status")
        source.verify_route(ctx, status)
        require(Selection.from_status(status) == self.selection, "INVALID: Gateway selection changed before HIL")
        self.firewall.verify_absent()
        for old, clone in zip((source.primary, source.backup), self.endpoints):
            self.record("created", clone.profile)
            self.command("clone-profile", name=clone.profile, source=old.profile, server=clone.ip, port=clone.port)
        name = self.data["chain"]
        self.record("created", name)
        self.command("chains", name=name, profiles=[ep.profile for ep in self.endpoints], create_only=True)
        selected = self.command("select", name=name, chain=True)
        ctx.vpn_chain.verify_selection(selected, running=False)
        ctx.xl("restart")
        status = ctx.ready(old=status["xray_pid"], verify_low_latency=True)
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
            if Selection.from_status(status) != self.selection:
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
            raise RuntimeError(f"{e}\nVPN chain rollback pending: {self.path}") from e

    def remove_objects(self, status):
        name = self.data["chain"]
        created = set(self.data["created"])
        if name in created and name in status["chains"]:
            require(status["chains"][name] == [ep.profile for ep in self.endpoints],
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
