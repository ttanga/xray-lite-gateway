#!/usr/bin/env python3

import os
import re
import uuid
import getpass
import tempfile
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl

os.umask(0o077)

def save_private(path, content):
    with tempfile.NamedTemporaryFile(
        mode="w", dir=path.parent, delete=False
    ) as f:
        tmp = Path(f.name)
        f.write(content)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)

def main():
    base = Path.home() / ".config" / "xray-lite-gateway"
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    base.chmod(0o700)

    link = getpass.getpass("Paste VLESS URL: ").strip()
    u = urlsplit(link)

    if u.scheme != "vless":
        raise ValueError("Expected VLESS URL")

    pairs = parse_qsl(u.query, keep_blank_values=True)
    q = dict(pairs)

    if len(q) != len(pairs):
        raise ValueError("Duplicate URL parameters")

    security = q.get("security", "")
    transport = q.get("type", "tcp")
    flow = q.get("flow", "")

    if security not in ("tls", "reality"):
        raise ValueError("Unsupported security")

    if transport not in ("tcp", "raw"):
        raise ValueError("Unsupported transport")

    if q.get("headerType", "none") != "none":
        raise ValueError("Unsupported TCP header")

    if q.get("encryption", "none") != "none":
        raise ValueError("Unsupported encryption")

    if flow not in ("", "xtls-rprx-vision"):
        raise ValueError("Unsupported flow")

    if q.get("allowInsecure", "0") not in ("0", "false"):
        raise ValueError("Insecure TLS is not supported")

    allowed = {
        "security", "type", "flow", "encryption",
        "headerType", "sni", "fp", "pbk", "sid",
        "spx", "allowInsecure", "alpn"
    }

    if set(q) - allowed:
        raise ValueError("Unsupported URL parameters: " + ", ".join(sorted(set(q) - allowed)))

    server = u.hostname or ""
    sni = q.get("sni") or server
    port = u.port or 443

    for host in (server, sni):
        if not re.fullmatch(
            r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?",
            host
        ):
            raise ValueError("Invalid hostname")

    if not 1 <= port <= 65535:
        raise ValueError("Invalid port")

    if u.password is not None:
        raise ValueError("Invalid VLESS credentials")

    user_id = str(uuid.UUID(u.username or ""))

    pbk = q.get("pbk", "")
    sid = q.get("sid", "")

    if security == "reality":
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", pbk):
            raise ValueError("Invalid REALITY public key")

        if not re.fullmatch(r"(?:[0-9a-fA-F]{2}){0,8}", sid):
            raise ValueError("Invalid REALITY short ID")

        if q.get("fp", "chrome") != "chrome":
            raise ValueError("Unsupported REALITY fingerprint")

        if q.get("spx", "") not in ("", "/"):
            raise ValueError("Unsupported spiderX")
    else:
        if pbk or sid or q.get("spx"):
            raise ValueError("Unsupported TLS parameters")

    alpn = q.get("alpn", "")
    fp = q.get("fp", "")

    if alpn and (
        security != "tls" or
        any(x not in ("h2", "http/1.1") for x in alpn.split(","))
    ):
        raise ValueError("Unsupported ALPN")

    if fp not in ("", "chrome"):
        raise ValueError("Unsupported fingerprint")

    profile = {
        "SERVER": server,
        "SERVER_PORT": port,
        "SERVER_NAME": sni,
        "UUID": user_id,
        "SECURITY": security,
        "FLOW": flow,
        "REALITY_PASSWORD": pbk,
        "SHORT_ID": sid,
        "ALPN": alpn,
        "FINGERPRINT": fp,
    }

    save_private(base / "primary.vless", link + "\n")
    save_private(
        base / "primary.conf",
        "".join(f"{k}={v}\n" for k, v in profile.items())
    )

    print("IMPORT OK")
    print("Security:", security)
    print("Transport:", transport)
    print("Profile: primary")
    print("Private directory:", base)

if __name__ == "__main__":
    try:
        main()
    except ValueError as e:
        msg = str(e)
        if msg.startswith(("Unsupported ", "Invalid ", "Expected ", "Duplicate ", "Insecure ")):
            raise SystemExit("IMPORT FAILED: " + msg)
        raise SystemExit("IMPORT FAILED: malformed URL or field")
    except OSError:
        raise SystemExit("IMPORT FAILED: file access error")
