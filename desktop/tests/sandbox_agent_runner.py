"""Persistent local sandbox runner for embedded SINGBOX_AGENT_PY & WIREGUARD_AGENT_PY.

Invoked by the Rust in-process mock SSH server during offline multi-controller E2E tests.
Reads `{ "agent": "<base64>", "request": <dict> }` from stdin, runs the REAL embedded
agent's `main()` against a persistent sandbox directory, and writes the exact JSON
receipt to stdout (or error JSON to stderr on non-zero exit).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import re
import secrets
import sys
import types
from pathlib import Path


class _FakeFcntl:
    LOCK_EX = 2
    LOCK_NB = 4

    @staticmethod
    def flock(_fd, _op):
        return None


def _load_state(path: Path, default: dict) -> dict:
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    return dict(default)


def _save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, ensure_ascii=True, indent=2), encoding="utf-8")


def _b64u_key_from_bytes(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _derive_reality_pub(priv_b64u: str) -> str:
    # Deterministic synthetic 32-byte base64url public key derived from private key
    digest = hashlib.sha256(b"pvm-sandbox-reality-pub:" + priv_b64u.encode("ascii")).digest()
    return _b64u_key_from_bytes(digest)


def _derive_wg_pub(priv_b64: str) -> str:
    digest = hashlib.sha256(b"pvm-sandbox-wg-pub:" + priv_b64.strip().encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _configure_singbox(mod: types.ModuleType, state_dir: Path, request: dict) -> None:
    root = state_dir / "singbox"
    etc_dir = root / "etc"
    data_dir = root / "var"
    sys_dir = root / "systemd"
    for d in (etc_dir, data_dir, sys_dir):
        d.mkdir(parents=True, exist_ok=True)

    state_file = root / "runtime_state.json"
    state = _load_state(state_file, {"active": False, "hy2_gen_calls": 0, "keygen_calls": 0})

    mod.ETC_DIR = etc_dir
    mod.CONFIG_PATH = etc_dir / "config.json"
    mod.HY2_CERT_PATH = etc_dir / "hy2-cert.pem"
    mod.HY2_KEY_PATH = etc_dir / "hy2-key.pem"
    mod.RULESET_PATH = etc_dir / "pvm-singbox.nft"
    mod.SERVICE_UNIT = sys_dir / mod.SERVICE_NAME
    mod.FIREWALL_UNIT = sys_dir / mod.FIREWALL_SERVICE
    mod.DATA_DIR = data_dir
    mod.OWNER_PATH = data_dir / "owned.json"
    mod.PENDING_PATH = data_dir / "pending.json"
    mod.LOCK_PATH = str(data_dir / "lock")
    mod.CORE_FILES = (mod.RULESET_PATH, mod.FIREWALL_UNIT, mod.SERVICE_UNIT, mod.CONFIG_PATH)
    mod.HY2_TLS_FILES = (mod.HY2_KEY_PATH, mod.HY2_CERT_PATH)
    mod.ALL_FILES = (*mod.CORE_FILES, *mod.HY2_TLS_FILES)
    mod.fcntl = _FakeFcntl
    mod.find_singbox_binary = lambda: "/usr/local/bin/sing-box"
    mod.ensure_singbox_installed = lambda obs, *, need_openssl: "/usr/local/bin/sing-box"

    def fake_save(path: Path, data: bytes, mode: int, *, overwrite: bool = False):
        if not overwrite and Path(path).exists():
            raise mod.Blocked(f"Refusing to overwrite unexpected path {path}.")
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_bytes(data)

    def fake_run(*args, stdin=None, timeout=20, codes=(0,)):
        cmd = str(args[0])
        if cmd in mod.SINGBOX_BIN_CANDIDATES:
            if len(args) >= 2 and args[1] == "version":
                return "sing-box version 1.14.5\n"
            if len(args) >= 2 and args[1] == "check":
                return ""
        elif cmd == mod.OPENSSL:
            state["hy2_gen_calls"] += 1
            _save_state(state_file, state)
            cert_bytes = f"SYNTHETIC-CERT-{state['hy2_gen_calls']}\n".encode("ascii")
            key_bytes = f"SYNTHETIC-KEY-{state['hy2_gen_calls']}\n".encode("ascii")
            mod.HY2_CERT_PATH.write_bytes(cert_bytes)
            mod.HY2_KEY_PATH.write_bytes(key_bytes)
            return ""
        elif cmd == mod.SYSTEMCTL:
            if len(args) >= 2 and args[1] in ("enable", "start", "restart"):
                state["active"] = True
                _save_state(state_file, state)
            elif len(args) >= 2 and args[1] in ("disable", "stop"):
                state["active"] = False
                _save_state(state_file, state)
        elif cmd == mod.SS:
            if state["active"]:
                port = int((request.get("config") or {}).get("listen_port", 443))
                proto = (request.get("config") or {}).get("protocol", "vless-reality")
                if mod.CONFIG_PATH.is_file():
                    try:
                        cfg = json.loads(mod.CONFIG_PATH.read_text(encoding="utf-8"))
                        inb = (cfg.get("inbounds") or [{}])[0]
                        port = int(inb.get("listen_port", port))
                        proto = "hysteria2" if inb.get("type") == "hysteria2" else "vless-reality"
                    except Exception:
                        pass
                if proto == "hysteria2":
                    return f"UNCONN 0 0 *:{port} *:*"
                return f"LISTEN 0 4096 *:{port} *:*"
            return ""
        return ""

    mod.read_owned = lambda path, mode: Path(path).read_bytes()
    mod.require_directory = lambda path, mode: Path(path).mkdir(parents=True, exist_ok=True)
    mod.save = fake_save
    mod.run = fake_run
    mod.machine_id = lambda: "0123456789abcdef0123456789abcdef"
    mod.platform.freedesktop_os_release = lambda: {"ID": "ubuntu", "VERSION_ID": "24.04"}
    mod.package_version = lambda name: "1.0.0"
    mod.singbox_version = lambda path=None: "1.14.5"
    mod.nft_observation = lambda: ("nft-all", "nft-sb" if state["active"] else None)
    mod.unit_state = lambda name: {
        "LoadState": "loaded" if state["active"] else "not-found",
        "ActiveState": "active" if state["active"] else "inactive",
        "UnitFileState": "enabled" if state["active"] else "disabled",
        "FragmentPath": "",
        "DropInPaths": "",
    }
    mod.os.chown = lambda *a, **kw: None
    mod.os.chmod = lambda *a, **kw: None


def _configure_wireguard(mod: types.ModuleType, state_dir: Path, request: dict) -> None:
    root = state_dir / "wireguard"
    wg_dir = root / "etc_wg"
    data_dir = root / "var_wg"
    sys_dir = root / "systemd"
    wg_dir.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    (sys_dir / f"{mod.WG_SERVICE}.d").mkdir(parents=True, exist_ok=True)

    state_file = root / "runtime_state.json"
    state = _load_state(state_file, {"active": False, "genkey_count": 0})
    fwd_file = root / "ip_forward"
    if not fwd_file.is_file():
        fwd_file.write_text("0", encoding="ascii")

    mod.WIREGUARD = wg_dir / "wg0.conf"
    mod.RULESET = wg_dir / "pvm-node.nft"
    mod.FIREWALL_UNIT = sys_dir / mod.FIREWALL_SERVICE
    mod.WG_DROP_IN = sys_dir / f"{mod.WG_SERVICE}.d/20-pvm-node.conf"
    mod.SYSCTL_CONF = root / "99-pvm-node.conf"
    mod.FILES = (mod.RULESET, mod.FIREWALL_UNIT, mod.WG_DROP_IN, mod.WIREGUARD)
    mod.ALL_FILES = (*mod.FILES, mod.SYSCTL_CONF)
    mod.DATA = data_dir
    mod.OWNER = data_dir / "owned.json"
    mod.PENDING = data_dir / "pending.json"
    mod.LOCK = data_dir / "lock"
    mod.FORWARDING = fwd_file
    mod.fcntl = _FakeFcntl

    def fake_save(path: Path, data: bytes, mode: int):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_bytes(data)

    def fake_run(*args, stdin=None, timeout=20, codes=(0,)):
        cmd = str(args[0])
        if cmd == mod.WG:
            if args[1] == "genkey":
                state["genkey_count"] += 1
                _save_state(state_file, state)
                return base64.b64encode(secrets.token_bytes(32)).decode("ascii") + "\n"
            if args[1] == "pubkey":
                return _derive_wg_pub(stdin or "") + "\n"
            if args[1] == "show" and mod.WIREGUARD.is_file():
                priv, peers = mod._parse_existing_wg_conf(mod.WIREGUARD.read_bytes())
                if args[3] == "public-key":
                    return _derive_wg_pub(priv) + "\n"
                if args[3] == "allowed-ips":
                    return "\n".join(f"{p['public_key']}\t{p['allowed_ips']}" for p in peers)
                if args[3] == "listen-port":
                    m = re.search(rb"^ListenPort\s*=\s*(\d+)", mod.WIREGUARD.read_bytes(), re.MULTILINE)
                    return (m.group(1).decode("ascii") if m else "51820") + "\n"
        elif cmd == mod.IP:
            if "route" in args:
                return json.dumps([{"dst": "default", "dev": "eth0", "metric": 100}])
            if "link" in args:
                return json.dumps([{"ifname": "wg0"}]) if state["active"] else "[]"
            if "address" in args:
                if state["active"]:
                    saddr = (request.get("config") or {}).get("server_address", "10.203.10.1/24")
                    if mod.WIREGUARD.is_file():
                        m = re.search(rb"^Address\s*=\s*(\S+)", mod.WIREGUARD.read_bytes(), re.MULTILINE)
                        if m:
                            saddr = m.group(1).decode("ascii")
                    elif mod.OWNER.is_file():
                        ow = json.loads(mod.OWNER.read_text(encoding="utf-8"))
                        saddr = ow.get("config", {}).get("server_address", saddr)
                    ip_part, prefix = saddr.split("/")
                    return json.dumps([{"ifname": "wg0", "addr_info": [{"local": ip_part, "prefixlen": int(prefix)}]}])
                return "[]"
        elif cmd == mod.SYSCTL:
            if "net.ipv4.ip_forward=1" in args:
                fwd_file.write_text("1", encoding="ascii")
            elif "net.ipv4.ip_forward=0" in args:
                fwd_file.write_text("0", encoding="ascii")
        elif cmd == mod.SYSTEMCTL:
            if len(args) >= 2 and args[1] in ("enable", "start", "restart"):
                state["active"] = True
                _save_state(state_file, state)
            elif len(args) >= 2 and args[1] in ("disable", "stop"):
                state["active"] = False
                _save_state(state_file, state)
        elif cmd == "/usr/bin/ss":
            if state["active"]:
                port = int((request.get("config") or {}).get("listen_port", 51820))
                if mod.WIREGUARD.is_file():
                    m = re.search(rb"^ListenPort\s*=\s*(\d+)", mod.WIREGUARD.read_bytes(), re.MULTILINE)
                    if m:
                        port = int(m.group(1))
                elif mod.OWNER.is_file():
                    ow = json.loads(mod.OWNER.read_text(encoding="utf-8"))
                    port = ow.get("config", {}).get("listen_port", port)
                return f"UNCONN 0 0 *:{port} *:*"
            return ""
        elif cmd == "/usr/sbin/modinfo":
            return "/lib/modules/wireguard.ko\n"
        return ""

    mod.read_owned = lambda path, mode: Path(path).read_bytes()
    mod.require_directory = lambda path, mode: Path(path).mkdir(parents=True, exist_ok=True)
    mod.save = fake_save
    mod.run = fake_run
    mod.machine_id = lambda: "0123456789abcdef0123456789abcdef"
    mod.platform.freedesktop_os_release = lambda: {"ID": "ubuntu", "VERSION_ID": "24.04"}
    mod.package_version = lambda name: "1.0.0"
    mod.nft_observation = lambda: ("nft-all", "nft-wg" if state["active"] else None)
    mod.unit_state = lambda name: {
        "LoadState": "loaded" if state["active"] else "not-found",
        "ActiveState": "active" if state["active"] else "inactive",
        "UnitFileState": "enabled" if state["active"] else "disabled",
        "FragmentPath": "",
        "DropInPaths": "",
    }
    mod.os.chown = lambda *a, **kw: None
    mod.os.chmod = lambda *a, **kw: None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", required=True)
    args = parser.parse_args()
    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)

    # Windows host compatibility for Linux-only os calls inside remote agents
    if not hasattr(os, "O_NOFOLLOW"):
        os.O_NOFOLLOW = 0  # type: ignore[attr-defined]
    os.geteuid = lambda: 0  # type: ignore[attr-defined]
    _orig_open = os.open

    def _sandbox_open(path, flags, mode=0o777, *a, **kw):
        if str(path) == "/run/pvm-node.lock":
            path = state_dir / "wireguard" / "var_wg" / "lock"
        return _orig_open(path, flags, mode, *a, **kw)

    os.open = _sandbox_open  # type: ignore[assignment]

    raw_stdin = sys.stdin.buffer.read()
    payload = json.loads(raw_stdin.decode("utf-8"))
    agent_src = base64.b64decode(payload["agent"])
    request = payload["request"]

    is_singbox = b"SINGBOX_BIN_CANDIDATES" in agent_src
    mod_name = "sandbox_singbox_agent" if is_singbox else "sandbox_wireguard_agent"
    mod = types.ModuleType(mod_name)
    exec(compile(agent_src, mod_name + ".py", "exec"), mod.__dict__)

    if is_singbox:
        _configure_singbox(mod, state_dir, request)
    else:
        _configure_wireguard(mod, state_dir, request)

    sys.stdin = io.StringIO(json.dumps(request))
    return int(mod.main())


if __name__ == "__main__":
    raise SystemExit(main())
