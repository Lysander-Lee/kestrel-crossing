"""Generic multi-node VPS WireGuard manager, onboarding CLI, and Clash subscription sync."""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import http.server
import ipaddress
import json
import os
import re
import secrets
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from contextlib import closing
from pathlib import Path

from .adapters.ssh_runner import NativeSshRunner, SshRunnerError, fetch_host_key, parse_ed25519_host_key


OBSERVATION_TTL = 900
APPROVAL_TTL = 300
NODE_FIELDS = {
    "node_id",
    "provider",
    "region",
    "endpoint",
    "ssh_user",
    "ssh_port",
    "host_key",
    "listen_port",
    "source_cidr",
    "server_address",
    "peer_address",
    "server_public_key",
    "peer_public_key",
    "ipv4_egress",
    "revision",
    "secret_ref",
    "client_key_ref",
}


class NodeError(RuntimeError):
    """Safe, public diagnostic for generic VPS node management."""


def canonical(document) -> bytes:
    return json.dumps(
        document,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def digest(document) -> str:
    return hashlib.sha256(canonical(document)).hexdigest()


def _require(condition, message: str) -> None:
    if not condition:
        raise NodeError(message)


def _token(value, pattern: str) -> bool:
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _wg_key(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError, binascii.Error):
        return False
    return base64.b64encode(raw).decode("ascii") == value and len(raw) == 32 and any(raw)


def _validate_secret_ref(ref) -> None:
    _require(
        isinstance(ref, dict)
        and ref.keys() == {"logical_key_id", "version", "kind", "fingerprint", "custody"}
        and _token(ref["logical_key_id"], r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
        and type(ref["version"]) is int
        and ref["version"] > 0
        and ref["kind"] == "wireguard-private-key"
        and ref["custody"] == "local"
        and (ref["fingerprint"] is None or _token(ref["fingerprint"], r"[a-zA-Z0-9:+/=_-]{1,128}")),
        "A valid local WireGuard SecretRef is required.",
    )


def validate_node_spec(spec: dict) -> None:
    _require(isinstance(spec, dict) and spec.keys() == NODE_FIELDS, "Invalid node specification fields.")
    _require(_token(spec["node_id"], r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}"), "Invalid node ID.")
    _require(_token(spec["provider"], r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31}"), "Invalid provider name.")
    _require(isinstance(spec["region"], str) and len(spec["region"]) <= 64 and "\n" not in spec["region"], "Invalid region label.")
    _require(_token(spec["ssh_user"], r"[a-zA-Z_][a-zA-Z0-9_-]{0,31}"), "Invalid SSH user.")
    _require(type(spec["ssh_port"]) is int and 1 <= spec["ssh_port"] <= 65535, "Invalid SSH port.")
    _require(type(spec["listen_port"]) is int and 1 <= spec["listen_port"] <= 65535, "Invalid WireGuard listen port.")
    _require(type(spec["ipv4_egress"]) is bool, "ipv4_egress must be a boolean.")
    _require(_token(spec["revision"], r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}"), "Invalid configuration revision.")
    try:
        parsed_host_key = parse_ed25519_host_key(spec["host_key"])
    except SshRunnerError as error:
        raise NodeError(str(error)) from None
    _require(parsed_host_key["host_key"] == spec["host_key"], "Canonical OpenSSH Ed25519 host key is required.")
    _require(
        _wg_key(spec["server_public_key"])
        and _wg_key(spec["peer_public_key"])
        and spec["server_public_key"] != spec["peer_public_key"],
        "Two distinct WireGuard public keys are required.",
    )
    try:
        endpoint = ipaddress.IPv4Address(spec["endpoint"])
        source = ipaddress.IPv4Network(spec["source_cidr"], strict=True)
        server = ipaddress.IPv4Interface(spec["server_address"])
        peer = ipaddress.IPv4Interface(spec["peer_address"])
    except (TypeError, ValueError):
        raise NodeError("Invalid IPv4 endpoint, client source, or tunnel address.") from None
    _require(
        str(endpoint) == spec["endpoint"]
        and str(source) == spec["source_cidr"]
        and source.prefixlen in (0, 32)
        and (source.prefixlen == 32 or str(source) == "0.0.0.0/0")
        and not endpoint.is_multicast
        and not (endpoint.is_loopback or endpoint.is_link_local or endpoint.is_unspecified)
        and (
            str(source) == "0.0.0.0/0"
            or not (
                source.network_address.is_multicast
                or source.network_address.is_loopback
                or source.network_address.is_link_local
                or source.network_address.is_unspecified
            )
        ),
        "An explicit public IPv4 endpoint and either a /32 source or 0.0.0.0/0 are required.",
    )
    _require(
        str(server) == spec["server_address"]
        and str(peer) == spec["peer_address"]
        and 24 <= server.network.prefixlen <= 30
        and peer.network.prefixlen == 32
        and peer.ip in server.network
        and peer.ip != server.ip
        and all(
            addr not in (server.network.network_address, server.network.broadcast_address)
            for addr in (server.ip, peer.ip)
        )
        and any(
            server.network.subnet_of(ipaddress.IPv4Network(rng))
            for rng in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        ),
        "Server and peer addresses must be distinct usable hosts inside a private IPv4 tunnel subnet.",
    )
    _validate_secret_ref(spec["secret_ref"])
    _validate_secret_ref(spec["client_key_ref"])


def allocate_subnet(existing_specs: list[dict]) -> tuple[str, str]:
    """Allocate the next unused private /24 tunnel subnet starting at 10.203.218.0/24."""
    used_networks: list[ipaddress.IPv4Network] = []
    for spec in existing_specs:
        raw = spec.get("server_address")
        if isinstance(raw, str):
            try:
                used_networks.append(ipaddress.IPv4Interface(raw).network)
            except ValueError:
                continue

    for second in (203, 204):
        start_third = 218 if second == 203 else 0
        for third in range(start_third, 255):
            candidate = ipaddress.IPv4Network(f"10.{second}.{third}.0/24")
            if not any(candidate.overlaps(used) for used in used_networks):
                return f"10.{second}.{third}.1/24", f"10.{second}.{third}.2/32"
    raise NodeError("No free /24 tunnel subnet remained in 10.203-204.0.0/16.")


def _find_wg_tool() -> str:
    for candidate in (("wg.exe", "wg") if sys.platform == "win32" else ("wg",)):
        found = shutil.which(candidate)
        if found:
            return found
    if sys.platform == "win32":
        default_wg = Path(r"C:\Program Files\WireGuard\wg.exe")
        if default_wg.is_file():
            return str(default_wg)
    raise NodeError("WireGuard CLI (wg) is unavailable. Install WireGuard tools to manage keys.")


def derive_wireguard_pubkey(private_key: bytes) -> str:
    _require(isinstance(private_key, bytes) and len(private_key) == 32 and any(private_key), "Invalid WireGuard key.")
    wg_exe = _find_wg_tool()
    key_b64 = base64.b64encode(private_key).decode("ascii")
    try:
        res = subprocess.run(
            [wg_exe, "pubkey"],
            input=key_b64 + "\n",
            text=True,
            capture_output=True,
            timeout=10,
            check=True,
        )
    except (subprocess.SubprocessError, OSError):
        raise NodeError("Failed to derive WireGuard public key.") from None
    finally:
        del key_b64
    pub = res.stdout.strip()
    _require(_wg_key(pub), "Derived WireGuard public key is invalid.")
    return pub


def generate_wireguard_keypair() -> tuple[bytes, str]:
    """Generate a WireGuard Curve25519 keypair via wg.exe/wg without writing keys to disk."""
    wg_exe = _find_wg_tool()
    try:
        res = subprocess.run([wg_exe, "genkey"], text=True, capture_output=True, timeout=10, check=True)
    except (subprocess.SubprocessError, OSError):
        raise NodeError("Failed to generate WireGuard private key.") from None
    priv_b64 = res.stdout.strip()
    try:
        raw = base64.b64decode(priv_b64, validate=True)
    except (ValueError, binascii.Error):
        raise NodeError("Generated WireGuard private key was invalid.") from None
    finally:
        del priv_b64
    _require(len(raw) == 32 and any(raw), "Generated WireGuard private key was invalid.")
    pub = derive_wireguard_pubkey(raw)
    return raw, pub


def _observed_state(spec: dict, observation: dict) -> dict:
    _require(isinstance(observation, dict) and observation.keys() == {"guest"}, "Incomplete node observation.")
    guest = observation["guest"]
    _require(isinstance(guest, dict) and guest.get("node_id") == spec["node_id"], "Remote node identity mismatch.")
    return {"guest": guest}


def build_node_plan(spec: dict, observation: dict, action: str, *, now: int, implementation_digest: str) -> dict:
    validate_node_spec(spec)
    _require(action in ("install", "uninstall"), "Unsupported node action.")
    _require(_token(implementation_digest, r"[0-9a-f]{64}"), "Missing remote agent implementation digest.")
    _require(isinstance(observation, dict) and observation.keys() == {"observed_at", "guest"}, "Invalid observation.")
    observed_at = observation["observed_at"]
    _require(
        type(observed_at) is int and 0 <= observed_at <= now < observed_at + OBSERVATION_TTL,
        "Node observation expired or has an invalid timestamp.",
    )
    state = _observed_state(spec, {"guest": observation["guest"]})
    _require(not state["guest"].get("pending"), "Target node has an unresolved pending operation.")
    payload = {
        "schema": 1,
        "action": action,
        "spec": spec,
        "observation": {"observed_at": observed_at, **state},
        "expires_at": observed_at + OBSERVATION_TTL,
        "implementation_digest": implementation_digest,
    }
    return json.loads(canonical({**payload, "digest": digest(payload)}))


def _check_node_plan(plan: dict, now: int) -> None:
    _require(isinstance(plan, dict), "Invalid node plan.")
    try:
        expected = build_node_plan(
            plan["spec"],
            plan["observation"],
            plan["action"],
            now=now,
            implementation_digest=plan["implementation_digest"],
        )
    except KeyError:
        raise NodeError("Incomplete node plan.") from None
    _require(plan == expected, "Node plan contents or digest changed.")


def approve_node_plan(plan: dict, expected_digest: str, *, now: int) -> dict:
    _check_node_plan(plan, now)
    _require(expected_digest == plan["digest"], "Approval digest does not match.")
    return {
        "plan_digest": expected_digest,
        "node_id": plan["spec"]["node_id"],
        "approved_at": now,
        "expires_at": min(now + APPROVAL_TTL, plan["expires_at"]),
    }


class NodeJournal:
    """Persist per-node execution intent before SSH dispatch (ADR-005)."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=5)
        db.execute(
            """CREATE TABLE IF NOT EXISTS attempts (
                digest TEXT PRIMARY KEY, target TEXT NOT NULL, status TEXT NOT NULL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS approvals (
                digest TEXT PRIMARY KEY, authorization TEXT NOT NULL
            )"""
        )
        return db

    def record_approval(self, plan: dict, approval: dict) -> None:
        _require(isinstance(approval, dict) and type(approval.get("approved_at")) is int, "Missing explicit approval.")
        _require(
            approval == approve_node_plan(plan, plan["digest"], now=approval["approved_at"]),
            "Invalid node approval.",
        )
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._assert_available(db, plan)
            previous = db.execute("SELECT 1 FROM approvals WHERE digest = ?", (plan["digest"],)).fetchone()
            _require(not previous, "This approval already exists.")
            db.execute("INSERT INTO approvals VALUES (?, ?)", (plan["digest"], canonical(approval).decode("utf-8")))

    def approval(self, plan_digest: str) -> dict:
        with closing(self._connect()) as db:
            row = db.execute("SELECT authorization FROM approvals WHERE digest = ?", (plan_digest,)).fetchone()
        _require(row is not None, "No operator approval was recorded for this plan.")
        return json.loads(row[0])

    def status(self, node_id: str | None = None) -> dict[str, str]:
        with closing(self._connect()) as db:
            if node_id is None:
                return dict(db.execute("SELECT digest, status FROM attempts ORDER BY rowid"))
            return dict(
                db.execute("SELECT digest, status FROM attempts WHERE target = ? ORDER BY rowid", (node_id,))
            )

    def assert_available(self, plan: dict, approval: dict) -> None:
        with closing(self._connect()) as db:
            self._assert_available(db, plan)
            self._assert_approval(db, plan, approval)

    @staticmethod
    def _assert_available(db: sqlite3.Connection, plan: dict) -> None:
        busy = db.execute(
            "SELECT 1 FROM attempts WHERE target = ? AND status = 'pending'",
            (plan["spec"]["node_id"],),
        ).fetchone()
        _require(not busy, "Previous node execution requires manual reconciliation.")
        used = db.execute("SELECT 1 FROM attempts WHERE digest = ?", (plan["digest"],)).fetchone()
        _require(not used, "This node plan has already been dispatched.")

    @staticmethod
    def _assert_approval(db: sqlite3.Connection, plan: dict, approval: dict) -> None:
        row = db.execute("SELECT authorization FROM approvals WHERE digest = ?", (plan["digest"],)).fetchone()
        _require(
            row is not None and row[0] == canonical(approval).decode("utf-8"),
            "No matching operator approval was recorded.",
        )

    def begin(self, plan: dict, approval: dict) -> None:
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._assert_available(db, plan)
            self._assert_approval(db, plan, approval)
            db.execute(
                "INSERT INTO attempts VALUES (?, ?, 'pending')",
                (plan["digest"], plan["spec"]["node_id"]),
            )

    def finish(self, plan: dict, status: str) -> None:
        with closing(self._connect()) as db, db:
            updated = db.execute(
                "UPDATE attempts SET status = ? WHERE digest = ? AND status = 'pending'",
                (status, plan["digest"]),
            ).rowcount
            _require(updated == 1, "Node journal requires reconciliation.")


def execute_node_plan(plan: dict, approval: dict, runner, journal: NodeJournal, resolve_secret, *, clock=time.time) -> str:
    now = int(clock())
    _check_node_plan(plan, now)
    _require(isinstance(approval, dict) and type(approval.get("approved_at")) is int, "Missing explicit approval.")
    approved_at = approval["approved_at"]
    _require(
        approval == approve_node_plan(plan, plan["digest"], now=approved_at)
        and approved_at <= now < approval["expires_at"],
        "Node approval is invalid or expired.",
    )
    _require(runner.implementation_digest == plan["implementation_digest"], "Remote agent implementation changed.")
    journal.assert_available(plan, approval)
    spec = plan["spec"]
    baseline = {"guest": plan["observation"]["guest"]}
    try:
        actual = _observed_state(spec, {"guest": runner.observe(spec)})
    except SshRunnerError as error:
        raise NodeError(str(error)) from None
    _require(actual == baseline, "Node observation changed. Prepare a new plan.")
    _require(int(clock()) < approval["expires_at"], "Node approval expired during observation.")
    try:
        key = resolve_secret(spec["secret_ref"]) if plan["action"] == "install" else None
    except Exception:
        raise NodeError("Node secret reference could not be resolved.") from None
    if plan["action"] == "install":
        _require(isinstance(key, bytes) and len(key) == 32 and any(key), "Node WireGuard secret has an invalid format.")
    _require(int(clock()) < approval["expires_at"], "Node approval expired before dispatch.")
    journal.begin(plan, approval)
    if int(clock()) >= approval["expires_at"]:
        journal.finish(plan, "expired")
        raise NodeError("Node approval expired before dispatch.")
    try:
        outcome = runner.mutate(plan, key)
        status = outcome["status"]
        if status not in ("applied", "rolled_back"):
            raise NodeError("Deployment result is unconfirmed.")
        observed_after = _observed_state(spec, {"guest": runner.observe(spec)})
        if observed_after != {"guest": outcome["baseline"]}:
            raise NodeError("Post-deployment observation differs from the receipt.")
        if status == "rolled_back" and observed_after != baseline:
            raise NodeError("Rollback did not restore the approved baseline.")
        journal.finish(plan, status)
    except Exception:
        raise NodeError("Node outcome is unknown. Writes paused; obtain a fresh read-only observation.") from None
    finally:
        del key
    return status


def render_multi_node_clash_profile(nodes_with_keys: list[tuple[dict, bytes]]) -> str:
    """Render a standalone, categorized Personal VPN Clash Meta (Mihomo) YAML across all nodes."""
    _require(bool(nodes_with_keys), "At least one node is required to export a Clash profile.")
    seen_names: set[str] = set()
    proxy_blocks: list[str] = []
    node_names: list[str] = []

    for spec, client_private_key in nodes_with_keys:
        validate_node_spec(spec)
        name = spec["node_id"]
        _require(name not in seen_names, f"Duplicate node ID in Clash export: {name}")
        seen_names.add(name)
        _require(
            isinstance(client_private_key, bytes) and len(client_private_key) == 32 and any(client_private_key),
            f"Client WireGuard secret for {name} has an invalid format.",
        )
        peer_ip = str(ipaddress.IPv4Interface(spec["peer_address"]).ip)
        priv_b64 = base64.b64encode(client_private_key).decode("ascii")
        node_names.append(name)
        proxy_blocks.append(
            f'  - name: "{name}"\n'
            "    type: wireguard\n"
            f'    server: {spec["endpoint"]}\n'
            f'    port: {spec["listen_port"]}\n'
            f"    ip: {peer_ip}\n"
            f'    public-key: "{spec["server_public_key"]}"\n'
            f'    private-key: "{priv_b64}"\n'
            "    mtu: 1420\n"
            "    udp: true\n"
            "    remote-dns-resolve: true\n"
            "    dns:\n"
            "      - 1.1.1.1\n"
            "      - 8.8.8.8\n"
        )
        del priv_b64

    select_entries = "".join(f'      - "{name}"\n' for name in node_names)
    return (
        "# Personal VPN Manager - Standalone Multi-Node Clash Meta (Mihomo) Profile\n"
        "# Sensitive: contains local client WireGuard private keys. Do not commit or share.\n"
        "mixed-port: 7897\n"
        "allow-lan: false\n"
        "mode: rule\n"
        "log-level: info\n"
        "ipv6: false\n"
        "dns:\n"
        "  enable: true\n"
        "  enhanced-mode: fake-ip\n"
        "  nameserver:\n"
        "    - 223.5.5.5\n"
        "    - 119.29.29.29\n"
        "  fallback:\n"
        "    - 1.1.1.1\n"
        "    - 8.8.8.8\n"
        "proxies:\n"
        + "".join(proxy_blocks)
        + "proxy-groups:\n"
        '  - name: "Personal VPN"\n'
        "    type: select\n"
        "    proxies:\n"
        '      - "自动测速"\n'
        + select_entries
        + "      - DIRECT\n"
        '  - name: "自动测速"\n'
        "    type: url-test\n"
        '    url: "https://www.gstatic.com/generate_204"\n'
        "    interval: 300\n"
        "    proxies:\n"
        + select_entries
        + "rules:\n"
        "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n"
        "  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n"
        "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n"
        "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n"
        "  - GEOIP,CN,DIRECT\n"
        '  - MATCH,Personal VPN\n'
    )


class ClashSubscriptionServer:
    """Short-lived, token-authenticated localhost Clash subscription server."""

    def __init__(
        self,
        yaml_text: str,
        *,
        port: int = 0,
        token: str | None = None,
        max_requests: int = 5,
    ) -> None:
        _require(type(port) is int and 0 <= port <= 65535, "Invalid loopback port.")
        _require(type(max_requests) is int and max_requests >= 1, "max_requests must be >= 1.")
        self.token = token or secrets.token_hex(32)
        self._payload = yaml_text.encode("utf-8")
        self.max_requests = max_requests
        self.served_count = 0
        self._lock = threading.Lock()
        self.done = threading.Event()

        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):  # noqa: N802
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path not in ("/sub", "/personal-vpn.yaml"):
                    self.send_response(404)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(b"Not Found\n")
                    return
                query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                supplied = (query.get("token") or [""])[0]
                if not hmac.compare_digest(supplied, owner.token):
                    self.send_response(403)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(b"Forbidden\n")
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/yaml; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="personal-vpn.yaml"')
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(owner._payload)))
                self.end_headers()
                self.wfile.write(owner._payload)
                with owner._lock:
                    owner.served_count += 1
                    if owner.served_count >= owner.max_requests:
                        owner.done.set()

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/sub?token={self.token}"

    def start(self) -> ClashSubscriptionServer:
        self._thread.start()
        return self

    def wait(self, timeout: float = 180.0) -> bool:
        return self.done.wait(timeout=timeout)

    def shutdown(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2)


def _secret_store():
    from .adapters.secrets import open_windows_dpapi_store

    if sys.platform != "win32":
        raise NodeError("Local secret store currently requires Windows DPAPI.")
    return open_windows_dpapi_store()


def _resolve_native(ref: dict) -> bytes:
    from .adapters.secrets import SecretRef

    return _secret_store().get(SecretRef(**ref))


def _store_native(ref_dict: dict, secret_bytes: bytes) -> None:
    from .adapters.secrets import SecretRef

    store = _secret_store()
    ref = SecretRef(**ref_dict)
    store.put_pending(ref, secret_bytes)
    store.commit(ref)


def _private_directory(path: Path) -> Path:
    path = path.absolute()
    if sys.platform == "win32":
        from .adapters.secrets import _WindowsDirectory

        try:
            return _WindowsDirectory(path).path
        except Exception:
            raise NodeError("A private, local Windows directory is required.") from None
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    _require(
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.geteuid()
        and stat.S_IMODE(info.st_mode) == 0o700
        and path == path.resolve(),
        "A local directory owned by the operator with mode 0700 is required.",
    )
    return path


def _safe_file(root: Path, *parts: str) -> Path:
    path = root.joinpath(*parts)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return path
    _require(
        stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and not getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0),
        "Node workspace entry must be a regular file.",
    )
    return path


def _atomic_write(target: Path, content: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as stream:
        staging = Path(stream.name)
        try:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            os.replace(staging, target)
        finally:
            stream.close()
            staging.unlink(missing_ok=True)


def load_all_node_specs(workspace: Path) -> list[dict]:
    nodes_dir = workspace / "nodes"
    if not nodes_dir.is_dir():
        return []
    specs: list[dict] = []
    for spec_path in sorted(nodes_dir.glob("*/spec.json")):
        if spec_path.is_symlink() or not spec_path.is_file():
            continue
        spec = json.loads(spec_path.read_text(encoding="utf-8"))
        validate_node_spec(spec)
        if spec_path.parent.name == spec["node_id"]:
            specs.append(spec)
    return specs


def export_clash_to_workspace(
    workspace: Path,
    *,
    output_name: str = "personal-vpn-clash.yaml",
    resolve_secret=None,
) -> Path:
    resolver = resolve_secret or _resolve_native
    _require(_token(output_name, r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}"), "Invalid Clash output filename.")
    root = _private_directory(workspace)
    specs = load_all_node_specs(root)
    _require(bool(specs), "No nodes are registered in this workspace yet.")
    pairs: list[tuple[dict, bytes]] = []
    try:
        for spec in specs:
            pairs.append((spec, resolver(spec["client_key_ref"])))
        yaml_text = render_multi_node_clash_profile(pairs)
    finally:
        pairs.clear()
    target = _safe_file(root, output_name)
    _atomic_write(target, yaml_text.encode("utf-8"))
    return target


def onboard_node(
    workspace: Path,
    *,
    node_id: str,
    endpoint: str,
    ssh_user: str = "root",
    ssh_port: int = 22,
    provider: str = "manual",
    region: str = "",
    listen_port: int = 51820,
    source_cidr: str = "0.0.0.0/0",
    ipv4_egress: bool = True,
    host_key: str | None = None,
    do_fetch_host_key: bool = False,
    client_key_id: str = "lab01-windows-client",
    client_key_version: int = 1,
    revision: str | None = None,
    generate_keypair=None,
    store_secret=None,
    resolve_secret=None,
    derive_pubkey=None,
    host_key_fetcher=None,
) -> dict:
    """Create a new node specification with auto-allocated subnet and DPAPI-managed keys."""
    generate_keypair = generate_keypair or generate_wireguard_keypair
    store_secret = store_secret or _store_native
    resolve_secret = resolve_secret or _resolve_native
    derive_pubkey = derive_pubkey or derive_wireguard_pubkey
    host_key_fetcher = host_key_fetcher or fetch_host_key
    root = _private_directory(workspace)
    nodes_root = _private_directory(root / "nodes")
    node_dir = nodes_root / node_id
    _require(not (node_dir / "spec.json").exists(), f"Node '{node_id}' already exists in workspace.")

    resolved_host_key = host_key
    if not resolved_host_key:
        _require(do_fetch_host_key, "Provide --host-key or pass --fetch-host-key to scan the SSH Ed25519 key.")
        scanned = host_key_fetcher(endpoint, ssh_port=ssh_port)
        resolved_host_key = scanned["host_key"]

    client_key_ref = {
        "logical_key_id": client_key_id,
        "version": client_key_version,
        "kind": "wireguard-private-key",
        "fingerprint": None,
        "custody": "local",
    }
    try:
        client_priv = resolve_secret(client_key_ref)
        peer_public_key = derive_pubkey(client_priv)
    except Exception:
        client_priv, peer_public_key = generate_keypair()
        try:
            store_secret(client_key_ref, client_priv)
        finally:
            del client_priv
    else:
        del client_priv

    existing = load_all_node_specs(root)
    server_address, peer_address = allocate_subnet(existing)

    server_key_ref = {
        "logical_key_id": f"{node_id}-server",
        "version": 1,
        "kind": "wireguard-private-key",
        "fingerprint": None,
        "custody": "local",
    }
    server_priv, server_public_key = generate_keypair()
    try:
        store_secret(server_key_ref, server_priv)
    finally:
        del server_priv

    spec = {
        "node_id": node_id,
        "provider": provider,
        "region": region,
        "endpoint": endpoint,
        "ssh_user": ssh_user,
        "ssh_port": ssh_port,
        "host_key": resolved_host_key,
        "listen_port": listen_port,
        "source_cidr": source_cidr,
        "server_address": server_address,
        "peer_address": peer_address,
        "server_public_key": server_public_key,
        "peer_public_key": peer_public_key,
        "ipv4_egress": ipv4_egress,
        "revision": revision or f"{node_id}-v1",
        "secret_ref": server_key_ref,
        "client_key_ref": client_key_ref,
    }
    validate_node_spec(spec)
    node_dir = _private_directory(node_dir)
    _atomic_write(_safe_file(node_dir, "spec.json"), canonical(spec) + b"\n")
    return spec


def import_lab01_workspace(
    workspace: Path,
    lab01_workspace: Path,
    *,
    node_id: str = "vpn-lab-01",
    region: str = "us-west1-a",
    client_key_id: str = "lab01-windows-client",
    client_key_version: int = 1,
) -> dict:
    """Import an existing LAB-01 workspace in read-only fashion into the multi-node workspace."""
    root = _private_directory(workspace)
    src = Path(lab01_workspace)
    src_spec_path = src / "lab01-spec.json"
    _require(src_spec_path.is_file() and not src_spec_path.is_symlink(), "LAB-01 spec file not found.")
    src_spec = json.loads(src_spec_path.read_text(encoding="utf-8"))

    client_key_ref = {
        "logical_key_id": client_key_id,
        "version": client_key_version,
        "kind": "wireguard-private-key",
        "fingerprint": None,
        "custody": "local",
    }
    spec = {
        "node_id": node_id,
        "provider": "gcp",
        "region": region,
        "endpoint": src_spec["endpoint"],
        "ssh_user": src_spec["ssh_user"],
        "ssh_port": 22,
        "host_key": src_spec["host_key"],
        "listen_port": 51820,
        "source_cidr": src_spec["source_cidr"],
        "server_address": src_spec["server_address"],
        "peer_address": src_spec["peer_address"],
        "server_public_key": src_spec["server_public_key"],
        "peer_public_key": src_spec["peer_public_key"],
        "ipv4_egress": bool(src_spec.get("ipv4_egress", False)),
        "revision": src_spec["revision"],
        "secret_ref": src_spec["secret_ref"],
        "client_key_ref": client_key_ref,
    }
    validate_node_spec(spec)
    nodes_root = _private_directory(root / "nodes")
    node_dir = _private_directory(nodes_root / node_id)
    _atomic_write(_safe_file(node_dir, "spec.json"), canonical(spec) + b"\n")

    src_obs_path = src / "lab01-observation.json"
    if src_obs_path.is_file() and not src_obs_path.is_symlink():
        raw_obs = json.loads(src_obs_path.read_text(encoding="utf-8"))
        guest = dict(raw_obs.get("guest") or {})
        guest["node_id"] = node_id
        if "udp_51820" in guest and "udp_port_listening" not in guest:
            guest["udp_port_listening"] = bool(guest["udp_51820"])
        converted = {"observed_at": int(raw_obs["observed_at"]), "guest": guest}
        _atomic_write(_safe_file(node_dir, "observation.json"), canonical(converted) + b"\n")
    return spec


def _bump_revision(current: str) -> str:
    match = re.search(r"([vr])(\d+)$", current)
    if match:
        prefix = current[: match.start(2)]
        return f"{prefix}{int(match.group(2)) + 1}"
    candidate = f"{current}-r2"
    return candidate[:64]


def update_node_spec(
    workspace: Path,
    node_id: str,
    *,
    endpoint: str | None = None,
    ssh_user: str | None = None,
    ssh_port: int | None = None,
    provider: str | None = None,
    region: str | None = None,
    listen_port: int | None = None,
    source_cidr: str | None = None,
    ipv4_egress: bool | None = None,
    host_key: str | None = None,
    revision: str | None = None,
) -> dict:
    """Update an existing node specification in place, bumping revision on deployment changes."""
    root = _private_directory(workspace)
    _require(_token(node_id, r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}"), "Invalid node ID.")
    node_dir = _private_directory(root / "nodes" / node_id)
    spec_path = _safe_file(node_dir, "spec.json")
    _require(spec_path.is_file(), f"Node '{node_id}' does not exist in workspace.")
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    validate_node_spec(spec)

    updated = dict(spec)
    updates = {
        "endpoint": endpoint,
        "ssh_user": ssh_user,
        "ssh_port": ssh_port,
        "provider": provider,
        "region": region,
        "listen_port": listen_port,
        "source_cidr": source_cidr,
        "ipv4_egress": ipv4_egress,
        "host_key": host_key,
    }
    for key, value in updates.items():
        if value is not None:
            updated[key] = value

    deployment_fields = ("endpoint", "ssh_user", "ssh_port", "host_key", "listen_port", "source_cidr", "ipv4_egress")
    config_changed = any(updated[field] != spec[field] for field in deployment_fields)
    if revision is not None:
        updated["revision"] = revision
    elif config_changed:
        updated["revision"] = _bump_revision(spec["revision"])

    validate_node_spec(updated)
    _atomic_write(spec_path, canonical(updated) + b"\n")
    return updated


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage generic multi-node WireGuard VPS infrastructure over native SSH.")
    parser.add_argument("--workspace", type=Path, required=True, help="Private multi-node workspace outside Git repo.")
    commands = parser.add_subparsers(dest="command", required=True)

    add_cmd = commands.add_parser("add", help="Onboard a new generic Linux VPS node.")
    add_cmd.add_argument("--name", required=True, help="Unique node ID, e.g. jp-tokyo-01")
    add_cmd.add_argument("--endpoint", required=True, help="Public IPv4 address of the VPS")
    add_cmd.add_argument("--ssh-user", default="root")
    add_cmd.add_argument("--ssh-port", type=int, default=22)
    add_cmd.add_argument("--provider", default="manual")
    add_cmd.add_argument("--region", default="")
    add_cmd.add_argument("--listen-port", type=int, default=51820)
    add_cmd.add_argument("--source-cidr", default="0.0.0.0/0")
    add_cmd.add_argument("--egress", action=argparse.BooleanOptionalAction, default=True)
    add_cmd.add_argument("--host-key", default=None)
    add_cmd.add_argument("--fetch-host-key", action="store_true")
    add_cmd.add_argument("--client-key-id", default="lab01-windows-client")
    add_cmd.add_argument("--client-key-version", type=int, default=1)
    add_cmd.add_argument("--revision", default=None)

    imp_cmd = commands.add_parser("import-lab01", help="Import an existing LAB-01 workspace node read-only.")
    imp_cmd.add_argument("--from", dest="source_workspace", type=Path, required=True)
    imp_cmd.add_argument("--name", default="vpn-lab-01")
    imp_cmd.add_argument("--region", default="us-west1-a")

    commands.add_parser("list", help="List registered nodes in the workspace.")

    obs_cmd = commands.add_parser("observe", help="Collect read-only remote state over native SSH.")
    obs_cmd.add_argument("node_id")
    obs_cmd.add_argument("--identity-file", required=True)

    plan_cmd = commands.add_parser("plan", help="Build an immutable deployment plan for a node.")
    plan_cmd.add_argument("node_id")
    plan_cmd.add_argument("action", choices=("install", "uninstall"))

    app_cmd = commands.add_parser("approve", help="Approve an exact plan digest for a node.")
    app_cmd.add_argument("node_id")
    app_cmd.add_argument("digest")

    apply_cmd = commands.add_parser("apply", help="Apply an approved plan over native SSH.")
    apply_cmd.add_argument("node_id")
    apply_cmd.add_argument("digest")
    apply_cmd.add_argument("--identity-file", required=True)

    stat_cmd = commands.add_parser("status", help="Show execution journal status.")
    stat_cmd.add_argument("node_id", nargs="?")

    exp_cmd = commands.add_parser("export-clash", help="Export standalone multi-node Personal VPN Clash YAML.")
    exp_cmd.add_argument("--output", default="personal-vpn-clash.yaml")

    srv_cmd = commands.add_parser("serve-clash", help="Start temporary token-gated localhost subscription server.")
    srv_cmd.add_argument("--port", type=int, default=0)
    srv_cmd.add_argument("--timeout", type=float, default=180.0)
    srv_cmd.add_argument("--max-requests", type=int, default=5)

    upd_cmd = commands.add_parser("update", help="Update an existing node specification in place.")
    upd_cmd.add_argument("node_id")
    upd_cmd.add_argument("--endpoint", default=None)
    upd_cmd.add_argument("--ssh-user", default=None)
    upd_cmd.add_argument("--ssh-port", type=int, default=None)
    upd_cmd.add_argument("--provider", default=None)
    upd_cmd.add_argument("--region", default=None)
    upd_cmd.add_argument("--listen-port", type=int, default=None)
    upd_cmd.add_argument("--source-cidr", default=None)
    upd_cmd.add_argument("--egress", action=argparse.BooleanOptionalAction, default=None)
    upd_cmd.add_argument("--host-key", default=None)
    upd_cmd.add_argument("--revision", default=None)

    prb_cmd = commands.add_parser("probe", help="Run zero-network-impact isolated probe & speedtest.")
    prb_cmd.add_argument("node_id")
    prb_cmd.add_argument("--speed-test", action=argparse.BooleanOptionalAction, default=True)
    prb_cmd.add_argument("--interface", dest="interface_name", default=None)

    args = parser.parse_args(argv)
    try:
        repo = Path(__file__).resolve().parents[1]
        _require(
            not args.workspace.resolve().is_relative_to(repo),
            "Use a private operator workspace outside the Git repository.",
        )
        root = _private_directory(args.workspace)
        now = int(time.time())
        journal = NodeJournal(_safe_file(root, "nodes-attempts.sqlite3"))

        def node_dir(node_id: str) -> Path:
            _require(_token(node_id, r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}"), "Invalid node ID.")
            return root / "nodes" / node_id

        def read_node_json(node_id: str, name: str) -> dict:
            return json.loads(_safe_file(node_dir(node_id), name).read_text(encoding="utf-8"))

        def plan_filename(plan_digest: str) -> str:
            _require(_token(plan_digest, r"[0-9a-f]{64}"), "Invalid plan digest.")
            return f"plan-{plan_digest}.json"

        if args.command == "add":
            spec = onboard_node(
                root,
                node_id=args.name,
                endpoint=args.endpoint,
                ssh_user=args.ssh_user,
                ssh_port=args.ssh_port,
                provider=args.provider,
                region=args.region,
                listen_port=args.listen_port,
                source_cidr=args.source_cidr,
                ipv4_egress=args.egress,
                host_key=args.host_key,
                do_fetch_host_key=args.fetch_host_key,
                client_key_id=args.client_key_id,
                client_key_version=args.client_key_version,
                revision=args.revision,
            )
            fp = parse_ed25519_host_key(spec["host_key"])["fingerprint"]
            print(f"Node '{spec['node_id']}' registered ({spec['server_address']}, host fingerprint {fp}).")
        elif args.command == "import-lab01":
            spec = import_lab01_workspace(
                root, args.source_workspace, node_id=args.name, region=args.region
            )
            print(f"Imported '{spec['node_id']}' ({spec['endpoint']}:{spec['listen_port']}) read-only.")
        elif args.command == "list":
            for spec in load_all_node_specs(root):
                print(
                    json.dumps(
                        {
                            "node_id": spec["node_id"],
                            "provider": spec["provider"],
                            "region": spec["region"],
                            "endpoint": f"{spec['endpoint']}:{spec['listen_port']}",
                            "server_address": spec["server_address"],
                            "ipv4_egress": spec["ipv4_egress"],
                            "revision": spec["revision"],
                        },
                        ensure_ascii=False,
                    )
                )
        elif args.command == "observe":
            spec = read_node_json(args.node_id, "spec.json")
            validate_node_spec(spec)
            runner = NativeSshRunner(args.identity_file)
            guest = runner.observe(spec)
            _atomic_write(_safe_file(node_dir(args.node_id), "observation.json"), canonical({"observed_at": now, "guest": guest}) + b"\n")
            print(f"Node '{args.node_id}' observation recorded.")
        elif args.command == "plan":
            spec = read_node_json(args.node_id, "spec.json")
            obs = read_node_json(args.node_id, "observation.json")
            runner = NativeSshRunner()
            plan = build_node_plan(spec, obs, args.action, now=now, implementation_digest=runner.implementation_digest)
            _atomic_write(_safe_file(node_dir(args.node_id), plan_filename(plan["digest"])), canonical(plan) + b"\n")
            print(f"{args.action} on {args.node_id}. Plan SHA-256 {plan['digest']}")
        elif args.command == "approve":
            plan = read_node_json(args.node_id, plan_filename(args.digest))
            approval = approve_node_plan(plan, args.digest, now=now)
            journal.record_approval(plan, approval)
            print(f"Node '{args.node_id}' approval recorded.")
        elif args.command == "apply":
            plan = read_node_json(args.node_id, plan_filename(args.digest))
            approval = journal.approval(args.digest)
            runner = NativeSshRunner(args.identity_file)
            outcome = execute_node_plan(plan, approval, runner, journal, _resolve_native)
            print(outcome)
            if outcome == "rolled_back":
                return 2
        elif args.command == "status":
            print(json.dumps(journal.status(args.node_id), ensure_ascii=True))
        elif args.command == "export-clash":
            target = export_clash_to_workspace(root, output_name=args.output)
            print(f"Multi-node Clash Meta profile exported to {target}")
        elif args.command == "serve-clash":
            specs = load_all_node_specs(root)
            _require(bool(specs), "No nodes are registered in this workspace yet.")
            pairs: list[tuple[dict, bytes]] = []
            try:
                for spec in specs:
                    pairs.append((spec, _resolve_native(spec["client_key_ref"])))
                yaml_text = render_multi_node_clash_profile(pairs)
            finally:
                pairs.clear()
            server = ClashSubscriptionServer(yaml_text, port=args.port, max_requests=args.max_requests).start()
            try:
                print(f"Clash subscription URL (127.0.0.1 only, expires in {int(args.timeout)}s): {server.url}", flush=True)
                server.wait(timeout=args.timeout)
            except KeyboardInterrupt:
                pass
            finally:
                server.shutdown()
        elif args.command == "update":
            updated = update_node_spec(
                root,
                args.node_id,
                endpoint=args.endpoint,
                ssh_user=args.ssh_user,
                ssh_port=args.ssh_port,
                provider=args.provider,
                region=args.region,
                listen_port=args.listen_port,
                source_cidr=args.source_cidr,
                ipv4_egress=args.egress,
                host_key=args.host_key,
                revision=args.revision,
            )
            print(
                f"Node '{updated['node_id']}' updated "
                f"({updated['endpoint']}:{updated['listen_port']}, revision {updated['revision']})."
            )
        elif args.command == "probe":
            from .probe import probe_node, save_probe_result

            spec = read_node_json(args.node_id, "spec.json")
            validate_node_spec(spec)
            client_key = _resolve_native(spec["client_key_ref"])
            try:
                result = probe_node(
                    spec,
                    client_key,
                    speed_test=bool(args.speed_test),
                    interface_name=args.interface_name,
                )
            finally:
                del client_key
            save_probe_result(node_dir(args.node_id), result)
            print(json.dumps(result, ensure_ascii=False))
            if not result.get("ok"):
                return 1
    except (NodeError, SshRunnerError, OSError, ValueError, sqlite3.Error) as error:
        if type(error).__name__ in ("NodeError", "SshRunnerError", "ProbeError") or isinstance(error, (NodeError, SshRunnerError)):
            print(str(error), file=sys.stderr)
        else:
            print("Multi-node workspace or SSH runner could not be used.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
