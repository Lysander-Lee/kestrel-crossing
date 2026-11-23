"""Operator-gated first LAB-01 tunnel deployment."""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import stat
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path


TARGET = {"project": "personal-vpn-manager", "zone": "us-west1-a", "name": "vpn-lab-01"}
OBSERVATION_TTL = 900
APPROVAL_TTL = 300
FIELDS = {
    "instance_id", "endpoint", "ssh_user", "host_key", "source_cidr",
    "server_address", "peer_address", "peer_public_key", "server_public_key",
    "revision", "secret_ref",
}


class Lab01Error(RuntimeError):
    """Safe, public diagnostic for an operator."""


def canonical(document) -> bytes:
    return json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(document) -> str:
    return hashlib.sha256(canonical(document)).hexdigest()


def _require(condition, message):
    if not condition:
        raise Lab01Error(message)


def _token(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _key(value, *, ssh=False):
    try:
        encoded = value.removeprefix("ssh-ed25519 ") if ssh else value
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, AttributeError, TypeError, binascii.Error):
        return False
    if base64.b64encode(raw).decode() != encoded:
        return False
    if ssh:
        header = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
        return value.startswith("ssh-ed25519 ") and raw.startswith(header) and len(raw) == len(header) + 32
    return len(raw) == 32 and any(raw)


def validate_spec(spec):
    _require(
        isinstance(spec, dict)
        and FIELDS.issubset(spec.keys())
        and spec.keys() <= (FIELDS | {"ipv4_egress"})
        and type(spec.get("ipv4_egress", False)) is bool,
        "Invalid LAB-01 specification fields.",
    )
    _require(_token(spec["instance_id"], r"[1-9][0-9]{0,19}"), "A stable GCE instance ID is required.")
    _require(_token(spec["ssh_user"], r"[a-zA-Z_][a-zA-Z0-9_-]{0,31}"), "Invalid SSH login name.")
    _require(_key(spec["host_key"], ssh=True), "A verified OpenSSH Ed25519 host public key is required.")
    _require(_token(spec["revision"], r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}"), "Invalid configuration revision.")
    _require(
        _key(spec["server_public_key"]) and _key(spec["peer_public_key"])
        and spec["server_public_key"] != spec["peer_public_key"],
        "Two distinct WireGuard public keys are required.",
    )
    try:
        endpoint = ipaddress.IPv4Address(spec["endpoint"])
        source = ipaddress.IPv4Network(spec["source_cidr"], strict=True)
        server = ipaddress.IPv4Interface(spec["server_address"])
        peer = ipaddress.IPv4Interface(spec["peer_address"])
    except (TypeError, ValueError):
        raise Lab01Error("Invalid IPv4 endpoint, client source or tunnel address.") from None
    _require(
        str(endpoint) == spec["endpoint"] and str(source) == spec["source_cidr"]
        and source.prefixlen == 32 and not endpoint.is_multicast and not source.network_address.is_multicast
        and all(not (address.is_loopback or address.is_link_local or address.is_unspecified)
                for address in (endpoint, source.network_address)),
        "One explicit IPv4 endpoint and one client source /32 are required.",
    )
    _require(
        str(server) == spec["server_address"] and str(peer) == spec["peer_address"]
        and 24 <= server.network.prefixlen <= 30 and peer.network.prefixlen == 32
        and peer.ip in server.network and peer.ip != server.ip
        and all(address not in (server.network.network_address, server.network.broadcast_address)
                for address in (server.ip, peer.ip)),
        "The peer must have one usable address inside the dedicated tunnel subnet.",
    )
    ref = spec["secret_ref"]
    _require(
        isinstance(ref, dict)
        and ref.keys() == {"logical_key_id", "version", "kind", "fingerprint", "custody"}
        and _token(ref["logical_key_id"], r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
        and type(ref["version"]) is int and ref["version"] > 0
        and ref["kind"] == "wireguard-private-key" and ref["custody"] == "local"
        and (ref["fingerprint"] is None or _token(ref["fingerprint"], r"[a-zA-Z0-9:+/=_-]{1,128}")),
        "An active local WireGuard SecretRef is required.",
    )


def _observed_state(spec, observation):
    _require(isinstance(observation, dict) and observation.keys() == {"cloud", "guest"}, "Incomplete observation.")
    cloud = observation["cloud"]
    _require(
        isinstance(cloud, dict) and cloud.keys() == {"id", "endpoint", "can_ip_forward", "network", "subnet"}
        and cloud["id"] == spec["instance_id"] and cloud["endpoint"] == spec["endpoint"]
        and cloud["can_ip_forward"] is False
        and _token(cloud["network"], r"[a-z][a-z0-9-]{0,62}")
        and _token(cloud["subnet"], r"[a-z][a-z0-9-]{0,62}"),
        "The GCE identity, endpoint or forwarding baseline does not match.",
    )
    guest = observation["guest"]
    _require(isinstance(guest, dict) and guest.get("instance_id") == spec["instance_id"], "Guest identity mismatch.")
    return {"cloud": cloud, "guest": guest}


def build_plan(spec, observation, action, *, now, implementation_digest):
    validate_spec(spec)
    _require(action in ("install", "uninstall"), "Unsupported LAB-01 action.")
    _require(_token(implementation_digest, r"[0-9a-f]{64}"), "Missing deployment implementation digest.")
    _require(isinstance(observation, dict) and observation.keys() == {"observed_at", "cloud", "guest"}, "Invalid observation.")
    observed_at = observation["observed_at"]
    _require(
        type(observed_at) is int and 0 <= observed_at <= now < observed_at + OBSERVATION_TTL,
        "LAB-01 observation expired or has an invalid timestamp.",
    )
    state = _observed_state(spec, {key: observation[key] for key in ("cloud", "guest")})
    _require(not state["guest"].get("pending"), "The guest has an unresolved LAB-01 operation.")
    payload = {
        "schema": 1,
        "target": TARGET,
        "action": action,
        "spec": spec,
        "observation": {"observed_at": observed_at, **state},
        "expires_at": observed_at + OBSERVATION_TTL,
        "implementation_digest": implementation_digest,
    }
    return json.loads(canonical({**payload, "digest": digest(payload)}))


def _check_plan(plan, now):
    _require(isinstance(plan, dict), "Invalid LAB-01 plan.")
    try:
        expected = build_plan(
            plan["spec"], plan["observation"], plan["action"],
            now=now, implementation_digest=plan["implementation_digest"],
        )
    except KeyError:
        raise Lab01Error("Incomplete LAB-01 plan.") from None
    _require(plan == expected, "LAB-01 plan contents or digest changed.")


def approve_plan(plan, expected_digest, *, now):
    _check_plan(plan, now)
    _require(expected_digest == plan["digest"], "Approval digest does not match.")
    return {
        "plan_digest": expected_digest,
        "instance_id": plan["spec"]["instance_id"],
        "approved_at": now,
        "expires_at": min(now + APPROVAL_TTL, plan["expires_at"]),
    }


class Journal:
    """Persist execution intent before dispatch and serialize by LAB-01 identity."""

    def __init__(self, path):
        self.path = Path(path)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.execute("""CREATE TABLE IF NOT EXISTS attempts (
            digest TEXT PRIMARY KEY, target TEXT NOT NULL, status TEXT NOT NULL
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS approvals (
            digest TEXT PRIMARY KEY, authorization TEXT NOT NULL
        )""")
        return db

    def record_approval(self, plan, approval):
        _require(isinstance(approval, dict) and type(approval.get("approved_at")) is int, "Missing explicit approval.")
        _require(
            approval == approve_plan(plan, plan["digest"], now=approval["approved_at"]),
            "Invalid LAB-01 approval.",
        )
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._assert_available(db, plan)
            previous = db.execute("SELECT 1 FROM approvals WHERE digest = ?", (plan["digest"],)).fetchone()
            _require(not previous, "This approval already exists.")
            db.execute("INSERT INTO approvals VALUES (?, ?)", (plan["digest"], canonical(approval).decode()))

    def approval(self, plan_digest):
        with closing(self._connect()) as db:
            row = db.execute("SELECT authorization FROM approvals WHERE digest = ?", (plan_digest,)).fetchone()
        _require(row is not None, "No operator approval was recorded for this plan.")
        return json.loads(row[0])

    def status(self, instance_id):
        with closing(self._connect()) as db:
            return dict(db.execute(
                "SELECT digest, status FROM attempts WHERE target = ? ORDER BY rowid", (instance_id,)
            ))

    def assert_available(self, plan, approval):
        with closing(self._connect()) as db:
            self._assert_available(db, plan)
            self._assert_approval(db, plan, approval)

    @staticmethod
    def _assert_available(db, plan):
        busy = db.execute(
            "SELECT 1 FROM attempts WHERE target = ? AND status = 'pending'", (plan["spec"]["instance_id"],)
        ).fetchone()
        _require(not busy, "Previous LAB-01 execution requires manual reconciliation.")
        used = db.execute("SELECT 1 FROM attempts WHERE digest = ?", (plan["digest"],)).fetchone()
        _require(not used, "This LAB-01 plan has already been dispatched.")

    @staticmethod
    def _assert_approval(db, plan, approval):
        row = db.execute("SELECT authorization FROM approvals WHERE digest = ?", (plan["digest"],)).fetchone()
        _require(row is not None and row[0] == canonical(approval).decode(), "No matching operator approval was recorded.")

    def begin(self, plan, approval):
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._assert_available(db, plan)
            self._assert_approval(db, plan, approval)
            db.execute(
                "INSERT INTO attempts VALUES (?, ?, 'pending')", (plan["digest"], plan["spec"]["instance_id"])
            )

    def finish(self, plan, status):
        with closing(self._connect()) as db, db:
            updated = db.execute(
                "UPDATE attempts SET status = ? WHERE digest = ? AND status = 'pending'", (status, plan["digest"])
            ).rowcount
            _require(updated == 1, "LAB-01 journal requires reconciliation.")


def execute_plan(plan, approval, runner, journal, resolve_secret, *, clock=time.time):
    now = int(clock())
    _check_plan(plan, now)
    _require(isinstance(approval, dict) and type(approval.get("approved_at")) is int, "Missing explicit approval.")
    approved_at = approval["approved_at"]
    _require(
        approval == approve_plan(plan, plan["digest"], now=approved_at)
        and approved_at <= now < approval["expires_at"],
        "LAB-01 approval is invalid or expired.",
    )
    _require(runner.implementation_digest == plan["implementation_digest"], "Deployment implementation changed.")
    journal.assert_available(plan, approval)
    spec = plan["spec"]
    baseline = {key: plan["observation"][key] for key in ("cloud", "guest")}
    actual = _observed_state(spec, runner.observe(spec))
    _require(actual == baseline, "LAB-01 observation changed. Prepare a new plan.")
    _require(int(clock()) < approval["expires_at"], "LAB-01 approval expired during observation.")
    try:
        key = resolve_secret(spec["secret_ref"]) if plan["action"] == "install" else None
    except Exception:
        raise Lab01Error("LAB-01 secret reference could not be resolved.") from None
    if plan["action"] == "install":
        _require(isinstance(key, bytes) and len(key) == 32 and any(key), "LAB-01 WireGuard secret has an invalid format.")
    _require(int(clock()) < approval["expires_at"], "LAB-01 approval expired before dispatch.")
    journal.begin(plan, approval)
    if int(clock()) >= approval["expires_at"]:
        journal.finish(plan, "expired")
        raise Lab01Error("LAB-01 approval expired before dispatch.")
    try:
        outcome = runner.mutate(plan, key)
        status = outcome["status"]
        if status not in ("applied", "rolled_back"):
            raise Lab01Error("Deployment result is unconfirmed.")
        observed_after = _observed_state(spec, runner.observe(spec))
        if observed_after != {"cloud": baseline["cloud"], "guest": outcome["baseline"]}:
            raise Lab01Error("Post-deployment observation differs from the receipt.")
        if status == "rolled_back" and observed_after != baseline:
            raise Lab01Error("Rollback did not restore the approved baseline.")
        journal.finish(plan, status)
    except Exception:
        raise Lab01Error("LAB-01 outcome is unknown. Writes paused; obtain a fresh read-only observation.") from None
    finally:
        del key
    return status



def render_clash_profile(spec, client_private_key: bytes, *, name: str = "vpn-lab-01") -> str:
    """Render a standalone Clash Meta (Mihomo) WireGuard profile for local import."""
    validate_spec(spec)
    _require(
        isinstance(client_private_key, bytes) and len(client_private_key) == 32 and any(client_private_key),
        "LAB-01 client WireGuard secret has an invalid format.",
    )
    _require(_token(name, r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}"), "Invalid Clash proxy name.")
    peer_ip = str(ipaddress.IPv4Interface(spec["peer_address"]).ip)
    priv_b64 = base64.b64encode(client_private_key).decode("ascii")
    return (
        "# Personal VPN Manager - Standalone Clash Meta (Mihomo) Profile\n"
        "# Sensitive: contains local client WireGuard private key. Do not commit or share.\n"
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
        f'  - name: "{name}"\n'
        "    type: wireguard\n"
        f'    server: {spec["endpoint"]}\n'
        "    port: 51820\n"
        f"    ip: {peer_ip}\n"
        f'    public-key: "{spec["server_public_key"]}"\n'
        f'    private-key: "{priv_b64}"\n'
        "    mtu: 1420\n"
        "    udp: true\n"
        "    remote-dns-resolve: true\n"
        "    dns:\n"
        "      - 1.1.1.1\n"
        "      - 8.8.8.8\n"
        "proxy-groups:\n"
        '  - name: "Personal VPN"\n'
        "    type: select\n"
        "    proxies:\n"
        f'      - "{name}"\n'
        "      - DIRECT\n"
        "rules:\n"
        "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n"
        "  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n"
        "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n"
        "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n"
        "  - GEOIP,CN,DIRECT\n"
        '  - MATCH,Personal VPN\n'
    )


def _resolve_native(ref):
    from .adapters.secrets import SecretRef, open_windows_dpapi_store

    if sys.platform != "win32":
        raise Lab01Error("LAB-01 currently resolves node references from Windows DPAPI.")
    return open_windows_dpapi_store().get(SecretRef(**ref))


def _private_directory(path):
    path = path.absolute()
    if sys.platform == "win32":
        from .adapters.secrets import _WindowsDirectory

        try:
            return _WindowsDirectory(path).path
        except Exception:
            raise Lab01Error("A private, local Windows directory is required.") from None
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    _require(
        stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700
        and path == path.resolve(),
        "A local directory owned by the operator with mode 0700 is required.",
    )
    return path


def _operator_file(root, name):
    path = root / name
    try:
        info = path.lstat()
    except FileNotFoundError:
        return path
    _require(
        stat.S_ISREG(info.st_mode) and info.st_nlink == 1
        and not getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0),
        "The LAB-01 file must be an ordinary file in the private workspace.",
    )
    return path


def main(argv=None):
    from .adapters.lab01_runner import Lab01Runner

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True, help="Private operator workspace directory")
    parser.add_argument("--ansible", default="/usr/bin/ansible-playbook", help="Absolute Ansible executable path in WSL")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("observe").add_argument("--identity-file", required=True)
    commands.add_parser("plan").add_argument("action", choices=("install", "uninstall"))
    commands.add_parser("approve").add_argument("digest")
    apply = commands.add_parser("apply")
    apply.add_argument("digest")
    apply.add_argument("--identity-file", required=True)
    commands.add_parser("status")
    export_clash = commands.add_parser("export-clash")
    export_clash.add_argument("--client-key-id", default="lab01-windows-client")
    export_clash.add_argument("--client-key-version", type=int, default=1)
    export_clash.add_argument("--output", default="vpn-lab01-clash.yaml")
    args = parser.parse_args(argv)
    try:
        if sys.platform == "win32":
            local_app_data = os.environ.get("LOCALAPPDATA")
            _require(local_app_data, "Windows local application data is unavailable.")
            data_root = _private_directory(Path(local_app_data) / "PersonalVPNManager-lab01")
        else:
            data_root = _private_directory(Path.home() / ".pvm-lab01")
        repo = Path(__file__).resolve().parents[1]
        _require(
            not args.workspace.resolve().is_relative_to(repo),
            "Use a private operator workspace outside the Git repository.",
        )
        root = _private_directory(args.workspace)

        def read(name):
            return json.loads(_operator_file(root, name).read_text(encoding="utf-8"))

        def write(name, document):
            with _operator_file(root, name).open("xb") as stream:
                stream.write(canonical(document) + b"\n")

        def write_observation(document):
            target = _operator_file(root, "lab01-observation.json")
            with tempfile.NamedTemporaryFile(dir=root, delete=False) as stream:
                staging = Path(stream.name)
                try:
                    stream.write(canonical(document) + b"\n")
                    stream.flush()
                    os.fsync(stream.fileno())
                    stream.close()
                    os.replace(staging, target)
                finally:
                    stream.close()
                    staging.unlink(missing_ok=True)

        def plan_name(plan_digest):
            _require(_token(plan_digest, r"[0-9a-f]{64}"), "Invalid plan digest.")
            return f"lab01-plan-{plan_digest}.json"

        now = int(time.time())
        runner = Lab01Runner(getattr(args, "identity_file", None), ansible=args.ansible)
        journal = Journal(_operator_file(data_root, "lab01-attempts.sqlite3"))
        if args.command == "observe":
            spec = read("lab01-spec.json")
            validate_spec(spec)
            observation = _observed_state(spec, runner.observe(spec))
            write_observation({"observed_at": now, **observation})
            print("LAB-01 observation recorded.")
        elif args.command == "plan":
            plan = build_plan(
                read("lab01-spec.json"), read("lab01-observation.json"), args.action,
                now=now, implementation_digest=runner.implementation_digest,
            )
            write(plan_name(plan["digest"]), plan)
            print(f'{args.action} on LAB-01. Plan SHA-256 {plan["digest"]}')
        elif args.command == "approve":
            plan = read(plan_name(args.digest))
            approval = approve_plan(plan, args.digest, now=now)
            journal.record_approval(plan, approval)
            print("LAB-01 approval recorded.")
        elif args.command == "status":
            spec = read("lab01-spec.json")
            validate_spec(spec)
            print(json.dumps(journal.status(spec["instance_id"]), ensure_ascii=True))
        elif args.command == "export-clash":
            spec = read("lab01-spec.json")
            validate_spec(spec)
            _require(_token(args.output, r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}"), "Invalid Clash output filename.")
            client_ref = {
                "logical_key_id": args.client_key_id,
                "version": args.client_key_version,
                "kind": "wireguard-private-key",
                "fingerprint": None,
                "custody": "local",
            }
            try:
                client_key = _resolve_native(client_ref)
            except Exception:
                raise Lab01Error("LAB-01 client secret reference could not be resolved.") from None
            try:
                content = render_clash_profile(spec, client_key)
                target = _operator_file(root, args.output)
                with tempfile.NamedTemporaryFile(dir=root, delete=False) as stream:
                    staging = Path(stream.name)
                    try:
                        stream.write(content.encode("utf-8"))
                        stream.flush()
                        os.fsync(stream.fileno())
                        stream.close()
                        os.replace(staging, target)
                    finally:
                        stream.close()
                        staging.unlink(missing_ok=True)
            finally:
                del client_key
            print(f"Clash Meta profile exported to {target}")
        else:
            plan = read(plan_name(args.digest))
            approval = journal.approval(args.digest)
            outcome = execute_plan(plan, approval, runner, journal, _resolve_native)
            print(outcome)
            if outcome == "rolled_back":
                return 2
    except Lab01Error as error:
        print(str(error), file=sys.stderr)
        return 1
    except (OSError, ValueError, sqlite3.Error):
        print("LAB-01 operator workspace or runner could not be used.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    # Use the same exception types as the runner imported by the canonical module.
    from pvm.lab01 import main as cli_main

    raise SystemExit(cli_main())
