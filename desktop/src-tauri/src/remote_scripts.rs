// Auto-generated native Rust module embedding clean remote agent scripts.
// Replaces static .py asset embedding to avoid transparent file-encryption headers at compile time.

pub const SINGBOX_AGENT_PY: &[u8] = br#####"#!/usr/bin/python3
"""Zero-dependency Linux VPS sing-box convergence agent (VLESS+Reality & Hysteria2).

Runs on Ubuntu 22.04/24.04 or Debian 12 over native OpenSSH stdin payload.
Never echoes private keys, UUIDs, or passwords to stdout or stderr.
"""

from __future__ import annotations

import base64
import binascii
try:
    import fcntl
except ImportError:  # pragma: no cover - Windows test host compatibility
    fcntl = None  # type: ignore[assignment]
import hashlib
import ipaddress
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path


NFT = "/usr/sbin/nft"
SYSTEMCTL = "/usr/bin/systemctl"
APT = "/usr/bin/apt-get"
SS = "/usr/bin/ss"
OPENSSL = "/usr/bin/openssl"
SINGBOX_BIN_CANDIDATES = ("/usr/local/bin/sing-box", "/usr/bin/sing-box")
SINGBOX_PINNED_VERSION = "1.14.5"

SERVICE_NAME = "pvm-singbox.service"
FIREWALL_SERVICE = "pvm-singbox-firewall.service"
FIREWALL_TABLE = "pvm_singbox"

ETC_DIR = Path("/etc/pvm-singbox")
CONFIG_PATH = ETC_DIR / "config.json"
HY2_CERT_PATH = ETC_DIR / "hy2-cert.pem"
HY2_KEY_PATH = ETC_DIR / "hy2-key.pem"
RULESET_PATH = ETC_DIR / "pvm-singbox.nft"
SERVICE_UNIT = Path("/etc/systemd/system") / SERVICE_NAME
FIREWALL_UNIT = Path("/etc/systemd/system") / FIREWALL_SERVICE

DATA_DIR = Path("/var/lib/pvm-singbox")
OWNER_PATH = DATA_DIR / "owned.json"
PENDING_PATH = DATA_DIR / "pending.json"
LOCK_PATH = "/run/pvm-singbox.lock"
MACHINE_ID = Path("/etc/machine-id")

CORE_FILES = (RULESET_PATH, FIREWALL_UNIT, SERVICE_UNIT, CONFIG_PATH)
HY2_TLS_FILES = (HY2_KEY_PATH, HY2_CERT_PATH)
ALL_FILES = (*CORE_FILES, *HY2_TLS_FILES)

SUPPORTED_OS = {("ubuntu", "22.04"), ("ubuntu", "24.04"), ("debian", "12")}
SUPPORTED_PROTOCOLS = ("vless-reality", "hysteria2")
SCHEMA = 2
SUPPORTED_SCHEMAS = (1, 2)

_P25519 = (1 << 255) - 19
_A24 = 121665


class Blocked(RuntimeError):
    """Failed precondition or unknown native state requiring reconciliation."""


class NativeFailure(RuntimeError):
    """Deterministic native failure safe to roll back."""


def run(*args, stdin=None, timeout=20, codes=(0,)):
    result = subprocess.run(
        args,
        input=stdin,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode not in codes:
        raise NativeFailure(f"Command failed: {args[0]} (exit {result.returncode})")
    return result.stdout


def text_json(data) -> bytes:
    return (json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def pretty_json(data) -> bytes:
    return (json.dumps(data, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode("utf-8")


def snapshot_hash(data) -> str:
    return hashlib.sha256(text_json(data)).hexdigest()


def machine_id() -> str:
    raw = MACHINE_ID.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{32}", raw):
        raise Blocked("Could not read a valid Linux /etc/machine-id.")
    return raw


def _b64url_decode_32(raw: str) -> bytes:
    if not isinstance(raw, str) or not raw or "=" in raw:
        raise Blocked("Invalid base64url 32-byte Reality key.")
    padded = raw + "=" * (-len(raw) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded)
    except (ValueError, binascii.Error) as err:
        raise Blocked("Malformed base64url Reality key.") from err
    if base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=") != raw or len(decoded) != 32 or not any(decoded):
        raise Blocked("Reality key must be 32 non-zero bytes in unpadded base64url.")
    return decoded


def _x25519_public(scalar_bytes: bytes) -> bytes:
    clamp = bytearray(scalar_bytes)
    clamp[0] &= 248
    clamp[31] = (clamp[31] & 127) | 64
    k = int.from_bytes(clamp, "little")
    x_1 = 9
    x_2, z_2 = 1, 0
    x_3, z_3 = x_1, 1
    swap = 0
    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t
        a = (x_2 + z_2) % _P25519
        aa = (a * a) % _P25519
        b = (x_2 - z_2) % _P25519
        bb = (b * b) % _P25519
        e = (aa - bb) % _P25519
        c = (x_3 + z_3) % _P25519
        d = (x_3 - z_3) % _P25519
        da = (d * a) % _P25519
        cb = (c * b) % _P25519
        x_3 = pow((da + cb) % _P25519, 2, _P25519)
        z_3 = (x_1 * pow((da - cb) % _P25519, 2, _P25519)) % _P25519
        x_2 = (aa * bb) % _P25519
        z_2 = (e * (aa + _A24 * e)) % _P25519
    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2
    res = (x_2 * pow(z_2, _P25519 - 2, _P25519)) % _P25519
    return res.to_bytes(32, "little")


def verify_reality_keypair(private_b64url: str, expected_pub_b64url: str) -> None:
    priv = _b64url_decode_32(private_b64url)
    derived = base64.urlsafe_b64encode(_x25519_public(priv)).decode("ascii").rstrip("=")
    if derived != expected_pub_b64url:
        raise NativeFailure("Reality private key does not match the approved public key.")


def derive_reality_public_key(private_b64url: str) -> str:
    priv = _b64url_decode_32(private_b64url)
    return base64.urlsafe_b64encode(_x25519_public(priv)).decode("ascii").rstrip("=")


def generate_reality_private_key() -> tuple[str, str]:
    while True:
        raw = bytearray(os.urandom(32))
        raw[0] &= 248
        raw[31] = (raw[31] & 127) | 64
        if any(raw):
            priv_bytes = bytes(raw)
            priv_b64u = base64.urlsafe_b64encode(priv_bytes).decode("ascii").rstrip("=")
            pub_b64u = base64.urlsafe_b64encode(_x25519_public(priv_bytes)).decode("ascii").rstrip("=")
            return priv_b64u, pub_b64u


def generate_short_id() -> str:
    return os.urandom(4).hex()


def package_version(name: str) -> str | None:
    output = run("/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Version}\n", name, codes=(0, 1))
    prefix, _, version = output.partition("\t")
    if prefix == "ii " and version.strip():
        return version.strip()
    if output and not prefix.startswith("un ") and not prefix.startswith("rc "):
        raise Blocked(f"Package {name} is in an unexpected state.")
    return None


def find_singbox_binary() -> str | None:
    for candidate in SINGBOX_BIN_CANDIDATES:
        if Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which("sing-box")
    if found and Path(found).is_file():
        return found
    return None


def singbox_version(bin_path: str | None) -> str | None:
    if not bin_path:
        return None
    try:
        out = run(bin_path, "version", timeout=10)
    except NativeFailure:
        return None
    for line in out.splitlines():
        if "sing-box version" in line:
            return line.split()[-1].strip()
    first = out.splitlines()[0].strip() if out.splitlines() else ""
    return first or "installed"


def unit_state(name: str) -> dict:
    output = run(
        SYSTEMCTL,
        "show",
        "-p",
        "LoadState,ActiveState,UnitFileState,FragmentPath,DropInPaths",
        name,
    )
    fields = {"LoadState": "", "ActiveState": "", "UnitFileState": "", "FragmentPath": "", "DropInPaths": ""}
    for line in output.splitlines():
        key, sep, value = line.partition("=")
        if sep and key in fields:
            fields[key] = value
    return fields


def _normalize_nft_counters(value):
    """Zero volatile nftables packet/byte counters so live traffic never fakes drift."""
    if isinstance(value, list):
        return [_normalize_nft_counters(item) for item in value]
    if isinstance(value, dict):
        normalized = {}
        for k, v in value.items():
            if k == "counter" and isinstance(v, dict):
                counter = dict(v)
                if "packets" in counter:
                    counter["packets"] = 0
                if "bytes" in counter:
                    counter["bytes"] = 0
                normalized[k] = counter
            else:
                normalized[k] = _normalize_nft_counters(v)
        return normalized
    return value


def nft_observation():
    parsed = json.loads(run(NFT, "-j", "list", "ruleset"))
    items = _normalize_nft_counters(parsed.get("nftables", []))
    dedicated = None
    for entry in items:
        table = entry.get("table")
        if isinstance(table, dict) and table.get("family") == "inet" and table.get("name") == FIREWALL_TABLE:
            dedicated = snapshot_hash(
                [
                    e
                    for e in items
                    if any(
                        isinstance(v, dict)
                        and v.get("family") == "inet"
                        and v.get("table") == FIREWALL_TABLE
                        for v in e.values()
                    )
                    or e == entry
                ]
            )
            break
    return snapshot_hash(items), dedicated


def require_directory(path: Path, mode: int):
    if path.is_symlink():
        raise Blocked(f"Directory {path} cannot be a symlink.")
    if path.exists():
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != mode:
            raise Blocked(f"Directory {path} has unexpected mode or type.")
        return
    path.mkdir(mode=mode, parents=True, exist_ok=True)
    os.chmod(path, mode)


def save(path: Path, data: bytes, mode: int, *, overwrite: bool = False):
    if not overwrite and os.path.lexists(path):
        raise Blocked(f"Refusing to overwrite unexpected path {path}.")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        staging = Path(stream.name)
        try:
            os.chmod(staging, mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            os.replace(staging, path)
        finally:
            stream.close()
            staging.unlink(missing_ok=True)


def erase(path: Path):
    if os.path.lexists(path):
        path.unlink()


def read_owned(path: Path, mode: int) -> bytes:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != mode:
        raise Blocked(f"Owned file {path} has unexpected mode or type.")
    return path.read_bytes()


def desired_config(params: dict) -> dict:
    if not isinstance(params, dict):
        raise Blocked("Node requires a valid config dictionary.")
    proto = params.get("protocol")
    if proto not in SUPPORTED_PROTOCOLS:
        raise Blocked(f"Unsupported sing-box protocol: {proto}.")
    listen_port = params.get("listen_port", 443 if proto == "vless-reality" else 8443)
    if type(listen_port) is not int or not (1 <= listen_port <= 65535):
        raise Blocked("Invalid listen port.")
    try:
        source = ipaddress.IPv4Network(params["source_cidr"], strict=True)
    except (KeyError, TypeError, ValueError) as err:
        raise Blocked("Node requires a valid IPv4 source CIDR.") from err
    if (
        str(source) != params["source_cidr"]
        or source.prefixlen not in (0, 32)
        or (source.prefixlen == 0 and str(source) != "0.0.0.0/0")
    ):
        raise Blocked("source_cidr must be 0.0.0.0/0 or a host /32 CIDR.")
    revision = params.get("revision")
    if not isinstance(revision, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", revision):
        raise Blocked("Invalid node revision.")
    sni = params.get("sni")
    if not isinstance(sni, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,127}", sni):
        raise Blocked("Invalid SNI domain.")

    cfg: dict = {
        "protocol": proto,
        "revision": revision,
        "listen_port": listen_port,
        "sni": sni,
        "source_cidr": params["source_cidr"],
    }
    if proto == "vless-reality":
        pub = params.get("reality_public_key", "")
        if not isinstance(pub, str):
            raise Blocked("Invalid Reality public key.")
        if pub:
            _b64url_decode_32(pub)
        short_id = params.get("reality_short_id", "")
        if not isinstance(short_id, str):
            raise Blocked("Invalid Reality short ID.")
        if short_id and (not re.fullmatch(r"[0-9a-fA-F]{2,16}", short_id) or len(short_id) % 2 != 0):
            raise Blocked("Invalid Reality short ID.")
        flow = params.get("flow", "xtls-rprx-vision")
        if flow not in ("xtls-rprx-vision", ""):
            raise Blocked("Invalid VLESS flow.")
        cfg["reality_public_key"] = pub
        cfg["reality_short_id"] = short_id
        cfg["flow"] = flow
    else:
        skip = params.get("skip_cert_verify", True)
        if type(skip) is not bool:
            raise Blocked("skip_cert_verify must be a boolean.")
        cfg["skip_cert_verify"] = skip
    users_hash = params.get("users_hash")
    if isinstance(users_hash, str) and users_hash:
        if not re.fullmatch(r"[0-9a-f]{64}", users_hash):
            raise Blocked("Invalid users_hash.")
        cfg["users_hash"] = users_hash
    return cfg


def render_singbox_config(
    desired: dict,
    *,
    reality_private_key: str | None = None,
    uuid_str: str | None = None,
    password: str | None = None,
    client_users: list[dict] | None = None,
) -> bytes:
    proto = desired["protocol"]
    if proto == "vless-reality":
        if not reality_private_key:
            raise Blocked("VLESS+Reality requires private key.")
        users: list[dict] = []
        if client_users:
            for item in client_users:
                u: dict = {"name": str(item["name"]), "uuid": str(item["uuid"])}
                if desired.get("flow"):
                    u["flow"] = desired["flow"]
                users.append(u)
        else:
            if not uuid_str:
                raise Blocked("VLESS+Reality requires client UUID.")
            u = {"name": "pvm-default", "uuid": uuid_str}
            if desired.get("flow"):
                u["flow"] = desired["flow"]
            users.append(u)
        inbound = {
            "type": "vless",
            "tag": "pvm-vless-in",
            "listen": "::",
            "listen_port": desired["listen_port"],
            "users": users,
            "tls": {
                "enabled": True,
                "server_name": desired["sni"],
                "reality": {
                    "enabled": True,
                    "handshake": {
                        "server": desired["sni"],
                        "server_port": 443,
                    },
                    "private_key": reality_private_key,
                    "short_id": [desired["reality_short_id"]],
                },
            },
        }
    elif proto == "hysteria2":
        users = []
        if client_users:
            for item in client_users:
                users.append({"name": str(item["name"]), "password": str(item["password"])})
        else:
            if not password:
                raise Blocked("Hysteria2 requires a password.")
            users.append({"name": "pvm-default", "password": password})
        inbound = {
            "type": "hysteria2",
            "tag": "pvm-hy2-in",
            "listen": "::",
            "listen_port": desired["listen_port"],
            "users": users,
            "tls": {
                "enabled": True,
                "alpn": ["h3"],
                "certificate_path": str(HY2_CERT_PATH),
                "key_path": str(HY2_KEY_PATH),
            },
        }
    else:
        raise Blocked(f"Unsupported protocol: {proto}")

    doc = {
        "log": {"level": "warn", "timestamp": True},
        "inbounds": [inbound],
        "outbounds": [{"type": "direct", "tag": "direct"}],
    }
    return pretty_json(doc)


def render_rules(desired: dict) -> bytes:
    l4 = "tcp" if desired["protocol"] == "vless-reality" else "udp"
    port = desired["listen_port"]
    if desired["source_cidr"] == "0.0.0.0/0":
        rule_line = f"        {l4} dport {port} counter accept\n"
    else:
        rule_line = (
            f"        ip saddr {desired['source_cidr']} {l4} dport {port} counter accept\n"
            f"        {l4} dport {port} counter drop\n"
        )
    return (
        f"table inet {FIREWALL_TABLE} {{\n"
        "    chain input {\n"
        "        type filter hook input priority filter - 5; policy accept;\n"
        f"{rule_line}"
        "    }\n"
        "}\n"
    ).encode("ascii")


def render_firewall_unit() -> bytes:
    return (
        "[Unit]\n"
        "Description=Personal VPN Manager sing-box firewall rules\n"
        f"Before={SERVICE_NAME}\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        "RemainAfterExit=yes\n"
        f"ExecStart={NFT} -f {RULESET_PATH}\n"
        f"ExecStop=-{NFT} delete table inet {FIREWALL_TABLE}\n\n"
        "[Install]\n"
        f"RequiredBy={SERVICE_NAME}\n"
    ).encode("ascii")


def render_service_unit(singbox_exe: str) -> bytes:
    return (
        "[Unit]\n"
        "Description=Personal VPN Manager sing-box service\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        f"BindsTo={FIREWALL_SERVICE}\n"
        f"After={FIREWALL_SERVICE}\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStartPre={singbox_exe} check -c {CONFIG_PATH}\n"
        f"ExecStart={singbox_exe} run -c {CONFIG_PATH}\n"
        "Restart=on-failure\n"
        "RestartSec=3\n"
        "LimitNPROC=512\n"
        "LimitNOFILE=65536\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    ).encode("ascii")


def normalize_controllers(raw_controllers) -> dict:
    if not isinstance(raw_controllers, dict):
        return {}
    normalized: dict = {}
    for cid in sorted(raw_controllers.keys()):
        if not isinstance(cid, str) or not cid:
            continue
        meta = raw_controllers.get(cid)
        if not isinstance(meta, dict):
            continue
        creds_raw = meta.get("credentials")
        creds: list[dict] = []
        if isinstance(creds_raw, list):
            for c in creds_raw:
                if not isinstance(c, dict):
                    continue
                cred_id = str(c.get("id", "")).strip()
                if not cred_id:
                    continue
                creds.append(
                    {
                        "id": cred_id,
                        "name": str(c.get("name", cred_id)),
                        "kind": str(c.get("kind", "device")),
                    }
                )
        creds.sort(key=lambda item: item["id"])
        updated_at = meta.get("updated_at", 0)
        normalized[cid] = {
            "label": str(meta.get("label") or cid),
            "node_id": str(meta.get("node_id") or ""),
            "updated_at": int(updated_at) if isinstance(updated_at, (int, float)) else 0,
            "credentials": creds,
        }
    return normalized


def controllers_users_hash(controllers: dict) -> str:
    summary = [
        {
            "controller_id": cid,
            "credentials": [c["id"] for c in meta.get("credentials", [])],
        }
        for cid, meta in sorted(controllers.items())
        if meta.get("credentials")
    ]
    return snapshot_hash(summary)


def observed_owner(expected_node: str):
    if not os.path.lexists(OWNER_PATH):
        return None
    data = json.loads(read_owned(OWNER_PATH, 0o600))
    owner_node = data.get("node_id") if isinstance(data, dict) else None
    owner_schema = data.get("schema") if isinstance(data, dict) else None
    if (
        not isinstance(data, dict)
        or not isinstance(owner_node, str)
        or not owner_node
        or owner_schema not in SUPPORTED_SCHEMAS
    ):
        raise Blocked("The sing-box node ownership file is corrupted or has an unsupported schema.")
    desired = desired_config(data["config"])
    singbox_exe = data.get("singbox_bin")
    if not isinstance(singbox_exe, str) or not singbox_exe:
        raise Blocked("Ownership file is missing sing-box binary path.")
    controllers = normalize_controllers(data.get("controllers")) if owner_schema == 2 else {}
    return {
        "schema": owner_schema,
        "node_id": owner_node,
        "config": desired,
        "singbox_bin": singbox_exe,
        "plan_digest": data["plan_digest"],
        "table": data["table"],
        "controllers": controllers,
    }


def validate_owned_files(owner: dict) -> bool:
    desired = owner["config"]
    cfg_raw = read_owned(CONFIG_PATH, 0o600)
    try:
        parsed = json.loads(cfg_raw.decode("utf-8"))
        inb = parsed["inbounds"][0]
        users = inb["users"]
        if not isinstance(users, list) or not users:
            return False
    except Exception:
        return False

    if owner.get("schema", 1) == 2:
        controllers = owner.get("controllers") or {}
        expected_ids = sorted(
            c["id"] for meta in controllers.values() for c in meta.get("credentials", [])
        )
        actual_ids = sorted(str(u.get("name", "")) for u in users)
        if not expected_ids or expected_ids != actual_ids:
            return False

    is_default_single = len(users) == 1 and users[0].get("name") == "pvm-default" and not desired.get("users_hash")

    if desired["protocol"] == "vless-reality":
        if inb.get("type") != "vless":
            return False
        try:
            priv = inb["tls"]["reality"]["private_key"]
            if is_default_single:
                uuid_val = users[0]["uuid"]
                expected_cfg = render_singbox_config(desired, reality_private_key=priv, uuid_str=uuid_val)
            else:
                expected_cfg = render_singbox_config(desired, reality_private_key=priv, client_users=users)
        except (KeyError, IndexError, TypeError, Blocked):
            return False
        try:
            if not desired.get("reality_public_key"):
                return False
            verify_reality_keypair(priv, desired["reality_public_key"])
        except NativeFailure:
            return False
        tls_ok = not os.path.lexists(HY2_CERT_PATH) and not os.path.lexists(HY2_KEY_PATH)
    else:
        if inb.get("type") != "hysteria2":
            return False
        try:
            if is_default_single:
                pw = users[0]["password"]
                expected_cfg = render_singbox_config(desired, password=pw)
            else:
                expected_cfg = render_singbox_config(desired, client_users=users)
        except (KeyError, IndexError, TypeError, Blocked):
            return False
        tls_ok = os.path.lexists(HY2_CERT_PATH) and os.path.lexists(HY2_KEY_PATH)

    return (
        tls_ok
        and cfg_raw == expected_cfg
        and read_owned(RULESET_PATH, 0o600) == render_rules(desired)
        and read_owned(FIREWALL_UNIT, 0o644) == render_firewall_unit()
        and read_owned(SERVICE_UNIT, 0o644) == render_service_unit(owner["singbox_bin"])
    )


def observe(node_id: str, listen_port: int = 443, protocol: str = "vless-reality") -> dict:
    host_id = machine_id()
    release = platform.freedesktop_os_release()
    nft_version = package_version("nftables")
    if not nft_version:
        raise Blocked("The nftables package is required.")
    ruleset, dedicated = nft_observation()

    sb_bin = find_singbox_binary()
    sb_ver = singbox_version(sb_bin)
    openssl_ver = package_version("openssl")

    files = [str(p) for p in ALL_FILES if os.path.lexists(p)]
    pending = os.path.lexists(PENDING_PATH)
    owner = observed_owner(node_id)
    eff_protocol = owner["config"]["protocol"] if owner else protocol
    eff_port = owner["config"]["listen_port"] if owner else listen_port
    l4_flag = "-ltn" if eff_protocol == "vless-reality" else "-lun"
    port_listening = bool(run(SS, "-H", l4_flag, f"sport = :{eff_port}").strip())
    expected_count = len(ALL_FILES) if (owner and eff_protocol == "hysteria2") else len(CORE_FILES)
    valid_owner = owner is not None and not pending and len(files) == expected_count and validate_owned_files(owner)
    units = {name: unit_state(name) for name in (SERVICE_NAME, FIREWALL_SERVICE)}

    return {
        "schema": SCHEMA,
        "node_id": node_id,
        "protocol": eff_protocol,
        "machine_id": host_id,
        "os_id": release.get("ID", ""),
        "os_version": release.get("VERSION_ID", ""),
        "architecture": platform.machine(),
        "kernel": platform.release(),
        "singbox_bin": sb_bin or "",
        "singbox_version": sb_ver or "",
        "openssl": openssl_ver or "",
        "nftables": nft_version,
        "port_listening": port_listening,
        "nft_ruleset": ruleset,
        "dedicated_table": dedicated,
        "units": units,
        "managed_files": files,
        "owner": owner,
        "managed_files_valid": valid_owner,
        "pending": pending,
    }


def ensure_environment(observation: dict, *, allow_reconcile_pending: bool = False) -> None:
    if (observation["os_id"], observation["os_version"]) not in SUPPORTED_OS:
        raise Blocked("Host OS is outside the supported Ubuntu 22.04/24.04 or Debian 12 baseline.")
    if observation["pending"] and not allow_reconcile_pending:
        raise Blocked("A previous sing-box operation is pending. Reconcile manually before writing.")


def ensure_fresh(observation: dict) -> None:
    sb_unit = observation["units"][SERVICE_NAME]
    fw_unit = observation["units"][FIREWALL_SERVICE]
    if (
        observation["owner"] is not None
        or observation["managed_files"]
        or observation["dedicated_table"] is not None
        or observation["port_listening"]
        or sb_unit["ActiveState"] != "inactive"
        or sb_unit["UnitFileState"].startswith("enabled")
        or fw_unit["LoadState"] != "not-found"
    ):
        raise Blocked("A sing-box listener, firewall table, or managed service is already present.")


def runtime_is_current(observation: dict, desired: dict) -> bool:
    sb_unit = observation["units"][SERVICE_NAME]
    fw_unit = observation["units"][FIREWALL_SERVICE]
    return (
        bool(observation["singbox_bin"])
        and observation["port_listening"]
        and sb_unit["ActiveState"] == "active"
        and sb_unit["UnitFileState"] == "enabled"
        and fw_unit["ActiveState"] == "active"
        and observation["dedicated_table"] is not None
        and (desired["protocol"] != "hysteria2" or os.path.lexists(HY2_CERT_PATH))
    )


def _apt_install(*packages: str) -> None:
    run(
        APT,
        "-y",
        "-o",
        "DPkg::Lock::Timeout=15",
        "-o",
        "Acquire::Retries=0",
        "--no-remove",
        "--no-install-recommends",
        "install",
        *packages,
        timeout=180,
    )


def _version_tuple(ver: str | None) -> tuple[int, ...]:
    if not ver:
        return ()
    parts: list[int] = []
    for seg in ver.strip().lstrip("v").split("."):
        m = re.match(r"^(\d+)", seg)
        if not m:
            break
        parts.append(int(m.group(1)))
    return tuple(parts)


def ensure_singbox_installed(observation: dict, *, need_openssl: bool) -> str:
    if need_openssl and not observation.get("openssl"):
        _apt_install("openssl")
        if not package_version("openssl"):
            raise Blocked("openssl installation could not be verified.")

    target_ver = _version_tuple(SINGBOX_PINNED_VERSION)
    sb_bin = observation.get("singbox_bin") or find_singbox_binary()
    if sb_bin and _version_tuple(singbox_version(sb_bin)) >= target_ver:
        return sb_bin

    # Try OS apt repository if no binary exists yet, then fall back to official tarball if outdated
    if not sb_bin:
        try:
            _apt_install("sing-box")
        except NativeFailure:
            pass
        sb_bin = find_singbox_binary()
        if sb_bin and _version_tuple(singbox_version(sb_bin)) >= target_ver:
            return sb_bin

    arch_raw = observation.get("architecture") or platform.machine()
    arch_map = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
    arch = arch_map.get(arch_raw)
    if not arch:
        raise Blocked(f"Unsupported architecture for sing-box install: {arch_raw}.")

    url = (
        f"https://github.com/SagerNet/sing-box/releases/download/"
        f"v{SINGBOX_PINNED_VERSION}/sing-box-{SINGBOX_PINNED_VERSION}-linux-{arch}.tar.gz"
    )
    target = Path("/usr/local/bin/sing-box")
    with tempfile.TemporaryDirectory(prefix="pvm-sb-dl-") as tmpdir:
        tgz_path = Path(tmpdir) / "sing-box.tar.gz"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "PersonalVPNManager/1.0"})
            with urllib.request.urlopen(req, timeout=90) as resp:
                tgz_path.write_bytes(resp.read())
        except (OSError, urllib.error.URLError) as err:
            raise NativeFailure(f"Failed to download sing-box release archive: {err}") from err

        extracted_bin = None
        try:
            with tarfile.open(tgz_path, "r:gz") as tar:
                for member in tar.getmembers():
                    if member.isfile() and member.name.endswith("/sing-box"):
                        stream = tar.extractfile(member)
                        if stream is None:
                            continue
                        extracted_bin = stream.read()
                        break
        except tarfile.TarError as err:
            raise NativeFailure(f"Invalid sing-box tarball: {err}") from err

        if not extracted_bin:
            raise NativeFailure("sing-box executable not found in archive.")
        require_directory(target.parent, 0o755)
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as tf:
            staging = Path(tf.name)
            try:
                os.chmod(staging, 0o755)
                tf.write(extracted_bin)
                tf.flush()
                os.fsync(tf.fileno())
                tf.close()
                os.replace(staging, target)
            finally:
                tf.close()
                staging.unlink(missing_ok=True)

    ver = singbox_version(str(target))
    if not ver:
        raise Blocked("Downloaded sing-box binary could not be verified.")
    return str(target)


def stop_services() -> None:
    run(SYSTEMCTL, "disable", "--now", SERVICE_NAME, timeout=40, codes=(0, 1))
    run(SYSTEMCTL, "stop", FIREWALL_SERVICE, timeout=40, codes=(0, 1, 5))
    if nft_observation()[1] is not None:
        raise Blocked("Dedicated sing-box firewall table is still present after stop.")


def write_pending(request: dict, observation: dict, *, overwrite: bool = False) -> None:
    require_directory(DATA_DIR, 0o700)
    save(
        PENDING_PATH,
        text_json(
            {
                "action": request["action"],
                "plan_digest": request["plan_digest"],
                "baseline_digest": snapshot_hash(observation),
                "node_id": request["node_id"],
            }
        ),
        0o600,
        overwrite=overwrite,
    )


def generate_hy2_self_signed_cert(sni: str) -> None:
    run(
        OPENSSL,
        "req",
        "-x509",
        "-nodes",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-keyout",
        str(HY2_KEY_PATH),
        "-out",
        str(HY2_CERT_PATH),
        "-subj",
        f"/CN={sni}",
        "-days",
        "3650",
        timeout=20,
    )
    os.chmod(HY2_KEY_PATH, 0o600)
    os.chmod(HY2_CERT_PATH, 0o644)


def _other_active_controllers(owner: dict | None, current_controller_id: str | None) -> list[str]:
    if not isinstance(owner, dict):
        return []
    if owner.get("schema", 1) == 1:
        # In schema 1, an existing deployment belongs to another controller unless no controller_id was specified.
        return ["legacy"] if current_controller_id else []
    controllers = owner.get("controllers") or {}
    return [
        cid
        for cid, meta in controllers.items()
        if cid != current_controller_id and isinstance(meta, dict) and meta.get("credentials")
    ]


def apply_install(request: dict, observation: dict) -> str:
    desired = desired_config(request["config"])
    proto = desired["protocol"]
    private_key = request.get("private_key")
    client_secret = request.get("client_secret")
    raw_users = request.get("client_users")
    controller_id = request.get("controller_id")
    if controller_id is not None and (not isinstance(controller_id, str) or not controller_id.strip()):
        raise Blocked("Invalid controller_id.")
    controller_id = controller_id.strip() if isinstance(controller_id, str) else None
    controller_label = request.get("controller_label")
    controller_label = controller_label.strip() if isinstance(controller_label, str) and controller_label.strip() else (controller_id or "Desktop")
    raw_controller_users = request.get("controller_users")
    rotate_server_key = bool(request.get("rotate_server_key", False))
    force_replace = bool(request.get("force_replace", False))
    confirm_r3 = bool(request.get("confirm_r3", False))
    revoke_controllers = [str(c) for c in (request.get("revoke_controllers") or []) if isinstance(c, str) and c]
    revoke_credential_ids = [str(c) for c in (request.get("revoke_credential_ids") or []) if isinstance(c, str) and c]

    controller_users: list[dict] | None = None
    if isinstance(raw_controller_users, list):
        controller_users = []
        seen_cids: set[str] = set()
        for item in raw_controller_users:
            if not isinstance(item, dict):
                raise Blocked("Invalid controller_users entry.")
            cid_item = item.get("id")
            if not isinstance(cid_item, str) or not cid_item.strip():
                raise Blocked("Invalid controller_users entry id.")
            cid_item = cid_item.strip()
            if cid_item in seen_cids:
                raise Blocked("Duplicate credential id in controller_users.")
            seen_cids.add(cid_item)
            cname = str(item.get("name") or cid_item).strip() or cid_item
            ckind = str(item.get("kind") or "device").strip()
            if ckind not in ("controller", "device", "legacy"):
                ckind = "device"
            entry: dict = {"id": cid_item, "name": cname, "kind": ckind}
            if proto == "vless-reality":
                u = item.get("uuid")
                if not isinstance(u, str):
                    raise Blocked("Invalid VLESS device UUID.")
                try:
                    uuid.UUID(u)
                except ValueError as err:
                    raise Blocked("Invalid VLESS device UUID.") from err
                entry["uuid"] = u
            elif proto == "hysteria2":
                pw = item.get("password")
                if not isinstance(pw, str) or not pw:
                    raise Blocked("Invalid Hysteria2 device password.")
                entry["password"] = pw
            controller_users.append(entry)

    client_users: list[dict] | None = None
    if controller_users is None and isinstance(raw_users, list) and raw_users:
        client_users = []
        for item in raw_users:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
                raise Blocked("Invalid client_users entry.")
            client_users.append(item)

    if controller_users is None:
        if proto == "vless-reality":
            if client_users:
                for item in client_users:
                    u = item.get("uuid")
                    if not isinstance(u, str):
                        raise Blocked("Invalid VLESS device UUID.")
                    try:
                        uuid.UUID(u)
                    except ValueError as err:
                        raise Blocked("Invalid VLESS device UUID.") from err
            else:
                if not isinstance(client_secret, str):
                    raise Blocked("VLESS+Reality install requires client_secret UUID.")
                try:
                    uuid.UUID(client_secret)
                except ValueError as err:
                    raise Blocked("Invalid VLESS client UUID.") from err
            if isinstance(private_key, str) and private_key and desired["reality_public_key"]:
                verify_reality_keypair(private_key, desired["reality_public_key"])
        elif proto == "hysteria2":
            if client_users:
                for item in client_users:
                    pw = item.get("password")
                    if not isinstance(pw, str) or not pw:
                        raise Blocked("Invalid Hysteria2 device password.")
            elif not isinstance(client_secret, str) or not client_secret:
                raise Blocked("Hysteria2 install requires client_secret password.")

    existing_proto: str | None = None
    existing_reality_priv: str | None = None
    existing_short_id: str | None = None
    existing_users_by_id: dict[str, dict] = {}
    existing_users_order: list[dict] = []
    existing_hy2_key_bytes: bytes | None = None
    existing_hy2_cert_bytes: bytes | None = None
    existing_sni: str | None = None
    existing_controllers: dict = {}

    owner = observation.get("owner")
    if isinstance(owner, dict):
        existing_sni = owner.get("config", {}).get("sni")
    if os.path.lexists(CONFIG_PATH) and not force_replace:
        try:
            parsed_cfg = json.loads(read_owned(CONFIG_PATH, 0o600).decode("utf-8"))
            inb = parsed_cfg["inbounds"][0]
            inb_type = inb.get("type")
            existing_proto = "vless-reality" if inb_type == "vless" else "hysteria2" if inb_type == "hysteria2" else None
            if existing_proto == "vless-reality":
                existing_reality_priv = inb.get("tls", {}).get("reality", {}).get("private_key")
                sids = inb.get("tls", {}).get("reality", {}).get("short_id") or []
                if isinstance(sids, list) and sids and isinstance(sids[0], str):
                    existing_short_id = sids[0]
            for u in inb.get("users") or []:
                if isinstance(u, dict) and isinstance(u.get("name"), str) and u["name"]:
                    existing_users_by_id[u["name"]] = u
                    existing_users_order.append(u)
        except Exception as err:
            raise Blocked("Existing sing-box config could not be read for safe merge.") from err
        if os.path.lexists(HY2_KEY_PATH) and os.path.lexists(HY2_CERT_PATH):
            existing_hy2_key_bytes = read_owned(HY2_KEY_PATH, 0o600)
            existing_hy2_cert_bytes = read_owned(HY2_CERT_PATH, 0o644)

    if not force_replace:
        if isinstance(owner, dict) and owner.get("schema") == 2:
            existing_controllers = json.loads(json.dumps(owner.get("controllers") or {}))
        elif existing_users_order:
            legacy_node_id = owner.get("node_id") if isinstance(owner, dict) else request["node_id"]
            existing_controllers = {
                "legacy": {
                    "label": "Legacy",
                    "node_id": legacy_node_id,
                    "updated_at": 0,
                    "credentials": [
                        {"id": u["name"], "name": u["name"], "kind": "legacy"}
                        for u in existing_users_order
                    ],
                }
            }

    other_controllers = _other_active_controllers(
        {"schema": 2, "controllers": existing_controllers} if existing_controllers else owner,
        controller_id,
    )
    proto_changed = existing_proto is not None and existing_proto != proto
    is_destructive = (
        force_replace
        or proto_changed
        or rotate_server_key
        or bool(revoke_controllers)
        or bool(revoke_credential_ids)
    )
    if is_destructive and other_controllers and not confirm_r3:
        raise Blocked("Other controllers are active on this VPS; explicit R3 confirmation is required.")

    # Resolve server identity material (prefer preserving existing VPS key unless rotating/replacing)
    effective_private_key: str | None = None
    preserve_hy2_tls = False
    if proto == "vless-reality":
        if not force_replace and not proto_changed and not rotate_server_key and existing_reality_priv:
            effective_private_key = existing_reality_priv
            derived_pub = derive_reality_public_key(effective_private_key)
            if desired["reality_public_key"] and desired["reality_public_key"] != derived_pub:
                raise Blocked("Remote Reality public key differs from local pinned key; sync or confirm key change first.")
            desired["reality_public_key"] = derived_pub
            if not desired["reality_short_id"]:
                desired["reality_short_id"] = existing_short_id or generate_short_id()
        else:
            if isinstance(private_key, str) and private_key:
                effective_private_key = private_key
                derived_pub = derive_reality_public_key(effective_private_key)
                if desired["reality_public_key"]:
                    verify_reality_keypair(effective_private_key, desired["reality_public_key"])
                else:
                    desired["reality_public_key"] = derived_pub
            else:
                effective_private_key, derived_pub = generate_reality_private_key()
                desired["reality_public_key"] = derived_pub
            if not desired["reality_short_id"]:
                desired["reality_short_id"] = generate_short_id()
    elif proto == "hysteria2":
        if (
            not force_replace
            and not proto_changed
            and not rotate_server_key
            and existing_hy2_key_bytes
            and existing_hy2_cert_bytes
            and existing_sni == desired["sni"]
        ):
            preserve_hy2_tls = True

    # Merge controller partitions & build final sing-box users
    merged_controllers: dict = {}
    merged_users: list[dict] = []
    if controller_users is not None:
        eff_cid = controller_id or "default"
        if force_replace or proto_changed:
            merged_controllers = {}
            merged_secrets: dict[str, dict] = {}
        else:
            merged_controllers = json.loads(json.dumps(existing_controllers))
            merged_secrets = dict(existing_users_by_id)
            for rcid in revoke_controllers:
                removed = merged_controllers.pop(rcid, None)
                if isinstance(removed, dict):
                    for c in removed.get("credentials") or []:
                        merged_secrets.pop(c.get("id", ""), None)
            if revoke_credential_ids:
                revoke_set = set(revoke_credential_ids)
                for cid_k in list(merged_controllers.keys()):
                    creds_list = merged_controllers[cid_k].get("credentials") or []
                    kept = [c for c in creds_list if c.get("id") not in revoke_set]
                    for c in creds_list:
                        if c.get("id") in revoke_set:
                            merged_secrets.pop(c.get("id", ""), None)
                    if kept:
                        merged_controllers[cid_k]["credentials"] = kept
                    else:
                        merged_controllers.pop(cid_k, None)

        # Claim matching credentials out of legacy partition on schema 1 -> 2 upgrade
        if "legacy" in merged_controllers and controller_users:
            incoming_ids = {item["id"] for item in controller_users}
            incoming_secrets = {
                item["uuid"] if proto == "vless-reality" else item["password"]
                for item in controller_users
            }
            kept_legacy = []
            for leg_c in merged_controllers["legacy"].get("credentials") or []:
                lid = leg_c.get("id", "")
                luser = merged_secrets.get(lid) or {}
                lsec = luser.get("uuid") if proto == "vless-reality" else luser.get("password")
                if lid in incoming_ids or (lsec and lsec in incoming_secrets):
                    merged_secrets.pop(lid, None)
                else:
                    kept_legacy.append(leg_c)
            if kept_legacy:
                merged_controllers["legacy"]["credentials"] = kept_legacy
            else:
                merged_controllers.pop("legacy", None)

        # Remove previous credentials owned by this controller before writing updated list
        prev_self = merged_controllers.pop(eff_cid, None)
        if isinstance(prev_self, dict):
            for c in prev_self.get("credentials") or []:
                merged_secrets.pop(c.get("id", ""), None)

        if controller_users:
            pub_creds = []
            for item in controller_users:
                pub_creds.append({"id": item["id"], "name": item["name"], "kind": item["kind"]})
                u_doc = {"name": item["id"]}
                if proto == "vless-reality":
                    u_doc["uuid"] = item["uuid"]
                    if desired.get("flow"):
                        u_doc["flow"] = desired["flow"]
                else:
                    u_doc["password"] = item["password"]
                merged_secrets[item["id"]] = u_doc
            merged_controllers[eff_cid] = {
                "label": controller_label,
                "node_id": request["node_id"],
                "updated_at": int(time.time()),
                "credentials": sorted(pub_creds, key=lambda c: c["id"]),
            }

        merged_controllers = normalize_controllers(merged_controllers)
        all_cred_ids = sorted(
            c["id"]
            for meta in merged_controllers.values()
            for c in meta.get("credentials", [])
        )
        if not all_cred_ids:
            raise Blocked("At least one active credential must remain on the VPS; use uninstall to remove service.")
        for cid_item in all_cred_ids:
            u_doc = dict(merged_secrets[cid_item])
            if proto == "vless-reality":
                if desired.get("flow"):
                    u_doc["flow"] = desired["flow"]
                else:
                    u_doc.pop("flow", None)
            merged_users.append(u_doc)
        desired["users_hash"] = controllers_users_hash(merged_controllers)
    else:
        # Backward-compatible path when controller_users is omitted
        if client_users:
            merged_users = client_users
            legacy_creds = [{"id": str(u["name"]), "name": str(u["name"]), "kind": "legacy"} for u in client_users]
        else:
            u_doc = {"name": "pvm-default"}
            if proto == "vless-reality":
                u_doc["uuid"] = client_secret
                if desired.get("flow"):
                    u_doc["flow"] = desired["flow"]
            else:
                u_doc["password"] = client_secret
            merged_users = [u_doc]
            legacy_creds = [{"id": "pvm-default", "name": "pvm-default", "kind": "legacy"}]
        cid_key = controller_id or "legacy"
        merged_controllers = normalize_controllers(
            {
                cid_key: {
                    "label": controller_label if controller_id else "Legacy",
                    "node_id": request["node_id"],
                    "updated_at": int(time.time()) if controller_id else 0,
                    "credentials": legacy_creds,
                }
            }
        )

    backup_files: list[tuple[Path, bytes, int]] = []
    transitioning = False
    if observation["owner"] is not None or observation["pending"]:
        same_owner = observation["owner"] is not None and observation["owner"].get("node_id") == request["node_id"]
        if (
            same_owner
            and observation["owner"].get("schema") == SCHEMA
            and not observation["pending"]
            and not rotate_server_key
            and not force_replace
            and not revoke_controllers
            and not revoke_credential_ids
            and observation["managed_files_valid"]
            and observation["dedicated_table"] == observation["owner"]["table"]
            and runtime_is_current(observation, observation["owner"]["config"])
            and observation["owner"]["config"] == desired
            and (
                not controller_id
                or (observation["owner"].get("controllers", {}).get(controller_id, {}).get("credentials")
                    == merged_controllers.get(controller_id, {}).get("credentials"))
            )
        ):
            return "applied"
        transitioning = True
        for bpath in (*ALL_FILES, OWNER_PATH):
            if os.path.lexists(bpath):
                info = bpath.lstat()
                backup_files.append((bpath, bpath.read_bytes(), stat.S_IMODE(info.st_mode)))
        write_pending(request, observation, overwrite=bool(observation["pending"]))
        stop_services()
        for path in reversed(ALL_FILES):
            erase(path)
        run(SYSTEMCTL, "daemon-reload")
    else:
        ensure_fresh(observation)
        write_pending(request, observation)

    sb_exe = ensure_singbox_installed(observation, need_openssl=(proto == "hysteria2" and not preserve_hy2_tls))

    written: list[Path] = []
    started = False
    try:
        require_directory(ETC_DIR, 0o700)
        if proto == "hysteria2":
            if os.path.lexists(HY2_KEY_PATH) or os.path.lexists(HY2_CERT_PATH):
                raise Blocked("Existing Hysteria2 TLS material appeared after observation.")
            if preserve_hy2_tls and existing_hy2_key_bytes and existing_hy2_cert_bytes:
                save(HY2_KEY_PATH, existing_hy2_key_bytes, 0o600)
                save(HY2_CERT_PATH, existing_hy2_cert_bytes, 0o644)
            else:
                generate_hy2_self_signed_cert(desired["sni"])
            written.extend([HY2_KEY_PATH, HY2_CERT_PATH])

        if controller_users is not None or client_users is not None:
            cfg_bytes = render_singbox_config(
                desired,
                reality_private_key=effective_private_key,
                client_users=merged_users,
            )
        else:
            cfg_bytes = (
                render_singbox_config(
                    desired,
                    reality_private_key=effective_private_key,
                    uuid_str=client_secret,
                )
                if proto == "vless-reality"
                else render_singbox_config(desired, password=client_secret)
            )
        targets = [
            (RULESET_PATH, render_rules(desired), 0o600),
            (FIREWALL_UNIT, render_firewall_unit(), 0o644),
            (SERVICE_UNIT, render_service_unit(sb_exe), 0o644),
            (CONFIG_PATH, cfg_bytes, 0o600),
        ]
        for path, content, mode in targets:
            if os.path.lexists(path):
                raise Blocked(f"A managed path appeared after observation: {path}")
            save(path, content, mode)
            written.append(path)

        run(NFT, "--check", "-f", str(RULESET_PATH))
        run(sb_exe, "check", "-c", str(CONFIG_PATH))
        run(SYSTEMCTL, "daemon-reload")
        started = True
        run(SYSTEMCTL, "enable", "--now", SERVICE_NAME, timeout=40)
    except NativeFailure:
        if started:
            stop_services()
        for path in reversed(written):
            erase(path)
        if transitioning and backup_files:
            for bpath, bdata, bmode in backup_files:
                save(bpath, bdata, bmode, overwrite=True)
            run(SYSTEMCTL, "daemon-reload")
            try:
                run(SYSTEMCTL, "enable", "--now", SERVICE_NAME, timeout=40)
            except NativeFailure:
                pass
            raise Blocked("In-place sing-box update failed; previous configuration restored and pending state preserved.") from None
        if written:
            run(SYSTEMCTL, "daemon-reload")
        if transitioning:
            raise Blocked("In-place sing-box update failed; pending state preserved for reconciliation.") from None
        erase(PENDING_PATH)
        return "rolled_back"

    actual = observe(request["node_id"], listen_port=desired["listen_port"], protocol=proto)
    for _ in range(10):
        if runtime_is_current(actual, desired):
            break
        time.sleep(0.3)
        actual = observe(request["node_id"], listen_port=desired["listen_port"], protocol=proto)
    if not runtime_is_current(actual, desired):
        raise Blocked("Post-install sing-box verification failed. Preserve pending state for review.")

    save(
        OWNER_PATH,
        text_json(
            {
                "schema": SCHEMA,
                "node_id": request["node_id"],
                "singbox_bin": sb_exe,
                "config": desired,
                "plan_digest": request["plan_digest"],
                "table": actual["dedicated_table"],
                "controllers": merged_controllers,
            }
        ),
        0o600,
        overwrite=transitioning or os.path.lexists(OWNER_PATH),
    )
    erase(PENDING_PATH)
    return "applied"


def apply_uninstall(request: dict, observation: dict) -> str:
    if observation["owner"] is None and not observation["pending"]:
        ensure_fresh(observation)
        return "applied"
    controller_id = request.get("controller_id")
    other_controllers = _other_active_controllers(observation.get("owner"), controller_id)
    if other_controllers and not request.get("confirm_r3"):
        raise Blocked("Other controllers are active on this VPS; explicit R3 confirmation is required to uninstall.")
    owner_cfg = (observation["owner"] or {}).get("config") or request.get("config") or {}
    listen_port = int(owner_cfg.get("listen_port", 443))
    proto = owner_cfg.get("protocol", "vless-reality")
    write_pending(request, observation, overwrite=bool(observation["pending"]))
    stop_services()
    for path in reversed(ALL_FILES):
        erase(path)
    run(SYSTEMCTL, "daemon-reload")
    erase(OWNER_PATH)
    ensure_fresh(
        observe(
            request["node_id"],
            listen_port=listen_port,
            protocol=proto,
        )
    )
    erase(PENDING_PATH)
    return "applied"


def main() -> int:
    try:
        request = json.load(sys.stdin)
        if os.geteuid() != 0:
            raise Blocked("Root privileges (sudo -n) are required on the target VPS.")
        action = request["action"]
        node_id = request["node_id"]
        req_cfg = request.get("config") or {}
        proto = req_cfg.get("protocol", "vless-reality")
        listen_port = int(req_cfg.get("listen_port", 443 if proto == "vless-reality" else 8443))

        if action == "observe":
            baseline = observe(node_id, listen_port=listen_port, protocol=proto)
            print(json.dumps({"status": "observed", "baseline": baseline}, ensure_ascii=True, separators=(",", ":")))
            return 0
        if action not in ("install", "uninstall"):
            raise Blocked("Unsupported action.")
        if fcntl is None:
            raise Blocked("Linux fcntl locking is required on the target VPS.")
        lock = os.open(LOCK_PATH, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        baseline = observe(node_id, listen_port=listen_port, protocol=proto)
        if baseline != request["baseline"]:
            raise Blocked("Observed state drifted from the approved plan baseline.")
        ensure_environment(baseline, allow_reconcile_pending=bool(request["baseline"].get("pending")))
        status = apply_install(request, baseline) if action == "install" else apply_uninstall(request, baseline)
        after = observe(node_id, listen_port=listen_port, protocol=proto)
        print(json.dumps({"status": status, "baseline": after}, ensure_ascii=True, separators=(",", ":")))
        return 0
    except Blocked as error:
        print(json.dumps({"error": str(error)}, ensure_ascii=True), file=sys.stderr)
        return 2
    except Exception:
        print(json.dumps({"error": "sing-box agent failed safely; re-observe before retrying."}), file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
"#####;

pub const WIREGUARD_AGENT_PY: &[u8] = br#####"#!/usr/bin/python3
"""Generic, zero-dependency Linux VPS WireGuard + nftables convergence agent.

Runs on any Ubuntu 22.04/24.04 or Debian 12 host over native SSH (sudo -n python3 -).
Reads one JSON request from stdin and writes one public JSON receipt to stdout.
Never echoes private keys to stdout or stderr.
"""

from __future__ import annotations

import base64
import binascii
try:
    import fcntl
except ImportError:  # pragma: no cover - Windows test host compatibility
    fcntl = None  # type: ignore[assignment]
import hashlib
import ipaddress
import json
import os
import platform
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path


WG = "/usr/bin/wg"
NFT = "/usr/sbin/nft"
IP = "/usr/sbin/ip"
SYSTEMCTL = "/usr/bin/systemctl"
APT = "/usr/bin/apt-get"
SYSCTL = "/usr/sbin/sysctl"
WG_SERVICE = "wg-quick@wg0.service"
FIREWALL_SERVICE = "pvm-node-firewall.service"
FIREWALL_TABLE = "pvm_node"
VENDOR_WG_UNIT = "/usr/lib/systemd/system/wg-quick@.service"
WIREGUARD = Path("/etc/wireguard/wg0.conf")
RULESET = Path("/etc/wireguard/pvm-node.nft")
FIREWALL_UNIT = Path("/etc/systemd/system") / FIREWALL_SERVICE
WG_DROP_IN = Path("/etc/systemd/system") / f"{WG_SERVICE}.d/20-pvm-node.conf"
SYSCTL_CONF = Path("/etc/sysctl.d/99-pvm-node.conf")
SYSCTL_CONTENT = b"net.ipv4.ip_forward = 1\n"
DATA = Path("/var/lib/pvm-node")
OWNER = DATA / "owned.json"
PENDING = DATA / "pending.json"
FILES = (RULESET, FIREWALL_UNIT, WG_DROP_IN, WIREGUARD)
ALL_FILES = (*FILES, SYSCTL_CONF)
FORWARDING = Path("/proc/sys/net/ipv4/ip_forward")
MACHINE_ID = Path("/etc/machine-id")
SUPPORTED_OS = {("ubuntu", "22.04"), ("ubuntu", "24.04"), ("debian", "12")}
SCHEMA = 2
SUPPORTED_SCHEMAS = (1, 2)

UNIT_CONTENT = f"""[Unit]
Description=Personal VPN Manager WireGuard isolation rules
Before={WG_SERVICE}

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={NFT} -f {RULESET}
ExecStop={NFT} delete table inet {FIREWALL_TABLE}
"""
DROP_IN_CONTENT = f"""[Unit]
BindsTo={FIREWALL_SERVICE}
After={FIREWALL_SERVICE}
"""


class Blocked(RuntimeError):
    """Failed precondition or unknown native state."""


class NativeFailure(RuntimeError):
    """Deterministic native failure safe to roll back."""


def run(*args, stdin=None, timeout=20, codes=(0,)):
    result = subprocess.run(
        args,
        input=stdin,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode not in codes:
        raise NativeFailure(f"Command failed: {args[0]} (exit {result.returncode})")
    return result.stdout


def text_json(data) -> bytes:
    return (
        json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("ascii")


def snapshot_hash(data) -> str:
    return hashlib.sha256(text_json(data)).hexdigest()


def machine_id() -> str:
    raw = MACHINE_ID.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{32}", raw):
        raise Blocked("Could not read a valid Linux /etc/machine-id.")
    return raw


def detect_default_interface(routes_json: list[dict]) -> str:
    candidates = []
    for item in routes_json:
        if item.get("dst", "default") == "default" and item.get("dev") and item.get("dev") != "wg0":
            metric = item.get("metric", 0)
            candidates.append((metric if isinstance(metric, int) else 0, str(item["dev"])))
    if not candidates:
        raise Blocked("Could not detect a default IPv4 egress network interface.")
    candidates.sort()
    iface = candidates[0][1]
    if not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", iface):
        raise Blocked("Detected egress interface name is invalid.")
    return iface


def package_version(name: str):
    output = run("/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Version}\n", name, codes=(0, 1))
    prefix, _, version = output.partition("\t")
    if prefix == "ii " and version.strip():
        return version.strip()
    if output and not prefix.startswith("un ") and not prefix.startswith("rc "):
        raise Blocked(f"Package {name} is in an unexpected state.")
    return None


def unit_state(name: str) -> dict:
    output = run(
        SYSTEMCTL,
        "show",
        "-p",
        "LoadState,ActiveState,UnitFileState,FragmentPath,DropInPaths",
        name,
    )
    fields = {"LoadState": "", "ActiveState": "", "UnitFileState": "", "FragmentPath": "", "DropInPaths": ""}
    for line in output.splitlines():
        key, sep, value = line.partition("=")
        if sep and key in fields:
            fields[key] = value
    return fields


def nft_observation():
    parsed = json.loads(run(NFT, "-j", "list", "ruleset"))
    items = parsed.get("nftables", [])
    dedicated = None
    for entry in items:
        table = entry.get("table")
        if isinstance(table, dict) and table.get("family") == "inet" and table.get("name") == FIREWALL_TABLE:
            dedicated = snapshot_hash(
                [
                    e
                    for e in items
                    if any(
                        isinstance(v, dict)
                        and v.get("family") == "inet"
                        and v.get("table") == FIREWALL_TABLE
                        for v in e.values()
                    )
                    or e == entry
                ]
            )
            break
    return snapshot_hash(items), dedicated


def key_bytes(raw: str) -> bytes:
    try:
        decoded = base64.b64decode(raw, validate=True)
    except (ValueError, binascii.Error) as error:
        raise Blocked("A WireGuard key is not canonical base64.") from error
    if len(decoded) != 32 or not any(decoded) or base64.b64encode(decoded).decode("ascii") != raw:
        raise Blocked("A WireGuard key has an invalid representation.")
    return decoded


def effective_peers(desired: dict) -> list[dict]:
    peers = desired.get("peers")
    if isinstance(peers, list) and peers:
        return peers
    return [{"public_key": desired["peer_public_key"], "allowed_ips": desired["peer_address"]}]


def desired_config(params: dict) -> dict:
    try:
        server = ipaddress.IPv4Interface(params["server_address"])
        source = ipaddress.IPv4Network(params["source_cidr"], strict=True)
    except (KeyError, TypeError, ValueError) as error:
        raise Blocked("Node requires valid IPv4 prefixes.") from error
    listen_port = params.get("listen_port", 51820)
    if type(listen_port) is not int or not (1 <= listen_port <= 65535):
        raise Blocked("Invalid WireGuard listen port.")
    if (
        str(server) != params["server_address"]
        or str(source) != params["source_cidr"]
        or source.prefixlen not in (0, 32)
        or (source.prefixlen == 0 and str(source) != "0.0.0.0/0")
        or server.ip in (server.network.network_address, server.network.broadcast_address)
        or not any(
            server.network.subnet_of(ipaddress.IPv4Network(private_range))
            for private_range in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        )
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", params["revision"])
    ):
        raise Blocked("Node requires distinct addresses within a private IPv4 subnet.")

    peer_addr_raw = params.get("peer_address") or ""
    if peer_addr_raw:
        try:
            peer = ipaddress.IPv4Interface(peer_addr_raw)
        except (TypeError, ValueError) as error:
            raise Blocked("Node requires valid IPv4 peer prefix.") from error
        if (
            str(peer) != peer_addr_raw
            or peer.network.prefixlen != 32
            or peer.ip == server.ip
            or peer.ip not in server.network
            or peer.ip in (server.network.network_address, server.network.broadcast_address)
        ):
            raise Blocked("Node requires distinct addresses within a private IPv4 subnet.")

    srv_pub = params.get("server_public_key") or ""
    if not isinstance(srv_pub, str):
        raise Blocked("Invalid server_public_key.")
    if srv_pub:
        key_bytes(srv_pub)

    peer_pub = params.get("peer_public_key") or ""
    if not isinstance(peer_pub, str):
        raise Blocked("Invalid peer_public_key.")
    if peer_pub:
        key_bytes(peer_pub)
        if srv_pub and peer_pub == srv_pub:
            raise Blocked("The server and peer must have different public keys.")

    if (not peer_addr_raw or not peer_pub) and not params.get("peers"):
        # Allowed only when controller_peers is supplied to apply_install (resolved before final desired)
        pass

    ipv4_egress = params.get("ipv4_egress", False)
    if type(ipv4_egress) is not bool:
        raise Blocked("ipv4_egress must be a boolean.")
    cfg: dict = {
        "revision": params["revision"],
        "listen_port": listen_port,
        "server_address": params["server_address"],
        "peer_address": peer_addr_raw,
        "source_cidr": params["source_cidr"],
        "server_public_key": srv_pub,
        "peer_public_key": peer_pub,
        "ipv4_egress": ipv4_egress,
    }
    raw_peers = params.get("peers")
    if isinstance(raw_peers, list) and raw_peers:
        seen_keys: set[str] = set()
        seen_ips: set[str] = set()
        norm_peers: list[dict] = []
        for entry in raw_peers:
            if not isinstance(entry, dict):
                raise Blocked("Invalid peer entry.")
            pk = entry.get("public_key", "")
            ip_raw = entry.get("allowed_ips", "")
            key_bytes(pk)
            if (srv_pub and pk == srv_pub) or pk in seen_keys:
                raise Blocked("Duplicate or conflicting peer public key.")
            try:
                p_iface = ipaddress.IPv4Interface(ip_raw)
            except (TypeError, ValueError) as err:
                raise Blocked("Invalid peer allowed_ips.") from err
            if (
                str(p_iface) != ip_raw
                or p_iface.network.prefixlen != 32
                or p_iface.ip == server.ip
                or p_iface.ip not in server.network
                or p_iface.ip in (server.network.network_address, server.network.broadcast_address)
                or ip_raw in seen_ips
            ):
                raise Blocked("Peer allowed_ips must be a unique /32 inside server subnet.")
            seen_keys.add(pk)
            seen_ips.add(ip_raw)
            norm_peers.append({"public_key": pk, "allowed_ips": ip_raw})
        norm_peers.sort(key=lambda x: (x["public_key"], x["allowed_ips"]))
        cfg["peers"] = norm_peers
    peers_hash = params.get("peers_hash")
    if isinstance(peers_hash, str) and peers_hash:
        if not re.fullmatch(r"[0-9a-f]{64}", peers_hash):
            raise Blocked("Invalid peers_hash.")
        cfg["peers_hash"] = peers_hash
    return cfg


def render_config(desired: dict, private_key: str) -> bytes:
    blocks = [
        "[Interface]\n"
        f"Address = {desired['server_address']}\n"
        f"ListenPort = {desired['listen_port']}\n"
        f"PrivateKey = {private_key}\n"
    ]
    for peer in effective_peers(desired):
        blocks.append(
            "[Peer]\n"
            f"PublicKey = {peer['public_key']}\n"
            f"AllowedIPs = {peer['allowed_ips']}\n"
        )
    return "\n".join(blocks).encode("ascii")


def render_rules(desired: dict, egress_interface: str) -> bytes:
    server = ipaddress.IPv4Interface(desired["server_address"]).ip
    port = desired["listen_port"]
    peer_addrs = [p["allowed_ips"] for p in effective_peers(desired)]
    peer_expr = peer_addrs[0] if len(peer_addrs) == 1 else "{ " + ", ".join(peer_addrs) + " }"
    source_rule = (
        ""
        if desired["source_cidr"] == "0.0.0.0/0"
        else f"        ip saddr != {desired['source_cidr']} udp dport {port} drop\n"
    )
    if desired["ipv4_egress"]:
        forward_block = f"""    chain forward {{
        type filter hook forward priority -5; policy accept;
        iifname "wg0" meta nfproto != ipv4 drop
        oifname "wg0" meta nfproto != ipv4 drop
        iifname "wg0" ip daddr {{ 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }} drop
        iifname "wg0" oifname "{egress_interface}" ip saddr {peer_expr} accept
        iifname "{egress_interface}" oifname "wg0" ip daddr {peer_expr} ct state established,related accept
        iifname "wg0" drop
        oifname "wg0" drop
    }}
    chain postrouting {{
        type nat hook postrouting priority 100; policy accept;
        oifname "{egress_interface}" ip saddr {peer_expr} masquerade
    }}"""
    else:
        forward_block = """    chain forward {
        type filter hook forward priority -5; policy accept;
        iifname "wg0" drop
        oifname "wg0" drop
    }"""
    return f"""create table inet {FIREWALL_TABLE}
table inet {FIREWALL_TABLE} {{
    chain input {{
        type filter hook input priority -5; policy accept;
        meta nfproto ipv6 udp dport {port} drop
{source_rule}        iifname "wg0" ip saddr {peer_expr} ip daddr {server} icmp type echo-request accept
        iifname "wg0" drop
    }}
{forward_block}
}}
""".encode("ascii")


def require_directory(path: Path, mode: int):
    path.mkdir(mode=mode, parents=True, exist_ok=True)
    os.chmod(path, mode)


def save(path: Path, data: bytes, mode: int):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        staging = Path(stream.name)
        try:
            os.chmod(staging, mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            os.replace(staging, path)
        finally:
            stream.close()
            staging.unlink(missing_ok=True)


def erase(path: Path):
    if os.path.lexists(path):
        path.unlink()


def read_owned(path: Path, mode: int) -> bytes:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != mode:
        raise Blocked(f"Owned file {path} has unexpected mode or type.")
    return path.read_bytes()


def normalize_controllers(raw_controllers) -> dict:
    if not isinstance(raw_controllers, dict):
        return {}
    normalized: dict = {}
    for cid in sorted(raw_controllers.keys()):
        if not isinstance(cid, str) or not cid:
            continue
        meta = raw_controllers.get(cid)
        if not isinstance(meta, dict):
            continue
        creds_raw = meta.get("credentials")
        creds: list[dict] = []
        if isinstance(creds_raw, list):
            for c in creds_raw:
                if not isinstance(c, dict):
                    continue
                cred_id = str(c.get("id", "")).strip()
                pk = str(c.get("public_key", "")).strip()
                aip = str(c.get("allowed_ips", "")).strip()
                if not cred_id or not pk or not aip:
                    continue
                creds.append(
                    {
                        "id": cred_id,
                        "name": str(c.get("name", cred_id)),
                        "kind": str(c.get("kind", "device")),
                        "public_key": pk,
                        "allowed_ips": aip,
                    }
                )
        creds.sort(key=lambda item: item["id"])
        updated_at = meta.get("updated_at", 0)
        normalized[cid] = {
            "label": str(meta.get("label") or cid),
            "node_id": str(meta.get("node_id") or ""),
            "updated_at": int(updated_at) if isinstance(updated_at, (int, float)) else 0,
            "credentials": creds,
        }
    return normalized


def controllers_peers_hash(controllers: dict) -> str:
    summary = [
        {
            "controller_id": cid,
            "credentials": [
                {
                    "id": c["id"],
                    "public_key": c["public_key"],
                    "allowed_ips": c["allowed_ips"],
                }
                for c in meta.get("credentials", [])
            ],
        }
        for cid, meta in sorted(controllers.items())
        if meta.get("credentials")
    ]
    return snapshot_hash(summary)


def observed_owner(expected_node: str):
    if not os.path.lexists(OWNER):
        return None
    data = json.loads(read_owned(OWNER, 0o600))
    owner_node = data.get("node_id") if isinstance(data, dict) else None
    owner_schema = data.get("schema") if isinstance(data, dict) else None
    if (
        not isinstance(data, dict)
        or not isinstance(owner_node, str)
        or not owner_node
        or owner_schema not in SUPPORTED_SCHEMAS
    ):
        raise Blocked("The node ownership file is corrupted or has an unsupported schema.")
    desired = desired_config(data["config"])
    egress_if = data.get("egress_interface")
    if not isinstance(egress_if, str) or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", egress_if):
        raise Blocked("The node ownership file has an invalid egress interface.")
    controllers = normalize_controllers(data.get("controllers")) if owner_schema == 2 else {}
    return {
        "schema": owner_schema,
        "node_id": owner_node,
        "config": desired,
        "egress_interface": egress_if,
        "plan_digest": data["plan_digest"],
        "table": data["table"],
        "controllers": controllers,
    }


def validate_owned_files(owner: dict) -> bool:
    desired = owner["config"]
    if not desired.get("server_public_key"):
        return False
    config = read_owned(WIREGUARD, 0o600)
    match = re.search(rb"^PrivateKey = ([A-Za-z0-9+/]{43}=)$", config, re.MULTILINE)
    if match is None:
        return False
    private_key = match.group(1).decode("ascii")
    if owner.get("schema", 1) == 2:
        controllers = owner.get("controllers") or {}
        expected_pairs = sorted(
            (c["public_key"], c["allowed_ips"])
            for meta in controllers.values()
            for c in meta.get("credentials", [])
        )
        actual_pairs = sorted((p["public_key"], p["allowed_ips"]) for p in effective_peers(desired))
        if not expected_pairs or expected_pairs != actual_pairs:
            return False
    return (
        config == render_config(desired, private_key)
        and run(WG, "pubkey", stdin=private_key + "\n").strip() == desired["server_public_key"]
        and read_owned(RULESET, 0o600) == render_rules(desired, owner["egress_interface"])
        and read_owned(FIREWALL_UNIT, 0o644) == UNIT_CONTENT.encode("ascii")
        and read_owned(WG_DROP_IN, 0o644) == DROP_IN_CONTENT.encode("ascii")
        and (
            read_owned(SYSCTL_CONF, 0o644) == SYSCTL_CONTENT
            if desired["ipv4_egress"]
            else not os.path.lexists(SYSCTL_CONF)
        )
    )


def observe(node_id: str, listen_port: int = 51820) -> dict:
    host_id = machine_id()
    release = platform.freedesktop_os_release()
    forwarding = FORWARDING.read_text(encoding="ascii").strip()
    if forwarding not in ("0", "1"):
        raise Blocked("Could not read Linux IPv4 forwarding.")
    nft_version = package_version("nftables")
    if not nft_version:
        raise Blocked("The nftables package is required.")
    ruleset, dedicated = nft_observation()
    default_routes_raw = json.loads(run(IP, "-j", "-4", "route", "show", "default"))
    egress_if = detect_default_interface(default_routes_raw)
    routes = {
        (str(item.get("dst", "default")), str(item.get("dev", "")), str(item.get("gateway", "")))
        for item in json.loads(run(IP, "-j", "-4", "route", "show", "table", "all"))
    }
    links = json.loads(run(IP, "-j", "link", "show"))
    files = [str(path) for path in ALL_FILES if os.path.lexists(path)]
    pending = os.path.lexists(PENDING)
    owner = observed_owner(node_id)
    eff_port = owner["config"]["listen_port"] if owner else listen_port
    expected_files = len(ALL_FILES) if (owner and owner["config"]["ipv4_egress"]) else len(FILES)
    valid_owner = (
        owner is not None and not pending and len(files) == expected_files and validate_owned_files(owner)
    )
    units = {name: unit_state(name) for name in (WG_SERVICE, FIREWALL_SERVICE)}
    wg_available = package_version("wireguard-tools")
    wg_links = json.loads(run(IP, "-j", "link", "show", "type", "wireguard"))
    wg_pubkey = ""
    wg_peers = []
    wg_port = ""
    if wg_available and any(link.get("ifname") == "wg0" for link in wg_links):
        wg_pubkey = run(WG, "show", "wg0", "public-key").strip()
        wg_peers = sorted(line.split() for line in run(WG, "show", "wg0", "allowed-ips").splitlines())
        wg_port = run(WG, "show", "wg0", "listen-port").strip()
    ipv4_addresses = json.loads(run(IP, "-j", "-4", "address", "show"))
    wg_addrs = [
        f"{addr['local']}/{addr['prefixlen']}"
        for iface in ipv4_addresses
        if iface.get("ifname") == "wg0"
        for addr in iface.get("addr_info", [])
    ]
    return {
        "schema": SCHEMA,
        "node_id": node_id,
        "machine_id": host_id,
        "os_id": release.get("ID", ""),
        "os_version": release.get("VERSION_ID", ""),
        "architecture": platform.machine(),
        "kernel": platform.release(),
        "egress_interface": egress_if,
        "ipv4_forwarding": forwarding,
        "wireguard_module": run("/usr/sbin/modinfo", "-F", "filename", "wireguard", codes=(0, 1)).strip(),
        "wireguard_tools": wg_available,
        "nftables": nft_version,
        "routes": [list(item) for item in sorted(routes)],
        "wg0_exists": any(link.get("ifname") == "wg0" for link in links),
        "wg0_public_key": wg_pubkey,
        "wg0_peers": wg_peers,
        "wg0_listen_port": wg_port,
        "wg0_addresses": sorted(wg_addrs),
        "udp_port_listening": bool(run("/usr/bin/ss", "-H", "-lun", f"sport = :{eff_port}").strip()),
        "nft_ruleset": ruleset,
        "dedicated_table": dedicated,
        "units": units,
        "managed_files": files,
        "owner": owner,
        "managed_files_valid": valid_owner,
        "pending": pending,
    }


def ensure_environment(observation: dict, *, allow_reconcile_pending: bool = False):
    if (
        (observation["os_id"], observation["os_version"]) not in SUPPORTED_OS
        or not observation["wireguard_module"]
    ):
        raise Blocked("Host OS is outside the supported Ubuntu 22.04/24.04 or Debian 12 WireGuard baseline.")
    if observation["pending"] and not allow_reconcile_pending:
        raise Blocked("A previous operation is pending. Reconcile manually before writing.")


def ensure_fresh(observation: dict):
    wg_unit = observation["units"][WG_SERVICE]
    fw_unit = observation["units"][FIREWALL_SERVICE]
    if (
        observation["owner"] is not None
        or observation["managed_files"]
        or observation["dedicated_table"] is not None
        or observation["wg0_exists"]
        or observation["udp_port_listening"]
        or wg_unit["ActiveState"] != "inactive"
        or wg_unit["UnitFileState"].startswith("enabled")
        or fw_unit["LoadState"] != "not-found"
    ):
        raise Blocked("A WireGuard interface, listener, firewall table, or service is already present.")


def ensure_routes(desired: dict, observation: dict):
    network = ipaddress.IPv4Interface(desired["server_address"]).network
    for destination, device, _ in observation["routes"]:
        if destination != "default" and device != "wg0" and network.overlaps(ipaddress.IPv4Network(destination)):
            raise Blocked("The proposed tunnel subnet overlaps an existing host route.")


def runtime_is_current(observation: dict, desired: dict) -> bool:
    wg_unit = observation["units"][WG_SERVICE]
    fw_unit = observation["units"][FIREWALL_SERVICE]
    expected_peers = sorted([[p["public_key"], p["allowed_ips"]] for p in effective_peers(desired)])
    return (
        observation["wg0_exists"]
        and observation["udp_port_listening"]
        and observation["wg0_public_key"] == desired["server_public_key"]
        and observation["wg0_peers"] == expected_peers
        and observation["wg0_listen_port"] == str(desired["listen_port"])
        and observation["wg0_addresses"] == [desired["server_address"]]
        and wg_unit["ActiveState"] == "active"
        and wg_unit["UnitFileState"] == "enabled"
        and fw_unit["ActiveState"] == "active"
        and observation["dedicated_table"] is not None
        and observation["ipv4_forwarding"] == ("1" if desired["ipv4_egress"] else "0")
    )


def install_package():
    run(
        APT,
        "-y",
        "-o",
        "DPkg::Lock::Timeout=15",
        "-o",
        "Acquire::Retries=0",
        "--no-remove",
        "--no-install-recommends",
        "install",
        "wireguard-tools",
        timeout=150,
    )
    if not package_version("wireguard-tools"):
        raise Blocked("wireguard-tools installation could not be verified.")


def verify_key(desired: dict, private_key: str):
    key_bytes(private_key)
    if run(WG, "pubkey", stdin=private_key + "\n").strip() != desired["server_public_key"]:
        raise NativeFailure("The server private key does not match the approved public key.")


def stop_services():
    run(SYSTEMCTL, "disable", "--now", WG_SERVICE, timeout=40, codes=(0, 1))
    run(SYSTEMCTL, "stop", FIREWALL_SERVICE, timeout=40, codes=(0, 1, 5))
    if nft_observation()[1] is not None:
        raise Blocked("Dedicated firewall table is still present after stop.")


def write_pending(request: dict, observation: dict):
    require_directory(DATA, 0o700)
    save(
        PENDING,
        text_json(
            {
                "action": request["action"],
                "plan_digest": request["plan_digest"],
                "baseline_digest": snapshot_hash(observation),
                "node_id": request["node_id"],
            }
        ),
        0o600,
    )


def _other_active_controllers(owner: dict | None, current_controller_id: str | None) -> list[str]:
    if not isinstance(owner, dict):
        return []
    if owner.get("schema", 1) == 1:
        return ["legacy"] if current_controller_id else []
    controllers = owner.get("controllers") or {}
    return [
        cid
        for cid, meta in controllers.items()
        if cid != current_controller_id and isinstance(meta, dict) and meta.get("credentials")
    ]


def _parse_existing_wg_conf(raw: bytes) -> tuple[str | None, list[dict]]:
    text = raw.decode("ascii", errors="strict")
    priv_match = re.search(r"^PrivateKey\s*=\s*([A-Za-z0-9+/]{43}=)\s*$", text, re.MULTILINE)
    priv = priv_match.group(1) if priv_match else None
    peers: list[dict] = []
    cur_pk = ""
    cur_ip = ""
    in_peer = False
    for line in text.splitlines():
        s = line.strip()
        if s == "[Peer]":
            if in_peer and cur_pk and cur_ip:
                peers.append({"public_key": cur_pk, "allowed_ips": cur_ip})
            in_peer = True
            cur_pk = ""
            cur_ip = ""
        elif s.startswith("["):
            if in_peer and cur_pk and cur_ip:
                peers.append({"public_key": cur_pk, "allowed_ips": cur_ip})
            in_peer = False
        elif in_peer:
            if s.startswith("PublicKey"):
                _, _, val = s.partition("=")
                cur_pk = val.strip()
            elif s.startswith("AllowedIPs"):
                _, _, val = s.partition("=")
                cur_ip = val.strip()
    if in_peer and cur_pk and cur_ip:
        peers.append({"public_key": cur_pk, "allowed_ips": cur_ip})
    return priv, peers


def apply_install(request: dict, observation: dict):
    desired = desired_config(request["config"])
    req_private_key = request.get("private_key")
    controller_id = request.get("controller_id")
    if controller_id is not None and (not isinstance(controller_id, str) or not controller_id.strip()):
        raise Blocked("Invalid controller_id.")
    controller_id = controller_id.strip() if isinstance(controller_id, str) else None
    controller_label = request.get("controller_label")
    controller_label = (
        controller_label.strip()
        if isinstance(controller_label, str) and controller_label.strip()
        else (controller_id or "Desktop")
    )
    raw_controller_peers = request.get("controller_peers")
    rotate_server_key = bool(request.get("rotate_server_key", False))
    force_replace = bool(request.get("force_replace", False))
    confirm_r3 = bool(request.get("confirm_r3", False))
    revoke_controllers = [str(c) for c in (request.get("revoke_controllers") or []) if isinstance(c, str) and c]
    revoke_credential_ids = [str(c) for c in (request.get("revoke_credential_ids") or []) if isinstance(c, str) and c]

    server_iface = ipaddress.IPv4Interface(desired["server_address"])
    controller_peers: list[dict] | None = None
    if isinstance(raw_controller_peers, list):
        controller_peers = []
        seen_cids: set[str] = set()
        for item in raw_controller_peers:
            if not isinstance(item, dict):
                raise Blocked("Invalid controller_peers entry.")
            cid_item = str(item.get("id") or "").strip()
            if not cid_item or cid_item in seen_cids:
                raise Blocked("Duplicate or missing credential id in controller_peers.")
            seen_cids.add(cid_item)
            pk = str(item.get("public_key") or "").strip()
            aip = str(item.get("allowed_ips") or "").strip()
            key_bytes(pk)
            try:
                p_iface = ipaddress.IPv4Interface(aip)
            except (TypeError, ValueError) as err:
                raise Blocked("Invalid peer allowed_ips in controller_peers.") from err
            if (
                str(p_iface) != aip
                or p_iface.network.prefixlen != 32
                or p_iface.ip == server_iface.ip
                or p_iface.ip not in server_iface.network
                or p_iface.ip in (server_iface.network.network_address, server_iface.network.broadcast_address)
            ):
                raise Blocked("Peer allowed_ips must be a /32 inside server subnet.")
            cname = str(item.get("name") or cid_item).strip() or cid_item
            ckind = str(item.get("kind") or "device").strip()
            if ckind not in ("controller", "device", "legacy"):
                ckind = "device"
            controller_peers.append(
                {
                    "id": cid_item,
                    "name": cname,
                    "kind": ckind,
                    "public_key": pk,
                    "allowed_ips": aip,
                }
            )
    elif not desired.get("peer_public_key") or not desired.get("peer_address"):
        raise Blocked("WireGuard install requires peer_public_key and peer_address.")

    ensure_routes(desired, observation)

    owner = observation.get("owner")
    existing_priv_key: str | None = None
    existing_wg_peers: list[dict] = []
    existing_controllers: dict = {}
    if os.path.lexists(WIREGUARD) and not force_replace:
        try:
            existing_priv_key, existing_wg_peers = _parse_existing_wg_conf(read_owned(WIREGUARD, 0o600))
        except Exception as err:
            raise Blocked("Existing WireGuard config could not be read for safe merge.") from err
        if isinstance(owner, dict) and owner.get("schema") == 2:
            existing_controllers = json.loads(json.dumps(owner.get("controllers") or {}))
        elif existing_wg_peers:
            legacy_node_id = owner.get("node_id") if isinstance(owner, dict) else request["node_id"]
            existing_controllers = {
                "legacy": {
                    "label": "Legacy",
                    "node_id": legacy_node_id,
                    "updated_at": 0,
                    "credentials": [
                        {
                            "id": f"legacy-{idx + 1}",
                            "name": f"legacy-peer-{idx + 1}",
                            "kind": "legacy",
                            "public_key": p["public_key"],
                            "allowed_ips": p["allowed_ips"],
                        }
                        for idx, p in enumerate(existing_wg_peers)
                    ],
                }
            }

    other_controllers = _other_active_controllers(
        {"schema": 2, "controllers": existing_controllers} if existing_controllers else owner,
        controller_id,
    )
    subnet_changed = (
        not force_replace
        and isinstance(owner, dict)
        and owner.get("config", {}).get("server_address") != desired["server_address"]
    )
    is_destructive = (
        force_replace
        or subnet_changed
        or rotate_server_key
        or bool(revoke_controllers)
        or bool(revoke_credential_ids)
    )
    if is_destructive and other_controllers and not confirm_r3:
        raise Blocked("Other controllers are active on this WireGuard VPS; explicit R3 confirmation is required.")

    # Merge controller peer partitions
    merged_controllers: dict = {}
    if controller_peers is not None:
        eff_cid = controller_id or "default"
        if force_replace or subnet_changed:
            merged_controllers = {}
        else:
            merged_controllers = json.loads(json.dumps(existing_controllers))
            for rcid in revoke_controllers:
                merged_controllers.pop(rcid, None)
            if revoke_credential_ids:
                revoke_set = set(revoke_credential_ids)
                for cid_k in list(merged_controllers.keys()):
                    kept = [
                        c
                        for c in (merged_controllers[cid_k].get("credentials") or [])
                        if c.get("id") not in revoke_set
                    ]
                    if kept:
                        merged_controllers[cid_k]["credentials"] = kept
                    else:
                        merged_controllers.pop(cid_k, None)

        if "legacy" in merged_controllers and controller_peers:
            incoming_pks = {p["public_key"] for p in controller_peers}
            kept_legacy = [
                leg_c
                for leg_c in (merged_controllers["legacy"].get("credentials") or [])
                if leg_c.get("public_key") not in incoming_pks
            ]
            if kept_legacy:
                merged_controllers["legacy"]["credentials"] = kept_legacy
            else:
                merged_controllers.pop("legacy", None)

        merged_controllers.pop(eff_cid, None)
        if controller_peers:
            merged_controllers[eff_cid] = {
                "label": controller_label,
                "node_id": request["node_id"],
                "updated_at": int(time.time()),
                "credentials": sorted(controller_peers, key=lambda c: c["id"]),
            }

        merged_controllers = normalize_controllers(merged_controllers)
        all_creds = [
            c
            for meta in merged_controllers.values()
            for c in meta.get("credentials", [])
        ]
        if not all_creds:
            raise Blocked("At least one active WireGuard peer must remain; use uninstall to remove service.")
        seen_pks: set[str] = set()
        seen_ips: set[str] = set()
        merged_peers: list[dict] = []
        for c in all_creds:
            pk = c["public_key"]
            aip = c["allowed_ips"]
            if pk in seen_pks or aip in seen_ips:
                raise Blocked("WireGuard peer public key or tunnel IP conflicts with another controller on this VPS.")
            seen_pks.add(pk)
            seen_ips.add(aip)
            merged_peers.append({"public_key": pk, "allowed_ips": aip})
        merged_peers.sort(key=lambda x: (x["public_key"], x["allowed_ips"]))
        desired["peers"] = merged_peers
        desired["peers_hash"] = controllers_peers_hash(merged_controllers)
        if controller_peers:
            desired["peer_public_key"] = controller_peers[0]["public_key"]
            desired["peer_address"] = controller_peers[0]["allowed_ips"]
        else:
            desired["peer_public_key"] = merged_peers[0]["public_key"]
            desired["peer_address"] = merged_peers[0]["allowed_ips"]
    else:
        cid_key = controller_id or "legacy"
        eff = effective_peers(desired)
        merged_controllers = normalize_controllers(
            {
                cid_key: {
                    "label": controller_label if controller_id else "Legacy",
                    "node_id": request["node_id"],
                    "updated_at": int(time.time()) if controller_id else 0,
                    "credentials": [
                        {
                            "id": f"{cid_key}-peer-{idx + 1}",
                            "name": f"peer-{idx + 1}",
                            "kind": "legacy",
                            "public_key": p["public_key"],
                            "allowed_ips": p["allowed_ips"],
                        }
                        for idx, p in enumerate(eff)
                    ],
                }
            }
        )

    backup_files: list[tuple[Path, bytes, int]] = []
    transitioning = False
    if observation["owner"] is not None or observation["pending"]:
        same_owner = observation["owner"] is not None and observation["owner"].get("node_id") == request["node_id"]
        if (
            same_owner
            and observation["owner"].get("schema") == SCHEMA
            and not observation["pending"]
            and not rotate_server_key
            and not force_replace
            and not revoke_controllers
            and not revoke_credential_ids
            and observation["managed_files_valid"]
            and observation["dedicated_table"] == observation["owner"]["table"]
            and desired.get("server_public_key") in ("", observation["owner"]["config"]["server_public_key"])
            and runtime_is_current(observation, observation["owner"]["config"])
            and {k: v for k, v in observation["owner"]["config"].items() if k != "server_public_key"}
            == {k: v for k, v in desired.items() if k != "server_public_key"}
            and (
                not controller_id
                or (
                    observation["owner"].get("controllers", {}).get(controller_id, {}).get("credentials")
                    == merged_controllers.get(controller_id, {}).get("credentials")
                )
            )
        ):
            return "applied"
        transitioning = True
        for bpath in (*ALL_FILES, OWNER):
            if os.path.lexists(bpath):
                info = bpath.lstat()
                backup_files.append((bpath, bpath.read_bytes(), stat.S_IMODE(info.st_mode)))
        write_pending(request, observation)
        stop_services()
        for path in reversed(ALL_FILES):
            erase(path)
        run(SYSTEMCTL, "daemon-reload")
    else:
        ensure_fresh(observation)
        write_pending(request, observation)
        if not observation["wireguard_tools"]:
            install_package()
            run(SYSTEMCTL, "daemon-reload")

    # Resolve server private/public key (prefer existing VPS key unless rotating/replacing)
    if not force_replace and not rotate_server_key and existing_priv_key:
        private_key = existing_priv_key
        key_bytes(private_key)
        derived_srv_pub = run(WG, "pubkey", stdin=private_key + "\n").strip()
        if desired["server_public_key"] and desired["server_public_key"] != derived_srv_pub:
            raise Blocked("Remote WireGuard server public key differs from local pinned key; sync or confirm key change first.")
        desired["server_public_key"] = derived_srv_pub
    elif isinstance(req_private_key, str) and req_private_key:
        private_key = req_private_key
        key_bytes(private_key)
        derived_srv_pub = run(WG, "pubkey", stdin=private_key + "\n").strip()
        if desired["server_public_key"]:
            verify_key(desired, private_key)
        else:
            desired["server_public_key"] = derived_srv_pub
    else:
        private_key = run(WG, "genkey").strip()
        key_bytes(private_key)
        desired["server_public_key"] = run(WG, "pubkey", stdin=private_key + "\n").strip()

    for p in effective_peers(desired):
        if p["public_key"] == desired["server_public_key"]:
            raise Blocked("Peer public key cannot match server public key.")

    written = []
    started = False
    egress_if = observation["egress_interface"]
    try:
        verify_key(desired, private_key)
        require_directory(WIREGUARD.parent, 0o700)
        require_directory(WG_DROP_IN.parent, 0o755)
        targets = [
            (RULESET, render_rules(desired, egress_if), 0o600),
            (FIREWALL_UNIT, UNIT_CONTENT.encode("ascii"), 0o644),
            (WG_DROP_IN, DROP_IN_CONTENT.encode("ascii"), 0o644),
            (WIREGUARD, render_config(desired, private_key), 0o600),
        ]
        if desired["ipv4_egress"]:
            require_directory(SYSCTL_CONF.parent, 0o755)
            targets.append((SYSCTL_CONF, SYSCTL_CONTENT, 0o644))
        for path, content, mode in targets:
            if os.path.lexists(path):
                raise Blocked("A managed path appeared after observation.")
            save(path, content, mode)
            written.append(path)
        run(NFT, "--check", "-f", str(RULESET))
        if desired["ipv4_egress"]:
            run(SYSCTL, "-w", "net.ipv4.ip_forward=1")
        elif FORWARDING.read_text(encoding="ascii").strip() != "0":
            run(SYSCTL, "-w", "net.ipv4.ip_forward=0")
        run(SYSTEMCTL, "daemon-reload")
        started = True
        run(SYSTEMCTL, "enable", "--now", WG_SERVICE, timeout=40)
    except NativeFailure:
        if started:
            stop_services()
        for path in reversed(written):
            erase(path)
        if transitioning and backup_files:
            for bpath, bdata, bmode in backup_files:
                if bpath.parent:
                    require_directory(bpath.parent, 0o755 if bpath != WIREGUARD and bpath != RULESET else 0o700)
                save(bpath, bdata, bmode)
            run(SYSTEMCTL, "daemon-reload")
            try:
                run(SYSTEMCTL, "enable", "--now", WG_SERVICE, timeout=40)
            except NativeFailure:
                pass
            raise Blocked("In-place WireGuard update failed; previous configuration restored and pending state preserved.") from None
        if SYSCTL_CONF in written:
            run(SYSCTL, "-w", "net.ipv4.ip_forward=0")
        if written:
            run(SYSTEMCTL, "daemon-reload")
        if transitioning:
            raise Blocked("In-place update failed; pending operation preserved for reconciliation.") from None
        erase(PENDING)
        return "rolled_back"

    actual = observe(request["node_id"], listen_port=desired["listen_port"])
    if not runtime_is_current(actual, desired):
        raise Blocked("Post-install verification failed. Preserve pending state for review.")
    save(
        OWNER,
        text_json(
            {
                "schema": SCHEMA,
                "node_id": request["node_id"],
                "egress_interface": egress_if,
                "config": desired,
                "plan_digest": request["plan_digest"],
                "table": actual["dedicated_table"],
                "controllers": merged_controllers,
            }
        ),
        0o600,
    )
    erase(PENDING)
    return "applied"


def apply_uninstall(request: dict, observation: dict):
    if observation["owner"] is None and not observation["pending"]:
        ensure_fresh(observation)
        return "applied"
    controller_id = request.get("controller_id")
    other_controllers = _other_active_controllers(observation.get("owner"), controller_id)
    if other_controllers and not request.get("confirm_r3"):
        raise Blocked("Other controllers are active on this WireGuard VPS; explicit R3 confirmation is required to uninstall.")
    write_pending(request, observation)
    stop_services()
    for path in reversed(ALL_FILES):
        erase(path)
    if FORWARDING.read_text(encoding="ascii").strip() != "0":
        run(SYSCTL, "-w", "net.ipv4.ip_forward=0")
    run(SYSTEMCTL, "daemon-reload")
    erase(OWNER)
    listen_port = int(((observation.get("owner") or {}).get("config") or request.get("config") or {}).get("listen_port", 51820))
    ensure_fresh(observe(request["node_id"], listen_port=listen_port))
    erase(PENDING)
    return "applied"


def collect_wg_telemetry() -> dict:
    handshakes: dict[str, int] = {}
    try:
        out = run(WG, "show", "wg0", "latest-handshakes", codes=(0, 1))
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                handshakes[parts[0]] = int(parts[1])
    except Exception:
        pass
    return {"wg0_handshakes": handshakes}


def main() -> int:
    try:
        request = json.load(sys.stdin)
        if os.geteuid() != 0:
            raise Blocked("Root privileges (sudo -n) are required on the target VPS.")
        action = request["action"]
        node_id = request["node_id"]
        listen_port = int((request.get("config") or {}).get("listen_port", 51820))
        if action == "observe":
            baseline = observe(node_id, listen_port=listen_port)
            telemetry = collect_wg_telemetry() if baseline.get("wg0_exists") else {}
            print(
                json.dumps(
                    {"status": "observed", "baseline": baseline, "telemetry": telemetry},
                    ensure_ascii=True,
                    separators=(",", ":"),
                )
            )
            return 0
        if action not in ("install", "uninstall"):
            raise Blocked("Unsupported action.")
        if fcntl is None:
            raise Blocked("Linux fcntl locking is required on the target VPS.")
        lock = os.open("/run/pvm-node.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        baseline = observe(node_id, listen_port=listen_port)
        if baseline != request["baseline"]:
            raise Blocked("Observed state drifted from the approved plan baseline.")
        ensure_environment(baseline, allow_reconcile_pending=bool(request["baseline"].get("pending")))
        status = apply_install(request, baseline) if action == "install" else apply_uninstall(request, baseline)
        after = observe(node_id, listen_port=listen_port)
        print(json.dumps({"status": status, "baseline": after}, ensure_ascii=True, separators=(",", ":")))
        return 0
    except Blocked as error:
        print(json.dumps({"error": str(error)}, ensure_ascii=True), file=sys.stderr)
        return 2
    except Exception:
        print(json.dumps({"error": "Remote agent failed safely; re-observe before retrying."}), file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
"#####;
