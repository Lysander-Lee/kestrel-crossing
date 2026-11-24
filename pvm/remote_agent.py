#!/usr/bin/python3
"""Generic, zero-dependency Linux VPS WireGuard + nftables convergence agent.

Runs on any Ubuntu 22.04/24.04 or Debian 12 host over native SSH (sudo -n python3 -).
Reads one JSON request from stdin and writes one public JSON receipt to stdout.
Never echoes private keys to stdout or stderr.
"""

from __future__ import annotations

import base64
import binascii
import fcntl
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
SCHEMA = 1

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


def desired_config(params: dict) -> dict:
    try:
        server = ipaddress.IPv4Interface(params["server_address"])
        peer = ipaddress.IPv4Interface(params["peer_address"])
        source = ipaddress.IPv4Network(params["source_cidr"], strict=True)
    except (KeyError, TypeError, ValueError) as error:
        raise Blocked("Node requires valid IPv4 prefixes.") from error
    listen_port = params.get("listen_port", 51820)
    if type(listen_port) is not int or not (1 <= listen_port <= 65535):
        raise Blocked("Invalid WireGuard listen port.")
    if (
        str(server) != params["server_address"]
        or str(peer) != params["peer_address"]
        or str(source) != params["source_cidr"]
        or source.prefixlen not in (0, 32)
        or (source.prefixlen == 0 and str(source) != "0.0.0.0/0")
        or peer.network.prefixlen != 32
        or peer.ip == server.ip
        or peer.ip not in server.network
        or peer.ip in (server.network.network_address, server.network.broadcast_address)
        or server.ip in (server.network.network_address, server.network.broadcast_address)
        or not any(
            server.network.subnet_of(ipaddress.IPv4Network(private_range))
            for private_range in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        )
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", params["revision"])
    ):
        raise Blocked("Node requires distinct addresses within a private IPv4 subnet.")
    key_bytes(params["peer_public_key"])
    key_bytes(params["server_public_key"])
    if params["peer_public_key"] == params["server_public_key"]:
        raise Blocked("The server and peer must have different public keys.")
    ipv4_egress = params.get("ipv4_egress", False)
    if type(ipv4_egress) is not bool:
        raise Blocked("ipv4_egress must be a boolean.")
    return {
        "revision": params["revision"],
        "listen_port": listen_port,
        "server_address": params["server_address"],
        "peer_address": params["peer_address"],
        "source_cidr": params["source_cidr"],
        "server_public_key": params["server_public_key"],
        "peer_public_key": params["peer_public_key"],
        "ipv4_egress": ipv4_egress,
    }


def render_config(desired: dict, private_key: str) -> bytes:
    return (
        "[Interface]\n"
        f"Address = {desired['server_address']}\n"
        f"ListenPort = {desired['listen_port']}\n"
        f"PrivateKey = {private_key}\n\n"
        "[Peer]\n"
        f"PublicKey = {desired['peer_public_key']}\n"
        f"AllowedIPs = {desired['peer_address']}\n"
    ).encode("ascii")


def render_rules(desired: dict, egress_interface: str) -> bytes:
    server = ipaddress.IPv4Interface(desired["server_address"]).ip
    port = desired["listen_port"]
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
        iifname "wg0" oifname "{egress_interface}" ip saddr {desired['peer_address']} accept
        iifname "{egress_interface}" oifname "wg0" ip daddr {desired['peer_address']} ct state established,related accept
        iifname "wg0" drop
        oifname "wg0" drop
    }}
    chain postrouting {{
        type nat hook postrouting priority 100; policy accept;
        oifname "{egress_interface}" ip saddr {desired['peer_address']} masquerade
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
{source_rule}        iifname "wg0" ip saddr {desired['peer_address']} ip daddr {server} icmp type echo-request accept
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


def observed_owner(expected_node: str):
    if not os.path.lexists(OWNER):
        return None
    data = json.loads(read_owned(OWNER, 0o600))
    if not isinstance(data, dict) or data.get("node_id") != expected_node or data.get("schema") != SCHEMA:
        raise Blocked("The node ownership file has an unexpected identity.")
    desired = desired_config(data["config"])
    egress_if = data.get("egress_interface")
    if not isinstance(egress_if, str) or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", egress_if):
        raise Blocked("The node ownership file has an invalid egress interface.")
    return {
        "config": desired,
        "egress_interface": egress_if,
        "plan_digest": data["plan_digest"],
        "table": data["table"],
    }


def validate_owned_files(owner: dict) -> bool:
    desired = owner["config"]
    config = read_owned(WIREGUARD, 0o600)
    match = re.search(rb"^PrivateKey = ([A-Za-z0-9+/]{43}=)$", config, re.MULTILINE)
    if match is None:
        return False
    private_key = match.group(1).decode("ascii")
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
        "udp_port_listening": bool(run("/usr/bin/ss", "-H", "-lun", f"sport = :{listen_port}").strip()),
        "nft_ruleset": ruleset,
        "dedicated_table": dedicated,
        "units": units,
        "managed_files": files,
        "owner": owner,
        "managed_files_valid": valid_owner,
        "pending": pending,
    }


def ensure_environment(observation: dict):
    if (
        (observation["os_id"], observation["os_version"]) not in SUPPORTED_OS
        or not observation["wireguard_module"]
    ):
        raise Blocked("Host OS is outside the supported Ubuntu 22.04/24.04 or Debian 12 WireGuard baseline.")
    if observation["pending"]:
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
    return (
        observation["wg0_exists"]
        and observation["udp_port_listening"]
        and observation["wg0_public_key"] == desired["server_public_key"]
        and observation["wg0_peers"] == [[desired["peer_public_key"], desired["peer_address"]]]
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
    run(SYSTEMCTL, "disable", "--now", WG_SERVICE, timeout=40)
    run(SYSTEMCTL, "stop", FIREWALL_SERVICE, timeout=40)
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


def apply_install(request: dict, observation: dict):
    desired = desired_config(request["config"])
    private_key = request["private_key"]
    key_bytes(private_key)
    ensure_routes(desired, observation)

    transitioning = False
    if observation["owner"] is not None:
        if (
            not observation["managed_files_valid"]
            or observation["dedicated_table"] != observation["owner"]["table"]
            or not runtime_is_current(observation, observation["owner"]["config"])
        ):
            raise Blocked("The managed node installation is drifted or inactive.")
        verify_key(desired, private_key)
        if observation["owner"]["config"] == desired:
            return "applied"
        transitioning = True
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
            }
        ),
        0o600,
    )
    erase(PENDING)
    return "applied"


def apply_uninstall(request: dict, observation: dict):
    if observation["owner"] is None:
        ensure_fresh(observation)
        return "applied"
    write_pending(request, observation)
    stop_services()
    for path in reversed(ALL_FILES):
        erase(path)
    if FORWARDING.read_text(encoding="ascii").strip() != "0":
        run(SYSCTL, "-w", "net.ipv4.ip_forward=0")
    run(SYSTEMCTL, "daemon-reload")
    erase(OWNER)
    ensure_fresh(observe(request["node_id"], listen_port=observation["owner"]["config"]["listen_port"]))
    erase(PENDING)
    return "applied"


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
            print(json.dumps({"status": "observed", "baseline": baseline}, ensure_ascii=True, separators=(",", ":")))
            return 0
        if action not in ("install", "uninstall"):
            raise Blocked("Unsupported action.")
        lock = os.open("/run/pvm-node.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        baseline = observe(node_id, listen_port=listen_port)
        if baseline != request["baseline"]:
            raise Blocked("Observed state drifted from the approved plan baseline.")
        ensure_environment(baseline)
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
