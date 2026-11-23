#!/usr/bin/python
"""Converge the dedicated LAB-01 tunnel after controller approval."""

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
import tempfile
import urllib.request
from pathlib import Path

from ansible.module_utils.basic import AnsibleModule


WG = "/usr/bin/wg"
NFT = "/usr/sbin/nft"
IP = "/usr/sbin/ip"
SYSTEMCTL = "/usr/bin/systemctl"
APT = "/usr/bin/apt-get"
SYSCTL = "/usr/sbin/sysctl"
WG_SERVICE = "wg-quick@wg0.service"
FIREWALL_SERVICE = "pvm-lab01-firewall.service"
FIREWALL_TABLE = "pvm_lab01"
VENDOR_WG_UNIT = "/usr/lib/systemd/system/wg-quick@.service"
WIREGUARD = Path("/etc/wireguard/wg0.conf")
RULESET = Path("/etc/wireguard/pvm-lab01.nft")
FIREWALL_UNIT = Path("/etc/systemd/system") / FIREWALL_SERVICE
WG_DROP_IN = Path("/etc/systemd/system") / f"{WG_SERVICE}.d/20-pvm-lab01.conf"
DATA = Path("/var/lib/pvm-lab01")
OWNER = DATA / "owned.json"
PENDING = DATA / "pending.json"
SYSCTL_CONF = Path("/etc/sysctl.d/99-pvm-lab01.conf")
SYSCTL_CONTENT = b"net.ipv4.ip_forward = 1\n"
FILES = (RULESET, FIREWALL_UNIT, WG_DROP_IN, WIREGUARD)
ALL_FILES = (*FILES, SYSCTL_CONF)
FORWARDING = Path("/proc/sys/net/ipv4/ip_forward")
SCHEMA = 1

UNIT_CONTENT = f"""[Unit]
Description=LAB-01 WireGuard isolation rules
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
    """A failed precondition or unknown native outcome."""


class NativeFailure(Blocked):
    """A native command failed without exposing its output."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def metadata_value(path):
    request = urllib.request.Request(
        f"http://169.254.169.254/computeMetadata/v1/{path}",
        headers={"Metadata-Flavor": "Google"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=4) as response:
        if response.headers.get("Metadata-Flavor") != "Google":
            raise Blocked("Could not verify the GCE instance identity.")
        return response.read(128).decode("ascii").strip()


def stable_id():
    instance_id = metadata_value("instance/id")
    if (
        not re.fullmatch(r"[1-9][0-9]{0,19}", instance_id)
        or metadata_value("instance/name") != "vpn-lab-01"
        or not metadata_value("instance/zone").endswith("/zones/us-west1-a")
        or metadata_value("project/project-id") != "personal-vpn-manager"
    ):
        raise Blocked("GCE metadata is outside the approved LAB-01 identity.")
    return instance_id


def run(*args, stdin=None, timeout=20, codes=(0,)):
    try:
        result = subprocess.run(
            args,
            input=stdin,
            text=True,
            capture_output=True,
            timeout=timeout,
            env={**os.environ, "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"},
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Blocked(f"The outcome of {Path(args[0]).name} is unknown.") from error
    if result.returncode not in codes:
        raise NativeFailure(f"{Path(args[0]).name} failed with status {result.returncode}.")
    return result.stdout


def text_json(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def snapshot_hash(data):
    return hashlib.sha256(text_json(data)).hexdigest()


def read_owned(path, mode):
    handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(handle, "rb") as source:
        info = os.fstat(source.fileno())
        if not (
            stat.S_ISREG(info.st_mode)
            and stat.S_IMODE(info.st_mode) == mode
            and info.st_uid == 0
            and info.st_nlink == 1
            and info.st_size < 128 * 1024
        ):
            raise Blocked("A managed file is not a root-owned regular file of the required mode.")
        return source.read()


def save(path, data, mode):
    handle, temporary = tempfile.mkstemp(prefix=".pvm-lab01-", dir=path.parent)
    try:
        with os.fdopen(handle, "wb") as target:
            os.fchmod(target.fileno(), mode)
            target.write(data)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
    sync_directory(path.parent)


def sync_directory(path):
    handle = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(handle)
    finally:
        os.close(handle)


def erase(path):
    path.unlink(missing_ok=True)
    sync_directory(path.parent)


def require_directory(path, mode):
    path.mkdir(mode=mode, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
        raise Blocked("LAB-01 requires root-controlled directories.")


def normalized_nft(node):
    if isinstance(node, list):
        return [normalized_nft(item) for item in node if not (isinstance(item, dict) and "metainfo" in item)]
    if isinstance(node, dict):
        return {
            key: normalized_nft(value)
            for key, value in node.items()
            if key not in {"handle", "expires"}
        }
    return node


def nft_observation():
    ruleset = json.loads(run(NFT, "-j", "-s", "list", "ruleset"))["nftables"]
    canonical = normalized_nft(ruleset)
    dedicated = [
        item for item in canonical
        if any(
            isinstance(value, dict)
            and value.get("family") == "inet"
            and (value.get("table") == FIREWALL_TABLE or (name == "table" and value.get("name") == FIREWALL_TABLE))
            for name, value in item.items()
        )
    ]
    return snapshot_hash(canonical), snapshot_hash(dedicated) if dedicated else None


def unit_state(name):
    output = run(
        SYSTEMCTL, "show", name, "--all",
        "--property=LoadState,ActiveState,UnitFileState,FragmentPath,DropInPaths",
        codes=(0, 1, 4),
    )
    fields = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    if not {"LoadState", "ActiveState", "UnitFileState", "FragmentPath", "DropInPaths"} <= fields.keys():
        raise Blocked("Could not observe a systemd unit.")
    return fields


def package_version(name):
    output = run("/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Version}", name, codes=(0, 1))
    prefix, _, version = output.partition("\t")
    if prefix == "ii " and version.strip():
        return version.strip()
    if output and not prefix.startswith("un ") and not prefix.startswith("rc "):
        raise Blocked(f"Package {name} is in an unexpected state.")
    return None


def render_config(desired, private_key):
    return (
        "[Interface]\n"
        f"Address = {desired['server_address']}\n"
        "ListenPort = 51820\n"
        f"PrivateKey = {private_key}\n\n"
        "[Peer]\n"
        f"PublicKey = {desired['peer_public_key']}\n"
        f"AllowedIPs = {desired['peer_address']}\n"
    ).encode()


def render_rules(desired):
    server = ipaddress.IPv4Interface(desired["server_address"]).ip
    if desired.get("ipv4_egress"):
        forward_block = f"""    chain forward {{
        type filter hook forward priority -5; policy accept;
        iifname "wg0" meta nfproto != ipv4 drop
        oifname "wg0" meta nfproto != ipv4 drop
        iifname "wg0" ip daddr {{ 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }} drop
        iifname "wg0" oifname "ens4" ip saddr {desired['peer_address']} accept
        iifname "ens4" oifname "wg0" ip daddr {desired['peer_address']} ct state established,related accept
        iifname "wg0" drop
        oifname "wg0" drop
    }}
    chain postrouting {{
        type nat hook postrouting priority 100; policy accept;
        oifname "ens4" ip saddr {desired['peer_address']} masquerade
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
        meta nfproto ipv6 udp dport 51820 drop
        ip saddr != {desired['source_cidr']} udp dport 51820 drop
        iifname "wg0" ip saddr {desired['peer_address']} ip daddr {server} icmp type echo-request accept
        iifname "wg0" drop
    }}
{forward_block}
}}
""".encode()


def key_bytes(raw):
    try:
        key = base64.b64decode(raw, validate=True)
    except (ValueError, binascii.Error) as error:
        raise Blocked("A WireGuard key is not canonical base64.") from error
    if len(key) != 32 or not any(key) or base64.b64encode(key).decode() != raw:
        raise Blocked("A WireGuard key has an invalid representation.")
    return key


def desired_config(params):
    try:
        server = ipaddress.IPv4Interface(params["server_address"])
        peer = ipaddress.IPv4Interface(params["peer_address"])
        source = ipaddress.IPv4Network(params["source_cidr"])
    except ValueError as error:
        raise Blocked("LAB-01 requires valid IPv4 prefixes.") from error
    if (
        str(server) != params["server_address"]
        or str(peer) != params["peer_address"]
        or str(source) != params["source_cidr"]
        or source.prefixlen != 32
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
        raise Blocked("LAB-01 requires distinct addresses within a private IPv4 subnet.")
    key_bytes(params["peer_public_key"])
    key_bytes(params["server_public_key"])
    if params["peer_public_key"] == params["server_public_key"]:
        raise Blocked("The server and peer must have different public keys.")
    ipv4_egress = params.get("ipv4_egress", False)
    if type(ipv4_egress) is not bool:
        raise Blocked("LAB-01 ipv4_egress must be a boolean.")
    result = {
        key: params[key]
        for key in ("revision", "server_address", "peer_address", "source_cidr", "server_public_key", "peer_public_key")
    }
    if ipv4_egress:
        result["ipv4_egress"] = True
    return result


def observed_owner(expected_id):
    if not os.path.lexists(OWNER):
        return None
    data = json.loads(read_owned(OWNER, 0o600))
    if not isinstance(data, dict) or data.get("instance_id") != expected_id or data.get("schema") != SCHEMA:
        raise Blocked("The LAB-01 ownership file has an unexpected identity.")
    if not isinstance(data.get("config"), dict):
        raise Blocked("The LAB-01 ownership file has invalid config metadata.")
    desired = desired_config(data["config"])
    if not isinstance(data.get("plan_digest"), str) or not re.fullmatch(r"[0-9a-f]{64}", data["plan_digest"]):
        raise Blocked("The LAB-01 ownership file has an invalid plan digest.")
    if not isinstance(data.get("table"), str) or not re.fullmatch(r"[0-9a-f]{64}", data["table"]):
        raise Blocked("The LAB-01 ownership file has an invalid table digest.")
    return {"config": desired, "plan_digest": data["plan_digest"], "table": data["table"]}


def validate_owned_files(owner):
    desired = owner["config"]
    config = read_owned(WIREGUARD, 0o600)
    key = re.search(rb"^PrivateKey = ([A-Za-z0-9+/]{43}=)$", config, re.MULTILINE)
    if key is None:
        return False
    private_key = key.group(1).decode("ascii")
    return (
        config == render_config(desired, private_key)
        and run(WG, "pubkey", stdin=private_key + "\n").strip() == desired["server_public_key"]
        and read_owned(RULESET, 0o600) == render_rules(desired)
        and read_owned(FIREWALL_UNIT, 0o644) == UNIT_CONTENT.encode()
        and read_owned(WG_DROP_IN, 0o644) == DROP_IN_CONTENT.encode()
        and (
            read_owned(SYSCTL_CONF, 0o644) == SYSCTL_CONTENT
            if desired.get("ipv4_egress")
            else not os.path.lexists(SYSCTL_CONF)
        )
    )


def ufw_is_enabled():
    config = Path("/etc/ufw/ufw.conf")
    return config.exists() and bool(
        re.search(r"^\s*ENABLED\s*=\s*yes\s*$", config.read_text(), re.MULTILINE | re.IGNORECASE)
    )


def observe(instance_id):
    actual_id = stable_id()
    if actual_id != instance_id:
        raise Blocked("GCE metadata does not match the approved instance identity.")
    release = platform.freedesktop_os_release()
    forwarding = FORWARDING.read_text().strip()
    if forwarding not in ("0", "1"):
        raise Blocked("Could not read Linux IPv4 forwarding.")
    nft_version = package_version("nftables")
    if not nft_version:
        raise Blocked("The existing nftables package is required for LAB-01.")
    ruleset, dedicated = nft_observation()
    routes = {
        (str(item.get("dst", "default")), str(item.get("dev", "")), str(item.get("gateway", "")))
        for item in json.loads(run(IP, "-j", "-4", "route", "show", "table", "all"))
    }
    links = json.loads(run(IP, "-j", "link", "show"))
    files = [str(path) for path in ALL_FILES if os.path.lexists(path)]
    pending = os.path.lexists(PENDING)
    owner = observed_owner(instance_id)
    expected_files = len(ALL_FILES) if (owner is not None and owner["config"].get("ipv4_egress")) else len(FILES)
    valid_owner = (
        owner is not None and not pending and len(files) == expected_files
        and validate_owned_files(owner)
    )
    units = {name: unit_state(name) for name in (WG_SERVICE, FIREWALL_SERVICE)}
    managers = {
        name: unit_state(name)
        for name in ("nftables.service", "ufw.service", "firewalld.service")
    }
    wg_available = package_version("wireguard-tools")
    wg_links = json.loads(run(IP, "-j", "link", "show", "type", "wireguard"))
    wireguard_peers = []
    wireguard_public_key = ""
    wireguard_listen_port = ""
    if wg_available and any(link.get("ifname") == "wg0" for link in wg_links):
        wireguard_public_key = run(WG, "show", "wg0", "public-key").strip()
        wireguard_peers = sorted(line.split() for line in run(WG, "show", "wg0", "allowed-ips").splitlines())
        wireguard_listen_port = run(WG, "show", "wg0", "listen-port").strip()
    ipv4_addresses = json.loads(run(IP, "-j", "-4", "address", "show"))
    interface_addresses = [
        f"{address['local']}/{address['prefixlen']}"
        for interface in ipv4_addresses if interface.get("ifname") == "wg0"
        for address in interface.get("addr_info", [])
    ]
    return {
        "schema": SCHEMA,
        "instance_id": actual_id,
        "os_id": release.get("ID", ""),
        "os_version": release.get("VERSION_ID", ""),
        "architecture": platform.machine(),
        "kernel": platform.release(),
        "ipv4_forwarding": forwarding,
        "wireguard_module": run("/usr/sbin/modinfo", "-F", "filename", "wireguard", codes=(0, 1)).strip(),
        "wireguard_tools": wg_available,
        "nftables": nft_version,
        "routes": [list(item) for item in sorted(routes)],
        "wg0_exists": any(link.get("ifname") == "wg0" for link in links),
        "wg0_public_key": wireguard_public_key,
        "wg0_peers": wireguard_peers,
        "wg0_listen_port": wireguard_listen_port,
        "wg0_addresses": sorted(interface_addresses),
        "udp_51820": bool(run("/usr/bin/ss", "-H", "-lun", "sport = :51820").strip()),
        "nft_ruleset": ruleset,
        "dedicated_table": dedicated,
        "units": units,
        "firewall_managers": managers,
        "ufw_enabled": ufw_is_enabled(),
        "managed_files": files,
        "owner": owner,
        "managed_files_valid": valid_owner,
        "pending": pending,
    }


def ensure_environment(observation):
    if (
        observation["os_id"] != "ubuntu"
        or observation["os_version"] != "24.04"
        or observation["architecture"] != "x86_64"
        or not observation["kernel"].endswith("-gcp")
        or not observation["wireguard_module"]
        or observation["ipv4_forwarding"] != ("1" if (observation["owner"] and observation["owner"]["config"].get("ipv4_egress")) else "0")
    ):
        raise Blocked("The host is outside the LAB-01 Ubuntu/GCP tunnel baseline.")
    if observation["pending"]:
        raise Blocked("A previous LAB-01 operation is pending. Recover by approved manual observation.")
    if observation["ufw_enabled"] or any(
        fields["ActiveState"] not in ("inactive", "failed")
        or fields["UnitFileState"].startswith("enabled")
        for name, fields in observation["firewall_managers"].items()
        if name != "ufw.service"
    ):
        raise Blocked("An existing firewall manager requires a separate integration review.")


def ensure_fresh(observation):
    wg_unit = observation["units"][WG_SERVICE]
    firewall_unit = observation["units"][FIREWALL_SERVICE]
    if (
        observation["owner"] is not None
        or observation["managed_files"]
        or observation["dedicated_table"] is not None
        or observation["wg0_exists"]
        or observation["udp_51820"]
        or wg_unit["ActiveState"] != "inactive"
        or wg_unit["UnitFileState"].startswith("enabled")
        or wg_unit["DropInPaths"]
        or firewall_unit["LoadState"] != "not-found"
    ):
        raise Blocked("A WireGuard interface, listener, firewall resource or service is already owned elsewhere.")
    ensure_vendor_unit(wg_unit, installed=bool(observation["wireguard_tools"]))


def ensure_vendor_unit(fields, installed):
    fragment = fields["FragmentPath"]
    if not installed and fields["LoadState"] == "not-found" and not fragment:
        return
    if (
        not installed
        or fields["LoadState"] != "loaded"
        or fragment not in {VENDOR_WG_UNIT, "/lib/systemd/system/wg-quick@.service"}
        or Path(fragment).resolve() != Path(VENDOR_WG_UNIT)
    ):
        raise Blocked("The WireGuard service does not use its distribution-provided template.")
    package_paths = run("/usr/bin/dpkg-query", "-L", "wireguard-tools").splitlines()
    if fragment not in package_paths and VENDOR_WG_UNIT not in package_paths:
        raise Blocked("The WireGuard template is not owned by the distribution package.")
    package_issues = run("/usr/bin/dpkg", "-V", "wireguard-tools").splitlines()
    if any(line.endswith("/systemd/system/wg-quick@.service") for line in package_issues):
        raise Blocked("The distribution WireGuard service template has been modified.")


def ensure_routes(desired, observation):
    network = ipaddress.IPv4Interface(desired["server_address"]).network
    for destination, device, _ in observation["routes"]:
        if destination != "default" and device != "wg0" and network.overlaps(ipaddress.IPv4Network(destination)):
            raise Blocked("The proposed LAB-01 address range overlaps an existing host route.")


def runtime_is_current(observation, desired):
    wg_unit = observation["units"][WG_SERVICE]
    firewall_unit = observation["units"][FIREWALL_SERVICE]
    return (
        observation["wg0_exists"]
        and observation["udp_51820"]
        and observation["wg0_public_key"] == desired["server_public_key"]
        and observation["wg0_peers"] == [[desired["peer_public_key"], desired["peer_address"]]]
        and observation["wg0_listen_port"] == "51820"
        and observation["wg0_addresses"] == [desired["server_address"]]
        and wg_unit["ActiveState"] == "active"
        and wg_unit["UnitFileState"] == "enabled"
        and wg_unit["DropInPaths"].split() == [str(WG_DROP_IN)]
        and firewall_unit["ActiveState"] == "active"
        and firewall_unit["FragmentPath"] == str(FIREWALL_UNIT)
        and not firewall_unit["DropInPaths"]
        and observation["dedicated_table"] is not None
        and observation["ipv4_forwarding"] == ("1" if desired.get("ipv4_egress") else "0")
    )


def ensure_owned(observation):
    owner = observation["owner"]
    if (
        owner is None
        or not observation["managed_files_valid"]
        or observation["dedicated_table"] != owner["table"]
        or not runtime_is_current(observation, owner["config"])
    ):
        raise Blocked("The managed installation is drifted or inactive. Review its ownership and actual state.")
    ensure_vendor_unit(observation["units"][WG_SERVICE], installed=True)


def install_package():
    simulate = run(APT, "-s", "--no-remove", "--no-install-recommends", "install", "wireguard-tools")
    installs = [line for line in simulate.splitlines() if line.startswith("Inst ")]
    version = re.match(r"^Inst wireguard-tools \(([A-Za-z0-9.~:+-]+)(?:\s|\))", installs[0]) if len(installs) == 1 else None
    if version is None or any(line.startswith(("Remv ", "Purg ")) for line in simulate.splitlines()):
        raise Blocked("The APT proposal is outside the approved single-package install.")
    run(
        APT, "-y", "-o", "DPkg::Lock::Timeout=15", "-o", "Acquire::Retries=0",
        "--no-remove", "--no-install-recommends", "install", f"wireguard-tools={version.group(1)}", timeout=150,
    )
    if not package_version("wireguard-tools"):
        raise Blocked("WireGuard package installation could not be verified.")


def write_pending(params, observation):
    require_directory(DATA, 0o700)
    if stat.S_IMODE(DATA.lstat().st_mode) != 0o700:
        raise Blocked("The LAB-01 state directory must have mode 0700.")
    save(PENDING, text_json({
        "action": params["action"],
        "plan_digest": params["plan_digest"],
        "baseline_digest": snapshot_hash(observation),
        "instance_id": params["instance_id"],
    }), 0o600)


def verify_key(desired, private_key):
    key_bytes(private_key)
    public_key = run(WG, "pubkey", stdin=private_key + "\n").strip()
    if public_key != desired["server_public_key"]:
        raise NativeFailure("The server private key does not match the approved public identity.")


def withdraw_install(written, started, instance_id, baseline):
    if started:
        stop_services()
    for path in reversed(written):
        erase(path)
    if SYSCTL_CONF in written:
        run(SYSCTL, "-w", "net.ipv4.ip_forward=0")
    if written:
        run(SYSTEMCTL, "daemon-reload")
    after = observe(instance_id)
    ensure_fresh(after)
    if {**after, "pending": False} != baseline:
        raise Blocked("Services were withdrawn, but the exact approved baseline was not restored. Preserve intent.")
    erase(PENDING)


def stop_services():
    run(SYSTEMCTL, "disable", "--now", WG_SERVICE, timeout=40)
    run(SYSTEMCTL, "stop", FIREWALL_SERVICE, timeout=40)
    if nft_observation()[1] is not None:
        raise Blocked("The dedicated firewall table is still present after stop.")


def apply_install(params, observation):
    desired = desired_config(params)
    key_bytes(params["private_key"])
    ensure_routes(desired, observation)
    if observation["owner"] is not None:
        ensure_owned(observation)
        if observation["owner"]["config"] != desired:
            raise Blocked("A different revision is already applied. An independently approved transition is required.")
        verify_key(desired, params["private_key"])
        return "applied", False

    ensure_fresh(observation)
    if observation["wireguard_tools"]:
        verify_key(desired, params["private_key"])
    write_pending(params, observation)
    if not observation["wireguard_tools"]:
        install_package()
        run(SYSTEMCTL, "daemon-reload")
        after_package = observe(params["instance_id"])
        ensure_fresh(after_package)
        expected = {
            **observation,
            "pending": True,
            "wireguard_tools": after_package["wireguard_tools"],
            "units": {**observation["units"], WG_SERVICE: after_package["units"][WG_SERVICE]},
        }
        if after_package != expected:
            raise Blocked("Unexpected state changed after the package installation. Preserve intent.")

    written = []
    started = False
    try:
        verify_key(desired, params["private_key"])
        require_directory(WIREGUARD.parent, 0o700)
        require_directory(WG_DROP_IN.parent, 0o755)
        targets = [
            (RULESET, render_rules(desired), 0o600),
            (FIREWALL_UNIT, UNIT_CONTENT.encode(), 0o644),
            (WG_DROP_IN, DROP_IN_CONTENT.encode(), 0o644),
            (WIREGUARD, render_config(desired, params["private_key"]), 0o600),
        ]
        if desired.get("ipv4_egress"):
            require_directory(SYSCTL_CONF.parent, 0o755)
            targets.append((SYSCTL_CONF, SYSCTL_CONTENT, 0o644))
        for path, content, mode in targets:
            if os.path.lexists(path):
                raise Blocked("A dedicated path appeared after observation. Preserve the operation for review.")
            save(path, content, mode)
            written.append(path)
        run(NFT, "--check", "-f", str(RULESET))
        if desired.get("ipv4_egress"):
            run(SYSCTL, "-w", "net.ipv4.ip_forward=1")
        run(SYSTEMCTL, "daemon-reload")
        started = True
        run(SYSTEMCTL, "enable", "--now", WG_SERVICE, timeout=40)
    except NativeFailure:
        withdraw_install(written, started, params["instance_id"], observation)
        return "rolled_back", True

    actual = observe(params["instance_id"])
    if not runtime_is_current(actual, desired):
        # Systemd or the kernel reported a state that does not match the expected after-state.
        # Leave the intent and its observed resources intact for reconciliation.
        raise Blocked("Runtime postconditions are inconclusive. Preserve the operation for observation.")
    ensure_vendor_unit(actual["units"][WG_SERVICE], installed=True)
    save(OWNER, text_json({
        "schema": SCHEMA,
        "instance_id": params["instance_id"],
        "config": desired,
        "plan_digest": params["plan_digest"],
        "table": actual["dedicated_table"],
    }), 0o600)
    erase(PENDING)
    return "applied", True


def apply_uninstall(params, observation):
    if observation["owner"] is None:
        ensure_fresh(observation)
        return "applied", False

    ensure_owned(observation)
    write_pending(params, observation)
    stop_services()
    for path in reversed(ALL_FILES):
        erase(path)
    if FORWARDING.read_text().strip() != "0":
        run(SYSCTL, "-w", "net.ipv4.ip_forward=0")
    run(SYSTEMCTL, "daemon-reload")
    erase(OWNER)
    # Keep the intent if the runtime remains divergent from the expected empty state.
    ensure_fresh(observe(params["instance_id"]))
    erase(PENDING)
    return "applied", True


def main():
    module = AnsibleModule(
        argument_spec={
            "action": {"type": "str", "choices": ["observe", "install", "uninstall"], "required": True},
            "instance_id": {"type": "str", "required": True},
            "plan_digest": {"type": "str", "default": ""},
            "baseline": {"type": "dict", "default": {}},
            "revision": {"type": "str", "default": ""},
            "server_address": {"type": "str", "default": ""},
            "peer_address": {"type": "str", "default": ""},
            "source_cidr": {"type": "str", "default": ""},
            "peer_public_key": {"type": "str", "default": ""},
            "server_public_key": {"type": "str", "default": ""},
            "ipv4_egress": {"type": "bool", "default": False},
            "private_key": {"type": "str", "default": "", "no_log": True},
        },
        supports_check_mode=True,
    )
    params = module.params
    lock = None
    try:
        if os.geteuid() != 0 or not re.fullmatch(r"[1-9][0-9]{0,19}", params["instance_id"]):
            raise Blocked("LAB-01 requires privileged inspection on its approved instance.")
        if params["action"] == "observe":
            baseline = observe(params["instance_id"])
            module.exit_json(changed=False, lab01_result={"status": "observed", "baseline": baseline})
        if module.check_mode or not re.fullmatch(r"[0-9a-f]{64}", params["plan_digest"]) or not params["baseline"]:
            raise Blocked("LAB-01 changes require an approved plan and its exact observation.")
        if stable_id() != params["instance_id"]:
            raise Blocked("GCE metadata does not match the approved instance identity.")

        lock = os.open("/run/pvm-lab01.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        baseline = observe(params["instance_id"])
        if baseline != params["baseline"]:
            raise Blocked("The approved observation changed. Build and approve a new plan.")
        ensure_environment(baseline)
        operation = apply_install if params["action"] == "install" else apply_uninstall
        status, changed = operation(params, baseline)
        after = observe(params["instance_id"])
        module.exit_json(changed=changed, lab01_result={"status": status, "baseline": after})
    except Blocked as error:
        module.fail_json(msg=str(error))
    except (OSError, ValueError, TypeError, KeyError):
        module.fail_json(msg="LAB-01 could not safely determine the current state. Re-observe before proceeding.")
    finally:
        if lock is not None:
            os.close(lock)


if __name__ == "__main__":
    main()
