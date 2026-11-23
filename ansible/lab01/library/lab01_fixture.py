#!/usr/bin/python
"""Reconcile synthetic LAB-01 files inside a Linux temporary directory."""

import base64
import binascii
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import secrets
import stat

from ansible.module_utils.basic import AnsibleModule


CONFIG = "wg0.conf"
FIREWALL = "pvm-lab01.nft"
PACKAGE = "package-state"
SERVICE = "service-state"
APPLIED = "applied-revision"
PENDING = "pending-operation"
RESOURCES = (PACKAGE, CONFIG, FIREWALL, SERVICE)
MANAGED = (*RESOURCES, APPLIED)
MAX_FILE_BYTES = 64 * 1024


class UnsafeFixture(ValueError):
    """The fixture cannot safely be used or is awaiting observation."""


def open_fixture(path):
    if not re.fullmatch(r"/(?:var/)?tmp/pvm-lab01-[A-Za-z0-9_-]+", path):
        raise UnsafeFixture("Use a dedicated /tmp or /var/tmp LAB-01 fixture.")
    root = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        attributes = os.fstat(root)
        if attributes.st_uid != os.geteuid() or stat.S_IMODE(attributes.st_mode) != 0o700:
            raise UnsafeFixture("Fixture must belong to the current user with mode 0700.")
        fcntl.flock(root, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException:
        os.close(root)
        raise
    return root


def read_file(root, name):
    try:
        handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
    except FileNotFoundError:
        return None
    with os.fdopen(handle, "rb") as source:
        attributes = os.fstat(source.fileno())
        if (
            not stat.S_ISREG(attributes.st_mode)
            or attributes.st_uid != os.geteuid()
            or attributes.st_nlink != 1
            or stat.S_IMODE(attributes.st_mode) != 0o600
        ):
            raise UnsafeFixture("Managed fixture paths must be private regular files.")
        content = source.read(MAX_FILE_BYTES + 1)
        if len(content) > MAX_FILE_BYTES:
            raise UnsafeFixture("Managed fixture file is too large.")
        return content


def replace_file(root, name, content):
    if content is None:
        try:
            os.unlink(name, dir_fd=root)
        except FileNotFoundError:
            return
    else:
        temporary = f".pvm-lab01-{secrets.token_hex(12)}"
        handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=root)
        try:
            with os.fdopen(handle, "wb") as destination:
                os.fchmod(destination.fileno(), 0o600)
                destination.write(content)
                destination.flush()
                os.fsync(destination.fileno())
            os.replace(temporary, name, src_dir_fd=root, dst_dir_fd=root)
        finally:
            try:
                os.unlink(temporary, dir_fd=root)
            except FileNotFoundError:
                pass
    os.fsync(root)


def encode_json(record):
    return (json.dumps(record, sort_keys=True) + "\n").encode()


def file_digests(files):
    return {
        name: hashlib.sha256(files[name]).hexdigest()
        for name in RESOURCES
        if files[name] is not None
    }


def observe(root):
    if read_file(root, PENDING) is not None:
        raise UnsafeFixture("Previous operation outcome is unknown. Preserve the fixture and review it.")

    files = {name: read_file(root, name) for name in MANAGED}
    stamp = files[APPLIED]
    digests = file_digests(files)
    if stamp is None:
        if digests:
            raise UnsafeFixture("Fixture contains WireGuard files without an ownership record.")
        return files

    try:
        record = json.loads(stamp)
    except (UnicodeDecodeError, ValueError) as error:
        raise UnsafeFixture("Invalid fixture ownership record.") from error
    if not (
        isinstance(record, dict)
        and isinstance(record.get("revision"), str)
        and record.get("files") == digests
        and len(digests) == len(RESOURCES)
    ):
        raise UnsafeFixture("Managed fixture files drifted. Review before changing them.")
    return files


def desired_files(params):
    if params["action"] == "uninstall":
        return dict.fromkeys(MANAGED)

    try:
        server = ipaddress.IPv4Interface(params["server_address"])
        peer = ipaddress.IPv4Interface(params["peer_address"])
        public_key = base64.b64decode(params["peer_public_key"], validate=True)
    except (ValueError, binascii.Error) as error:
        raise UnsafeFixture("An IPv4 address or the synthetic peer key is invalid.") from error
    if (
        str(server) != params["server_address"]
        or str(peer) != params["peer_address"]
        or peer.network.prefixlen != 32
        or peer.ip == server.ip
        or peer.ip not in server.network
        or peer.ip in (server.network.network_address, server.network.broadcast_address)
        or server.ip in (server.network.network_address, server.network.broadcast_address)
        or not server.network.subnet_of(ipaddress.IPv4Network("192.0.2.0/24"))
        or len(public_key) != 32
        or not any(public_key)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", params["revision"])
    ):
        raise UnsafeFixture("Use distinct documentation-range addresses, a peer /32 and a valid revision.")

    files = {
        PACKAGE: encode_json({"wireguard-tools": "present"}),
        CONFIG: params["wireguard_config"].encode(),
        FIREWALL: params["firewall_rules"].encode(),
        SERVICE: encode_json({"unit": "wg-quick@wg0.service", "active": True, "enabled": True}),
    }
    files[APPLIED] = encode_json({"revision": params["revision"], "files": file_digests(files)})
    return files


def reconcile(module, root, current, desired):
    action = module.params["action"]
    revision = module.params["revision"]
    changed = [name for name in MANAGED if current[name] != desired[name]]

    if action == "verify":
        if changed:
            module.fail_json(msg="Observed fixture differs from the desired revision.", changed=False)
        module.exit_json(changed=False, simulated=True, revision=revision)
    if not changed or module.check_mode:
        module.exit_json(changed=bool(changed), simulated=True, revision=revision)

    intent = {
        "action": action,
        "revision": revision,
        "before": file_digests(current),
        "desired": file_digests(desired),
    }
    resource_order = RESOURCES if action == "install" else reversed(RESOURCES)
    fail_start = action == "install" and module.params["fault"] == "start" and (
        CONFIG in changed or SERVICE in changed
    )
    written = []
    try:
        replace_file(root, PENDING, encode_json(intent))
        for name in resource_order:
            if name == SERVICE and fail_start:
                for earlier in reversed(written):
                    replace_file(root, earlier, current[earlier])
                replace_file(root, PENDING, None)
                module.fail_json(msg="Simulated service start failed. Previous fixture restored.", changed=False)
            if name in changed:
                replace_file(root, name, desired[name])
                written.append(name)
        if module.params["fault"] == "unknown":
            module.fail_json(
                msg="Simulated operation outcome is unknown. The fixture is paused for review.",
                changed=True,
            )
        if APPLIED in changed:
            replace_file(root, APPLIED, desired[APPLIED])
        replace_file(root, PENDING, None)
    except OSError:
        module.fail_json(
            msg="Operation outcome is unknown. Preserve the fixture and review its files.",
            changed=True,
        )
    module.exit_json(changed=True, simulated=True, revision=revision)


def main():
    module = AnsibleModule(
        argument_spec={
            "directory": {"type": "str", "required": True},
            "action": {"type": "str", "choices": ["install", "verify", "uninstall"], "required": True},
            "revision": {"type": "str", "required": True},
            "server_address": {"type": "str", "required": True},
            "peer_address": {"type": "str", "required": True},
            "peer_public_key": {"type": "str", "required": True},
            "wireguard_config": {"type": "str", "required": True, "no_log": True},
            "firewall_rules": {"type": "str", "required": True},
            "fault": {"type": "str", "choices": ["", "start", "unknown"], "default": ""},
        },
        supports_check_mode=True,
    )
    root = None
    try:
        root = open_fixture(module.params["directory"])
        reconcile(module, root, observe(root), desired_files(module.params))
    except UnsafeFixture as error:
        module.fail_json(msg=str(error), changed=False)
    except OSError as error:
        module.fail_json(msg=f"Cannot safely access the temporary fixture (errno {error.errno}).", changed=False)
    finally:
        if root is not None:
            os.close(root)


if __name__ == "__main__":
    main()
