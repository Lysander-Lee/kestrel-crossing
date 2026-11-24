"""Native OpenSSH runner and host-key discovery for generic Linux VPS nodes."""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


class SshRunnerError(RuntimeError):
    """Safe, public diagnostic from native SSH transport or remote preflight."""


_REMOTE_BOOTSTRAP = (
    '/usr/bin/python3 -c "import base64,io,json,sys;'
    "p=json.load(sys.stdin);"
    "sys.stdin=io.StringIO(json.dumps(p['request']));"
    "exec(compile(base64.b64decode(p['agent']).decode('utf-8'),'pvm-remote-agent','exec'),{'__name__':'__main__'})\""
)


def _find_openssh_tool(name: str) -> str:
    candidates = [f"{name}.exe", name] if sys.platform == "win32" else [name]
    for candidate in candidates:
        found = shutil.which(candidate)
        if found:
            return found
    if sys.platform == "win32":
        system32_tool = Path(r"C:\Windows\System32\OpenSSH") / f"{name}.exe"
        if system32_tool.is_file():
            return str(system32_tool)
    raise SshRunnerError(f"OpenSSH tool '{name}' is unavailable.")


def _validate_endpoint(endpoint: str) -> str:
    if not isinstance(endpoint, str) or not endpoint or endpoint.startswith("-"):
        raise SshRunnerError("Invalid target endpoint.")
    try:
        addr = ipaddress.ip_address(endpoint)
        return str(addr)
    except ValueError:
        if re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*", endpoint):
            return endpoint
    raise SshRunnerError("Invalid target endpoint.")


def parse_ed25519_host_key(key_line: str) -> dict[str, str]:
    """Validate an OpenSSH Ed25519 host public key and compute its SHA256 fingerprint."""
    if not isinstance(key_line, str):
        raise SshRunnerError("Invalid OpenSSH Ed25519 host key.")
    parts = key_line.strip().split()
    if len(parts) < 2 or parts[0] != "ssh-ed25519":
        raise SshRunnerError("Expected an ssh-ed25519 public key.")
    encoded = parts[1]
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        raise SshRunnerError("Malformed base64 in OpenSSH Ed25519 host key.") from None
    header = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
    if base64.b64encode(raw).decode("ascii") != encoded or not raw.startswith(header) or len(raw) != len(header) + 32:
        raise SshRunnerError("Invalid wire format for OpenSSH Ed25519 host key.")
    digest = hashlib.sha256(raw).digest()
    fingerprint = "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")
    return {"host_key": f"ssh-ed25519 {encoded}", "fingerprint": fingerprint}


def fetch_host_key(endpoint: str, *, ssh_port: int = 22) -> dict[str, str]:
    """Fetch and fingerprint the target host's Ed25519 SSH host key via ssh-keyscan."""
    host = _validate_endpoint(endpoint)
    if type(ssh_port) is not int or not (1 <= ssh_port <= 65535):
        raise SshRunnerError("Invalid SSH port.")
    exe = _find_openssh_tool("ssh-keyscan")
    try:
        result = subprocess.run(
            [exe, "-T", "8", "-p", str(ssh_port), "-t", "ed25519", host],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (subprocess.SubprocessError, OSError):
        raise SshRunnerError("Failed to invoke ssh-keyscan.") from None
    if result.returncode != 0:
        raise SshRunnerError("Could not scan target SSH Ed25519 host key.")
    for line in result.stdout.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        fields = stripped.split()
        if len(fields) >= 3 and fields[1] == "ssh-ed25519":
            return parse_ed25519_host_key(f"{fields[1]} {fields[2]}")
    raise SshRunnerError("Target did not present an ssh-ed25519 host key.")


class NativeSshRunner:
    """Execute pvm.remote_agent directly on arbitrary Linux VPS nodes over native OpenSSH."""

    def __init__(self, identity_file: str | None = None, *, agent_path: Path | None = None) -> None:
        self.identity_file = identity_file
        self._agent_path = Path(agent_path) if agent_path is not None else Path(__file__).resolve().parents[1] / "remote_agent.py"

    @property
    def implementation_digest(self) -> str:
        try:
            return hashlib.sha256(self._agent_path.read_bytes()).hexdigest()
        except OSError:
            raise SshRunnerError("Remote agent source could not be read.") from None

    def _validate_identity(self) -> Path:
        if not self.identity_file or not isinstance(self.identity_file, str):
            raise SshRunnerError("Path to an SSH private key file is required.")
        try:
            path = Path(self.identity_file).expanduser().resolve(strict=True)
        except OSError:
            raise SshRunnerError("SSH private key file does not exist.") from None
        if not path.is_file():
            raise SshRunnerError("SSH private key path must be an ordinary file.")
        return path

    def _dispatch(self, spec: dict, request_payload: dict, *, expected_implementation: str | None = None) -> dict:
        identity_path = self._validate_identity()
        try:
            agent_bytes = self._agent_path.read_bytes()
        except OSError:
            raise SshRunnerError("Remote agent source could not be read.") from None
        if expected_implementation is not None and hashlib.sha256(agent_bytes).hexdigest() != expected_implementation:
            raise SshRunnerError("Remote agent implementation changed before runner dispatch.")

        ssh_exe = _find_openssh_tool("ssh")
        endpoint = _validate_endpoint(spec["endpoint"])
        ssh_port = spec.get("ssh_port", 22)
        if type(ssh_port) is not int or not (1 <= ssh_port <= 65535):
            raise SshRunnerError("Invalid SSH port in node specification.")
        ssh_user = spec["ssh_user"]
        if not isinstance(ssh_user, str) or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_-]{0,31}", ssh_user):
            raise SshRunnerError("Invalid SSH user in node specification.")
        node_id = spec["node_id"]
        if not isinstance(node_id, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", node_id):
            raise SshRunnerError("Invalid node ID in node specification.")
        parsed_key = parse_ed25519_host_key(spec["host_key"])

        payload = json.dumps(
            {
                "agent": base64.b64encode(agent_bytes).decode("ascii"),
                "request": request_payload,
            },
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        null_file = "NUL" if sys.platform == "win32" else "/dev/null"
        host_alias = f"pvm-node-{node_id}"
        prefix = "" if ssh_user == "root" else "sudo -n "
        remote_command = prefix + _REMOTE_BOOTSTRAP

        with tempfile.TemporaryDirectory(prefix="pvm-ssh-") as tmpdir:
            known_hosts = Path(tmpdir) / "known_hosts"
            known_hosts.write_text(f"{host_alias} {parsed_key['host_key']}\n", encoding="ascii")
            cmd = [
                ssh_exe,
                "-F",
                null_file,
                "-p",
                str(ssh_port),
                "-i",
                str(identity_path),
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                f"UserKnownHostsFile={known_hosts}",
                "-o",
                f"GlobalKnownHostsFile={null_file}",
                "-o",
                f"HostKeyAlias={host_alias}",
                "-o",
                "HostKeyAlgorithms=ssh-ed25519",
                "-o",
                "CheckHostIP=no",
                "-o",
                "UpdateHostKeys=no",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "IdentityAgent=none",
                "-o",
                "ForwardAgent=no",
                "-o",
                "ControlMaster=no",
                "-o",
                "ControlPath=none",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                "-o",
                "ServerAliveInterval=10",
                "-o",
                "ServerAliveCountMax=2",
                f"{ssh_user}@{endpoint}",
                remote_command,
            ]
            try:
                result = subprocess.run(cmd, input=payload, capture_output=True, timeout=330, check=False)
            except (subprocess.SubprocessError, OSError):
                raise SshRunnerError("SSH execution timed out or failed.") from None

        if result.returncode != 0:
            try:
                err = json.loads(result.stderr.decode("utf-8", errors="replace").strip().splitlines()[-1])
                if isinstance(err, dict) and isinstance(err.get("error"), str):
                    raise SshRunnerError(err["error"])
            except (IndexError, ValueError, TypeError):
                pass
            raise SshRunnerError("Could not obtain a verified SSH runner receipt.")

        try:
            evidence = json.loads(result.stdout.decode("utf-8"))
            if (
                not isinstance(evidence, dict)
                or set(evidence) != {"status", "baseline"}
                or not isinstance(evidence["baseline"], dict)
                or evidence["baseline"].get("node_id") != node_id
            ):
                raise ValueError
            return evidence
        except (UnicodeDecodeError, ValueError, TypeError):
            raise SshRunnerError("Remote agent returned an invalid public receipt.") from None

    def observe(self, spec: dict) -> dict:
        result = self._dispatch(
            spec,
            {
                "action": "observe",
                "node_id": spec["node_id"],
                "config": {"listen_port": spec.get("listen_port", 51820)},
            },
        )
        if result["status"] != "observed":
            raise SshRunnerError("Unexpected observation status from remote agent.")
        return result["baseline"]

    def mutate(self, plan: dict, private_key: bytes | None) -> dict:
        spec = plan["spec"]
        config = {
            "revision": spec["revision"],
            "listen_port": spec.get("listen_port", 51820),
            "server_address": spec["server_address"],
            "peer_address": spec["peer_address"],
            "source_cidr": spec["source_cidr"],
            "server_public_key": spec["server_public_key"],
            "peer_public_key": spec["peer_public_key"],
            "ipv4_egress": bool(spec.get("ipv4_egress", True)),
        }
        request = {
            "action": plan["action"],
            "node_id": spec["node_id"],
            "plan_digest": plan["digest"],
            "baseline": plan["observation"]["guest"],
            "config": config,
        }
        if private_key is not None:
            request["private_key"] = base64.b64encode(private_key).decode("ascii")
        return self._dispatch(spec, request, expected_implementation=plan["implementation_digest"])
