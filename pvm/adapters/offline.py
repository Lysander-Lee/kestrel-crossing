"""Local fixtures for exercising external state changes without network access."""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import os
import re
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Literal

from ..domain import BaselineChanged, observation_fingerprint

if os.name == "nt":
    import msvcrt
else:
    import fcntl


class UnknownOutcome(RuntimeError):
    """An operation may have reached the external system."""


class Conflict(RuntimeError):
    """A conditional write or replay failed its precondition."""


Fault = Literal["before_write", "reply_lost"]


@contextmanager
def _exclusive(path: Path) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as handle:
        handle.seek(0)
        if os.name == "nt":
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        else:
            fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            if os.name == "nt":
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle, fcntl.LOCK_UN)


def _atomic_json(path: Path, document: dict) -> None:
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, delete=False
    ) as handle:
        temporary = Path(handle.name)
        try:
            json.dump(document, handle, allow_nan=False, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        except BaseException:
            handle.close()
            temporary.unlink(missing_ok=True)
            raise
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


class _Fixture:
    def __init__(self, root: Path, name: str, *, fault: Fault | None, ttl: int):
        if fault not in (None, "before_write", "reply_lost"):
            raise ValueError("unsupported fixture fault")
        if type(ttl) is not int or ttl <= 0:
            raise ValueError("observation TTL must be a positive integer")
        self.path = Path(root) / f"fake-{name}.json"
        self.lock_path = self.path.with_suffix(".lock")
        self.fault = fault
        self.ttl = ttl

    def _read(self) -> dict:
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"resources": {}, "operations": {}}
        if not isinstance(document, dict) or any(
            not isinstance(document.get(key), dict) for key in ("resources", "operations")
        ):
            raise ValueError("invalid fixture state")
        return document

    def _identity(self, resource: str, data: dict):
        return data.get("identity", resource)

    def read_resources(self) -> dict[str, dict]:
        """Read one atomically published fixture file without creating a lock."""
        if self.path.is_symlink():
            raise ValueError("fixture must be stored locally in the workspace")
        resources = self._read()["resources"]
        if any(not isinstance(data, dict) for data in resources.values()):
            raise ValueError("fixture contains an invalid resource")
        return resources

    def observe(self, resource: str, *, now: int) -> dict:
        observation = {
            "resource": resource,
            "status": "unknown",
            "identity": None,
            "observed_at": now,
            "expires_at": now + self.ttl,
            "data": {},
        }
        try:
            with _exclusive(self.lock_path):
                resources = self._read()["resources"]
        except (OSError, ValueError):
            return observation
        data = resources.get(resource)
        if resource not in resources:
            observation["status"] = "absent"
        elif isinstance(data, dict):
            observation.update(status="known", identity=self._identity(resource, data), data=data)
        return observation

    def operation_status(self, operation_id: str) -> str:
        try:
            with _exclusive(self.lock_path):
                operations = self._read()["operations"]
        except (OSError, ValueError):
            return "unknown"
        if operation_id not in operations:
            return "not_submitted"
        entry = operations[operation_id]
        if not isinstance(entry, dict) or not isinstance(entry.get("request"), dict):
            return "unknown"
        status = entry.get("status", "committed")
        return status if status in ("pending", "committed", "failed") else "unknown"

    def _mutate(
        self,
        operation_id: str,
        request: dict,
        update: Callable[[dict], dict | None],
        *,
        pending: bool = False,
    ) -> dict | None:
        if not isinstance(operation_id, str) or not operation_id:
            raise ValueError("operation ID is required")
        try:
            with _exclusive(self.lock_path):
                document = self._read()
                if operation_id in document["operations"]:
                    previous = document["operations"][operation_id]
                    if previous["request"] != request:
                        raise Conflict("operation ID already used for a different request")
                    status = previous.get("status", "committed")
                    if status == "pending":
                        raise UnknownOutcome("fixture operation is still pending")
                    if status == "failed":
                        raise Conflict("fixture operation failed")
                    if status != "committed":
                        raise UnknownOutcome("invalid fixture operation status")
                    return previous["result"]
                result = update(document["resources"])
                if self.fault == "before_write":
                    raise UnknownOutcome("fixture interrupted before write")
                document["operations"][operation_id] = {
                    "request": request,
                    "result": result,
                    "status": "pending" if pending else "committed",
                }
                _atomic_json(self.path, document)
                if pending:
                    raise UnknownOutcome("fixture operation was accepted and remains pending")
                if self.fault == "reply_lost":
                    raise UnknownOutcome("fixture write completed but reply was lost")
                return result
        except BaselineChanged:
            raise
        except (OSError, ValueError, TypeError, KeyError) as exc:
            raise UnknownOutcome("fixture state could not be confirmed") from exc


class FakeBackend(_Fixture):
    def __init__(self, root: Path, *, fault: Fault | None = None, ttl: int = 300):
        super().__init__(root, "backend", fault=fault, ttl=ttl)

    def probe(self, resource: str, client: str, *, now: int) -> dict:
        """Derive a synthetic handshake and traffic result from a fixture observation."""
        observation = self.observe(resource, now=now)
        data = observation["data"]
        connected = (
            observation["status"] == "known" and data["enabled"] and client in data["peers"]
        )
        return {
            "kind": "synthetic", "resource": resource, "client": client,
            "identity": observation["identity"], "handshake": connected, "traffic": connected,
            "observed_at": observation["observed_at"], "expires_at": observation["expires_at"],
        }

    def apply(self, resource: str, expected: dict, *, operation_id: str, baseline: str | None = None) -> None:
        required = {"enabled", "peers", "endpoint", "identity"}
        if expected.keys() != required or type(expected["enabled"]) is not bool:
            raise ValueError("invalid backend fixture configuration")
        peers = expected["peers"]
        if not isinstance(peers, list) or any(not isinstance(peer, str) for peer in peers):
            raise ValueError("invalid backend fixture peer identifiers")
        if any(not isinstance(expected[key], str) for key in ("endpoint", "identity")):
            raise ValueError("invalid backend fixture endpoint or identity")

        def update(resources):
            if baseline is not None:
                current = resources.get(resource)
                observed = {
                    "resource": resource,
                    "status": "absent" if current is None else "known",
                    "identity": None if current is None else current["identity"],
                    "data": {} if current is None else current,
                }
                if observation_fingerprint(observed) != baseline:
                    raise BaselineChanged("backend baseline changed")
            resources[resource] = expected

        request = {"action": "apply", "resource": resource, "expected": expected}
        self._mutate(operation_id, request, update)


class FakeProvider(_Fixture):
    def __init__(
        self, root: Path, *, fault: Fault | Literal["pending_destroy"] | None = None, ttl: int = 300
    ):
        self._pending_destroy = fault == "pending_destroy"
        super().__init__(root, "provider", fault=None if fault == "pending_destroy" else fault, ttl=ttl)

    inspect = _Fixture.observe

    def _identity(self, resource: str, data: dict):
        return data.get("identity", data)

    def apply(self, resource: str, expected: dict, *, operation_id: str) -> None:
        if not isinstance(expected, dict) or not expected:
            raise ValueError("fixture provider identity is required")

        def update(resources):
            if resource in resources and resources[resource] != expected:
                raise Conflict("fixture instance already has a different binding")
            resources[resource] = expected

        request = {"action": "apply", "resource": resource, "expected": expected}
        self._mutate(operation_id, request, update)

    def destroy(self, resource: str, identity: dict, *, operation_id: str) -> None:
        def update(resources):
            self._require_identity(resources, resource, identity)
            if not self._pending_destroy:
                del resources[resource]

        request = {"action": "destroy", "resource": resource, "identity": identity}
        self._mutate(operation_id, request, update, pending=self._pending_destroy)

    def _require_identity(self, resources: dict, resource: str, identity: dict) -> None:
        data = resources.get(resource)
        if not isinstance(data, dict) or self._identity(resource, data) != identity:
            raise Conflict("fixture instance identity changed")

    def settle_destroy(self, operation_id: str, *, committed: bool) -> None:
        """Advance an asynchronous fixture request using its original binding."""
        if type(committed) is not bool:
            raise ValueError("fixture destroy result must be boolean")
        status = "committed" if committed else "failed"
        try:
            with _exclusive(self.lock_path):
                document = self._read()
                entry = document["operations"].get(operation_id)
                if entry is None or entry["request"]["action"] != "destroy":
                    raise Conflict("fixture destroy request does not exist")
                if entry.get("status") == status:
                    return
                if entry.get("status") != "pending":
                    raise Conflict("fixture destroy request is already terminal")
                request = entry["request"]
                resources = document["resources"]
                if committed:
                    self._require_identity(resources, request["resource"], request["identity"])
                    del resources[request["resource"]]
                entry["status"] = status
                _atomic_json(self.path, document)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            raise UnknownOutcome("fixture destroy result could not be confirmed") from exc


class ManualProvider:
    """Use public, operator-supplied evidence for a manual instance binding."""

    def __init__(self, root: Path, *, ttl: int = 300):
        self._evidence = _Fixture(root, "manual", fault=None, ttl=ttl)

    def capabilities(self) -> dict:
        return {"managed_create": False, "managed_delete": False, "import": True}

    def register(
        self,
        resource: str,
        identity: dict[str, str],
        address: str,
        ssh_fingerprint: str,
        *,
        observed_at: int,
        operation_id: str,
    ) -> None:
        if (
            not isinstance(identity, dict)
            or not identity
            or any(
                not isinstance(key, str) or not key or not isinstance(value, str) or not value
                for key, value in identity.items()
            )
            or not isinstance(address, str)
            or not address.strip()
            or not isinstance(ssh_fingerprint, str)
            or not ssh_fingerprint.strip()
            or type(observed_at) is not int
        ):
            raise ValueError("manual registration requires public instance evidence")
        data = {
            "identity": identity,
            "address": address,
            "ssh_fingerprint": ssh_fingerprint,
            "observed_at": observed_at,
        }

        def update(resources):
            current = resources.get(resource)
            if current and (
                current["identity"] != identity
                or current["ssh_fingerprint"] != ssh_fingerprint
                or current["observed_at"] >= observed_at
            ):
                raise Conflict("manual registration conflicts with existing evidence")
            resources[resource] = data

        request = {"action": "register", "resource": resource, "evidence": data}
        self._evidence._mutate(operation_id, request, update)

    def inspect(self, resource: str, *, now: int) -> dict:
        result = self._evidence.observe(resource, now=now)
        if result["status"] == "known":
            observed_at = result["data"]["observed_at"]
            result.update(observed_at=observed_at, expires_at=observed_at + self._evidence.ttl)
        else:
            result["status"] = "unknown"
        return result

    def plan(self, action: Literal["create", "destroy"], resource: str) -> dict:
        if action not in ("create", "destroy"):
            raise ValueError("unknown manual provider action")
        return {"status": "manual_action_required", "action": action, "resource": resource}


class FakeDns(_Fixture):
    @contextmanager
    def guard(self, record: str, expected: dict) -> Iterator[None]:
        """Hold the local DNS version stable while a synthetic dependent action runs."""
        with _exclusive(self.lock_path):
            if self._read()["resources"].get(record) != expected:
                raise Conflict("DNS baseline changed")
            yield

    def __init__(self, root: Path, *, fault: Fault | None = None, ttl: int = 300):
        super().__init__(root, "dns", fault=fault, ttl=ttl)

    def write(self, record: str, value: str, *, expected_version: int, operation_id: str) -> dict:
        if type(expected_version) is not int or expected_version < 0:
            raise ValueError("fixture DNS requires a valid expected version")
        if not isinstance(value, str) or not value:
            raise ValueError("fixture DNS value is required")

        def update(resources):
            actual_version = resources.get(record, {"version": 0})["version"]
            if actual_version != expected_version:
                raise Conflict("fixture DNS version changed")
            result = {"value": value, "version": actual_version + 1}
            resources[record] = result
            return result

        request = {"record": record, "value": value, "expected_version": expected_version}
        result = self._mutate(operation_id, request, update)
        if not isinstance(result, dict):
            raise UnknownOutcome("invalid fixture DNS receipt")
        return result


def wireguard_config_summary(
    *, endpoint: str, node_public_key: str, peers: dict[str, list[str]]
) -> dict:
    """Validate a public WireGuard fixture and report only fingerprints and routes."""
    try:
        public_key = base64.b64decode(node_public_key, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("invalid WireGuard public key") from exc
    if len(public_key) != 32 or not any(public_key):
        raise ValueError("invalid WireGuard public key")
    host, separator, port = endpoint.rpartition(":")
    if not separator or not re.fullmatch(r"[0-9]{1,5}", port) or not 0 < int(port) < 65536:
        raise ValueError("invalid WireGuard endpoint")
    if host.startswith("[") and host.endswith("]"):
        ipaddress.IPv6Address(host[1:-1])
    elif not re.fullmatch(r"[A-Za-z0-9.-]+", host) or any(
        not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in host.removesuffix(".").split(".")
    ):
        raise ValueError("invalid WireGuard endpoint")

    routes: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    assignments: dict[str, list[str]] = {}
    for peer_id, assigned_routes in sorted(peers.items()):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", peer_id) or not assigned_routes:
            raise ValueError("invalid WireGuard peer assignment")
        networks = []
        for raw in assigned_routes:
            network = ipaddress.ip_network(raw)
            if any(
                network.version == previous.version and network.overlaps(previous)
                for previous in routes
            ):
                raise ValueError("overlapping WireGuard peer routes")
            routes.append(network)
            networks.append(str(network))
        assignments[peer_id] = sorted(networks)
    summary = {
        "backend": "wireguard",
        "endpoint": endpoint,
        "node_fingerprint": "sha256:" + hashlib.sha256(public_key).hexdigest(),
        "peers": assignments,
    }
    encoded = json.dumps(summary, sort_keys=True, separators=(",", ":")).encode()
    return {**summary, "configuration_digest": "sha256:" + hashlib.sha256(encoded).hexdigest()}
