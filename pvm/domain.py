"""Deterministic planning for the synthetic VPN backend."""

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


_DESIRED_FIELDS = {"enabled", "peers", "endpoint", "identity"}
_PLAN_FIELDS = {
    "id", "epoch", "resource", "revision", "digest", "baseline", "expected",
    "risk", "created_at", "expires_at",
}
_PLAN_V2_FIELDS = _PLAN_FIELDS | {"schema_version", "changes"}


class PlanValidationError(ValueError):
    """The reconciliation input or saved plan violates its contract."""


class ObservationUnavailable(PlanValidationError):
    """The observation cannot authorize reconciliation."""


class BaselineChanged(PlanValidationError):
    """An atomic precondition rejected the proposed write."""


def digest(value: Any) -> str:
    """Hash the canonical UTF-8 JSON representation of a document."""
    try:
        encoded = json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise PlanValidationError("invalid_canonical_document") from exc
    return hashlib.sha256(encoded).hexdigest()


def _token(value: Any, field: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or not value.isascii()
        or not value.isprintable()
        or " " in value
    ):
        raise PlanValidationError(f"invalid_{field}")
    return value


def validate_resource(resource: str) -> None:
    _token(resource, "resource")


@dataclass(frozen=True)
class Checkpoint:
    project: str
    epoch: int
    sequence: int
    manifest_digest: str

    def __post_init__(self) -> None:
        validate_resource(self.project)
        if _integer(self.epoch, "epoch") == 0 or _integer(self.sequence, "checkpoint_sequence") == 0:
            raise ValueError("checkpoint requires a positive epoch and sequence")
        if not isinstance(self.manifest_digest, str) or not re.fullmatch(r"[a-f0-9]{64}", self.manifest_digest):
            raise ValueError("checkpoint requires a lowercase SHA-256 manifest digest")


def _integer(value: Any, field: str) -> int:
    if type(value) is not int or value < 0:
        raise PlanValidationError(f"invalid_{field}")
    return value


def normalize_desired(desired: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(desired, Mapping) or set(desired) != _DESIRED_FIELDS:
        raise PlanValidationError("invalid_desired_fields")
    if type(desired["enabled"]) is not bool:
        raise PlanValidationError("invalid_enabled")
    if not isinstance(desired["peers"], list):
        raise PlanValidationError("invalid_peers")
    peers = sorted(_token(peer, "peer") for peer in desired["peers"])
    if len(peers) != len(set(peers)):
        raise PlanValidationError("duplicate_peer")
    return {
        "enabled": desired["enabled"],
        "peers": peers,
        "endpoint": _token(desired["endpoint"], "endpoint"),
        "identity": _token(desired["identity"], "identity"),
    }


def _observation_content(actual: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(actual, Mapping):
        raise PlanValidationError("invalid_observation")
    _token(actual.get("resource"), "observation_resource")
    status = actual.get("status")
    if status not in ("known", "absent", "unknown"):
        raise PlanValidationError("invalid_observation_status")

    identity = actual.get("identity")
    if status == "known" or identity not in (None, ""):
        identity = _token(identity, "observation_identity")
    data = actual.get("data")
    if not isinstance(data, Mapping):
        raise PlanValidationError("invalid_observation_data")
    if status == "known":
        if "identity" in data and data["identity"] != identity:
            raise PlanValidationError("observation_identity_mismatch")
        normalized = normalize_desired({"identity": identity} | dict(data))
    elif data:
        raise PlanValidationError("invalid_observation_data")
    else:
        normalized = {}
    return {"status": status, "identity": identity, "data": normalized}


def observation_fingerprint(actual: Mapping[str, Any]) -> str:
    """Bind an observation's semantics while allowing equivalent resampling."""
    return digest(_observation_content(actual))


def ensure_fresh(actual: Mapping[str, Any], *, now: int) -> None:
    current_time = _integer(now, "now")
    if not isinstance(actual, Mapping):
        raise PlanValidationError("invalid_observation")
    status = actual.get("status")
    if status == "unknown":
        raise ObservationUnavailable("observation_unknown")
    if status not in ("known", "absent"):
        raise PlanValidationError("invalid_observation_status")
    observed_at = _integer(actual.get("observed_at"), "observed_at")
    expires_at = _integer(actual.get("expires_at"), "observation_expires_at")
    if expires_at <= observed_at:
        raise PlanValidationError("invalid_observation_window")
    if current_time < observed_at:
        raise ObservationUnavailable("observation_from_future")
    if current_time >= expires_at:
        raise ObservationUnavailable("observation_expired")


def _risk_for_change(observed: Mapping[str, Any], expected: Mapping[str, Any]) -> str:
    if observed and (
        observed["endpoint"] != expected["endpoint"]
        or observed["identity"] != expected["identity"]
        or set(observed["peers"]).difference(expected["peers"])
        or (observed["enabled"] and not expected["enabled"])
    ):
        return "R2"
    return "R1"


def build_plan(
    *,
    plan_id: str,
    epoch: int,
    resource: str,
    revision: int,
    desired: Mapping[str, Any],
    actual: Mapping[str, Any],
    now: int,
    ttl: int = 300,
) -> dict[str, Any] | None:
    """Compare current intent and fresh evidence without performing any I/O."""
    _token(plan_id, "plan_id")
    validate_resource(resource)
    _integer(epoch, "epoch")
    _integer(revision, "revision")
    if _integer(ttl, "ttl") == 0:
        raise PlanValidationError("invalid_ttl")
    expected = normalize_desired(desired)
    ensure_fresh(actual, now=now)
    baseline = _observation_content(actual)
    if actual["resource"] != resource:
        raise PlanValidationError("observation_resource_mismatch")
    observed = baseline["data"]
    if observed == expected:
        return None

    plan = {
        "schema_version": 2,
        "id": plan_id,
        "epoch": epoch,
        "resource": resource,
        "revision": revision,
        "baseline": digest(baseline),
        "expected": expected,
        "changes": [
            {"field": field, "before": observed.get(field), "after": expected[field]}
            for field in sorted(expected)
            if observed.get(field) != expected[field]
        ],
        "risk": _risk_for_change(observed, expected),
        "created_at": now,
        "expires_at": now + ttl,
    }
    return {**plan, "digest": digest(plan)}


def _valid_hash(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value)
    )


def verify_plan(plan: Mapping[str, Any]) -> None:
    """Validate the structure and integrity of a persisted plan."""
    if not isinstance(plan, Mapping) or set(plan) not in (_PLAN_FIELDS, _PLAN_V2_FIELDS):
        raise PlanValidationError("invalid_plan_fields")
    _token(plan["id"], "plan_id")
    validate_resource(plan["resource"])
    _integer(plan["epoch"], "epoch")
    _integer(plan["revision"], "revision")
    created_at = _integer(plan["created_at"], "created_at")
    expires_at = _integer(plan["expires_at"], "plan_expires_at")
    if expires_at <= created_at:
        raise PlanValidationError("invalid_plan_window")
    if plan["risk"] not in ("R1", "R2"):
        raise PlanValidationError("invalid_plan_risk")
    if not _valid_hash(plan["baseline"]) or not _valid_hash(plan["digest"]):
        raise PlanValidationError("invalid_plan_hash")
    if normalize_desired(plan["expected"]) != plan["expected"]:
        raise PlanValidationError("noncanonical_plan_expected")
    if "schema_version" in plan:
        changes = plan["changes"]
        if plan["schema_version"] != 2 or not isinstance(changes, list) or not changes:
            raise PlanValidationError("invalid_plan_changes")
        fields = []
        for change in changes:
            if not isinstance(change, dict) or set(change) != {"field", "before", "after"}:
                raise PlanValidationError("invalid_plan_change")
            field = change["field"]
            if not isinstance(field, str) or field not in _DESIRED_FIELDS:
                raise PlanValidationError("invalid_plan_change_field")
            if change["after"] != plan["expected"][field] or change["before"] == change["after"]:
                raise PlanValidationError("invalid_plan_change_value")
            fields.append(field)
        if fields != sorted(set(fields)):
            raise PlanValidationError("noncanonical_plan_changes")
    unsigned = {key: value for key, value in plan.items() if key != "digest"}
    if not hmac.compare_digest(digest(unsigned), plan["digest"]):
        raise PlanValidationError("plan_digest_mismatch")
