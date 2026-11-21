"""Synthetic runner and Terraform contract probes for the M1 offline tests."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from .offline import Conflict, UnknownOutcome


@dataclass(frozen=True)
class Scope:
    project_id: str
    provider_id: str
    account_fingerprint: str
    scope_id: str
    generation: int


@dataclass(frozen=True)
class Capabilities:
    version: str
    regions: frozenset[str]
    managed_create: bool
    managed_delete: bool
    supports_import: bool
    reserved_ip: bool = False
    dns: bool = False


@dataclass(frozen=True)
class Offer:
    region: str
    offer_id: str
    image_id: str
    available: bool = True


@dataclass(frozen=True)
class FixtureCatalog:
    scope: Scope
    capabilities: Capabilities
    offers: tuple[Offer, ...]
    remaining_instances: int
    observed_at: int
    expires_at: int


@dataclass(frozen=True)
class CreatePreview:
    scope: Scope
    operation_id: str
    region: str
    status: Literal["terraform_candidate", "manual_action_required", "blocked"]
    reason: str | None = None
    offer: Offer | None = None


def preview_create(
    catalog: FixtureCatalog,
    *,
    scope: Scope,
    operation_id: str,
    region: str,
    offer_id: str,
    image_id: str,
    now: int,
) -> CreatePreview:
    """Choose an exact synthetic offering for a preview, without issuing an approval."""
    capabilities = catalog.capabilities
    reason = None
    if catalog.scope != scope or not catalog.observed_at <= now < catalog.expires_at:
        reason = "unverified_catalog"
    elif scope.provider_id == "manual":
        return CreatePreview(scope, operation_id, region, "manual_action_required")
    elif not capabilities.managed_create:
        reason = "unsupported_create"
    elif region not in capabilities.regions:
        reason = "unsupported_region"
    elif catalog.remaining_instances <= 0:
        reason = "quota_exhausted"
    else:
        matches = [
            offer for offer in catalog.offers
            if (offer.region, offer.offer_id, offer.image_id) == (region, offer_id, image_id)
        ]
        if len(matches) == 1 and matches[0].available:
            return CreatePreview(scope, operation_id, region, "terraform_candidate", offer=matches[0])
        reason = "unavailable_or_ambiguous_offer"
    return CreatePreview(scope, operation_id, region, "blocked", reason=reason)


@dataclass(frozen=True)
class ServerRef:
    provider_id: str
    account_fingerprint: str
    stable_id: str
    region: str


@dataclass(frozen=True)
class Binding:
    terraform_address: str
    server: ServerRef


@dataclass(frozen=True)
class FixtureState:
    scope: Scope
    lineage: str
    serial: int
    bindings: tuple[Binding, ...] = ()


@dataclass(frozen=True)
class FixtureInventory:
    """A stand-in for an account-bound, complete, authoritative read."""

    scope: Scope
    instances: tuple[ServerRef, ...]
    observed_at: int
    expires_at: int


@dataclass(frozen=True)
class ImportApproval:
    candidate: FixtureState
    binding: Binding


def _verify_bindings(
    state: FixtureState, *, inventory: FixtureInventory, expected: tuple[Binding, ...], now: int
) -> None:
    if inventory.scope != state.scope or not inventory.observed_at <= now < inventory.expires_at:
        raise Conflict("inventory scope or freshness could not be confirmed")
    if len({binding.terraform_address for binding in expected}) != len(expected):
        raise Conflict("Terraform addresses must be unique")
    if len({binding.server.stable_id for binding in expected}) != len(expected):
        raise Conflict("stable resource IDs must be unique within a scope")
    for binding in expected:
        server = binding.server
        same_id = [candidate for candidate in inventory.instances if candidate.stable_id == server.stable_id]
        if (
            not binding.terraform_address or not server.stable_id or not server.region
            or (server.provider_id, server.account_fingerprint)
            != (state.scope.provider_id, state.scope.account_fingerprint)
            or same_id != [server]
        ):
            raise Conflict("inventory did not confirm the exact approved instance")


def stage_import(
    state: FixtureState,
    *,
    catalog: FixtureCatalog,
    binding: Binding,
    approval: ImportApproval,
    inventory: FixtureInventory,
    now: int,
) -> FixtureState:
    """Model import into an isolated empty scope using an approved address and stable ID."""
    if catalog.scope != state.scope or not catalog.observed_at <= now < catalog.expires_at:
        raise Conflict("provider capability scope or freshness could not be confirmed")
    capabilities = catalog.capabilities
    if state.scope.provider_id == "manual" or not capabilities.supports_import:
        raise Conflict("Terraform import is unsupported for this provider")
    if state.bindings or not state.lineage or state.serial != 0:
        raise Conflict("import requires an empty candidate state with a new lineage")
    if approval != ImportApproval(state, binding) or binding.server.region not in capabilities.regions:
        raise Conflict("import approval or region does not match")
    _verify_bindings(state, inventory=inventory, expected=(binding,), now=now)
    return FixtureState(state.scope, state.lineage, state.serial + 1, (binding,))


def verify_recovered_state(
    state: FixtureState,
    *,
    expected_scope: Scope,
    expected_lineage: str,
    minimum_serial: int,
    expected_bindings: tuple[Binding, ...],
    inventory: FixtureInventory,
    planned_changes: tuple[str, ...],
    now: int,
) -> None:
    """Require current identity evidence and an empty follow-up plan before accepting state."""
    if state.scope != expected_scope:
        raise Conflict("recovered state scope does not match the expected scope")
    if not expected_lineage or state.lineage != expected_lineage or state.serial < minimum_serial:
        raise Conflict("recovered state lineage or serial is incompatible")
    if set(state.bindings) != set(expected_bindings) or len(state.bindings) != len(expected_bindings):
        raise Conflict("recovered state does not match the expected bindings")
    _verify_bindings(state, inventory=inventory, expected=expected_bindings, now=now)
    if planned_changes:
        raise Conflict("follow-up Terraform changes require independent approval")


@dataclass(frozen=True)
class RunnerOperation:
    """Bind one attempt to an immutable plan step within a scope and generation."""

    scope: Scope
    operation_id: str
    step_key: str


TerminalResult = Literal["not_submitted", "committed", "failed"]


@dataclass(frozen=True)
class FixturePostState:
    operation: RunnerOperation
    observed_at: int
    expires_at: int
    status: Literal["unknown"] | TerminalResult


@dataclass(frozen=True)
class RunnerStatus:
    phase: Literal["running", "paused", "reconciled"]
    process_tree_drained: bool
    credential_pending: bool
    receipt_seen: bool
    result: TerminalResult | None = None


@dataclass
class _Attempt:
    operation: RunnerOperation
    started_at: int
    phase: Literal["running", "paused", "reconciled"] = "running"
    drained_at: int | None = None
    cleaned_at: int | None = None
    receipt_seen: bool = False
    result: TerminalResult | None = None
    credential_marker: bytes | None = field(default=b"pvm-fake-runner-credential", repr=False)


class FakeRunner:
    """Exercise runner failure gates in memory using only a synthetic credential marker."""

    def __init__(self) -> None:
        self._attempts: dict[str, _Attempt] = {}
        self._attempted_steps: set[tuple[Scope, str]] = set()
        self._active: _Attempt | None = None

    @property
    def can_start(self) -> bool:
        return self._active is None

    def start(self, operation: RunnerOperation, *, now: int, startup_timeout: bool = False) -> None:
        step_identity = (operation.scope, operation.step_key)
        if (
            not self.can_start
            or operation.operation_id in self._attempts
            or step_identity in self._attempted_steps
        ):
            raise Conflict("runner is occupied or operation was previously attempted")
        attempt = _Attempt(operation, now)
        self._attempts[operation.operation_id] = self._active = attempt
        self._attempted_steps.add(step_identity)
        if startup_timeout:
            attempt.phase = "paused"
            raise UnknownOutcome("runner startup outcome is unknown")

    def _attempt(self, operation: RunnerOperation) -> _Attempt:
        attempt = self._attempts.get(operation.operation_id)
        if attempt is None or attempt.operation != operation:
            raise Conflict("runner operation identity is unknown")
        return attempt

    def _active_attempt(self, operation: RunnerOperation) -> _Attempt:
        attempt = self._attempt(operation)
        if self._active is not attempt:
            raise Conflict("runner operation is no longer active")
        return attempt

    def status(self, operation: RunnerOperation) -> RunnerStatus:
        attempt = self._attempt(operation)
        return RunnerStatus(
            attempt.phase,
            attempt.drained_at is not None,
            attempt.credential_marker is not None,
            attempt.receipt_seen,
            attempt.result,
        )

    def cancel(self, operation: RunnerOperation) -> None:
        self._active_attempt(operation).phase = "paused"

    def deliver_receipt(self, operation: RunnerOperation) -> bool:
        attempt = self._attempt(operation)
        if attempt.phase != "running":
            return False
        attempt.receipt_seen = True
        return True

    def confirm_tree_drained(self, operation: RunnerOperation, *, now: int) -> None:
        attempt = self._active_attempt(operation)
        if now < attempt.started_at or (attempt.drained_at is not None and now < attempt.drained_at):
            raise Conflict("runner process evidence predates the attempt or prior evidence")
        if attempt.drained_at is None:
            attempt.drained_at = now

    def clear_credential(self, operation: RunnerOperation, *, now: int, cleanup_error: bool = False) -> None:
        attempt = self._active_attempt(operation)
        if attempt.drained_at is None or now < attempt.drained_at:
            raise Conflict("runner process tree may still be active")
        if attempt.credential_marker is None:
            return
        if cleanup_error:
            attempt.phase = "paused"
            raise UnknownOutcome("runner credential cleanup unconfirmed")
        attempt.credential_marker = None
        attempt.cleaned_at = now

    def reconcile(self, operation: RunnerOperation, *, post_state: FixturePostState, now: int) -> None:
        attempt = self._active_attempt(operation)
        if attempt.cleaned_at is None:
            raise Conflict("runner drain and credential cleanup must be confirmed")
        if (
            post_state.operation != operation
            or not attempt.cleaned_at <= post_state.observed_at <= now < post_state.expires_at
            or post_state.status not in ("not_submitted", "committed", "failed")
        ):
            attempt.phase = "paused"
            raise UnknownOutcome("fresh terminal post-state is required")
        attempt.phase = "reconciled"
        attempt.result = post_state.status
        self._active = None
