from dataclasses import replace

import pytest

from pvm.adapters.offline import Conflict, UnknownOutcome
from pvm.adapters.toolchain import (
    Binding,
    Capabilities,
    FakeRunner,
    FixtureCatalog,
    FixtureInventory,
    FixturePostState,
    FixtureState,
    ImportApproval,
    Offer,
    RunnerOperation,
    RunnerStatus,
    Scope,
    ServerRef,
    preview_create,
    stage_import,
    verify_recovered_state,
)


@pytest.fixture
def catalog():
    return FixtureCatalog(
        Scope("test-project", "vultr", "synthetic-account", "test-scope", 1),
        Capabilities("fixture-v1", frozenset({"nrt", "ewr"}), True, True, True),
        (Offer("nrt", "test-small", "test-os"), Offer("ewr", "test-small", "test-os")),
        remaining_instances=1,
        observed_at=100,
        expires_at=200,
    )


def _preview(catalog, *, region="nrt", scope=None, now=150):
    return preview_create(
        catalog,
        scope=scope or catalog.scope,
        operation_id="create-example",
        region=region,
        offer_id="test-small",
        image_id="test-os",
        now=now,
    )


@pytest.mark.parametrize("region", ["nrt", "ewr"])
def test_fixture_catalog_previews_tokyo_and_us_candidates(catalog, region):
    preview = _preview(catalog, region=region)
    assert preview.status == "terraform_candidate"
    assert preview.offer == Offer(region, "test-small", "test-os")
    assert preview.scope == catalog.scope
    assert preview.operation_id == "create-example"


def test_directory_constraints_fail_closed_and_manual_generates_todo(catalog):
    blocked = [
        (_preview(catalog, region="unknown"), "unsupported_region"),
        (_preview(replace(catalog, remaining_instances=0)), "quota_exhausted"),
        (
            _preview(replace(catalog, capabilities=replace(catalog.capabilities, managed_create=False))),
            "unsupported_create",
        ),
        (_preview(replace(catalog, offers=())), "unavailable_or_ambiguous_offer"),
        (
            _preview(replace(catalog, offers=(replace(catalog.offers[0], available=False),))),
            "unavailable_or_ambiguous_offer",
        ),
        (
            _preview(replace(catalog, offers=catalog.offers + (catalog.offers[0],))),
            "unavailable_or_ambiguous_offer",
        ),
        (_preview(catalog, now=catalog.expires_at), "unverified_catalog"),
        (_preview(catalog, scope=replace(catalog.scope, generation=2)), "unverified_catalog"),
        (
            _preview(catalog, scope=replace(catalog.scope, account_fingerprint="another-account")),
            "unverified_catalog",
        ),
    ]
    for preview, reason in blocked:
        assert (preview.status, preview.reason, preview.offer) == ("blocked", reason, None)

    manual_catalog = replace(catalog, scope=replace(catalog.scope, provider_id="manual"), offers=())
    manual = _preview(manual_catalog)
    assert (manual.status, manual.offer) == ("manual_action_required", None)


@pytest.fixture
def recovery_inputs(catalog):
    state = FixtureState(catalog.scope, "candidate-lineage", 0)
    instance = ServerRef(catalog.scope.provider_id, catalog.scope.account_fingerprint, "test-instance", "nrt")
    binding = Binding("vultr_instance.example", instance)
    inventory = FixtureInventory(catalog.scope, (instance,), 120, 180)
    return state, binding, inventory


def test_import_preserves_approved_binding_and_rejects_unexpected_follow_up(catalog, recovery_inputs):
    state, binding, inventory = recovery_inputs
    imported = stage_import(
        state, catalog=catalog, binding=binding, approval=ImportApproval(state, binding),
        inventory=inventory, now=150,
    )
    assert state.bindings == ()
    assert imported == replace(state, serial=1, bindings=(binding,))

    evidence = {
        "expected_scope": state.scope,
        "expected_lineage": state.lineage,
        "minimum_serial": 1,
        "expected_bindings": (binding,),
        "inventory": inventory,
        "now": 150,
    }
    verify_recovered_state(imported, planned_changes=(), **evidence)
    verify_recovered_state(replace(imported, serial=2), planned_changes=(), **evidence)
    with pytest.raises(Conflict, match="expected scope"):
        verify_recovered_state(
            replace(imported, scope=replace(state.scope, generation=2)), planned_changes=(), **evidence,
        )
    for unexpected_action in ("create", "replace", "destroy", "update"):
        with pytest.raises(Conflict, match="independent approval"):
            verify_recovered_state(imported, planned_changes=(unexpected_action,), **evidence)
    for wrong_state in (replace(imported, serial=0), replace(imported, lineage="old-lineage")):
        with pytest.raises(Conflict, match="lineage or serial"):
            verify_recovered_state(wrong_state, planned_changes=(), **evidence)


def test_import_requires_fresh_unique_account_and_region_evidence(catalog, recovery_inputs):
    state, binding, inventory = recovery_inputs
    approved = ImportApproval(state, binding)
    assert inventory.instances == (binding.server,)
    invalid_inventories = (
        replace(inventory, instances=()),
        replace(inventory, instances=(binding.server, binding.server)),
        replace(inventory, instances=(replace(binding.server, account_fingerprint="different-account"),)),
        replace(inventory, instances=(replace(binding.server, region="ewr"),)),
        replace(inventory, expires_at=150),
        replace(inventory, scope=replace(state.scope, scope_id="other-scope")),
    )
    for invalid in invalid_inventories:
        with pytest.raises(Conflict, match="inventory"):
            stage_import(state, catalog=catalog, binding=binding, approval=approved, inventory=invalid, now=150)
    altered_approvals = (
        replace(approved, binding=replace(binding, terraform_address="vultr_instance.other")),
        replace(approved, candidate=replace(state, lineage="other-lineage")),
        replace(approved, candidate=replace(state, scope=replace(state.scope, generation=2))),
    )
    for altered_approval in altered_approvals:
        with pytest.raises(Conflict, match="approval"):
            stage_import(
                state, catalog=catalog, binding=binding, approval=altered_approval, inventory=inventory, now=150,
            )
    with pytest.raises(Conflict, match="empty candidate"):
        stage_import(
            replace(state, serial=1, bindings=(binding,)), catalog=catalog, binding=binding, approval=approved,
            inventory=inventory, now=150,
        )
    with pytest.raises(Conflict, match="unsupported"):
        stage_import(
            state, catalog=replace(catalog, capabilities=replace(catalog.capabilities, supports_import=False)),
            binding=binding, approval=approved, inventory=inventory, now=150,
        )


@pytest.mark.parametrize("startup_timeout", [True, False])
def test_runner_blocks_takeover_and_replay_until_drain_cleanup_and_reobservation(catalog, startup_timeout):
    runner = FakeRunner()
    operation = RunnerOperation(catalog.scope, "create-example", "step-create")
    next_operation = replace(operation, operation_id="next-operation", step_key="step-observe")
    if startup_timeout:
        with pytest.raises(UnknownOutcome, match="startup"):
            runner.start(operation, now=100, startup_timeout=True)
    else:
        runner.start(operation, now=100)
        runner.cancel(operation)

    assert runner.status(operation) == RunnerStatus("paused", False, True, False)
    assert runner.deliver_receipt(operation) is False
    with pytest.raises(Conflict, match="process tree"):
        runner.clear_credential(operation, now=105)
    with pytest.raises(Conflict, match="occupied"):
        runner.start(next_operation, now=105)
    with pytest.raises(Conflict, match="predates"):
        runner.confirm_tree_drained(operation, now=99)
    runner.confirm_tree_drained(operation, now=110)

    with pytest.raises(UnknownOutcome, match="credential cleanup") as error:
        runner.clear_credential(operation, now=111, cleanup_error=True)
    assert runner.status(operation) == RunnerStatus("paused", True, True, False)
    assert "pvm-fake-runner-credential" not in repr(runner.status(operation)) + str(error.value)
    assert runner.can_start is False
    post_state = FixturePostState(operation, 113, 120, "committed")
    with pytest.raises(Conflict, match="drain and credential cleanup"):
        runner.reconcile(operation, post_state=post_state, now=113)

    runner.clear_credential(operation, now=112)
    assert runner.status(operation) == RunnerStatus("paused", True, False, False)
    for unverified in (
        replace(post_state, status="unknown"),
        replace(post_state, observed_at=111),
        replace(post_state, expires_at=114),
        replace(post_state, operation=next_operation),
        replace(post_state, operation=replace(operation, step_key="different-step")),
    ):
        with pytest.raises(UnknownOutcome, match="fresh terminal post-state"):
            runner.reconcile(operation, post_state=unverified, now=114)
        assert runner.can_start is False

    runner.reconcile(operation, post_state=post_state, now=114)
    assert runner.status(operation) == RunnerStatus("reconciled", True, False, False, "committed")
    assert runner.deliver_receipt(operation) is False
    with pytest.raises(Conflict, match="previously attempted"):
        runner.start(operation, now=115)
    with pytest.raises(Conflict, match="previously attempted"):
        runner.start(replace(operation, operation_id="different-create-id"), now=115)
    runner.start(next_operation, now=115)
    assert runner.deliver_receipt(next_operation) is True
