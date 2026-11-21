import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

from pvm.adapters.offline import FakeBackend
from pvm.adapters.storage import Workspace
from pvm.application import Manager, WorkflowError

RESOURCE = "node-fixture"
DEVICE = "device-fixture"
DESIRED = {
    "enabled": True,
    "peers": ["peer-a", "peer-b"],
    "endpoint": "node.example.test:51820",
    "identity": "public-fixture",
}


@dataclass
class Clock:
    now: int = 1000

    def __call__(self) -> int:
        return self.now


@pytest.fixture
def workspace(tmp_path: Path) -> Workspace:
    workspace = Workspace(tmp_path / "workspace")
    workspace.initialize()
    return workspace


@pytest.fixture
def clock() -> Clock:
    return Clock()


def make_manager(workspace: Workspace, clock: Clock, backend: FakeBackend) -> Manager:
    manager = Manager(workspace, backend, device=DEVICE, clock=clock)
    manager.initialize()
    return manager


def plan_initial(manager: Manager) -> dict:
    manager.set_desired(RESOURCE, DESIRED, previous=0)
    plan = manager.plan(RESOURCE)
    assert plan is not None
    assert plan["risk"] == "R1"
    return plan


def plan_r2(manager: Manager) -> dict:
    initial = plan_initial(manager)
    assert manager.execute(initial["id"])["state"] == "succeeded"
    manager.set_desired(RESOURCE, {**DESIRED, "peers": ["peer-a"]}, previous=1)
    plan = manager.plan(RESOURCE)
    assert plan is not None
    assert plan["risk"] == "R2"
    return plan


def test_cli_converges_across_processes(tmp_path: Path) -> None:
    workspace = tmp_path / "cli-workspace"
    config = tmp_path / "desired.json"
    config.write_text(json.dumps({**DESIRED, "peers": list(reversed(DESIRED["peers"]))}), encoding="utf-8")

    def run(*args: str) -> dict:
        result = subprocess.run(
            [sys.executable, "-B", "-m", "pvm", "--workspace", str(workspace), "--device", DEVICE, *args],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    assert run("init") == {"device": DEVICE, "epoch": 1}
    assert run("desired", RESOURCE, str(config), "--previous", "0")["data"] == DESIRED
    plan = run("plan", RESOURCE)
    assert plan["risk"] == "R1"
    assert run("observe", RESOURCE)["status"] == "absent"
    job = run("execute", plan["id"])
    assert job["state"] == "succeeded"
    assert run("execute", plan["id"]) == job
    assert run("status")["jobs"] == [job]
    assert run("observe", RESOURCE)["data"] == DESIRED
    assert run("plan", RESOURCE) == {"state": "converged"}


def test_r2_requires_confirmation_of_exact_plan_and_resource(
    workspace: Workspace, clock: Clock,
) -> None:
    backend = FakeBackend(workspace.root)
    manager = make_manager(workspace, clock, backend)
    plan = plan_r2(manager)

    with pytest.raises(WorkflowError, match="approval not found"):
        manager.execute(plan["id"])
    with pytest.raises(WorkflowError, match="confirmation does not match"):
        manager.approve(plan["id"], expected_digest=plan["digest"], resource="wrong-node")
    with pytest.raises(WorkflowError, match="confirmation does not match"):
        manager.approve(plan["id"], expected_digest="0" * 64, resource=RESOURCE)
    assert backend.observe(RESOURCE, now=clock.now)["data"] == DESIRED

    approval = manager.approve(plan["id"], expected_digest=plan["digest"], resource=RESOURCE)
    assert approval["baseline"] == plan["baseline"]
    assert approval["expires_at"] == plan["expires_at"]
    assert manager.execute(plan["id"])["state"] == "succeeded"
    assert backend.observe(RESOURCE, now=clock.now)["data"] == plan["expected"]


@pytest.mark.parametrize(
    ("invalidated_by", "error"),
    [
        ("expiry", "plan is expired"),
        ("desired_revision", "plan is stale"),
        ("resource_drift", "actual state changed"),
    ],
)
def test_invalidated_r2_approval_never_starts_a_job(
    workspace: Workspace, clock: Clock, monkeypatch: pytest.MonkeyPatch,
    invalidated_by: str, error: str,
) -> None:
    backend = FakeBackend(workspace.root)
    manager = make_manager(workspace, clock, backend)
    plan = plan_r2(manager)
    manager.approve(plan["id"], expected_digest=plan["digest"], resource=RESOURCE)

    if invalidated_by == "expiry":
        clock.now = plan["expires_at"]
    elif invalidated_by == "desired_revision":
        manager.set_desired(RESOURCE, {**DESIRED, "enabled": False}, previous=2)
    else:
        backend.apply(
            RESOURCE, {**DESIRED, "identity": "drifted-public-fixture"},
            operation_id="external-fixture-change",
        )
    monkeypatch.setattr(backend, "apply", unexpected_apply)

    with pytest.raises(WorkflowError, match=error):
        manager.execute(plan["id"])
    assert all(job["id"] != plan["id"] for job in manager.status()["jobs"])


def test_observed_drift_invalidates_approval_even_if_baseline_is_restored(
    workspace: Workspace, clock: Clock,
) -> None:
    backend = FakeBackend(workspace.root)
    manager = make_manager(workspace, clock, backend)
    plan = plan_r2(manager)
    manager.approve(plan["id"], expected_digest=plan["digest"], resource=RESOURCE)

    backend.apply(
        RESOURCE, {**DESIRED, "identity": "drifted-public-fixture"},
        operation_id="external-fixture-change",
    )
    with pytest.raises(WorkflowError, match="actual state changed"):
        manager.execute(plan["id"])
    backend.apply(RESOURCE, DESIRED, operation_id="external-fixture-restoration")

    reopened = make_manager(Workspace(workspace.root), clock, FakeBackend(workspace.root))
    with pytest.raises(WorkflowError, match="plan was invalidated"):
        reopened.execute(plan["id"])
    replacement = reopened.plan(RESOURCE)
    assert replacement is not None
    assert replacement["baseline"] == plan["baseline"]
    assert replacement["digest"] != plan["digest"]
    with pytest.raises(WorkflowError, match="approval not found"):
        reopened.execute(replacement["id"])


def test_conditional_write_preserves_drift_after_preflight_observation(
    workspace: Workspace, clock: Clock, monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = FakeBackend(workspace.root)
    manager = make_manager(workspace, clock, backend)
    plan = plan_r2(manager)
    manager.approve(plan["id"], expected_digest=plan["digest"], resource=RESOURCE)
    apply = backend.apply
    drifted = {**DESIRED, "identity": "concurrent-public-fixture"}

    def inject_drift(resource: str, expected: dict, *, operation_id: str, baseline: str) -> None:
        apply(resource, drifted, operation_id="concurrent-fixture-change")
        apply(resource, expected, operation_id=operation_id, baseline=baseline)

    monkeypatch.setattr(backend, "apply", inject_drift)
    paused = manager.execute(plan["id"])
    assert paused["state"] == "paused"
    assert backend.operation_status(paused["operation_id"]) == "not_submitted"
    assert backend.observe(RESOURCE, now=clock.now)["data"] == drifted
    monkeypatch.setattr(backend, "apply", unexpected_apply)
    with pytest.raises(WorkflowError, match="drift blocks retry|plan was invalidated"):
        manager.resume(plan["id"], retry=True)


def unexpected_apply(*args: object, **kwargs: object) -> None:
    pytest.fail("the backend must not receive a write")


def test_lost_reply_reobserves_committed_effect_without_reissuing_write(
    workspace: Workspace, clock: Clock, monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = FakeBackend(workspace.root, fault="reply_lost")
    manager = make_manager(workspace, clock, backend)
    plan = plan_initial(manager)

    paused = manager.execute(plan["id"])
    assert paused["state"] == "paused"
    assert backend.operation_status(paused["operation_id"]) == "committed"
    with pytest.raises(WorkflowError, match="applied or unresolved effect"):
        manager.cancel(plan["id"])

    reopened_workspace = Workspace(workspace.root)
    reopened_backend = FakeBackend(workspace.root)
    reopened = make_manager(reopened_workspace, clock, reopened_backend)
    monkeypatch.setattr(reopened_backend, "apply", unexpected_apply)
    outcome = reopened.resume(plan["id"], retry=True)
    assert outcome["state"] == "succeeded"
    assert outcome["operation_id"] == paused["operation_id"]
    assert reopened.execute(plan["id"]) == outcome
    assert reopened_backend.observe(RESOURCE, now=clock.now)["data"] == DESIRED


def test_matching_post_state_cannot_resolve_an_unknown_operation(
    workspace: Workspace, clock: Clock, monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = FakeBackend(workspace.root, fault="reply_lost")
    manager = make_manager(workspace, clock, backend)
    plan = plan_initial(manager)
    paused = manager.execute(plan["id"])
    assert paused["state"] == "paused"
    assert backend.observe(RESOURCE, now=clock.now)["data"] == DESIRED

    monkeypatch.setattr(backend, "operation_status", lambda _: "unknown")
    monkeypatch.setattr(backend, "apply", unexpected_apply)
    assert manager.resume(plan["id"], retry=True)["state"] == "paused"
    with pytest.raises(WorkflowError, match="applied or unresolved effect"):
        manager.cancel(plan["id"])


@pytest.mark.parametrize("resolution", ["retry", "cancel"])
def test_unsent_operation_can_be_retried_or_cancelled(
    workspace: Workspace, clock: Clock, resolution: str,
) -> None:
    backend = FakeBackend(workspace.root, fault="before_write")
    manager = make_manager(workspace, clock, backend)
    plan = plan_initial(manager)
    paused = manager.execute(plan["id"])
    assert paused["state"] == "paused"
    operation_id = paused["operation_id"]
    assert backend.operation_status(operation_id) == "not_submitted"
    assert manager.resume(plan["id"])["state"] == "paused"
    assert backend.observe(RESOURCE, now=clock.now)["status"] == "absent"

    reopened_backend = FakeBackend(workspace.root)
    reopened = make_manager(Workspace(workspace.root), clock, reopened_backend)
    if resolution == "retry":
        resolved = reopened.resume(plan["id"], retry=True)
        assert resolved["state"] == "succeeded"
        assert resolved["operation_id"] == operation_id
        assert reopened_backend.operation_status(operation_id) == "committed"
    else:
        cancelled = reopened.cancel(plan["id"])
        assert cancelled["state"] == "cancelled"
        assert cancelled["operation_id"] == operation_id
        assert reopened.cancel(plan["id"]) == cancelled
        with pytest.raises(WorkflowError, match="cannot be resumed"):
            reopened.resume(plan["id"], retry=True)
        assert reopened_backend.operation_status(operation_id) == "not_submitted"
        assert reopened_backend.observe(RESOURCE, now=clock.now)["status"] == "absent"
