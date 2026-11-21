"""Coordinate explicit local plans, approvals and recoverable execution."""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from typing import Protocol

from .domain import (
    BaselineChanged,
    build_plan,
    ensure_fresh,
    normalize_desired,
    observation_fingerprint,
    validate_resource,
    verify_plan,
)


class Reader(Protocol):
    def get(self, kind: str, key: str) -> dict | None: ...
    def list(self, kind: str) -> list[dict]: ...


class Repository(Reader, Protocol):
    def put(self, kind: str, key: str, value: dict) -> None: ...


class WorkspacePort(Protocol):
    def reader(self): ...
    def transaction(self): ...
    def writer(self): ...


class Backend(Protocol):
    def observe(self, resource: str, *, now: int) -> dict: ...
    def apply(self, resource: str, expected: dict, *, operation_id: str, baseline: str) -> None: ...
    def operation_status(self, operation_id: str) -> str: ...


class WorkflowError(ValueError):
    """The operation cannot proceed with its current evidence."""


def _required(repo: Reader, kind: str, key: str) -> dict:
    value = repo.get(kind, key)
    if value is None:
        raise WorkflowError(f"{kind} not found: {key}")
    return value


def _profile(repo: Reader) -> dict:
    return _required(repo, "workspace", "authority")


class Manager:
    def __init__(
        self,
        workspace: WorkspacePort,
        backend: Backend,
        *,
        device: str,
        clock: Callable[[], int] = lambda: int(time.time()),
    ):
        self.workspace = workspace
        self.backend = backend
        self.device = device
        self.clock = clock

    def initialize(self) -> dict:
        with self.workspace.writer(), self.workspace.transaction() as repo:
            existing = repo.get("workspace", "authority")
            if existing is not None:
                self._authority(repo)
                return existing
            record = {"device": self.device, "epoch": 1}
            repo.put("workspace", "authority", record)
            self._audit(repo, "workspace_initialized", self.device)
            return record

    def _authority(self, repo: Repository) -> dict:
        record = _profile(repo)
        if record["device"] != self.device:
            raise WorkflowError("this device does not hold the workspace write authority")
        return record

    def _audit(self, repo: Repository, event: str, resource: str, **details) -> None:
        event_id = str(uuid.uuid4())
        repo.put("audit", event_id, {
            "id": event_id,
            "event": event,
            "resource": resource,
            "at": self.clock(),
            "device": self.device,
            **details,
        })

    def status(self) -> dict:
        with self.workspace.reader() as repo:
            return {
                "authority": _profile(repo),
                "desired": repo.list("desired"),
                "jobs": repo.list("job"),
            }

    def set_desired(self, resource: str, data: dict, *, previous: int) -> dict:
        validate_resource(resource)
        normalized = normalize_desired(data)
        with self.workspace.writer(), self.workspace.transaction() as repo:
            authority = self._authority(repo)
            self._reject_migration(repo, resource)
            current = repo.get("desired", resource)
            revision = current["revision"] if current else 0
            if revision != previous:
                raise WorkflowError(f"expected desired revision {revision}, received {previous}")
            record = {
                "resource": resource,
                "revision": revision + 1,
                "epoch": authority["epoch"],
                "data": normalized,
            }
            repo.put("desired", resource, record)
            repo.put("desired_history", f"{resource}:{record['revision']}", record)
            self._audit(repo, "desired_saved", resource, revision=record["revision"])
            return record

    def plan(self, resource: str) -> dict | None:
        with self.workspace.writer():
            with self.workspace.transaction() as repo:
                authority = self._authority(repo)
                desired = _required(repo, "desired", resource)
            plan_id = str(uuid.uuid4())
            now = self.clock()
            actual = self.backend.observe(resource, now=now)
            with self.workspace.transaction() as repo:
                repo.put("observation", plan_id, actual)
            plan = build_plan(
                plan_id=plan_id, epoch=authority["epoch"], resource=resource,
                revision=desired["revision"], desired=desired["data"], actual=actual, now=now,
            )
            if plan is not None:
                with self.workspace.transaction() as repo:
                    repo.put("plan", plan_id, plan)
                    self._audit(repo, "plan_saved", resource, plan_id=plan_id, risk=plan["risk"])
            return plan

    def approve(self, plan_id: str, *, expected_digest: str, resource: str) -> dict:
        with self.workspace.writer(), self.workspace.transaction() as repo:
            plan = self._check_plan(repo, plan_id)
            if plan["risk"] != "R2":
                raise WorkflowError("only an R2 plan has an approval gate")
            if (expected_digest, resource) != (plan["digest"], plan["resource"]):
                raise WorkflowError("confirmation does not match the plan digest and resource")
            existing = repo.get("approval", plan_id)
            if existing is not None:
                return existing
            approval = {
                "plan_id": plan_id,
                "digest": plan["digest"],
                "resource": resource,
                "baseline": plan["baseline"],
                "epoch": plan["epoch"],
                "device": self.device,
                "approved_at": self.clock(),
                "expires_at": plan["expires_at"],
            }
            repo.put("approval", plan_id, approval)
            self._audit(repo, "plan_approved", resource, plan_id=plan_id)
            return approval

    def _check_plan(self, repo: Repository, plan_id: str) -> dict:
        authority = self._authority(repo)
        plan = _required(repo, "plan", plan_id)
        verify_plan(plan)
        if plan["id"] != plan_id:
            raise WorkflowError("stored plan identity does not match")
        if repo.get("invalidation", plan_id) is not None:
            raise WorkflowError("plan was invalidated; make a new plan")
        desired = _required(repo, "desired", plan["resource"])
        if (plan["epoch"], plan["revision"]) != (authority["epoch"], desired["revision"]):
            raise WorkflowError("plan is stale")
        now = self.clock()
        if not plan["created_at"] <= now < plan["expires_at"]:
            raise WorkflowError("plan is expired or clock moved backwards")
        return plan

    def _check_approval(self, repo: Repository, plan: dict) -> None:
        if plan["risk"] == "R1":
            return
        approval = _required(repo, "approval", plan["id"])
        for key in ("digest", "resource", "baseline", "epoch", "expires_at"):
            if approval[key] != plan[key]:
                raise WorkflowError("approval no longer matches the plan")
        if approval["device"] != self.device or not (
            approval["approved_at"] <= self.clock() < approval["expires_at"]
        ):
            raise WorkflowError("approval is inactive")

    def _observe(self, plan: dict) -> dict:
        actual = self.backend.observe(plan["resource"], now=self.clock())
        ensure_fresh(actual, now=self.clock())
        if actual["resource"] != plan["resource"] or actual["status"] == "unknown":
            raise WorkflowError("resource observation is inconclusive")
        return actual

    @staticmethod
    def _reject_migration(repo: Repository, resource: str) -> None:
        for migration in repo.list("migration"):
            if migration["state"] not in {"closed", "rolled_back", "cancelled"} and (
                resource in {migration["source"], migration["target"]}
            ):
                raise WorkflowError("an active migration owns this resource")

    def execute(self, plan_id: str) -> dict:
        with self.workspace.writer():
            with self.workspace.transaction() as repo:
                self._authority(repo)
                existing = repo.get("job", plan_id)
                if existing is not None:
                    if existing["state"] == "succeeded":
                        return existing
                    raise WorkflowError("job already started; use resume to observe its outcome")
                plan = self._check_plan(repo, plan_id)
                self._check_approval(repo, plan)
                self._reject_migration(repo, plan["resource"])
                for job in repo.list("job"):
                    if job["resource"] == plan["resource"] and job["state"] in {"running", "paused"}:
                        raise WorkflowError("another job has an unresolved effect on this resource")
            actual = self._observe(plan)
            if observation_fingerprint(actual) != plan["baseline"]:
                self._invalidate(plan)
                raise WorkflowError("actual state changed; make a new plan")
            with self.workspace.transaction() as repo:
                self._check_plan(repo, plan_id)
                self._check_approval(repo, plan)
                job = {
                    "id": plan_id,
                    "resource": plan["resource"],
                    "state": "running",
                    "operation_id": str(uuid.uuid4()),
                    "epoch": plan["epoch"],
                    "started_at": self.clock(),
                }
                repo.put("job", plan_id, job)
                self._audit(repo, "operation_intent", plan["resource"], plan_id=plan_id)
            return self._apply(job, plan)

    def _apply(self, job: dict, plan: dict) -> dict:
        try:
            self.backend.apply(
                plan["resource"], plan["expected"], operation_id=job["operation_id"],
                baseline=plan["baseline"],
            )
        except BaselineChanged:
            self._invalidate(plan)
            return self._finish(job, "paused", "adapter_baseline_changed")
        except (OSError, RuntimeError, ValueError):
            return self._finish(job, "paused", "adapter_outcome_unknown")
        return self._verify(job, plan)

    def _invalidate(self, plan: dict) -> None:
        with self.workspace.transaction() as repo:
            repo.put("invalidation", plan["id"], {"reason": "actual_drift", "at": self.clock()})
            self._audit(repo, "plan_invalidated", plan["resource"], plan_id=plan["id"])

    def _finish(self, job: dict, state: str, reason: str) -> dict:
        outcome = {**job, "state": state, "reason": reason, "updated_at": self.clock()}
        with self.workspace.transaction() as repo:
            self._authority(repo)
            repo.put("job", job["id"], outcome)
            self._audit(repo, reason, job["resource"], plan_id=job["id"])
        return outcome

    def _verify(self, job: dict, plan: dict) -> dict:
        try:
            actual = self._observe(plan)
            operation = self.backend.operation_status(job["operation_id"])
        except (OSError, RuntimeError, ValueError):
            return self._finish(job, "paused", "observation_inconclusive")
        with self.workspace.transaction() as repo:
            repo.put("verification", job["id"], actual)
        if (
            operation == "committed"
            and actual["status"] == "known"
            and actual["data"] == plan["expected"]
            and actual["identity"] == plan["expected"]["identity"]
        ):
            return self._finish(job, "succeeded", "post_state_verified")
        return self._finish(job, "paused", "post_state_unconfirmed")

    def resume(self, plan_id: str, *, retry: bool = False) -> dict:
        with self.workspace.writer():
            with self.workspace.transaction() as repo:
                authority = self._authority(repo)
                job = _required(repo, "job", plan_id)
                if job["state"] == "succeeded":
                    return job
                if job["state"] not in {"running", "paused"} or job["epoch"] != authority["epoch"]:
                    raise WorkflowError("job cannot be resumed in this state or epoch")
                plan = _required(repo, "plan", plan_id)
                verify_plan(plan)
                if (plan["id"], plan["resource"], plan["epoch"]) != (
                    job["id"], job["resource"], job["epoch"]
                ):
                    raise WorkflowError("job and plan identity do not match")
            if retry:
                if self.backend.operation_status(job["operation_id"]) != "not_submitted":
                    return self._verify(job, plan)
                actual = self._observe(plan)
                if observation_fingerprint(actual) != plan["baseline"]:
                    self._invalidate(plan)
                    raise WorkflowError("resource drift blocks retry")
                with self.workspace.transaction() as repo:
                    self._check_plan(repo, plan_id)
                    self._check_approval(repo, plan)
                    self._audit(repo, "proven_unsent_retry", plan["resource"], plan_id=plan_id)
                return self._apply(job, plan)
            return self._verify(job, plan)

    def cancel(self, plan_id: str) -> dict:
        with self.workspace.writer():
            with self.workspace.transaction() as repo:
                authority = self._authority(repo)
                plan = _required(repo, "plan", plan_id)
                verify_plan(plan)
                if plan["id"] != plan_id or plan["epoch"] != authority["epoch"]:
                    raise WorkflowError("plan cannot be cancelled in this epoch")
                job = repo.get("job", plan_id)
            if job is None:
                job = {"id": plan_id, "epoch": plan["epoch"], "resource": plan["resource"]}
            elif job["state"] == "cancelled":
                return job
            elif job["state"] == "succeeded" or (
                self.backend.operation_status(job["operation_id"]) != "not_submitted"
            ):
                raise WorkflowError("cannot cancel an operation with an applied or unresolved effect")
            return self._finish(job, "cancelled", "operation_cancelled")
