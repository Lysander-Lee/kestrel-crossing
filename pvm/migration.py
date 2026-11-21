"""Migration orchestration for synthetic provider, VPN and DNS adapters."""

from __future__ import annotations

import uuid
from contextlib import AbstractContextManager
from typing import Protocol

from .application import Backend, Manager, Repository, WorkflowError, _required
from .domain import digest, ensure_fresh, validate_resource

_SWITCH_FIELDS = (
    "id", "epoch", "source", "target", "source_baseline", "target_baseline", "record",
    "dns_before", "clients", "retain_seconds", "prepared_at", "switch_expires_at",
)


def _confirmed(plan: dict, expected_digest: str, now: int) -> bool:
    if not plan or expected_digest != plan.get("digest") or not plan["created_at"] <= now < plan["expires_at"]:
        return False
    return digest({key: value for key, value in plan.items() if key != "digest"}) == expected_digest


class Provider(Protocol):
    def observe(self, resource: str, *, now: int) -> dict: ...
    def destroy(self, resource: str, identity: dict, *, operation_id: str) -> None: ...
    def operation_status(self, operation_id: str) -> str: ...


class Dns(Protocol):
    def observe(self, record: str, *, now: int) -> dict: ...
    def write(self, record: str, value: str, *, expected_version: int, operation_id: str) -> dict: ...
    def operation_status(self, operation_id: str) -> str: ...
    def guard(self, record: str, expected: dict) -> AbstractContextManager: ...


class ProbedBackend(Backend, Protocol):
    def probe(self, resource: str, client: str, *, now: int) -> dict: ...


class MigrationManager:
    def __init__(self, manager: Manager, provider: Provider, backend: ProbedBackend, dns: Dns):
        self.manager = manager
        self.provider = provider
        self.backend = backend
        self.dns = dns

    def _read(self, repo: Repository, migration_id: str) -> dict:
        authority = self.manager._authority(repo)
        row = _required(repo, "migration", migration_id)
        if row["epoch"] != authority["epoch"]:
            raise WorkflowError("migration belongs to another write epoch")
        return row

    def _save(self, repo: Repository, row: dict, event: str, **changes) -> dict:
        saved = {**row, **changes}
        repo.put("migration", row["id"], saved)
        self.manager._audit(
            repo, event, row["source"], migration_id=row["id"],
            intent=saved.get("intent"),
        )
        return saved

    def _require_known(self, observation: dict, resource: str) -> dict:
        ensure_fresh(observation, now=self.manager.clock())
        if observation["status"] != "known" or observation["resource"] != resource:
            raise WorkflowError(f"fresh known evidence required for {resource}")
        return observation["data"]

    def _node(self, node: str) -> dict:
        now = self.manager.clock()
        binding = self._require_known(self.provider.observe(node, now=now), node)
        keys = {"provider", "account", "region", "instance_id"}
        if set(binding) != keys or any(not isinstance(binding[key], str) or not binding[key] for key in keys):
            raise WorkflowError("provider did not supply a complete node identity")
        service = self._require_known(self.backend.observe(node, now=now), node)
        if not service["enabled"]:
            raise WorkflowError(f"synthetic service is not healthy for {node}")
        return {"binding": binding, "service": service, "revision": digest(service)}

    def _dns(self, record: str) -> dict:
        return self._require_known(self.dns.observe(record, now=self.manager.clock()), record)

    def _nodes_unchanged(self, row: dict) -> None:
        for role in ("source", "target"):
            self._node_unchanged(row, role)

    def _node_unchanged(self, row: dict, role: str) -> None:
        if self._node(row[role]) != row[f"{role}_baseline"]:
            raise WorkflowError(f"{role} identity or configuration changed")

    def _route_is_current(self, row: dict, side: str) -> dict:
        target = row[f"{side}_baseline"]["service"]["endpoint"]
        actual = self._dns(row["record"])
        if actual["value"] != target or actual != row["active_dns"]:
            raise WorkflowError(f"DNS does not point to the expected {side}")
        return actual

    def _probe(self, resource: str, client: str, identity: str) -> dict:
        evidence = self.backend.probe(resource, client, now=self.manager.clock())
        now = self.manager.clock()
        if (
            evidence["kind"] != "synthetic"
            or (evidence["resource"], evidence["client"], evidence["identity"]) != (resource, client, identity)
            or evidence["handshake"] is not True
            or evidence["traffic"] is not True
            or not evidence["observed_at"] <= now < evidence["expires_at"]
        ):
            raise WorkflowError("synthetic handshake or traffic evidence failed")
        return evidence

    def prepare(self, source: str, target: str, record: str, clients: list[str], *, retain_seconds: int) -> dict:
        for name in (source, target, record, *clients):
            validate_resource(name)
        if source == target or not clients or len(set(clients)) != len(clients) or retain_seconds < 0:
            raise WorkflowError("provide distinct nodes, unique clients and a non-negative retention interval")
        with self.manager.workspace.writer():
            with self.manager.workspace.transaction() as repo:
                epoch = self.manager._authority(repo)["epoch"]
                if any(
                    job["resource"] in {source, target} and job["state"] in {"paused", "running"}
                    for job in repo.list("job")
                ):
                    raise WorkflowError("an unresolved job affects a migration node")
                for migration in repo.list("migration"):
                    if migration["state"] not in {"closed", "rolled_back", "cancelled"} and (
                        {source, target} & {migration["source"], migration["target"]}
                        or migration["record"] == record
                    ):
                        raise WorkflowError("a migration already owns this node or DNS record")
            before = self._dns(record)
            old_node, new_node = self._node(source), self._node(target)
            old_endpoint, new_endpoint = (node["service"]["endpoint"] for node in (old_node, new_node))
            if before["value"] != old_endpoint or old_endpoint == new_endpoint:
                raise WorkflowError("DNS must initially point to the source and use distinct endpoints")
            if old_node["binding"] == new_node["binding"]:
                raise WorkflowError("source and target provider identities must differ")
            if old_node["service"]["identity"] == new_node["service"]["identity"]:
                raise WorkflowError("independent simulated VPN identities are required")
            if set(clients) != set(old_node["service"]["peers"]) or (
                not set(clients) <= set(new_node["service"]["peers"])
            ):
                raise WorkflowError("every source client must be included and present on the target")
            pilot_client = min(clients)
            self._probe(target, pilot_client, new_node["service"]["identity"])
            prepared_at = self.manager.clock()
            row = {
                "id": str(uuid.uuid4()), "epoch": epoch, "source": source, "target": target,
                "source_baseline": old_node, "target_baseline": new_node, "record": record,
                "dns_before": before, "clients": sorted(clients), "retain_seconds": retain_seconds,
                "prepared_at": prepared_at, "switch_expires_at": prepared_at + 300,
            }
            with self.manager.workspace.transaction() as repo:
                return self._save(repo, row, "migration_prepared", state="prepared", switch_digest=digest(row))

    def status(self, migration_id: str) -> dict:
        with self.manager.workspace.reader() as repo:
            return _required(repo, "migration", migration_id)

    def cancel(self, migration_id: str) -> dict:
        with self.manager.workspace.writer(), self.manager.workspace.transaction() as repo:
            row = self._read(repo, migration_id)
            if row["state"] not in {"prepared", "switch_approved", "switch_not_submitted", "switch_invalidated"}:
                raise WorkflowError("only an unexecuted migration can be cancelled")
            return self._save(repo, row, "migration_cancelled", state="cancelled")

    def approve_switch(self, migration_id: str, expected_digest: str) -> dict:
        with self.manager.workspace.writer(), self.manager.workspace.transaction() as repo:
            row = self._read(repo, migration_id)
            if row["state"] != "prepared" or (
                row["switch_digest"] != expected_digest
                or digest({key: row[key] for key in _SWITCH_FIELDS}) != expected_digest
            ):
                raise WorkflowError("switch approval does not match the prepared migration")
            now = self.manager.clock()
            if not row["prepared_at"] <= now < row["switch_expires_at"]:
                raise WorkflowError("switch plan expired")
            self._nodes_unchanged(row)
            self._probe(row["target"], row["clients"][0], row["target_baseline"]["service"]["identity"])
            if self._dns(row["record"]) != row["dns_before"]:
                raise WorkflowError("DNS drift blocks the switch")
            return self._save(
                repo, row, "migration_switch_approved", state="switch_approved",
                switch_approved_at=now, approved_switch_digest=expected_digest,
            )

    def _prepare_switch(self, repo: Repository, migration_id: str) -> dict:
        row = self._read(repo, migration_id)
        if row["state"] != "switch_approved":
            raise WorkflowError("a current explicit switch approval is required")
        try:
            if not row["switch_approved_at"] <= self.manager.clock() < row["switch_expires_at"] or (
                digest({key: row[key] for key in _SWITCH_FIELDS}) != row["approved_switch_digest"]
            ):
                raise WorkflowError("switch approval expired or its plan changed")
            self._nodes_unchanged(row)
            self._probe(row["target"], row["clients"][0], row["target_baseline"]["service"]["identity"])
            before = self._dns(row["record"])
            if before != row["dns_before"]:
                raise WorkflowError("DNS drift blocks the switch")
        except (OSError, RuntimeError, ValueError):
            return self._save(repo, row, "migration_switch_invalidated", state="switch_invalidated")
        intent = {
            "operation_id": str(uuid.uuid4()), "direction": "switch", "before": before,
            "value": row["target_baseline"]["service"]["endpoint"],
        }
        return self._save(repo, row, "migration_switch_intent", state="paused", intent=intent)

    def switch(self, migration_id: str) -> dict:
        with self.manager.workspace.writer():
            with self.manager.workspace.transaction() as repo:
                row = self._prepare_switch(repo, migration_id)
            if row["state"] == "switch_invalidated":
                return row
            return self._write_dns(row)

    def _write_dns(self, row: dict) -> dict:
        intent = row["intent"]
        try:
            self.dns.write(
                row["record"], intent["value"], expected_version=intent["before"]["version"],
                operation_id=intent["operation_id"],
            )
        except (OSError, RuntimeError, ValueError):
            return row
        return self._resume_dns(row)

    def _resume_dns(self, row: dict) -> dict:
        intent = row["intent"]
        result = self.dns.operation_status(intent["operation_id"])
        actual = self._dns(row["record"])
        self._node_unchanged(row, "source")
        expected = {"value": intent["value"], "version": intent["before"]["version"] + 1}
        if result == "not_submitted" and intent["direction"] == "switch":
            with self.manager.workspace.transaction() as repo:
                return self._save(repo, row, "migration_dns_not_submitted", state="switch_not_submitted")
        if result == "not_submitted" and actual == intent["before"]:
            with self.manager.workspace.transaction() as repo:
                return self._save(
                    repo, row, "migration_dns_not_submitted", state=intent["prior_state"], rollback=None,
                )
        if result != "committed" or actual != expected:
            return row
        state = "validating" if intent["direction"] == "switch" else "rollback_validating"
        with self.manager.workspace.transaction() as repo:
            return self._save(repo, row, "migration_dns_verified", state=state, evidence=[], active_dns=actual)

    def reconcile_rollback(self, migration_id: str, expected_version: int) -> dict:
        """Accept fresh read-only evidence after a conclusively unsent rollback."""
        with self.manager.workspace.writer(), self.manager.workspace.transaction() as repo:
            row = self._read(repo, migration_id)
            intent = row.get("intent") or {}
            if row["state"] != "paused" or intent.get("direction") != "rollback" or (
                self.dns.operation_status(intent["operation_id"]) != "not_submitted"
            ):
                raise WorkflowError("a conclusively unsent rollback is required")
            self._node_unchanged(row, "source")
            actual = self._dns(row["record"])
            if actual != {
                "value": row["target_baseline"]["service"]["endpoint"], "version": expected_version,
            }:
                raise WorkflowError("the expected DNS version must still point to the migration target")
            return self._save(
                repo, row, "migration_rollback_baseline_refreshed",
                state=intent["prior_state"], active_dns=actual, rollback=None,
            )
    def resume(self, migration_id: str) -> dict:
        with self.manager.workspace.writer():
            with self.manager.workspace.transaction() as repo:
                row = self._read(repo, migration_id)
            if row["state"] != "paused":
                return row
            if row.get("intent", {}).get("direction") != "destroy":
                return self._resume_dns(row)
            operation = self.provider.operation_status(row["intent"]["operation_id"])
            actual = self.provider.observe(row["source"], now=self.manager.clock())
            ensure_fresh(actual, now=self.manager.clock())
            if operation == "committed" and actual["status"] == "absent" and actual["resource"] == row["source"]:
                with self.manager.workspace.transaction() as repo:
                    return self._save(repo, row, "migration_destroy_verified", state="closed")
            if operation in {"not_submitted", "failed"} and actual["resource"] == row["source"] and (
                actual["status"] == "known" and actual["data"] == row["source_baseline"]["binding"]
            ):
                self._node_unchanged(row, "source")
                with self.manager.workspace.transaction() as repo:
                    return self._save(
                        repo, row, "migration_destroy_not_submitted",
                        state="retained", destroy_plan=None, reviewed_digest=None,
                    )
            return row

    def client_evidence(self, migration_id: str, client: str, revision: str) -> dict:
        with self.manager.workspace.writer(), self.manager.workspace.transaction() as repo:
            row = self._read(repo, migration_id)
            side = {"validating": "target", "rollback_validating": "source"}.get(row["state"])
            if side is None or client not in row["clients"]:
                raise WorkflowError("client evidence is not expected in this stage")
            self._node_unchanged(row, side)
            self._route_is_current(row, side)
            if revision != row[f"{side}_baseline"]["revision"]:
                raise WorkflowError("client evidence belongs to a different configuration revision")
            identity = row[f"{side}_baseline"]["service"]["identity"]
            observed = self._probe(row[side], client, identity)
            evidence = [
                item for item in row["evidence"] if item["client"] != client
            ] + [{**observed, "revision": revision}]
            return self._save(repo, row, "migration_synthetic_client_recorded", evidence=evidence)

    def accept(self, migration_id: str) -> dict:
        with self.manager.workspace.writer(), self.manager.workspace.transaction() as repo:
            row = self._read(repo, migration_id)
            side = {"validating": "target", "rollback_validating": "source"}.get(row["state"])
            if side is None or {item["client"] for item in row["evidence"]} != set(row["clients"]):
                raise WorkflowError("all required synthetic client observations must be recorded")
            now = self.manager.clock()
            if any(not item["observed_at"] <= now < item["expires_at"] for item in row["evidence"]):
                raise WorkflowError("synthetic client observations expired")
            self._node_unchanged(row, side)
            if side == "target":
                self._node_unchanged(row, "source")
            self._route_is_current(row, side)
            active = row[side]
            if side == "source":
                return self._save(repo, row, "migration_rollback_accepted", state="rolled_back", active=active)
            return self._save(
                repo, row, "migration_accepted", state="retained", active=active,
                accepted_at=now, retain_until=now + row["retain_seconds"],
            )

    def plan_rollback(self, migration_id: str) -> dict:
        with self.manager.workspace.writer(), self.manager.workspace.transaction() as repo:
            row = self._read(repo, migration_id)
            if row["state"] not in {"validating", "retained"}:
                raise WorkflowError("resolve pending operations before planning rollback")
            self._node_unchanged(row, "source")
            before = self._route_is_current(row, "target")
            payload = {
                "action": "rollback", "migration_id": migration_id, "epoch": row["epoch"],
                "plan_id": str(uuid.uuid4()),
                "source": row["source_baseline"], "target": row["target_baseline"],
                "before": before, "created_at": self.manager.clock(),
            }
            payload["expires_at"] = payload["created_at"] + 300
            return self._save(repo, row, "migration_rollback_planned", rollback={**payload, "digest": digest(payload)})

    def rollback(self, migration_id: str, approved_digest: str) -> dict:
        with self.manager.workspace.writer():
            with self.manager.workspace.transaction() as repo:
                row = self._read(repo, migration_id)
                plan = row.get("rollback") or {}
                if row["state"] not in {"validating", "retained"} or not _confirmed(
                    plan, approved_digest, self.manager.clock()
                ):
                    raise WorkflowError("a current separate rollback approval is required")
                self._node_unchanged(row, "source")
                if self._route_is_current(row, "target") != plan["before"]:
                    raise WorkflowError("DNS drift blocks rollback")
                intent = {
                    "operation_id": str(uuid.uuid4()), "direction": "rollback", "before": plan["before"],
                    "prior_state": row["state"],
                    "value": row["source_baseline"]["service"]["endpoint"],
                }
                row = self._save(repo, row, "migration_rollback_intent", state="paused", intent=intent)
            return self._write_dns(row)

    def plan_destroy(self, migration_id: str) -> dict:
        with self.manager.workspace.writer(), self.manager.workspace.transaction() as repo:
            row = self._read(repo, migration_id)
            if row["state"] != "retained" or self.manager.clock() < row["retain_until"]:
                raise WorkflowError("accepted migration and completed retention are required")
            self._nodes_unchanged(row)
            active_dns = self._route_is_current(row, "target")
            plan = {
                "action": "destroy_source", "migration_id": migration_id, "epoch": row["epoch"],
                "plan_id": str(uuid.uuid4()),
                "source": row["source_baseline"], "target": row["target_baseline"],
                "dns": active_dns, "accepted_at": row["accepted_at"],
                "created_at": self.manager.clock(),
            }
            plan["expires_at"] = plan["created_at"] + 300
            return self._save(
                repo, row, "migration_destruction_planned",
                destroy_plan={**plan, "digest": digest(plan)}, reviewed_digest=None,
            )

    def review_destroy(self, migration_id: str, expected_digest: str) -> dict:
        with self.manager.workspace.writer(), self.manager.workspace.transaction() as repo:
            row = self._read(repo, migration_id)
            plan = row.get("destroy_plan") or {}
            if row["state"] != "retained" or not _confirmed(plan, expected_digest, self.manager.clock()):
                raise WorkflowError("first approval must match the current destruction plan")
            return self._save(repo, row, "migration_destruction_reviewed", reviewed_digest=expected_digest)

    def destroy(self, migration_id: str, expected_digest: str, confirmed_identity: dict) -> dict:
        with self.manager.workspace.writer():
            with self.manager.workspace.transaction() as repo:
                row = self._read(repo, migration_id)
                plan = row.get("destroy_plan") or {}
                identity = row["source_baseline"]["binding"]
                if row["state"] != "retained" or row.get("active") != row["target"] or (
                    not _confirmed(plan, expected_digest, self.manager.clock())
                    or expected_digest != row.get("reviewed_digest") or confirmed_identity != identity
                ):
                    raise WorkflowError("independent confirmation of the current plan and exact source identity required")
                self._nodes_unchanged(row)
                if self._route_is_current(row, "target") != plan["dns"]:
                    raise WorkflowError("DNS drift blocks destruction")
                target_identity = row["target_baseline"]["service"]["identity"]
                for client in row["clients"]:
                    self._probe(row["target"], client, target_identity)
                intent = {"operation_id": str(uuid.uuid4()), "direction": "destroy"}
                row = self._save(repo, row, "migration_destruction_intent", state="paused", intent=intent)
            try:
                with self.dns.guard(row["record"], plan["dns"]):
                    self.provider.destroy(row["source"], identity, operation_id=intent["operation_id"])
            except (OSError, RuntimeError, ValueError):
                return row
            actual = self.provider.observe(row["source"], now=self.manager.clock())
            ensure_fresh(actual, now=self.manager.clock())
            if actual["status"] == "absent" and actual["resource"] == row["source"] and (
                self.provider.operation_status(intent["operation_id"]) == "committed"
            ):
                with self.manager.workspace.transaction() as repo:
                    return self._save(repo, row, "migration_destroy_verified", state="closed")
            return row
