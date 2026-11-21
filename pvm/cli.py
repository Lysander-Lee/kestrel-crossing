"""Offline-only command line composition root."""

from __future__ import annotations

import argparse
import json
import socket
import sqlite3
import sys
import uuid
from pathlib import Path

from .adapters.offline import FakeBackend, FakeDns, FakeProvider
from .adapters.fencing import FencedWorkspace
from .adapters.storage import Workspace
from .application import Manager
from .domain import normalize_desired, validate_resource
from .migration import MigrationManager


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(prog="pvm", description="Personal VPN Manager offline simulator")
    result.add_argument("--workspace", type=Path, default=Path(".pvm"))
    result.add_argument("--device", default=socket.gethostname(), help="local simulator device label")
    commands = result.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="initialize a local simulator workspace")
    commands.add_parser("status", help="display desired revisions and jobs")
    binding = commands.add_parser("bind-authority", help="bind a workspace to an existing local handoff ledger")
    binding.add_argument("--ledger", type=Path, required=True)
    binding.add_argument("--project", required=True)

    desired = commands.add_parser("desired", help="save a revision from a synthetic JSON file")
    desired.add_argument("resource")
    desired.add_argument("file", type=Path)
    desired.add_argument("--previous", type=int, required=True)

    plan = commands.add_parser("plan", help="observe and plan a local change")
    plan.add_argument("resource")

    approve = commands.add_parser("approve", help="confirm the exact R2 plan and resource")
    approve.add_argument("plan_id")
    approve.add_argument("--digest", required=True)
    approve.add_argument("--resource", required=True)

    for name in ("execute", "resume", "cancel"):
        command = commands.add_parser(name)
        command.add_argument("plan_id")
        if name == "resume":
            command.add_argument("--retry", action="store_true", help="retry only a proven unsent intent")

    backup = commands.add_parser("snapshot", help="write a local SQLite snapshot of synthetic records")
    backup.add_argument("target", type=Path)
    inspect = commands.add_parser("inspect-snapshot", help="verify a separate SQLite snapshot read-only")
    inspect.add_argument("candidate", type=Path)
    observe = commands.add_parser("observe", help="read the synthetic backend health sample")
    observe.add_argument("resource")
    seed = commands.add_parser("seed-provider", help="add a synthetic provider binding")
    seed.add_argument("resource")
    seed.add_argument("region")
    seed_dns = commands.add_parser("seed-dns", help="add a synthetic DNS record pointing at a configured node")
    seed_dns.add_argument("record")
    seed_dns.add_argument("resource")
    migration = commands.add_parser("migration", help="exercise migration gates using local fake adapters")
    stages = migration.add_subparsers(dest="stage", required=True)
    prepare = stages.add_parser("prepare")
    prepare.add_argument("source")
    prepare.add_argument("target")
    prepare.add_argument("record")
    prepare.add_argument("--client", dest="clients", action="append", required=True)
    prepare.add_argument("--retain-seconds", type=int, default=7 * 86400)
    for stage in (
        "status", "approve-switch", "switch", "resume", "client-evidence", "accept",
        "plan-rollback", "rollback", "reconcile-rollback", "plan-destroy", "review-destroy", "destroy", "cancel",
    ):
        action = stages.add_parser(stage)
        action.add_argument("migration_id")
        if stage in {"approve-switch", "rollback", "review-destroy", "destroy"}:
            action.add_argument("--digest", required=True)
        if stage == "client-evidence":
            action.add_argument("--client", required=True)
            action.add_argument("--revision", required=True)
        if stage == "reconcile-rollback":
            action.add_argument("--dns-version", type=int, required=True)
        if stage == "destroy":
            action.add_argument("--identity", type=Path, required=True, help="JSON file with the exact source binding")
    return result


def _migration(args: argparse.Namespace, service: MigrationManager) -> dict:
    if args.stage == "prepare":
        return service.prepare(
            args.source, args.target, args.record, args.clients, retain_seconds=args.retain_seconds,
        )
    action = getattr(service, args.stage.replace("-", "_"))
    if args.stage == "destroy":
        identity = json.loads(args.identity.read_text(encoding="utf-8-sig"))
        return action(args.migration_id, args.digest, identity)
    if args.stage in {"approve-switch", "rollback", "review-destroy"}:
        return action(args.migration_id, args.digest)
    if args.stage == "client-evidence":
        return action(args.migration_id, args.client, args.revision)
    if args.stage == "reconcile-rollback":
        return action(args.migration_id, args.dns_version)
    return action(args.migration_id)


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        workspace = Workspace(args.workspace)
        fenced = FencedWorkspace(workspace, args.device)
        if args.command == "init" and not fenced.is_bound():
            workspace.initialize()
        else:
            workspace.validate_schema()

        backend = FakeBackend(workspace.root)
        service = Manager(fenced, backend, device=args.device)
        match args.command:
            case "init":
                outcome = service.initialize()
            case "status":
                outcome = service.status()
            case "bind-authority":
                outcome = fenced.bind(args.ledger, args.project)
            case "desired":
                data = json.loads(args.file.read_text(encoding="utf-8-sig"))
                outcome = service.set_desired(args.resource, data, previous=args.previous)
            case "plan":
                outcome = service.plan(args.resource) or {"state": "converged"}
            case "approve":
                outcome = service.approve(args.plan_id, expected_digest=args.digest, resource=args.resource)
            case "execute":
                outcome = service.execute(args.plan_id)
            case "resume":
                outcome = service.resume(args.plan_id, retry=args.retry)
            case "cancel":
                outcome = service.cancel(args.plan_id)
            case "snapshot":
                with fenced.writer():
                    with workspace.transaction() as repo:
                        service._authority(repo)
                        pending = any(
                            job["state"] in {"running", "paused"} for job in repo.list("job")
                        ) or any(row["state"] == "paused" for row in repo.list("migration"))
                    if pending:
                        raise ValueError("resolve pending effects before taking a snapshot")
                    workspace.backup_database(args.target)
                outcome = {"snapshot": str(args.target)}
            case "inspect-snapshot":
                outcome = workspace.inspect_snapshot(args.candidate)
            case "observe":
                validate_resource(args.resource)
                outcome = backend.observe(args.resource, now=service.clock())
            case "seed-provider":
                validate_resource(args.resource)
                validate_resource(args.region)
                outcome = {
                    "provider": "fake", "account": "simulated", "region": args.region,
                    "instance_id": f"fixture-{args.resource}",
                }
                with fenced.writer():
                    with workspace.transaction() as repo:
                        service._authority(repo)
                    FakeProvider(workspace.root).apply(args.resource, outcome, operation_id=str(uuid.uuid4()))
            case "seed-dns":
                validate_resource(args.record)
                validate_resource(args.resource)
                with fenced.writer():
                    with workspace.transaction() as repo:
                        service._authority(repo)
                    actual = backend.observe(args.resource, now=service.clock())
                    if actual["status"] != "known":
                        raise ValueError("synthetic backend must exist before adding its DNS record")
                    endpoint = normalize_desired(actual["data"])["endpoint"]
                    outcome = FakeDns(workspace.root).write(
                        args.record, endpoint, expected_version=0, operation_id=str(uuid.uuid4()),
                    )
            case "migration":
                migration = MigrationManager(service, FakeProvider(workspace.root), backend, FakeDns(workspace.root))
                outcome = _migration(args, migration)
        print(json.dumps(outcome, ensure_ascii=True, sort_keys=True, indent=2))
        return 3 if outcome.get("state") in {"paused", "switch_invalidated", "switch_not_submitted"} else 0
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as error:
        print(f"pvm: {error}", file=sys.stderr)
        return 2
