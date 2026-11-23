"""Read-only presentation data for the local simulator desktop."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from .domain import PlanValidationError, normalize_desired, verify_plan


class DesktopWorkspaceError(RuntimeError):
    """The selected workspace cannot be displayed."""


def _fixture_resources(fixture, label: str, warnings: list[str]) -> dict[str, dict] | None:
    try:
        return fixture.read_resources()
    except (OSError, ValueError, RecursionError):
        warnings.append(f"无法读取本地{label}模拟数据。")
        return None


def _nodes(desired: list[dict], providers: dict | None, backends: dict | None) -> list[dict]:
    desired_by_resource = {row["resource"]: row for row in desired}
    providers = providers or {}
    configured = backends or {}
    resources = sorted(desired_by_resource.keys() | providers.keys() | configured.keys())
    nodes = []
    for resource in resources:
        expectation = desired_by_resource.get(resource, {})
        provider = providers.get(resource, {})
        backend = configured.get(resource, {})
        enabled = backend.get("enabled")
        status = "unobserved"
        if backends is None or (resource in configured and type(enabled) is not bool):
            status = "unknown"
        elif type(enabled) is bool:
            status = "enabled" if enabled else "disabled"
        node = {"resource": resource, "status": status}
        for field in ("provider", "region"):
            value = provider.get(field)
            if isinstance(value, str):
                node[field] = value
        endpoint = backend.get("endpoint", expectation.get("data", {}).get("endpoint"))
        if isinstance(endpoint, str):
            node["endpoint"] = endpoint
        revision = expectation.get("revision")
        if type(revision) is int:
            node["revision"] = revision
        nodes.append(node)
    return nodes


def _saved_plans(plans: list[dict], jobs: list[dict], warnings: list[str]) -> list[dict]:
    jobs_by_id = {job["id"]: job for job in jobs}
    valid = []
    for plan in plans:
        try:
            verify_plan(plan)
            previous = {
                change["field"]: change["before"]
                for change in plan.get("changes", [])
                if change["before"] is not None
            }
            normalize_desired({**plan["expected"], **previous})
        except PlanValidationError:
            continue
        valid.append({**plan, "result": jobs_by_id.get(plan["id"])})
    if len(valid) != len(plans):
        warnings.append("部分计划未通过格式或摘要校验，已从列表中隐藏。")
    return sorted(valid, key=lambda plan: (-plan["created_at"], plan["id"]))


def _job_sort_key(job: dict) -> tuple[int, str]:
    timestamp = job.get("updated_at", job.get("started_at"))
    return (-timestamp if type(timestamp) is int else 0, job["id"])


def load_workspace(path: Path, *, device: str) -> dict:
    """Read an existing simulator workspace and local fixture files."""
    try:
        from .adapters.fencing import FencedWorkspace
        from .adapters.offline import FakeBackend, FakeProvider
        from .adapters.storage import Workspace, WorkspaceSchemaError
    except ImportError as error:
        raise DesktopWorkspaceError("读取工作区需要安装 requirements.txt 中的依赖。") from error

    warnings: list[str] = []
    try:
        path = Path(path)
        if path.drive.startswith("\\\\"):
            raise DesktopWorkspaceError("请选择本地磁盘上的工作区。")
        workspace = Workspace(path)
        if workspace.root.drive.startswith("\\\\") or workspace.database.is_symlink():
            raise DesktopWorkspaceError("请选择数据库存放在本地工作区目录中的工作区。")
        if not workspace.database.is_file():
            raise DesktopWorkspaceError("所选目录中没有工作区数据库。")
        workspace.validate_schema()
        with workspace.reader() as repo:
            authority = repo.get("workspace", "authority")
            access = FencedWorkspace(workspace, device).inspect_write_access(repo, authority)
            desired = repo.list("desired")
            plans = repo.list("plan")
            jobs = repo.list("job")
            migrations = repo.list("migration")
        if access == "unknown":
            warnings.append("无法核验外部交接账本中的写入资格。")
        providers = _fixture_resources(FakeProvider(workspace.root), "提供商", warnings)
        backends = _fixture_resources(FakeBackend(workspace.root), "VPN", warnings)
        nodes = _nodes(desired, providers, backends)
        jobs.sort(key=_job_sort_key)
        joined_plans = _saved_plans(plans, jobs, warnings)
    except WorkspaceSchemaError as error:
        raise DesktopWorkspaceError("工作区数据库尚未初始化，或结构版本与当前程序不兼容。") from error
    except (OSError, ValueError, sqlite3.Error, KeyError, AttributeError, TypeError, RecursionError) as error:
        raise DesktopWorkspaceError("无法读取所选工作区。") from error

    authority = authority or {}
    authority_device = authority.get("device")
    epoch = authority.get("epoch")
    return {
        "device": authority_device if isinstance(authority_device, str) else "",
        "epoch": epoch if type(epoch) is int and epoch > 0 else 0,
        "access": access,
        "nodes": nodes,
        "plans": joined_plans,
        "jobs": jobs,
        "migrations": migrations,
        "warnings": warnings,
    }


def demo_workspace() -> dict:
    """Provide in-memory examples with the same public fields as a workspace."""
    job = {
        "id": "demo-plan-2", "resource": "demo-west", "state": "succeeded",
        "reason": "post_state_verified", "epoch": 1,
        "started_at": 1785752400, "updated_at": 1785752408,
    }
    return {
        "device": "demo-windows", "epoch": 1, "access": "unbound",
        "nodes": [
            {
                "resource": "demo-east", "provider": "fake", "region": "sample-east",
                "endpoint": "192.0.2.10:51820", "status": "enabled", "revision": 3,
            },
            {
                "resource": "demo-west", "provider": "fake", "region": "sample-west",
                "endpoint": "198.51.100.20:51820", "status": "enabled", "revision": 1,
            },
        ],
        "plans": [
            {
                "id": "demo-plan-1", "resource": "demo-east", "risk": "R2",
                "created_at": 1785752460, "expires_at": 1785752760,
                "changes": [{"field": "peers", "before": ["demo-laptop"], "after": []}],
                "result": None,
            },
            {
                "id": job["id"], "resource": job["resource"], "risk": "R1",
                "created_at": 1785752370, "expires_at": 1785752670,
                "changes": [{"field": "enabled", "before": None, "after": True}],
                "result": job,
            },
        ],
        "jobs": [job],
        "migrations": [],
        "warnings": [],
    }
