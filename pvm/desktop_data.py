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



def _lab01_changes(plan: dict) -> list[dict]:
    spec = plan.get("spec") or {}
    guest = (plan.get("observation") or {}).get("guest") or {}
    owner_cfg = (guest.get("owner") or {}).get("config") or {}
    action = plan.get("action")
    if action == "uninstall":
        return [
            {"field": "action", "before": "installed" if guest.get("owner") else "absent", "after": "uninstall"},
            {"field": "wg0_exists", "before": bool(guest.get("wg0_exists")), "after": False},
            {"field": "revision", "before": owner_cfg.get("revision"), "after": None},
        ]
    return [
        {"field": "action", "before": "installed" if guest.get("owner") else "absent", "after": "install"},
        {"field": "revision", "before": owner_cfg.get("revision"), "after": spec.get("revision")},
        {"field": "source_cidr", "before": owner_cfg.get("source_cidr"), "after": spec.get("source_cidr")},
        {"field": "server_address", "before": owner_cfg.get("server_address"), "after": spec.get("server_address")},
        {"field": "peer_address", "before": owner_cfg.get("peer_address"), "after": spec.get("peer_address")},
        {"field": "wg0_exists", "before": bool(guest.get("wg0_exists")), "after": True},
        {"field": "ipv4_forwarding", "before": guest.get("ipv4_forwarding"), "after": "1" if spec.get("ipv4_egress") else "0"},
    ]


def _load_lab01_workspace(path: Path, *, device: str) -> dict:
    import json
    import os

    spec_path = path / "lab01-spec.json"
    if spec_path.is_symlink() or not spec_path.is_file():
        raise DesktopWorkspaceError("无法读取 LAB-01 工作区规格文件。")
    try:
        spec = json.loads(spec_path.read_text(encoding="utf-8"))
        if not isinstance(spec, dict) or not isinstance(spec.get("instance_id"), str):
            raise ValueError("invalid spec")
    except (OSError, ValueError) as error:
        raise DesktopWorkspaceError("无法解析 LAB-01 工作区规格文件。") from error

    warnings: list[str] = []
    observation = None
    obs_path = path / "lab01-observation.json"
    if obs_path.is_file() and not obs_path.is_symlink():
        try:
            observation = json.loads(obs_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            warnings.append("无法读取 LAB-01 最近一次只读观测记录。")

    guest = (observation or {}).get("guest") if isinstance(observation, dict) else {}
    cloud = (observation or {}).get("cloud") if isinstance(observation, dict) else {}
    guest = guest if isinstance(guest, dict) else {}
    cloud = cloud if isinstance(cloud, dict) else {}

    attempts: dict[str, str] = {}
    journal_candidates = [path.parent / "lab01-attempts.sqlite3"]
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        journal_candidates.append(Path(local_app) / "PersonalVPNManager-lab01" / "lab01-attempts.sqlite3")
    journal_found = False
    for db_path in journal_candidates:
        if db_path.is_file() and not db_path.is_symlink():
            try:
                uri = db_path.resolve().as_uri() + "?mode=ro"
                with sqlite3.connect(uri, uri=True, timeout=2) as conn:
                    rows = conn.execute(
                        "SELECT digest, status FROM attempts WHERE target = ? ORDER BY rowid",
                        (spec["instance_id"],),
                    ).fetchall()
                attempts = {str(digest): str(status) for digest, status in rows}
                journal_found = True
                break
            except (OSError, sqlite3.Error):
                warnings.append("无法以只读方式读取 LAB-01 审批执行账本。")

    wg_unit = (guest.get("units") or {}).get("wg-quick@wg0.service") or {}
    if guest.get("pending"):
        node_status = "paused"
    elif guest.get("wg0_exists") and wg_unit.get("ActiveState") == "active":
        node_status = "enabled"
    elif observation is not None:
        node_status = "disabled"
    else:
        node_status = "unobserved"

    listen_port = guest.get("wg0_listen_port") or "51820"
    endpoint_ip = cloud.get("endpoint") or spec.get("endpoint") or ""
    owner_cfg = (guest.get("owner") or {}).get("config") if isinstance(guest.get("owner"), dict) else {}
    active_revision = (owner_cfg or {}).get("revision") or spec.get("revision") or ""
    node = {
        "resource": "vpn-lab-01",
        "provider": "gcp",
        "region": "us-west1-a",
        "endpoint": f"{endpoint_ip}:{listen_port}" if endpoint_ip else "",
        "status": node_status,
        "revision": active_revision,
    }

    status_map = {
        "applied": ("succeeded", "post_state_verified"),
        "pending": ("paused", "adapter_outcome_unknown"),
        "rolled_back": ("failed", "operation_cancelled"),
        "reconciled": ("cancelled", "observation_inconclusive"),
        "expired": ("cancelled", "operation_cancelled"),
    }
    plans: list[dict] = []
    jobs: list[dict] = []
    for plan_file in sorted(path.glob("lab01-plan-*.json")):
        if plan_file.is_symlink() or not plan_file.is_file():
            continue
        try:
            plan = json.loads(plan_file.read_text(encoding="utf-8"))
            digest = plan["digest"]
            if plan_file.name != f"lab01-plan-{digest}.json":
                continue
            observed_at = int(plan["observation"]["observed_at"])
            expires_at = int(plan["expires_at"])
        except (OSError, ValueError, KeyError, TypeError):
            warnings.append(f"忽略格式无效的 LAB-01 计划文件：{plan_file.name}。")
            continue

        short_id = f"{plan.get('action', 'plan')}-{digest[:8]}"
        resource = (plan.get("target") or {}).get("name") or "vpn-lab-01"
        raw_status = attempts.get(digest)
        job = None
        if raw_status is not None:
            state, reason = status_map.get(raw_status, ("unknown", "observation_inconclusive"))
            job = {
                "id": short_id,
                "resource": resource,
                "state": state,
                "reason": reason,
                "epoch": 1,
                "started_at": observed_at,
                "updated_at": observed_at,
            }
            jobs.append(job)
        plans.append({
            "id": short_id,
            "resource": resource,
            "risk": "R2",
            "created_at": observed_at,
            "expires_at": expires_at,
            "changes": _lab01_changes(plan),
            "result": job,
        })

    plans.sort(key=lambda item: (-item["created_at"], item["id"]))
    jobs.sort(key=_job_sort_key)

    has_pending = bool(guest.get("pending")) or any(status == "pending" for status in attempts.values())
    if has_pending:
        access = "blocked"
        warnings.append("检测到未结清的 LAB-01 执行记录，写入已暂停等待人工对账。")
    elif journal_found:
        access = "eligible"
    else:
        access = "unbound"

    if guest.get("ipv4_forwarding") == "1":
        warnings.append("当前为 LAB-01 第二轮受控 IPv4 出口模式（已开启 SNAT 转发，继续隔离 VPC/Metadata 与管理端口）。")
    elif guest.get("ipv4_forwarding") == "0":
        warnings.append("当前为 LAB-01 首轮纯隧道模式（IPv4 转发保持关闭，仅读取本地公开观测与账本）。")

    applied_count = sum(1 for status in attempts.values() if status == "applied")
    return {
        "device": device,
        "epoch": applied_count or (1 if observation is not None else 0),
        "access": access,
        "nodes": [node],
        "plans": plans,
        "jobs": jobs,
        "migrations": [],
        "warnings": warnings,
    }


def load_workspace(path: Path, *, device: str) -> dict:
    """Read an existing simulator or LAB-01 workspace in read-only mode."""
    candidate = Path(path)
    if candidate.drive.startswith("\\\\"):
        raise DesktopWorkspaceError("请选择本地磁盘上的工作区。")
    if (candidate / "lab01-spec.json").is_file() and not (candidate / "pvm.sqlite3").is_file():
        return _load_lab01_workspace(candidate, device=device)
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
