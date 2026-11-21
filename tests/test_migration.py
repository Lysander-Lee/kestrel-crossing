from contextlib import contextmanager

import pytest

from pvm.adapters.offline import FakeBackend, FakeDns, FakeProvider
from pvm.adapters.storage import Workspace
from pvm.application import Manager, WorkflowError
from pvm.migration import MigrationManager


class Clock:
    now = 1000

    def __call__(self):
        return self.now


@pytest.fixture
def scenario(tmp_path):
    clock = Clock()
    workspace = Workspace(tmp_path)
    workspace.initialize()
    backend, provider, dns = FakeBackend(tmp_path), FakeProvider(tmp_path), FakeDns(tmp_path)
    manager = Manager(workspace, backend, device="fixture", clock=clock)
    manager.initialize()
    for node, region in (("old", "us"), ("new", "jp")):
        provider.apply(node, {
            "provider": "fake", "account": "local", "region": region, "instance_id": node,
        }, operation_id=f"seed-{node}")
        data = {
            "endpoint": f"{node}.example.invalid:51820", "identity": f"public-{node}",
            "peers": ["pc", "phone"], "enabled": True,
        }
        manager.set_desired(node, data, previous=0)
        assert manager.execute(manager.plan(node)["id"])["state"] == "succeeded"
    dns.write("vpn.example.invalid", "old.example.invalid:51820", expected_version=0, operation_id="seed-dns")
    return MigrationManager(manager, provider, backend, dns), clock


def prepare(service, **options):
    return service.prepare(
        "old", "new", "vpn.example.invalid", ["pc", "phone"], retain_seconds=options.get("retain", 7),
    )


def accept_switch(service, row):
    migration_id = row["id"]
    for client in row["clients"]:
        service.client_evidence(migration_id, client, row["target_baseline"]["revision"])
    return service.accept(migration_id)


def switch(service):
    row = prepare(service)
    service.approve_switch(row["id"], row["switch_digest"])
    return service.switch(row["id"])


def test_prepare_rejects_an_omitted_source_client(scenario):
    service, _ = scenario
    with pytest.raises(WorkflowError, match="every source client"):
        service.prepare("old", "new", "vpn.example.invalid", ["pc"], retain_seconds=7)


def test_failed_pilot_prevents_prepare_and_failed_client_prevents_signoff(scenario, monkeypatch):
    service, _ = scenario
    original = service.backend.probe

    def broken(resource, client, *, now):
        return {**original(resource, client, now=now), "traffic": False}

    monkeypatch.setattr(service.backend, "probe", broken)
    with pytest.raises(WorkflowError, match="traffic"):
        prepare(service)
    monkeypatch.setattr(service.backend, "probe", original)
    row = switch(service)
    service.client_evidence(row["id"], "pc", row["target_baseline"]["revision"])
    monkeypatch.setattr(service.backend, "probe", broken)
    with pytest.raises(WorkflowError, match="traffic"):
        service.client_evidence(row["id"], "phone", row["target_baseline"]["revision"])
    with pytest.raises(WorkflowError, match="required synthetic"):
        service.accept(row["id"])


def test_switch_gate_and_recover_lost_dns_reply(scenario):
    service, clock = scenario
    row = prepare(service)
    migration_id = row["id"]
    with pytest.raises(WorkflowError, match="approval"):
        service.switch(migration_id)
    with pytest.raises(WorkflowError, match="active migration"):
        service.manager.set_desired("new", row["target_baseline"]["service"], previous=1)
    service.approve_switch(migration_id, row["switch_digest"])
    root = service.manager.workspace.root
    service.dns = FakeDns(root, fault="reply_lost")
    assert service.switch(migration_id)["state"] == "paused"
    service.dns = FakeDns(root)
    assert service.resume(migration_id)["state"] == "validating"
    assert service.dns.observe(row["record"], now=clock())["data"]["version"] == 2
    with pytest.raises(WorkflowError, match="required synthetic"):
        service.accept(migration_id)
    with pytest.raises(WorkflowError, match="different configuration"):
        service.client_evidence(migration_id, "pc", row["source_baseline"]["revision"])
    assert accept_switch(service, row)["state"] == "retained"
    assert service.provider.observe("old", now=clock())["status"] == "known"


def test_rollback_remains_available_when_target_service_fails(scenario):
    service, _ = scenario
    row = switch(service)
    node = row["target_baseline"]["service"]
    service.backend.apply("new", {**node, "enabled": False}, operation_id="simulate-target-failure")
    planned = service.plan_rollback(row["id"])
    with pytest.raises(WorkflowError, match="separate rollback approval"):
        service.rollback(row["id"], "wrong")
    assert service.rollback(row["id"], planned["rollback"]["digest"])["state"] == "rollback_validating"
    for client in row["clients"]:
        service.client_evidence(row["id"], client, row["source_baseline"]["revision"])
    assert service.accept(row["id"])["state"] == "rolled_back"


def test_dns_compare_and_set_conflict_can_be_abandoned_without_overwrite(scenario, monkeypatch):
    service, clock = scenario
    row = prepare(service)
    service.approve_switch(row["id"], row["switch_digest"])
    original = service.dns.write

    def racing_write(record, value, *, expected_version, operation_id):
        original(record, "external.invalid:51820", expected_version=expected_version, operation_id="external")
        return original(record, value, expected_version=expected_version, operation_id=operation_id)

    monkeypatch.setattr(service.dns, "write", racing_write)
    assert service.switch(row["id"])["state"] == "paused"
    assert service.resume(row["id"])["state"] == "switch_not_submitted"
    assert service.cancel(row["id"])["state"] == "cancelled"
    assert service.dns.observe(row["record"], now=clock())["data"]["value"] == "external.invalid:51820"


def test_rollback_cas_conflict_can_be_replanned_with_fresh_target_version(scenario, monkeypatch):
    service, clock = scenario
    row = switch(service)
    plan = service.plan_rollback(row["id"])["rollback"]
    original = service.dns.write

    def racing_write(record, value, *, expected_version, operation_id):
        original(record, plan["before"]["value"], expected_version=expected_version, operation_id="dns-refresh")
        return original(record, value, expected_version=expected_version, operation_id=operation_id)

    monkeypatch.setattr(service.dns, "write", racing_write)
    assert service.rollback(row["id"], plan["digest"])["state"] == "paused"
    assert service.resume(row["id"])["state"] == "paused"
    version = service.dns.observe(row["record"], now=clock())["data"]["version"]
    with pytest.raises(WorkflowError, match="expected DNS version"):
        service.reconcile_rollback(row["id"], version - 1)
    assert service.reconcile_rollback(row["id"], version)["state"] == "validating"
    with pytest.raises(WorkflowError, match="rollback approval"):
        service.rollback(row["id"], plan["digest"])
    monkeypatch.setattr(service.dns, "write", original)
    fresh = service.plan_rollback(row["id"])["rollback"]
    assert service.rollback(row["id"], fresh["digest"])["state"] == "rollback_validating"


def test_destroy_requires_independent_confirmation_and_waits_for_terminal_receipt(scenario):
    service, clock = scenario
    row = accept_switch(service, switch(service))
    migration_id = row["id"]
    with pytest.raises(WorkflowError, match="retention"):
        service.plan_destroy(migration_id)
    clock.now = row["retain_until"]
    plan = service.plan_destroy(migration_id)["destroy_plan"]
    identity = row["source_baseline"]["binding"]
    with pytest.raises(WorkflowError, match="independent confirmation"):
        service.destroy(migration_id, plan["digest"], identity)
    service.review_destroy(migration_id, plan["digest"])
    with pytest.raises(WorkflowError, match="independent confirmation"):
        service.destroy(migration_id, plan["digest"], {**identity, "region": "wrong"})
    root = service.manager.workspace.root
    service.provider = FakeProvider(root, fault="pending_destroy")
    pending = service.destroy(migration_id, plan["digest"], identity)
    assert pending["state"] == "paused"
    service.provider = FakeProvider(root)
    assert service.provider.observe("old", now=clock())["status"] == "known"
    assert service.resume(migration_id)["state"] == "paused"
    with pytest.raises(WorkflowError, match="resolve pending"):
        service.plan_rollback(migration_id)
    service.provider.settle_destroy(pending["intent"]["operation_id"], committed=True)
    assert service.resume(migration_id)["state"] == "closed"


def test_destroy_rejects_dns_reroute_after_plan(scenario):
    service, clock = scenario
    row = accept_switch(service, switch(service))
    clock.now = row["retain_until"]
    plan = service.plan_destroy(row["id"])["destroy_plan"]
    assert plan["dns"] == row["active_dns"]
    service.review_destroy(row["id"], plan["digest"])
    service.dns.write(
        row["record"], row["source_baseline"]["service"]["endpoint"],
        expected_version=plan["dns"]["version"], operation_id="external-reroute",
    )
    with pytest.raises(WorkflowError, match="expected target"):
        service.destroy(row["id"], plan["digest"], row["source_baseline"]["binding"])
    assert service.provider.observe("old", now=clock())["status"] == "known"


def test_destroy_retains_source_if_a_target_client_loses_traffic(scenario, monkeypatch):
    service, clock = scenario
    row = accept_switch(service, switch(service))
    clock.now = row["retain_until"]
    plan = service.plan_destroy(row["id"])["destroy_plan"]
    service.review_destroy(row["id"], plan["digest"])
    original = service.backend.probe

    def probe(resource, client, *, now):
        result = original(resource, client, now=now)
        if resource == "new" and client == "phone":
            result["traffic"] = False
        return result

    monkeypatch.setattr(service.backend, "probe", probe)
    with pytest.raises(WorkflowError, match="traffic"):
        service.destroy(row["id"], plan["digest"], row["source_baseline"]["binding"])
    assert service.status(row["id"])["state"] == "retained"
    assert service.provider.observe("old", now=clock())["status"] == "known"


def test_dns_guard_stops_reroute_between_preflight_and_destruction(scenario, monkeypatch):
    service, clock = scenario
    row = accept_switch(service, switch(service))
    clock.now = row["retain_until"]
    plan = service.plan_destroy(row["id"])["destroy_plan"]
    service.review_destroy(row["id"], plan["digest"])
    original = service.dns.guard

    @contextmanager
    def racing_guard(record, expected):
        service.dns.write(
            record, row["source_baseline"]["service"]["endpoint"],
            expected_version=expected["version"], operation_id="reroute-at-destroy",
        )
        with original(record, expected):
            yield

    monkeypatch.setattr(service.dns, "guard", racing_guard)
    pending = service.destroy(row["id"], plan["digest"], row["source_baseline"]["binding"])
    assert pending["state"] == "paused"
    assert service.provider.observe("old", now=clock())["status"] == "known"
    assert service.provider.operation_status(pending["intent"]["operation_id"]) == "not_submitted"


def test_terminal_destroy_failure_allows_rollback_when_target_is_unhealthy(scenario):
    service, clock = scenario
    row = accept_switch(service, switch(service))
    migration_id = row["id"]
    clock.now = row["retain_until"]
    plan = service.plan_destroy(migration_id)["destroy_plan"]
    service.review_destroy(migration_id, plan["digest"])
    identity = row["source_baseline"]["binding"]
    root = service.manager.workspace.root
    service.provider = FakeProvider(root, fault="pending_destroy")
    pending = service.destroy(migration_id, plan["digest"], identity)
    service.provider = FakeProvider(root)
    service.provider.settle_destroy(pending["intent"]["operation_id"], committed=False)
    target = row["target_baseline"]["service"]
    service.backend.apply("new", {**target, "enabled": False}, operation_id="target-outage")
    assert service.resume(migration_id)["state"] == "retained"
    rollback = service.plan_rollback(migration_id)["rollback"]
    assert service.rollback(migration_id, rollback["digest"])["state"] == "rollback_validating"
