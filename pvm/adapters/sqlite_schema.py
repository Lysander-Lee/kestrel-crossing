"""Initial SQLite schema for the local workspace.

These definitions are the frozen metadata for revision 0001_workspace.
The relational tables establish the inventory and execution contracts. The
offline slice separately uses workflow_documents through the unit of work.
"""

from __future__ import annotations

from sqlalchemy import (
    CheckConstraint,
    Column,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    MetaData,
    Table,
    Text,
    UniqueConstraint,
    text,
)

metadata = MetaData(
    naming_convention={
        "ix": "ix_%(table_name)s_%(column_0_name)s",
        "pk": "pk_%(table_name)s",
        "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
        "ck": "ck_%(table_name)s_%(constraint_name)s",
        "uq": "uq_%(table_name)s_%(column_0_name)s",
    }
)

MANAGEMENT_CONTEXT_ID = "00000000-0000-0000-0000-000000000000"


def _fields(names: str) -> list[Column[str]]:
    return [
        Column(name.removesuffix("?"), Text, nullable=name.endswith("?"))
        for name in names.split()
    ]


def _id() -> Column[str]:
    return Column("id", Text, primary_key=True, nullable=False)


def _reference(name: str, target: str, *, optional: bool = False) -> Column[str]:
    return Column(
        name, Text, ForeignKey(f"{target}.id", ondelete="RESTRICT"),
        nullable=optional, index=True,
    )


def _count(name: str, *, optional: bool = False) -> Column[int]:
    constraint = f"typeof({name}) = 'integer' AND {name} >= 0"
    if optional:
        constraint = f"{name} IS NULL OR ({constraint})"
    return Column(
        name, Integer, CheckConstraint(constraint, name=f"{name}_nonnegative"),
        nullable=optional,
    )


def _choice(name: str, *values: str) -> Column[str]:
    allowed = ", ".join(f"'{value}'" for value in values)
    return Column(
        name,
        Text,
        CheckConstraint(f"{name} IN ({allowed})", name=f"{name}_allowed"),
        nullable=False,
    )


def _json(name: str, *, optional: bool = False) -> Column[str]:
    constraint = f"json_valid({name})"
    if optional:
        constraint = f"{name} IS NULL OR {constraint}"
    return Column(
        name, Text, CheckConstraint(constraint, name=f"{name}_json"), nullable=optional
    )


def _partial_unique(name: str, *columns: str, where: str) -> Index:
    return Index(name, *columns, unique=True, sqlite_where=text(where))


credentials = Table(
    "credentials", metadata, _id(),
    *_fields("kind logical_key_id storage_ref? public_fingerprint? custody created_at revoked_at?"),
    _count("version"),
    _choice("status", "pending", "staged", "active", "retired", "revoked"),
    UniqueConstraint("logical_key_id", "version"),
    _partial_unique("uq_credentials_storage_ref", "storage_ref", where="storage_ref IS NOT NULL"),
    _partial_unique("uq_credentials_active_key", "logical_key_id", where="status = 'active'"),
)

providers = Table(
    "providers", metadata, _id(),
    _choice("kind", "manual", "fake", "vultr", "digitalocean"),
    *_fields("alias account_fingerprint? status created_at"),
    _reference("credential_id", "credentials", optional=True),
    UniqueConstraint("alias"),
    _partial_unique(
        "uq_providers_kind_account", "kind", "account_fingerprint",
        where="account_fingerprint IS NOT NULL",
    ),
)

servers = Table(
    "servers", metadata, _id(),
    _reference("provider_id", "providers"),
    *_fields(
        "external_id? operation_tag? tf_scope? region image_ref "
        "ssh_host_fingerprint? ownership lifecycle"
    ),
    _json("public_addresses_json"),
    _reference("ssh_credential_id", "credentials", optional=True),
    _partial_unique(
        "uq_servers_external_id", "provider_id", "external_id", where="external_id IS NOT NULL"
    ),
    _partial_unique("uq_servers_operation_tag", "operation_tag", where="operation_tag IS NOT NULL"),
    Index("ix_servers_provider_region_lifecycle", "provider_id", "region", "lifecycle"),
)

vpn_profiles = Table(
    "vpn_profiles", metadata, _id(),
    *_fields("name protocol status"),
    _json("address_policy_json"),
    _json("endpoint_policy_json"),
    _count("config_revision"),
    _reference("active_node_id", "vpn_nodes", optional=True),
    UniqueConstraint("name"),
    _partial_unique(
        "uq_vpn_profiles_active_node", "active_node_id", where="active_node_id IS NOT NULL"
    ),
)

vpn_nodes = Table(
    "vpn_nodes", metadata, _id(),
    _reference("server_id", "servers"),
    _reference("profile_id", "vpn_profiles"),
    *_fields("backend_version interface_name public_identity? lifecycle"),
    _reference("identity_credential_id", "credentials", optional=True),
    _count("current_config_revision"),
    Column("listen_port", Integer, nullable=False),
    CheckConstraint(
        "typeof(listen_port) = 'integer' AND listen_port BETWEEN 1 AND 65535",
        name="listen_port_range",
    ),
    UniqueConstraint("server_id", "interface_name", name="uq_vpn_nodes_server_interface"),
    # The initial target backend uses WireGuard's host-wide UDP port scope.
    UniqueConstraint("server_id", "listen_port", name="uq_vpn_nodes_server_port"),
    Index("ix_vpn_nodes_profile_lifecycle", "profile_id", "lifecycle"),
)

clients = Table(
    "clients", metadata, _id(),
    *_fields("display_name platform status created_at retired_at?"),
    Index("ix_clients_status_display_name", "status", "display_name"),
)

client_assignments = Table(
    "client_assignments", metadata, _id(),
    _reference("client_id", "clients"),
    _reference("node_id", "vpn_nodes"),
    _reference("identity_credential_id", "credentials", optional=True),
    *_fields("public_identity status delivered_at?"),
    _json("addresses_json"),
    _count("config_revision"),
    _count("delivered_config_revision", optional=True),
    _partial_unique(
        "uq_client_assignments_active_client", "client_id", "node_id", where="status = 'active'"
    ),
    _partial_unique(
        "uq_client_assignments_active_identity", "node_id", "public_identity",
        where="status = 'active'",
    ),
)

migrations = Table(
    "migrations", metadata, _id(),
    _reference("profile_id", "vpn_profiles"),
    _reference("source_node_id", "vpn_nodes"),
    _reference("target_node_id", "vpn_nodes"),
    _choice(
        "state", "preflight", "staging", "target_healthy", "switch_approved", "cutover",
        "client_verified", "retained", "destroy_review", "destroy_approved", "closed", "paused",
        "rollback", "rolled_back",
    ),
    _count("row_version"),
    _json("rollback_refs_json"),
    _json("required_clients_json"),
    *_fields("cutover_at? accepted_at? retain_until? created_at"),
    CheckConstraint("source_node_id <> target_node_id", name="different_nodes"),
    _partial_unique(
        "uq_migrations_nonterminal_profile", "profile_id",
        where="state NOT IN ('closed', 'rolled_back')",
    ),
    Index("ix_migrations_state_retain_until", "state", "retain_until"),
)

client_verifications = Table(
    "client_verifications", metadata, _id(),
    _reference("assignment_id", "client_assignments"),
    _reference("migration_id", "migrations", optional=True),
    _count("writer_epoch"),
    _count("config_revision"),
    *_fields("client_identity_fingerprint node_identity_fingerprint result verified_at"),
    _json("evidence_json"),
    Index(
        "ix_client_verifications_assignment_revision_time", "assignment_id",
        "config_revision", "verified_at",
    ),
    Index("ix_client_verifications_migration_result", "migration_id", "result"),
)

desired_states = Table(
    "desired_states", metadata, _id(),
    _reference("node_id", "vpn_nodes"),
    _count("schema_version"),
    _count("writer_epoch"),
    _count("revision"),
    _json("payload_json"),
    *_fields("digest created_at"),
    UniqueConstraint("node_id", "writer_epoch", "revision"),
)

actual_states = Table(
    "actual_states", metadata, _id(),
    _reference("node_id", "vpn_nodes"),
    _count("schema_version"),
    _count("writer_epoch"),
    _count("sample_seq"),
    *_fields("observed_at expires_at fingerprint"),
    _json("payload_json"),
    UniqueConstraint("node_id", "writer_epoch", "sample_seq"),
    Index("ix_actual_states_node_observed_at", "node_id", "observed_at"),
)

reconciliation_runs = Table(
    "reconciliation_runs", metadata, _id(),
    _reference("desired_id", "desired_states"),
    _reference("actual_id", "actual_states", optional=True),
    *_fields("started_at finished_at? outcome reason_code?"),
    _json("diff_json"),
    Index("ix_reconciliation_runs_outcome_started_at", "outcome", "started_at"),
)

execution_plans = Table(
    "execution_plans", metadata, _id(),
    _reference("run_id", "reconciliation_runs"),
    _reference("migration_id", "migrations", optional=True),
    _count("writer_epoch"),
    _count("schema_version"),
    *_fields("digest expires_at created_at"),
    _json("baseline_json"),
    _json("steps_json"),
    _choice("risk", "R0", "R1", "R2", "R3"),
    UniqueConstraint("digest"),
    Index("ix_execution_plans_migration_created_at", "migration_id", "created_at"),
)

deployment_jobs = Table(
    "deployment_jobs", metadata, _id(),
    _reference("plan_id", "execution_plans"),
    _choice(
        "state", "planned", "waiting_approval", "ready", "running", "verifying", "paused",
        "succeeded", "failed", "rolling_back", "rolled_back", "cancelled",
    ),
    _count("row_version"),
    _count("step_cursor", optional=True),
    *_fields(
        "process_instance? cancel_requested_at? error_code? started_at? updated_at heartbeat_at?"
    ),
    UniqueConstraint("plan_id"),
    UniqueConstraint("id", "plan_id"),
    Index("ix_deployment_jobs_state_updated_at", "state", "updated_at"),
)

approvals = Table(
    "approvals", metadata, _id(),
    _reference("plan_id", "execution_plans"),
    *_fields(
        "gate device_id actor scope_digest approved_at expires_at invalidated_at? bound_job_id?"
    ),
    _count("writer_epoch"),
    ForeignKeyConstraint(
        ("bound_job_id", "plan_id"), ("deployment_jobs.id", "deployment_jobs.plan_id"),
        ondelete="RESTRICT",
    ),
    Index("ix_approvals_bound_job_plan", "bound_job_id", "plan_id"),
    _partial_unique(
        "uq_approvals_live_gate", "plan_id", "gate", where="invalidated_at IS NULL"
    ),
)

job_steps = Table(
    "job_steps", metadata, _id(),
    _reference("job_id", "deployment_jobs"),
    *_fields("step_key idempotency_key state verified_at? updated_at"),
    _count("attempt_count"),
    _json("intent_json"),
    _json("receipt_json", optional=True),
    UniqueConstraint("job_id", "step_key"),
    UniqueConstraint("idempotency_key"),
    Index("ix_job_steps_job_state", "job_id", "state"),
)

monitor_samples = Table(
    "monitor_samples", metadata, _id(),
    _reference("node_id", "vpn_nodes"),
    *_fields("probe_type origin sampled_at expires_at status error_code?"),
    _json("metrics_json"),
    Index("ix_monitor_samples_node_probe_time", "node_id", "probe_type", "sampled_at"),
)

audit_logs = Table(
    "audit_logs", metadata, _id(),
    _reference("job_id", "deployment_jobs", optional=True),
    *_fields("project_id actor action object_ref result occurred_at"),
    _count("writer_epoch"),
    _json("payload_json"),
    Index("ix_audit_logs_occurred_at", "occurred_at"),
    Index("ix_audit_logs_object_time", "object_ref", "occurred_at"),
)

backups = Table(
    "backups", metadata, _id(),
    _count("generation"),
    *_fields(
        "bundle_id artifact_kind manifest_digest cipher_digest archive_locator "
        "status created_at last_verified_at?"
    ),
    UniqueConstraint("bundle_id", "artifact_kind"),
    Index("ix_backups_generation_status", "generation", "status"),
)

management_context = Table(
    "management_context", metadata, _id(),
    *_fields("project_id writer_device_id handoff_state handoff_nonce? created_at"),
    _count("writer_epoch"),
    _count("checkpoint_seq"),
    CheckConstraint(f"id = '{MANAGEMENT_CONTEXT_ID}'", name="singleton"),
)

workflow_documents = Table(
    "workflow_documents", metadata,
    Column("kind", Text, primary_key=True, nullable=False),
    Column("key", Text, primary_key=True, nullable=False),
    Column("value_json", Text, nullable=False),
    CheckConstraint("json_valid(value_json) AND json_type(value_json) = 'object'", name="document"),
)
