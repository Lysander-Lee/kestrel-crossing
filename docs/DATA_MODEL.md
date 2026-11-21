# SQLite 数据模型

```mermaid
erDiagram
  providers ||--o{ servers : owns
  credentials o|--o{ providers : authenticates
  servers ||--o{ vpn_nodes : hosts
  vpn_profiles ||--o{ vpn_nodes : groups
  vpn_nodes o|--o| vpn_profiles : active_for
  clients ||--o{ client_assignments : holds
  vpn_nodes ||--o{ client_assignments : accepts
  client_assignments ||--o{ client_verifications : records
  credentials o|--o{ client_assignments : binds
  credentials o|--o{ vpn_nodes : identifies
  credentials o|--o{ servers : ssh_auth
  vpn_nodes ||--o{ desired_states : intends
  vpn_nodes ||--o{ actual_states : observes
  desired_states ||--o{ reconciliation_runs : compares
  actual_states o|--o{ reconciliation_runs : baselines
  reconciliation_runs ||--o{ execution_plans : proposes
  execution_plans ||--o{ approvals : gates
  execution_plans ||--o| deployment_jobs : schedules
  deployment_jobs ||--o{ job_steps : checkpoints
  vpn_nodes ||--o{ migrations : source
  vpn_nodes ||--o{ migrations : target
  vpn_profiles ||--o{ migrations : migrates
  migrations o|--o{ client_verifications : checks
  migrations o|--o{ execution_plans : scopes
  vpn_nodes ||--o{ monitor_samples : produces
  deployment_jobs o|--o{ audit_logs : records
```

backups 是独立目录索引表，management_context 是持久化项目和代际的单行表。备份包由受认证的清单关联三类独立产物，可在空库恢复，外键不依赖待恢复对象。

## 字段、约束与索引

公用约定为 id UUID TEXT 主键、时间 UTC ISO 8601 TEXT、枚举 TEXT CHECK、布尔 INTEGER CHECK (0/1)、修订和计数 INTEGER 非负。带 ? 字段可空，其余 NOT NULL。JSON 为应用 Schema 校验过的 TEXT。U 表示唯一约束，I 表示查询索引。所有 FK 建索引，使用 RESTRICT，历史对象走软退役。可空引用配合部分索引，规避 NULL 绕过业务唯一性的情况。

| 表 | 除 id 外的字段与外键 | 约束与查询索引 |
|---|---|---|
| providers | kind、alias、account_fingerprint?、credential_id? → credentials、status、created_at | U alias，非空账号 U(kind, account_fingerprint) |
| servers | provider_id → providers、external_id?、operation_tag?、tf_scope?、region、image_ref、public_addresses_json、ssh_host_fingerprint?、ssh_credential_id? → credentials、ownership、lifecycle | U(provider_id, external_id) 非空，U(operation_tag) 非空，I(provider_id, region, lifecycle) |
| vpn_profiles | name、protocol、address_policy_json、endpoint_policy_json、config_revision、active_node_id? → vpn_nodes、status | U name，U 非空 active_node_id |
| vpn_nodes | server_id → servers、profile_id → vpn_profiles、backend_version、interface_name、listen_port、identity_credential_id? → credentials、public_identity?、lifecycle、current_config_revision | U(server_id, interface_name)，U(server_id, listen_port) 在 WireGuard 受管范围约束，I(profile_id, lifecycle) |
| clients | display_name、platform、status、created_at、retired_at? | I(status, display_name) |
| client_assignments | client_id → clients、node_id → vpn_nodes、identity_credential_id? → credentials、public_identity、addresses_json、status、config_revision、delivered_config_revision?、delivered_at? | 活跃 U(client_id, node_id)、U(node_id, public_identity)，节点地址网段冲突同一写事务验证 |
| client_verifications | assignment_id → client_assignments、migration_id? → migrations、writer_epoch、config_revision、client_identity_fingerprint、node_identity_fingerprint、result、evidence_json、verified_at | I(assignment_id, config_revision, verified_at)，I(migration_id, result)。验证修订以此表为准，迟到回执按实际修订留档 |
| credentials | kind、logical_key_id、version、storage_ref?、public_fingerprint?、custody、status、created_at、revoked_at? | U(logical_key_id, version)、U 非空 storage_ref，单 active 部分 U(logical_key_id) |
| desired_states | node_id → vpn_nodes、schema_version、writer_epoch、revision、payload_json、digest、created_at | U(node_id, writer_epoch, revision)，按代际和修订读取最新 |
| actual_states | node_id → vpn_nodes、schema_version、writer_epoch、sample_seq、observed_at、expires_at、payload_json、fingerprint | U(node_id, writer_epoch, sample_seq)，I(node_id, observed_at) |
| reconciliation_runs | desired_id → desired_states、actual_id? → actual_states、started_at、finished_at?、outcome、diff_json、reason_code? | I(outcome, started_at) |
| execution_plans | run_id → reconciliation_runs、migration_id? → migrations、writer_epoch、schema_version、digest、baseline_json、steps_json、risk、expires_at、created_at | U(digest)，I(migration_id, created_at) |
| approvals | plan_id → execution_plans、gate、device_id、writer_epoch、actor、scope_digest、approved_at、expires_at、invalidated_at?、bound_job_id? → deployment_jobs | 每 plan 和 gate 至多一条未作废批准。绑定与 job 建立或高风险步骤意图写入同一事务，校验 job 和批准属于同一 plan |
| deployment_jobs | plan_id → execution_plans、state、row_version、step_cursor?、process_instance?、cancel_requested_at?、error_code?、started_at?、updated_at、heartbeat_at? | U plan_id，I(state, updated_at) |
| job_steps | job_id → deployment_jobs、step_key、idempotency_key、attempt_count、state、intent_json、receipt_json?、verified_at?、updated_at | U(job_id, step_key)，U idempotency_key，I(job_id, state) |
| migrations | profile_id → vpn_profiles、source_node_id → vpn_nodes、target_node_id → vpn_nodes、state、row_version、rollback_refs_json、required_clients_json、cutover_at?、accepted_at?、retain_until?、created_at | CHECK 源目标不同，按 profile 部分 U 非终态，I(state, retain_until) |
| monitor_samples | node_id → vpn_nodes、probe_type、origin、sampled_at、expires_at、status、metrics_json、error_code? | I(node_id, probe_type, sampled_at) |
| audit_logs | job_id? → deployment_jobs、project_id、writer_epoch、actor、action、object_ref、result、payload_json、occurred_at | I(occurred_at)，I(object_ref, occurred_at)，应用追加写入 |
| backups | generation、bundle_id、artifact_kind、manifest_digest、cipher_digest、archive_locator、status、created_at、last_verified_at? | U(bundle_id, artifact_kind)，I(generation, status) |
| management_context | project_id、writer_device_id、writer_epoch、checkpoint_seq、handoff_state、handoff_nonce?、created_at | id 固定为项目唯一行，CAS 检查 epoch 与 checkpoint_seq |

域约束包括活动节点属于相应 Profile，迁移源和目标同 Profile，Actual 与 Desired 属于同一节点，凭据指纹和种类与使用方匹配。跨行校验与写入同一事务，有条件更新 row_version。活动节点指针先空，再建节点后回填。credentials 先独立建立引用，providers 回填 credential_id。复合业务键检查由领域层与集成测试补足。

SQLAlchemy 2.x 用声明式模型和显式工作单元，连接开启 foreign_keys、设置 busy_timeout。采用本地文件 WAL 和 FULL 同步。Alembic 使用单一升级链，SQLite 表变更经 batch migration。保存 alembic_version，升级前归档并在候选副本执行完整性与外键检查。无法前滚时恢复验证过的上一代，当前写入权威须重新核对。
