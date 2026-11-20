# ADR-002 SQLite 与版本化本地存储

状态：架构约束冻结。

选择 SQLite、SQLAlchemy 和 Alembic。关系约束、CAS 和短事务支持单写调度与审计，适合本地部署。平面文件的增量一致性和联查成本高；常驻数据库服务会引入运行和迁移依赖。使用 WAL、外键、完整备份 API 和候选升级，保存回滚用旧副本。Terraform State 与凭据正文各自保管。

[数据模型](../DATA_MODEL.md) · [归档与恢复](../BACKUP_RECOVERY_DESIGN.md)
