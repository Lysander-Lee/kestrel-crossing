# 备份、恢复与设备交接

```mermaid
flowchart TD
  checkpoint["冻结写入并记录一致性检查点"] --> db["SQLite 完整快照"]
  checkpoint --> tf["分 Scope 的 State 快照"]
  checkpoint --> keys["独立密钥归档"]
  db --> bundle["分别加密与生成受认证清单"]
  tf --> bundle
  keys --> bundle
  bundle --> offline["离线保管并回读校验"]
  offline --> staged["在目标设备导入到候选目录"]
  staged --> validate{"版本、哈希及交叉引用一致"}
  validate -->|"是"| activate["为唯一新设备激活代际"]
  validate -->|"否"| quarantine["隔离候选并报告"]
```

每次快照在工作区锁内完成，禁止正在实施或待判定的外部变更。SQLite 用 Online Backup API 输出一致副本，保存 integrity_check、foreign_key_check 和迁移版本。State 快照与密钥归档各自独立加密并可单项恢复。加密清单保存 project_id、bundle_id、writer_epoch、checkpoint_seq、DB 修订、每 Scope 的 State lineage/serial、工具与 Schema 版本、密钥版本和各产物 SHA-256。使用 age 接收者加密，清单真实性由单独的离线签名密钥与预先固定的信任公钥保证，不能以加密替代来源认证。先完整写入临时目录，校验并记录完成标记，再发布索引。归档和恢复凭据分开备份，建议每次危险操作前和每周做快照，保留最近七代及迁移窗口所需代际。

恢复预检先验证签名、归档摘要和 project_id，再解密到专用候选区。校验 SQLite、Alembic 版本和完整性，核验每个 State 管理对象、资源 ID 与密钥引用。核对远端吊销、账号、主机身份，以及关键配置版本。全部验证通过后，在目标本地锁下通过单一工作区指针激活候选，失败保持当前项目活动指针。候选密钥按导入 ID 隔离，防止覆盖正在使用的同名项。单项恢复在同一项目锁下验证其他两类当前版本的引用闭合性，过旧或冲突时保持只读。旧快照灾难恢复须显式裁决并重新观察，不继承旧批准。

## 单写交接

密钥的逻辑引用随归档恢复，目标设备的物理存储键按导入 ID 命名。候选库在激活前重绑物理 storage_ref，执行库存与密钥往返校验。激活前清理失败候选时，仅回收该导入 ID 所有的项目。激活后按恢复记录退役旧区域。

1. 源设备完成一致快照，登记目标设备 ID、一次性交接 nonce 和下一 writer_epoch。持有源锁将源的安全存储写入资格标记为退役，再用独立的交接签名权限发布目标绑定的交接凭证。只有源已退役才允许激活目标。退役后发布失败，恢复交接流程继续签发同一个 nonce。
2. 目标验证可信签名、目标绑定与 nonce，确认代际严格递增并比较最近可信离线检查点，执行候选预检。新安全存储记录新写入资格，原子激活工作区。旧计划和审批失效，先进行全量只读观察。
3. 源端进程每次写前验证其系统安全存储内的资格和 DB 代际，退役记录不能因恢复旧 SQLite 回退。目标失败时重新签发交接或申请受控灾难恢复。禁止把 DB WAL、State 和设备资格放在共享同步盘。
4. 源设备损坏时，人工核查可信离线最高 epoch/checkpoint，撤销旧设备 API Token、SSH 与 DNS 写权限，重新发放给目标，再验证远端资源和旧写入权威已隔离，最后授权新代际。完全离线的两台复制设备无法协同证明彼此状态。在缺少可信检查点或无法隔离旧权威时，候选仅可只读检查。

恢复目标建议为最近一代完整归档（RPO）与单设备 2 小时内完成验证（RTO），须通过恢复演练定稿。[SQLite Online Backup API](https://www.sqlite.org/backup.html) · [Minisign 签名工具](https://github.com/jedisct1/minisign)
