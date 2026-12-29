# 交接文档（HANDOVER.md）

> 规则见 `docs/AGENT_RULES.md`。新记录写在上方，保留最近 3 次。当前记录：

## 2026-12-29（E2 + E3 完成，会话收尾）

- **生成时间 / AFP 快照**：北京时间 2026-12-29 23:11（`scripts/afp.sh` exit 0，level=ok，tier=medium）。
  - 5h：**27.41%**（2740.88 / 10000），reset_at `2026-12-29T23:34:00+08:00`
  - weekly：**81.45%**（28507.26 / 35000），reset_at `2027-01-04T00:00:00+08:00`；monthly：28.51%
  - 本轮消耗估算：5h 18.04% → 27.41%；weekly 78.77% → 81.45%。
- **本轮完成（E2 11/11 + E3 7/7，全部已验证并 push）**：
  - E2：T2.1a `8847ca0`、T2.1b `75480b9`、T2.1c `8467a30`、T2.2a `d5188ce`、T2.2b `f2e569d`、T2.2c `9636cf5`、T2.3a `b991b5e`、T2.3b `3d01c6e`、T2.4a `d619a50`（fix `76547db`）、T2.4b `401222d`（fix `235be35`）、T2.5a `abbce4e`。
  - E3：T3.1a `ae3fc93`、T3.1b `ad2e75f`、T3.2a `dc82c58`、T3.2b `b96e6ba`、T3.3a `8ea28f3`、T3.3b `e29cd92`、T3.4a `9bb8b01`。
  - 结果：`docs/FORMAT.md` 定稿 v1（含容器/Vault/TOTP §5）；核心 `vault.rs`、`format/{container,error,mod}.rs`、`totp.rs` 完整实现；单测/向量/属性/夹具/golden 全绿（工作区 `cargo test --workspace` 全部通过）。
- **git 状态**：`HEAD` 为 `9bb8b01`（本交接随后作为 docs commit 推送）；`git status -sb` 干净且与 `origin/main` 同步；SSH push 正常。
- **下一个微任务**：**T4.1a** — `PasswordPolicy`（len/charsets/exclude_ambiguous/require_each）+ 3 个 preset（默认 20 位 / PIN 6 / 兼容）。
  - 验收：`cargo test -p passwdcask-core generator`
  - 第一步：实现 `crates/passwdcask-core/src/generator.rs`（当前占位）；按 `docs/TASKS.md` E4 定义字段/常量/错误；测试用断言覆盖 3 个 preset 与前后置约束（T4.1b 才实现随机生成）。
- **进行中**：无。
- **本轮决策/偏差（均已写入对应文档）**：
  1. `header_hash` 覆盖 7 个头部字段（`magic, format, account_id, vault_id, seq, prev, kdf`，含 `kdf` 防降级）；修正了旧 TASKS/CRYPTO 的「前 6 字段」笔误，已同步 FORMAT §2.2 / CRYPTO §3-4 / TASKS。
  2. `seal` 实际签名为 `seal(ak, kdf, vault, seq, prev)`（容器需存 kdf，多一个参数）；`seal`/`open` 均调用 `Vault::validate()`；限制常量见 FORMAT §1.6（id64/title1024/notes16K/value64K/label256/tag128/单条≤100KiB/字段≤200/条目≤50k）。
  3. 容器严格解析：未知/重复字段拒绝、输入必须与规范重编码逐字节一致、id 为 32 位小写 hex、`prev` 首版 `null`；`seal_deterministic` 为 `#[doc(hidden)]` 且带 `#[allow(clippy::too_many_arguments)]`；夹具生成器 `tests/fixtures_gen.rs --ignored`，`fixtures_are_deterministic` 为常规测试。
  4. TOTP：`period` 允许 1..=3600（默认 30，UI/常规用 30/60），`digits` 仅 6/8，secret 1..=128 字节；Base32 自定义解码（不引入 base32 crate），容忍无 padding/小写/空白，拒绝长度 mod 8∈{1,3,6} 与非零尾部填充位；URI query issuer 优先于 label；未知参数忽略、已知重复拒绝；`TotpView.remaining` 范围 **1..=period**（边界显示新周期完整秒数，不出现 0）；`TotpConfig`/`TotpView` Debug 分别脱敏 secret/code。新增依赖 `hmac 0.12` / `sha1 0.10` 已记入 `docs/DEPENDENCIES.md`。
  5. T2.4a/T2.4b 夹具与 E3 TOTP 均已提交；T2.3a 的 `MAX_*` 值属本轮选定默认，若用户希望调整可后续改。
- **未决问题**：无阻塞；如需把 TOTP period 限制收紧为仅 30/60 或调整 `MAX_*` 限额，请用户确认（目前按上述默认执行）。远程存储已定案（2026-12-29，详见 `docs/PLAN.md` §7.2）：MVP-0 = LocalFolder + WebDAV + 用户自配 GitHub（无内置默认仓库，`caskdb` 仅开发期手动冒烟示例）；Git 配置预留 `provider`/`api_base` 供后续 GitLab/Gitea；消费级网盘现阶段用「同步文件夹 + LocalFolder」，原生 OAuth API 放长期；每个 vault 仅允许 1 个 remote，后续扩展主+备。T5.5a/T6.2a/T6.2b/T7.3e/T7.5a/T7.6a/T8.5a/T10.8a 已同步。另新增硬性要求 `PLAN.md` §7.4「落盘数据安全（默认拒绝明文落盘）」：SQLite/配置/日志/临时文件/前端存储/导出等全部约束；`DeviceConfig` 不再存明文 `device_secret_key`（改为 CredStore/keyring 或解锁输入），T5.5a/T5.5b/T5.6a/T12.2c 与 AGENT_RULES 安全红线已同步；同时补正 TASKS 中遗留的 E2 进度（T2.4b [x]，E2 ✅ 11/11）。
- **环境备注**：arkcli SSO 可用；AFP 查询正常（tier=medium，5h 总量 10000 / weekly 35000）；`git push origin main` 成功；工作区无未提交改动。

## 2026-12-24（规则落地 / 会话初始化，尚未停工）

- **规则更新（本轮）**：阈值从「5h >=75% 停工」升级为**双窗口双档**：5h soft 75% / hard 85%；weekly soft 88% / hard 95%；`scripts/afp.sh` exit 0/2/3/1。用户当前 weekly 已达 ~91%（见下），实际有效约束是 weekly：soft 已触发，只剩 595 AFP 到 2026-12-28 00:00（+08）。

- **AFP 快照**（`scripts/afp.sh`，北京时间 2026-12-24 23:12）：
  - 5h: **19.67%**（393.43 / 2000 AFP），reset_at `2026-12-25T03:06:47+08:00`，tier=small
  - weekly: 90.35%（6324.59 / 7000，reset 2026-12-28）；monthly: 31.62%（6324.59 / 20000）
- **本轮完成**：无代码改动；新增 `docs/AGENT_RULES.md`、`scripts/afp.sh`、本文件、`docs/TASKS.md` v2（微任务切分）。
- **git**：E0/E1 已推送到 origin/main（HEAD `a17fe05`）；本轮文档改动 commit 后会一并 push（见 `git log`）。
- **下一个微任务**：**T2.1a** — Vault 负载模型（`vault.rs`：`Vault`/`Item`/`Field`/`Category`/`FieldKind` serde + 默认值 + 未知枚举拒绝）。
  - 验收：`cargo test -p passwdcask-core vault`
  - 第一步：新建 `crates/passwdcask-core/src/vault.rs`（当前是占位注释），按 `docs/TASKS.md` E2 的模型定义实现；同时补 `docs/FORMAT.md` 的「Vault 负载」节。
- **进行中**：无。
- **未决问题**：无（8 条默认决策已按默认执行；E11 iOS 打包依赖 Apple 开发者账号，届时再确认）。
- **环境备注**：arkcli 已登录（SSO），`scripts/afp.sh` 可用；SSH 推送正常。
