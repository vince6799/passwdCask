# 交接文档（HANDOVER.md）

> 规则见 `docs/AGENT_RULES.md`。新记录写在上方，保留最近 3 次。当前记录：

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
