# 开发协作规则（AGENT_RULES.md）

> **每次会话（包括被用户重新启动后）必须按本文执行。** 文件变更需 commit 到 `passwdCask` 仓库。
> 本规则优先级高于一般习惯；与用户当轮明确指令冲突时以用户指令为准。

## 0. 会话启动流程（硬规则，按顺序）

1. 读 `docs/AGENT_RULES.md`（本文件）。
2. 读 `docs/HANDOVER.md`（上次交接：进度 / 下一个微任务 / 未决问题）。
3. 读 `docs/TASKS.md`，找到**第一个未勾选（⬜）的微任务**（按 Epic → 编号顺序）。
4. 检查工作区：`git status --short`、`git log --oneline -3`、`git fetch origin && git status -sb`。若有未提交改动或落后/领先，先按 handover 恢复（见 §4）。
5. 运行 `bash scripts/afp.sh` 获取当前 5h AFP 基线。若已 ≥ 75%，直接走 §2 写交接并结束，不开始新任务。
6. 按微任务顺序开发；每完成一个微任务，先跑验收命令，再查一次 AFP（§1）。

## 1. AFP 监控规则

- **监控对象**：Agent Plan Personal（`tier=small`）的 **5 小时窗口 AFP 用量**。
- **查询命令**（脚本已封装，直接调用即可）：
  ```bash
  bash scripts/afp.sh        # stdout=JSON 摘要（percent/used/total/reset_at/tier/at_or_above_threshold）
                              # stderr=单行摘要；exit 0=低于阈值，2=达到阈值，1=查询失败
  ```
  脚本内部等价于：
  ```bash
  ARKCLI_NO_UPDATE_NOTIFIER=1 ARKCLI_CALLER_TYPE=ai_agent ARKCLI_CALLER_NAME=pi \
    ARKCLI_SKILL_NAME=arkcli-usage arkcli usage plan --product agent-plan --format json \
    | jq '.items[] | select(.product=="agent-plan" and .edition=="personal")
          | .periods[] | select(.label=="5h")'
  ```
  必须带 `arkcli` 归因前缀；只读查询，不需要二次确认。
- **查询时机**：
  - 会话开始（§0 第 5 步）；
  - **每完成一个微任务后、开始下一个微任务前**；
  - 单次微任务若工具调用很多或耗时较长，过程中可追加查询。
- **阈值 75%**：
  - `percent >= 75`（或脚本 exit=2）→ **立即停止**：不开始新的微任务。
  - 正在进行的微任务若未完成：把它标记为 `🟨（进行中）` 写清已做的步骤，不要提交半成品（除非它是完整可编译的增量：可编译+测试通过则照常 commit，否则回退工作区）。
  - 执行 §2 交接（写 `docs/HANDOVER.md` + 更新 `docs/TASKS.md` 状态 + commit + push）。
  - 结束本轮回复，末尾明确写：`AFP 75% 触发，已于 <时间> 写交接文档；5h 窗口 reset_at=<reset_at>，重置后重新启动我将从 T… 继续。`
- **查询失败降级**（arkcli 未登录 / 超时 / 网络）：
  - 重试 1 次；仍失败则在本次回复中标注「AFP 未知」，继续当前微任务，但**不要开启新的 Epic**。
  - 连续 2 次查询失败时：保守每完成 1 个微任务就更新一次交接并暂停，等待用户恢复 arkcli。
  - 不因 AFP 查询失败而修改凭证/登录（需用户确认）。

## 2. 交接文档（`docs/HANDOVER.md`）

**触发条件**：AFP ≥ 75%；用户要求暂停；一轮对话结束前若有未完成工作；发现阻塞项（缺密钥、缺账号、编译环境损坏等）。

必须包含（≤ 80 行，新内容在上，保留最近 3 次记录）：
1. 生成时间（北京时间）与 AFP 快照：`5h percent / used / total / reset_at`，附带 weekly/monthly percent。
2. 本轮完成：微任务 ID 列表 + 对应 commit 短 hash（如 `T2.1a、T2.1b → 3f2a1c0`）。
3. 当前 git 状态：`git log --oneline -1`、工作区是否干净、是否已 push（`git status -sb`）。
4. **下一个微任务**：ID + 标题 + 验收命令 + 第一步要改的文件/函数（让重启后可直接继续，不用再推理）。
5. 进行中（如有）：微任务 ID、已完成步骤、未完成步骤、恢复要点。
6. 本轮临时决定/偏差（与 TASKS/PLAN 不一致处）、踩坑、未决问题（需用户回答的）。
7. 环境备注（arkcli 是否可用、AFP 是否未知、push 是否成功等）。

**恢复（用户重新启动后）**：读本文件 → 按「下一个微任务」直接继续 → 先运行其验收命令确认基线 → 开发并更新 TASKS 勾选 → 完成后清掉 HANDOVER 里已处理的「进行中」条目。

## 3. 微任务切分与执行规则

- **粒度**：每个微任务 **≤ 1 小时**（目标 20–45 分钟）、单一验证命令/断言、可独立编译、可独立 commit。
- **编号**：`T<epic>.<n><letter>`（如 `T2.1a`）。发现某微任务实际会超过 1 小时（或跨多个验证点）→ 先拆成 `a/b/c` 再动工，更新 TASKS。
- **DoD（完成定义）**：代码 + 测试 + 文档小节（如需要）+ `TASKS.md` 勾选 `[x]`。
  验收命令（每个微任务完成后**必跑**）：
  ```bash
  cargo fmt --all
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  ```
  涉及具体 crate 时可加 `-p passwdcask-core` 缩圈子集，但提交前必须跑全量（或说明跳过原因）。
  E10 起前端另跑 `npm run typecheck && npm run test`（按 E10 脚手架定义）。
- **提交**：一个微任务一个 commit（可合并同一微任务的文档勾选），信息格式 `E<epic>-T<ID>: <一句动宾>`；随后 `git push origin main`。
  push 因网络失败：本地保留 commit，记录到 HANDOVER，下个微任务先尝试补推。
- **安全红线（不可违反）**：
  - 不把明文密码、主密码、Secret Key、解密后的 Vault 写入任何文件、日志、测试夹具（测试只用假数据）。
  - `docs/TASKS.md` 的默认决策（末尾 8 条）未经用户确认不改；需要偏差时写入 HANDOVER 的「未决问题」并暂停相关微任务。
  - 不引入新依赖而未更新 `docs/DEPENDENCIES.md`。
  - 不访问真实 GitHub/WebDAV 网络做自动化测试（用 mock）；`caskdb` 只允许手动/CLI 验证时写入 `.cblob` 密文。

## 4. 会话恢复的 git 处置

- `git fetch origin` 后有新提交（用户或其他会话）→ 先看 `git log --oneline`，若与本地冲突先报告用户，不要强推。
- 工作区有未提交改动 → 对照 HANDOVER：属于「进行中」的微任务则继续；不属于则 `git stash` 并在 HANDOVER 记录，不直接丢弃。
- 本地领先 origin → 先 `git push origin main`；被拒（non-fast-forward）→ 报告，不强推。

## 5. 当前固定默认（来自 TASKS §默认决策，用户已默认接受）

Secret Key 160-bit / 容器规范 JSON（magic `PWCK`）整包 AEAD / MVP 无设备签名与 OPAQUE / 凭据进 keyring + env 回退需显式 flag / 许可证 MIT OR Apache-2.0 / iOS 无账号先交可编译工程 / GUI 文案 zh-CN + en / S3 不进 MVP。

## 6. 仓库与推送

- 代码：`git@github.com:vince6799/passwdCask.git`（origin，分支 `main`，SSH key 可用）。
- 数据：`git@github.com:vince6799/caskdb.git`（private，仅 `.cblob` 密文；默认路径 `vaults/<vault_id>.cblob`）。
- 本机工作目录：`/Volumes/DATA/project/passwdcask`；本地数据仓镜像：`/Volumes/DATA/project/caskdb`。
