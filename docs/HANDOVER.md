# 交接文档（HANDOVER.md）

> 规则见 `docs/AGENT_RULES.md`。新记录写在上方，保留最近 3 次。当前记录：

## 2026-12-30 23:53（E6 完成 + E7 完成，E5–E7 收尾；用户已放宽 weekly 阈值）

- **生成时间 / AFP 快照**（北京时间 2026-12-30 23:53；`scripts/afp.sh` exit 0，level=ok，tier=medium；**用户已将 weekly soft/hard 调整为 95%/98%**）：
  - 5h：**12.48%**（1247.78 / 10000），reset_at `2026-12-31T02:40:34+08:00`
  - weekly：**90.74%**（31759.23 / 35000），reset_at `2027-01-04T00:00:00+08:00`；monthly：31.76%
  - 距新 weekly soft(95%) 约 4.26%；下次开始仍先跑 `bash scripts/afp.sh`。
- **本轮完成（E5 收尾 + E6 全部 + E7 全部，全部已验证并 push）**：
  - E5：T5.5a `1171118`、T5.5b `3e09296`、T5.6a/T5.6b `aa37308`（E5 14/14 ✅）。
  - E6（13/13 ✅）：T6.1a `6492994`、T6.1b `81e1c9f`、T6.2a `1f4222e`、T6.2b `17eb265`、T6.3a `82efc5e`、T6.3b `92e7f99`、T6.3c `6379348`、T6.4a `b42b586`、T6.4b `252c8b8`、T6.4c `af99d48`、T6.5a `bfad285`、T6.6a `5836e63`、T6.7a `6379348`/`59c5bd5`；以 `git log --oneline` 为准。
  - E7（14/14 ✅）：T7.1a `31935d5`、T7.2a `c24adb8`、T7.2b `3832b12`/`68fd8d8`、T7.2c `764eb3f`、T7.3a `3563346`、T7.3b `d61a6f8`、T7.3c `2766813`/`643abf4`、T7.3d `520964e`、T7.3e `30f3b43`、T7.4a `b814d82`、T7.4b `3339325`、T7.4c `690bddf`、T7.5a `8bb252a`、T7.6a `a7bdbe6`。
  - 另：用户阈值调整 commit `818ecb7`（weekly soft 88→95、hard 95→98；`scripts/afp.sh`、`scripts/pi/afp-status.ts`、`docs/AGENT_RULES.md`）。
  - `cargo fmt/clippy -D warnings/test --workspace` 全绿；新增 deps：`toml 0.8`、`keyring 3`、`base64 0.22`、`reqwest 0.12(blocking/json/rustls-tls)`、`wiremock 0.6(dev)`、`tokio 1(dev)`，均记入 `docs/DEPENDENCIES.md`。
- **git 状态**：`HEAD` 为 `a7bdbe6`（本交接随后作为 docs commit 推送）；`git status -sb` 干净且与 `origin/main` 同步；push 成功。
- **下一个微任务**：**T8.1a** — clap 最终骨架：全局 `--home/--json/--verbose`、子命令声明、退出码（0/2/3/4/5）。
  - 交付：`crates/passwdcask-cli/src/main.rs` + `cli/src/cli.rs`；验收 `passwdcask --help` 列全命令。
  - 第一步：把现有 `Cli` 移到 `cli.rs`，用 `#[command(subcommand)]` 占位声明 `init/emergency-kit/list/show/add/edit/rm/search/gen/totp/config/sync/export/import`；定义退出码常量/映射（0 成功、2 用法/配置/认证类、3 冲突/退避、4 远端/IO、5 其他，具体按 TASKS 后续命令统一）；保持 `--version` 与既有 `tests/cli_version.rs` 通过。
- **进行中**：无。
- **本轮决策/实现要点**：
  1. `DeviceConfig` TOML（deny_unknown_fields，≤1 remote，0600）；`RemoteConfig` 内部 tag `kind=local|webdav|git`；`CredStore`（keyring/memory + 显式 env 回退）。
  2. `init_vault` 校验主密码策略、持久化 blob+sync_state、0600 config、Secret Key 入 CredStore，失败回滚；`session` 目录模块。
  3. `sync` 引擎：`merge_vaults`（±300s 冲突窗口、tombstone 胜、冲突副本 `conflict-<hash16>`）；`sync_once` 支持首次推/纯拉/合并推/条件写冲突重试 3 次/网络失败保留 dirty；**回退检测比较 `sync_state.last_seq` 而非本地 fork 最大 seq**；纯拉要求 `local.max_seq < remote.seq`；`VaultStore::restore_rev` + `list_remote_history`。
  4. `LocalFolderStore`（vaults/<id>.cblob、O_EXCL `.lock` 5s 超时、60s 陈旧锁清理、tmp+fsync+rename+目录 fsync、0700/0600）；`GitHubStore`（Contents API 小文件 ≤1MiB / Git Data API 大文件、429 重试 3 次、ref PATCH 前二次校验 head）；`WebDavStore`（HEAD+GET ETag、MKCOL+条件 PUT、同源重定向、Basic Auth）；共享 `run_conformance`。
  5. **偏差/修正**：T5.6a/T5.6b 合并提交 `aa37308`；`TASKS.md` E5 计数由 13 更正为 14；T7.2b/T7.3c 各有 clippy 修复 follow-up commit；`clippy | tail` 曾吞掉失败码（已改用 `/tmp/clippy.log` + `rc` 检查）。
- **未决问题**：无阻塞。`MergeReport` 不实现 Serialize（避免带字段明文到 CLI JSON）；GitHub `list_history` 目前仅返回当前 head；WebDAV/GitHub 条件写依赖服务端能力（不支持时返回 Conflict/Unsupported）。
- **环境备注**：arkcli SSO 可用；AFP 正常（新 weekly 95/98 阈值下 ok）；push 成功；工作区干净；本轮 test 全绿（unit + 集成 + wiremock）。

## 2026-12-30 22:12（E5 完成 + E6 推进到 6/13，weekly soft 触发收尾）

- **生成时间 / AFP 快照**（北京时间 2026-12-30 22:12；`scripts/afp.sh` exit 2，level=soft，reasons=[weekly >= soft]；**注：用户随后将 weekly soft/hard 调整为 95%/98%，本记录为调整前快照**）：
  - 5h：**3.20%**（320.11 / 10000），reset_at `2026-12-31T02:40:34+08:00`
  - weekly：**88.09%**（30831.56 / 35000，≥ soft 88%），reset_at `2027-01-04T00:00:00+08:00`；monthly：30.83%
  - ⚠️ 下次开始先跑 `bash scripts/afp.sh`；若仍为 exit 2/3，按规则写交接/停工，不开新任务。
- **本轮完成（E5 收尾 3 项 + E6 6 项，全部已验证并 push）**：
  - T5.5a `1171118`、T5.5b `3e09296`、T5.6a+T5.6b `aa37308`；T6.1a `6492994`、T6.1b `81e1c9f`、T6.2a `1f4222e`、T6.2b `17eb265`、T6.3a `82efc5e`、T6.3b `92e7f99`。
  - 结果：E5 全部完成（14/14，原表写 13 行已更正）；E6 6/13。`cargo test --workspace` 全绿（195 unit + 所有集成测试）。
- **git 状态**：`HEAD` 为 `92e7f99`（本交接随后作为 docs commit 推送）；`git status -sb` 干净且与 `origin/main` 同步；push 成功。
- **下一个微任务**：**T6.3c** — merge proptest。
  - 交付：新建 `crates/passwdcask-core/tests/sync_merge_props.rs`（proptest）；验收 `cargo test -p passwdcask-core sync`。
  - 第一步：构造 Item/Vault 随机策略（id 从有限集合保证重叠、title/fields/updated_at/deleted_at/conflict 随机），调用 `merge_vaults(local, remote, now)`；断言 (1) 交换 local/remote 得到相同 `merged.vault`（含 conflict copy）一致，冲突 id 集合一致；(2) 不丢条目：所有非冲突 id 的期望保留/union 出现；若暴露现有对称性/边界 bug 直接修 `sync/merge.rs`。
- **进行中**：无。
- **本轮决策/实现要点**：
  1. 新依赖：`toml 0.8`（T5.5a）、`keyring 3`（T5.5b，features apple-native/windows-native/linux-native；测试只用 MemoryCredStore，不碰真实 keyring），已记入 `docs/DEPENDENCIES.md`。
  2. `config.rs`：`DeviceConfig{account_id,vault_id,remotes[]}` TOML，`deny_unknown_fields`，`MAX_REMOTES_PER_VAULT=1`，0600 落盘；`RemoteConfig` 移到 `remote/config.rs` 并在 config.rs re-export（内部 tag `kind=local|webdav|git`；Git 含 provider/api_base/owner/repo/branch(`main`)/path(`vaults/<vault_id>.cblob`)；校验、`ensure_supported()` GitLab/Gitea → `RemoteError::Unsupported`、`resolve_credential(store, allow_env)`）。
  3. `store/creds.rs`：`CredStore` trait（keyring/memory 实现）、`SecretBox` 返回、常量 `GITHUB_TOKEN_CRED`/`WEBDAV_PASSWORD_CRED`、`secret_key_cred_key(account)`、env 仅显式 `allow_env`（`PASSWDCASK_GITHUB_TOKEN`/`PASSWDCASK_WEBDAV_PASSWORD`）。
  4. `session` 改为目录模块：`init::{create_vault, init_vault}`；init 先校验主密码策略（`check_password`），生成 account/vault id + Secret Key + KDF，seal seq=1；持久化 blob+sync_state(dirty) 事务、0600 config、Secret Key 入 CredStore；cred 失败回滚新 config/blob/sync_state；`kit::KitData`（T9.1a 扩展渲染）已建，`InitResult` Debug 脱敏。
  5. `remote` 改为目录模块：同步 trait `RemoteStore{head,get,put(base_rev,blob,message),list_history}`（对象安全）；`RemoteHead{rev,seq,size}`；错误集 Conflict{expected,actual}/NotFound/Auth/Network/RateLimited/Unsupported/Other；`MemoryStore`（sha256 rev、CAS、全部历史、`MemoryOp` 一次性注入失败，内部 canopy 字节可解析时取 seq 否则 0）。
  6. `sync` 改为目录模块：`merge_vaults(local,remote,now) -> MergeOutcome{vault, report}`；`CONFLICT_WINDOW_SECS=300`（边界含 300 算冲突）；tombstone 永远胜 live（双 tombstone 取较晚 deleted_at）；内容相同（忽略 updated_at）不冲突；平手用规范 JSON 字典序确定；冲突保留赢家于原 id、输家副本 id=`conflict-<sha256前16hex>` 且 `conflict=true`/`conflict_of=Some(原id)`；`MergeReport{added,updated,deleted,conflicts}` 相对 local 分类（冲突副本不计 added，conflicts 含完整两份 Item，仅内存，不序列化）。
  7. **偏差**：T5.6a 与 T5.6b 合并提交 `aa37308`（同 T4.2c/T4.3a 先例）；`TASKS.md` E5 行数由 13 更正为 14。
- **未决问题**：无阻塞。后续 T6.4 同步引擎可据 `sync_state.last_rev/last_seq/dirty` 语义继续；`MergeReport` 暂无 Serialize（避免交互报告带走字段值，T8.5b CLI 输出 ids 即可）。
- **环境备注**：arkcli SSO 可用；AFP 正常；push 成功；工作区干净；本轮实际消耗 weekly ≈ 0.69%（87.4? → 88.09%，起点 87.18% 约 +0.91%）。

## 2026-12-30 00:53（E5 本地存储/会话推进到 10/13，会话收尾）

- **生成时间 / AFP 快照**（北京时间 2026-12-30 00:53；`scripts/afp.sh` level=ok，tier=medium）：
  - 5h：**15.05%**（1505.37 / 10000），reset_at `2026-12-30T04:34:43+08:00`
  - weekly：**87.01%**（30455.09 / 35000），reset_at `2027-01-04T00:00:00+08:00`；monthly：30.46%
  - ⚠️ weekly 距 soft(88%) 仅 ~1%：下次开始先跑 `bash scripts/afp.sh`；若 exit 2/3 直接按规则写交接/停工，不开新任务。
- **本轮完成（E5 T5.1b–T5.3c / T5.4a / T5.4b，均已验证并 push）**：
  - T5.1b `dde2616`、T5.2a `c0cc12d`、T5.2b `fd38c5c`、T5.2c `3170684`、T5.3a `98ace5b`、T5.3b `a9efdb2`、T5.3c `11a3405`、T5.4a `82c42d3`、T5.4b `ec828b5`。
  - 结果：`store/{paths,db,vault_store}.rs` + `session.rs` 完成；`cargo test --workspace` 全绿（155 unit + 所有集成测试；单测含 Argon2 退避测试约 10s）。
- **git 状态**：`HEAD` 为 `ec828b5`（本交接随后作为 docs commit 推送）；`git status -sb` 干净且与 `origin/main` 同步；push 成功。
- **下一个微任务**：**T5.5a** — `DeviceConfig`（TOML，`~/.config/passwdcask/config.toml`，0600）。
  - 交付：`crates/passwdcask-core/src/config.rs`（当前占位）；仅非密字段 `account_id` / `vault_id` / `remotes[]`（MVP 每个 vault 0..1 个 remote；列表预留后续主+备）；**禁止**主密码/Secret Key/任何密钥/token（见 PLAN §7.4）；不含默认仓库。
  - 验收：`cargo test -p passwdcask-core config`（序列化/权限测试）；可用 `store::paths::{AppPaths, write_private_file}` 写 0600。
  - 注意：`RemoteConfig` 详细字段在 T6.2a 才定义（Local/WebDAV/Git provider+api_base+owner/repo/branch/path）；T5.5a 可先定义薄封装/占位或按 T6.2a 规划最小字段，避免与 T6.2a 冲突。
- **进行中**：无。
- **本轮决策/实现要点**：
  1. 新依赖：`dirs 5`（T5.1a）、`rusqlite 0.31 bundled`（T5.2a），均已记入 `docs/DEPENDENCIES.md`。
  2. SQLite schema v1：`meta(key,value)`；`blobs(vault_id,rev,seq,source,created_at,bytes)` PK`(vault_id,rev)` + 2 个索引；`sync_state(vault_id,last_rev,last_seq,dirty,last_sync_at)`；`attempts(scope,failures,last_failed_at,locked_until)`；`user_version=1` 事务迁移，未来版本拒绝（不降级）。PRAGMA：`foreign_keys=ON`、`busy_timeout=5000`、`temp_store=MEMORY`、`secure_delete=ON`；DB 文件 0600 并在打开时收紧。
  3. DAO：`save_blob`（INSERT OR IGNORE 幂等）、`get_blob`、`latest_blob`、`recent_blobs`、`prune_history`、`delete_blob`、`get/set_sync_state`、`get_attempts`、`record_attempt_failure`、`set_attempts_locked_until`、`reset_attempts`；排序统一 `seq DESC, created_at DESC, rev DESC`；非法整数/来源返回 `DbError`。
  4. Session（较 T5.3a 调整）：`vault: Option<Vault>`；`vault()/vault_mut()/account_key()` 返回 `Option`（锁定后 None）；`lock()` 调用 `Vault::zeroize()` + `SymKey::zeroize()`，`Drop` 调用 `lock()`；`Vault::zeroize()` 已加入 `vault.rs`。
  5. 退避：`Session::unlock_with_backoff(conn, scope, blob, password, secret_key, now)`；`now` 注入；`locked_until > now` 直接 `LockedOut`（不跑 KDF、不计数）；成功清零；失败计数；`unlock_backoff_secs`: <5 次 0，第 5 次 30s、之后每多 1 次翻倍，上限 24h (`MAX_BACKOFF_SECS=86400`)；第 5 次及以后当次即返回 `LockedOut{locked_until,now}`；错密码/错 Secret Key 都 `Format(BadKeyWrap)` 且消息相同。
  6. `VaultStore::save_new_version(ak,kdf,vault,now) -> SavedVersion`：单事务内取最新 blob 求 `seq+1`/`prev=最新 payload_hash`（首版 seq=1/prev=None）→ seal → INSERT blob(source=Local,created_at) → `sync_state.dirty=true`（保留 `last_rev/last_seq/last_sync_at`）；已提供 `latest_blob` / `history()`（最近 10）/ `history_with_limit` / `delete_local_blob`（只删本地缓存，不动远端）。
  7. 测试覆盖：`tests/store_paths.rs`、`tests/store_db.rs`、`tests/session_unlock.rs`；单测覆盖 schema/DAO/session lock/unlock/backoff/save_new_version/history/delete。
- **未决问题**：无阻塞；`sync_state` 字段当前语义为“远端跟踪 (last_rev/last_seq/last_sync_at) + dirty 本地待推送”，T6 同步引擎若需调整可改（尚无外部依赖）。
- **环境备注**：arkcli SSO 可用；AFP 正常；新依赖已下载构建通过；push 成功；工作区干净。
