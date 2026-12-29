# 交接文档（HANDOVER.md）

> 规则见 `docs/AGENT_RULES.md`。新记录写在上方，保留最近 3 次。当前记录：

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

## 2026-12-30（E4 完成 + E5 启动，会话收尾）

- **生成时间 / AFP 快照**：北京时间 2026-12-30 00:12（`scripts/afp.sh` exit 0，level=ok，tier=medium）。
  - 5h：**6.61%**（661.18 / 10000），reset_at `2026-12-30T04:34:43+08:00`
  - weekly：**84.60%**（29610.91 / 35000），reset_at `2027-01-04T00:00:00+08:00`；monthly：29.61%
  - ⚠️ weekly 已接近 soft 阈值 88%：下次开始前先跑 `bash scripts/afp.sh`，若 exit 2/3 直接按规则收尾/停工，不开新任务。
- **本轮完成（E4 8/8 + E5 T5.1a，全部已验证并 push）**：
  - E4：T4.1a `d30fa7e`、T4.1b `43d2e4d`、T4.1c `6723bbc`、T4.2a `5f0bc12`、T4.2b `3dd52f9`、T4.2c + T4.3a `a2ade0b`、T4.3b `e3dc53c`。
  - E5：T5.1a `38a2c31`。
  - 结果：密码生成器完整（密码/口令短语/PIN/熵估计/EFF 词表）；`store/paths.rs` 与目录模块化完成；`docs/FORMAT.md` §6、`docs/CRYPTO.md` §10、`docs/DEPENDENCIES.md` 已更新；`cargo test --workspace` 全绿（128 unit + 全部集成测试）。
- **git 状态**：`HEAD` 为 `38a2c31`（本交接随后作为 docs commit 推送）；`git status -sb` 干净且与 `origin/main` 同步；SSH push 正常。
- **下一个微任务**：**T5.1b** — 路径/权限集成测试（临时目录布局、权限位）。
  - 验收：`cargo test -p passwdcask-core store`（报告含 `tests/store_paths.rs` 全绿）
  - 第一步：新建 `crates/passwdcask-core/tests/store_paths.rs`（临时目录 guard；`AppPaths::resolve(Some(tmp))` 布局断言、`ensure_dirs` 0700、`write_private_file` 0600/覆盖/收紧权限、非目录/缺父目录错误；可与 `src/store/paths.rs` 内单测互补，勿依赖真实 HOME）。
- **进行中**：无。
- **本轮决策/偏差**：
  1. E4 字符集/预设定案：`SYMBOL_CHARS = !#$%&()*+,-./:;<=>?@[]^_{|}~`（不含引号/反斜杠/反引号/空白）；`AMBIGUOUS_CHARS = Il1O0`；default 20 位全类+排除易混+require_each，pin 6 位纯数字保留 0/1+无 require_each，compatible 16 位字母数字+排除易混+require_each；密码长度 1..=1024；PIN 4..=12；passphrase 1..=64 词、sep 非空≤8B 无控制字符；`add_number` 末尾追加一位 0-9。
  2. 随机采样统一 `getrandom` 缓冲流 + 拒绝采样（≤256 用 1B，词表 7776 用 2B），`require_each` 整串拒绝重抽（条件均匀）；CSPRNG 失败返回 `GeneratorError::Random` 不降级。
  3. 熵：`estimate_entropy_bits(policy)` 精确（容斥对数域；default ≈127.97 bits）；`estimate_passphrase_entropy_bits(count,add_number)` = count*log2(7776)+（可选 log2(10)）。
  4. EFF Large Wordlist 原样嵌入（SHA-256 `addd3553…b903e`，CC BY 3.0 US，`src/wordlists/EFF-LICENSE.md` + DESPENDENCIES 已注明）；中文词表仅预留接口（`zh_words() -> None`、`ZH_WORDLIST_AVAILABLE=false`）。
  5. **偏差**：T4.2c 代码与 T4.3a 代码被合并提交在同一 commit `a2ade0b`（已 push，未重写历史；TASKS 已补勾 T4.2c 并注记）。
  6. E5 T5.1a：新增直接依赖 `dirs 5`（DEPENDENCIES 已记）；`store.rs` 改为 `store/{mod,paths}.rs`；`--home` 覆盖采用 `<home>/.config/passwdcask/` 与 `<home>/.local/share/passwdcask/`，数据库名 `passwdcask.db`；`ensure_private_dir` 创建并收紧 0700、`write_private_file` 创建/收紧 0600（Unix），空 `--home` 返回 `PathError::InvalidHome`。
- **未决问题**：无阻塞（E4 `SYMBOL_CHARS`/预设/`MIN_PIN_LEN=4,MAX_PIN_LEN=12` 为本轮选定默认；如需调整请用户确认）。
- **环境备注**：arkcli SSO 可用；AFP 正常；新依赖 `dirs 5` 已下载并通过构建；push 成功；工作区干净。
