# passwdCask — MVP-0 微任务清单 v2（granular）

> 依据 `docs/PLAN.md` §11（MVP-0）。规则见 `docs/AGENT_RULES.md`（AFP 监控 / 交接 / 提交约定）。
> **粒度**：每个微任务 ≤1h，单一验收命令；编号 `T<epic>.<n><letter>`；完成勾 `[x]` 并在 commit 中引用 ID。
> 状态图例：`[x]` 完成，`[ ]` 待做，`[~]` 进行中（必须先写进 HANDOVER 再离开）。
> 通用验收（每任务必跑）：`cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`。

## 进度总览

| Epic | 状态 | 说明 |
|---|---|---|
| E0 仓库与工程基线 | ✅ 2026-12-24 | commit `73f3f37`（改名 `9f2cb25`） |
| E1 密码学密钥体系 | ✅ 2026-12-24 | commit `a17fe05`；`docs/CRYPTO.md` |
| E2 Vault 容器格式 v1 | ✅ 2026-12-29 | 11/11 完成；`docs/FORMAT.md` 定稿 |
| E3 TOTP | ✅ 2026-12-29 | 7/7 完成 |
| E4 密码生成器 | ✅ 2026-12-30 | 8/8 完成（T4.2c 与 T4.3a 合并于 `a2ade0b`） |
| E5 本地存储与会话 | ✅ 2026-12-30 | 14/14 完成（T5.6a/T5.6b 合并提交） |
| E6 同步引擎 | ✅ 2026-12-30 | 13/13 完成 |
| E6 同步引擎 | 🟨 进行中（1/13） | 见下表 |
| E7 RemoteStore 实现 | ✅ 2026-12-30 | 14/14 完成 |
| E8 CLI `passwdcask` | ⬜ | 见下表 |
| E9–E12 | ⬜ | 见下表 |

## 环境事实

- 本地仓库 `/Volumes/DATA/project/passwdcask`，origin `git@github.com:vince6799/passwdCask.git`（SSH 可推，分支 main）。
- 开发期手动冒烟示例仓 `git@github.com:vince6799/caskdb.git`（private，只为临时联调；**不是产品默认存储**；正式远程由用户自行配置，见 PLAN §7.2）。默认路径模板 `vaults/<vault_id>.cblob`。
- 工具：Rust 1.100.1 / cargo / clippy / rustfmt；arkcli 已登录（SSO，Agent Plan personal small）；`jq` 可用；**无** `gh` CLI；无 pnpm（用 npm 10）。
- AFP 监控：`bash scripts/afp.sh`（≥75% 退出码 2 → 写 HANDOVER 停工）。

## E0 仓库与工程基线（已完成，6/6）

| ID | 状态 | 内容 | 验收 | 估算 |
|---|---|---|---|---|
| T0.1 | [x] | workspace + rust-toolchain + .gitignore/.editorconfig | `cargo check` | 1h |
| T0.2 | [x] | `passwdcask-core` 骨架（12 模块占位） | `cargo test` | 1h |
| T0.3 | [x] | `passwdcask-cli`（bin `passwdcask`）+ 2 个 e2e 测试 | `passwdcask --version` | 1h |
| T0.4 | [x] | deny.toml + Makefile + .cargo/config.toml | `make verify` 等价 | 1.5h |
| T0.5 | [x] | GitHub Actions CI（三平台 fmt/clippy/test + cargo-deny） | 配置存在 | 1.5h |
| T0.6 | [x] | README/SECURITY/LIMITATIONS/DEPENDENCIES/LICENSE | 文件齐全 | 1h |

## E1 密码学密钥体系（已完成，8/8，commit `a17fe05`）

| ID | 状态 | 内容 | 验收 | 估算 |
|---|---|---|---|---|
| T1.1 | [x] | 原语封装 + Zeroize/secrecy + Debug 脱敏 | `crypto` 测试 | 4h |
| T1.2 | [x] | `KdfParams` 界 + serde + `calibrate` | 单测 | 3h |
| T1.3 | [x] | `AccountId` / `SecretKey` Crockford Base32 编解码 | 往返/拒绝测试 | 3h |
| T1.4 | [x] | `derive_password_hash/muk/ak` + `wrap/unwrap_key` | 向量测试 | 4h |
| T1.5 | [x] | 向量 + 属性测试（RFC9106 / HKDF-SHA512 / XChaCha A.1 / 篡改 / nonce） | 32 tests 绿 | 5h |
| T1.6 | [x] | 主密码策略（黑名单 + 评分） | policy 单测 | 2h |
| T1.7 | [x] | `docs/CRYPTO.md` | 与实现一致 | 3h |
| T1.8 | [x] | 外部复核清单（写入 CRYPTO.md §8，待外部专家） | 清单存在 | 2h |

## E2 Vault 容器格式 v1（11 个微任务，≈16h）

> 规范见 `docs/FORMAT.md`（T2.5a 定稿）。容器 = 规范 JSON（字段顺序固定、无多余空白）；magic `PWCK`；`format=1`；`rev=sha256(整文件字节)`；`header_hash=sha256(头部 7 字段规范编码，含 kdf)`；`key_wrap` 与 `payload` 的 AAD 均 = `header_hash`；每次 seal 生成新的随机 VK 并被 AK 包裹。
> 容器字段：`magic, format, account_id, vault_id, seq, prev, kdf, key_wrap, payload`（`magic, format, account_id, vault_id, seq, prev, kdf` 这 7 个字段参与 header_hash，与 CRYPTO.md §3/§4 的 KDF 绑定要求一致）。

| ID | 状态 | 微任务 | 交付物 / 改动 | 验收 | 估算 |
|---|---|---|---|---|---|
| T2.1a | [x] | Vault 负载模型 `Category`/`FieldKind`/`Field`/`Item`/`Vault` + serde 默认值 + 未知枚举拒绝 | `core/src/vault.rs` 及其单元测试 | `cargo test -p passwdcask-core vault` | 1h |
| T2.1b | [x] | 容器结构体 `ContainerHeader`/`KeyWrap`/`PayloadBlob`/`VaultContainer` + 规范 JSON 编码/严格解析（deny unknown / 无尾随字节） | `core/src/format/mod.rs`、`format/container.rs`（新目录替换 format.rs 占位） | `cargo test -p passwdcask-core format` | 1h |
| T2.1c | [x] | `header_hash`、`payload_hash`、`rev` 计算；`prev` 字段语义（上一版 payload ciphertext sha256，首版 None） | 同上 + 固定输入 hash 测试 | 同上 | 0.5h |
| T2.2a | [x] | `seal(ak, vault, seq, prev) -> VaultContainer`：随机 VK → AK wrap（AAD=header_hash）→ payload seal → 组装 | `format/container.rs::seal` + 测试 | `cargo test -p passwdcask-core container` | 1h |
| T2.2b | [x] | `open(ak, bytes) -> OpenedContainer{Vault, seq, prev, payload_hash, rev}`：严格解析→验 header→unwrap VK→解 payload→校验 vault_id/account| `format/container.rs::open` + 测试 | 同上 | 1h |
| T2.2c | [x] | 错误映射（`FormatError`: BadMagic/BadFormat/BadKeyWrap/BadPayload/InvalidJson/InvalidLength）+ 篡改矩阵（改每个字段/截断/尾随字节/错 AK/错 account） | `format/error.rs` + `tests/format_vectors.rs` | `cargo test -p passwdcask-core format` | 1h |
| T2.3a | [x] | 限制常量与 `Vault::validate()`：字段数≤200、条目≤50k、字符串长度上限、单条序列化≤100KiB | `vault.rs` + 测试 | `cargo test -p passwdcask-core vault` | 0.5h |
| T2.3b | [x] | proptest：任意/截断/超大字节喂 `open` 不 panic（返回 Err） | `tests/format_props.rs` | `cargo test -p passwdcask-core format` | 0.75h |
| T2.4a | [x] | 确定性夹具构造（`seal_deterministic`，`#[doc(hidden)]`）+ 生成 3 个 `.cblob` 夹具（single/multi/tombstone）并提交 | `core/tests/fixtures/*.cblob`、`tests/fixtures_gen.rs`（`--ignored` 或环境变量触发） | 夹具存在且 `git status` 干净 | 0.75h |
| T2.4b | [x] | golden 测试：open 夹具并对 account/vault/条目字段断言 | `tests/format_golden.rs` | `cargo test -p passwdcask-core format_golden` | 0.5h |
| T2.5a | [x] | `docs/FORMAT.md` 定稿：容器字段、AAD、hash、seq/prev、限制、错误码、Vault/Item/Field/TOTP 字段、夹具说明 | `docs/FORMAT.md` | 与实现逐条一致 | 1h |

## E3 TOTP（7 个微任务，≈8h）

| ID | 状态 | 微任务 | 交付物 / 改动 | 验收 | 估算 |
|---|---|---|---|---|---|
| T3.1a | [x] | `parse_otpauth_uri`（otpauth://totp/...：secret/issuer/account/digits/period/algorithm）+ Base32 解码（无 padding/大小写/空格容错） | `core/src/totp.rs` | `cargo test -p passwdcask-core totp` | 1h |
| T3.1b | [x] | 手动参数 `TotpConfig::new(secret, digits, period, algo)` + `validate` + 非法输入错误 | `totp.rs` | 同上 | 0.5h |
| T3.2a | [x] | HOTP/TOTP 计算（HMAC-SHA1/256/512，6/8 位，30/60s，now 可注入） | `totp.rs::totp_code(now_secs)` | 同上 | 1h |
| T3.2b | [x] | RFC 6238 附录 B 向量测试（SHA1/256/512 各 T=59 等）+ 截断 10^digits | `tests/totp_vectors.rs` | 向量全绿 | 1h |
| T3.3a | [x] | 字段值规范：存储值可为 `otpauth://` URI 或 `key=value&...`；解析→`TotpConfig`；`TotpView{code,remaining,period}` | `totp.rs::from_field_value` + tests | 同上 | 1h |
| T3.3b | [x] | 时间边界测试（period 边界前后、remaining 0..period）+ 错误输入用例 | `tests/totp_vectors.rs` | 绿 | 0.75h |
| T3.4a | [x] | `docs/FORMAT.md` 增补 TOTP 字段规范节 | `docs/FORMAT.md` | 一致 | 0.25h |

## E4 密码生成器（8 个微任务，≈8h）

| ID | 状态 | 微任务 | 交付物 / 改动 | 验收 | 估算 |
|---|---|---|---|---|---|
| T4.1a | [x] | `PasswordPolicy`（len/charsets/exclude_ambiguous/require_each）+ 3 个 preset（默认 20 位 / PIN 6 / 兼容） | `core/src/generator.rs` | `cargo test -p passwdcask-core generator` | 0.75h |
| T4.1b | [x] | `random_password(policy)`：均匀采样无模偏、必含各类、排除 I/l/1/O/0 等易混 | `generator.rs` | 同上 | 1h |
| T4.1c | [x] | 属性/统计测试：长度、字符集、必含类、10 万次字符分布近似均匀 | `tests/generator_props.rs` | 绿 | 1h |
| T4.2a | [x] | 引入 EFF 英文词表（CC-BY，注明来源）嵌入为资源 + 中文可选词表（来源待确认，先留接口） | `core/src/wordlists/…`、`docs/DEPENDENCIES.md` 注明 EFF | 编译通过 | 0.75h |
| T4.2b | [x] | `passphrase(count,sep,capitalize,add_number)` | `generator.rs` | 单测 | 0.75h |
| T4.2c | [x] | 熵/强度估计工具（供 UI 强度条与文档用） | `generator.rs::estimate_entropy_bits` + 测试 | 单测 | 0.5h |
| T4.3a | [x] | `pin(len)` + 生成器开关联动（require_each 与 exclude 冲突处理） | `generator.rs` + 测试 | 单测 | 0.5h |
| T4.3b | [x] | `docs/FORMAT.md`/`docs/CRYPTO.md` 增补生成策略与词表许可说明 | docs | 一致 | 0.5h |

## E5 本地存储与会话（14 个微任务，≈19h）

> 依赖：rusqlite(bundled)、dirs、keyring、rpassword（CLI 用）。本地 SQLite **只存密文**。

| ID | 状态 | 微任务 | 交付物 / 改动 | 验收 | 估算 |
|---|---|---|---|---|---|
| T5.1a | [x] | `paths.rs`：config/data 目录解析（`dirs` + `--home` 覆盖）+ Unix 0700/0600 创建助手 | `core/src/store/paths.rs`（store 改为目录模块） | `cargo test -p passwdcask-core store` | 0.75h |
| T5.1b | [x] | 路径/权限测试（临时目录布局、权限位） | `tests/store_paths.rs` | 绿 | 0.5h |
| T5.2a | [x] | SQLite schema + `user_version` 迁移：`meta`/`blobs(vault_id,rev,seq,source,created_at,bytes)`/`sync_state`/`attempts` | `core/src/store/db.rs` | 建库/重开测试 | 1.5h |
| T5.2b | [x] | DAO：blob 写入/读取/最新/历史 rev（保留最近 N）/删除；sync_state 读写；attempts 计数 | `store/db.rs` | 单测 | 1.5h |
| T5.2c | [x] | 迁移幂等 + 重开库 + 事务回滚测试 | `tests/store_db.rs` | 绿 | 0.5h |
| T5.3a | [x] | `Session` 解锁：blob 字节→`format::open`→`Session{Ak,Vault,...}`（含 account_id/vault_id 校验） | `core/src/session.rs` | `cargo test -p passwdcask-core session` | 1h |
| T5.3b | [x] | `lock()`/`Drop` 清零 + 失败计数与退避（attempts 表：5 次失败后 30s 起指数延迟，重启仍生效） | `session.rs` | 单测 | 1.25h |
| T5.3c | [x] | 错密码/错 Secret Key 均失败且无差异信息；退避时间判定测试（注入时钟） | `tests/session_unlock.rs` | 绿 | 0.75h |
| T5.4a | [x] | `VaultStore`：`save_new_version(container)`（seq+1、事务写 blob + sync_state 更新） | `store/vault_store.rs` | 写入读回可解 | 1h |
| T5.4b | [x] | `latest_blob` / `history`（最近 10）/ `delete_local_blob`（保留远端） | `store/vault_store.rs` | 单测 | 0.75h |
| T5.5a | [x] | `DeviceConfig`（TOML，`~/.config/passwdcask/config.toml`，0600）：仅非密字段 account_id/vault_id/remotes[]（MVP 每个 vault 仅允许 0..1 个 remote；列表结构预留后续主+备）；**不含主密码/Secret Key/任何密钥/token**（Secret Key 存 CredStore/keyring 或解锁时输入，见 PLAN §7.4） | `core/src/config.rs` | 序列化/权限测试 | 1.25h |
| T5.5b | [x] | 断言配置结构无密码/Secret Key/token/密钥字段 + keyring 凭据接口（`CredStore` trait：keyring 实现 + 测试内存实现）+ env 回退 | `config.rs`、`store/creds.rs` | 单测 | 1h |
| T5.6a | [x] | `create_vault(password, name) -> InitResult{account_id, secret_key, blob, kit_data}`：生成 account_id/Secret Key/KdfParams、建首版容器（seq=1）、写本地库+非密 config、Secret Key 存 CredStore（不写 TOML） | `session/init.rs` | 初始化后可用 Secret Key 重开 | 1.5h |
| T5.6b | [x] | init 校验主密码强度 + 失败清理 + 重开测试 | `tests/session_init.rs` | 绿 | 0.75h |

## E6 同步引擎（13 个微任务，≈24h）

| ID | 状态 | 微任务 | 交付物 / 改动 | 验收 | 估算 |
|---|---|---|---|---|---|
| T6.1a | [x] | `RemoteStore` trait（`head/get/put(base_rev)/list_history`）+ `RemoteHead` + `RemoteError{Conflict,NotFound,Auth,Network,RateLimited,Unsupported,Other}` | `core/src/remote/mod.rs`（remote 改目录） | `cargo test -p passwdcask-core remote` | 1h |
| T6.1b | [x] | `MemoryStore` mock 实现（可注入冲突/网络失败/历史） | `remote/memory.rs`（cfg(test) 或 pub） | mock 单测 | 0.75h |
| T6.2a | [x] | `RemoteConfig`（Local/WebDAV/Git 非密字段；Git 通用配置预留 `provider`=GitHub/GitLab/Gitea + `api_base` + owner/repo/branch/path，MVP 仅 GitHub 可用，其余 `Unsupported`）+ keyring/env 凭据解析（`PASSWDCASK_GITHUB_TOKEN`、`PASSWDCASK_WEBDAV_PASSWORD`） | `remote/config.rs`、`store/creds.rs` | 单测 | 1.25h |
| T6.2b | [x] | 配置序列化不含 token/password/不内置默认仓库（无 `vince6799/caskdb`）断言测试 + env 回退测试 + 非 GitHub provider 返回 `Unsupported` | `tests/remote_config.rs` | 绿 | 0.5h |
| T6.3a | [x] | `merge` 骨架：按 item id；`updated_at` 新者胜；±5min 内双改 → 冲突；tombstone(`deleted_at`) 优先；结果确定性排序 | `core/src/sync/merge.rs`（sync 改目录） | `cargo test -p passwdcask-core sync` | 1.5h |
| T6.3b | [x] | `MergeReport{added,updated,deleted,conflicts}` + 冲突条目字段双份保留（`conflict_of`/`conflict` 字段标记） | `sync/merge.rs` | 单测 | 1.25h |
| T6.3c | [x] | proptest：交换 local/remote 结果等价（除冲突标记顺序）、不丢条目 | `tests/sync_merge_props.rs` | 绿 | 1h |
| T6.4a | [x] | `sync_once` 主流程：head→本地 last_rev 相同则 no-op→远端 seq < 本地 max→`RollbackDetected`→get+校验 rev→open→merge→变更则 seq+1/prev=上版 payload_hash seal→put(base_rev=head.rev)→更新本地/sync_state | `core/src/sync/engine.rs` | mock 场景测试 | 1.5h |
| T6.4b | [x] | 409/Conflict 重拉重试 ≤3 次后 `ConflictExhausted`；网络失败保留本地待同步；幂等重复 sync 无变更 | `sync/engine.rs` | mock 测试 | 1.25h |
| T6.4c | [x] | mock 场景集成测试：首次推、纯拉、pull+merge+push、冲突重试、网络失败后重试 | `tests/sync_engine.rs` | 绿 | 1h |
| T6.5a | [x] | 回退/篡改检测：rev 不匹配、seq 回退、prev 链非法 → 明确错误码 + 测试 | `sync/engine.rs` + `tests/sync_engine.rs` | 绿 | 0.75h |
| T6.6a | [x] | `list_history` 适配 + `restore_rev(local_rev)`（用旧容器内容重新 seal 为 seq+1）+ 测试 | `sync/engine.rs`、`store/vault_store.rs` | 测试通过 | 0.75h |
| T6.7a | [x] | proptest 同步不变量：并发编辑、离线 7 天、删除 vs 编辑、乱序、幂等 | `tests/sync_props.rs` | 绿 | 1.5h |

## E7 RemoteStore 实现（14 个微任务，≈16h）

| ID | 状态 | 微任务 | 交付物 / 改动 | 验收 | 估算 |
|---|---|---|---|---|---|
| T7.1a | [x] | 通用一致性测试 `conformance(store_factory)`（首次 put / get / head / NotFound / 条件写冲突 / 历史） | `core/src/remote/conformance.rs`（test 支撑） | 供三实现复用 | 1h |
| T7.2a | [x] | `LocalFolderStore`：路径布局 `vaults/<vault_id>.cblob`（可配根目录）、原子写 tmp+rename+fsync、head/get | `remote/local_folder.rs` | 通过 conformance | 1h |
| T7.2b | [x] | 条件写：`.lock` 独占锁（fs2 或 O_EXCL）+ 锁内比对当前 rev==base_rev；rev=sha256(bytes)；不匹配→Conflict | `remote/local_folder.rs` | conformance 冲突用例 | 1h |
| T7.2c | [x] | 并发测试（两线程同时 put 只有一方成功）+ 不存在→NotFound | `tests/remote_local.rs` | 绿 | 0.5h |
| T7.3a | [x] | `GitHubStore` 配置（owner/repo/path/branch/api_base）+ `head`/`get`（Contents API base64，rev=sha） | `remote/github.rs` | wiremock 测试 | 1.25h |
| T7.3b | [x] | `put` 小文件（≤1MB）：PUT 带 `sha`=base_rev（新建用 `If-None-Match`/无 sha）+ 错误映射（401/403/404/409/422/429）+ 退避重试 3 次 | `remote/github.rs` | wiremock 测试 | 1.5h |
| T7.3c | [x] | `put` 大文件（>1MB）：Git Data API（blob→tree→commit→PATCH ref，ref 更新前二次校验 head，冲突→Conflict） | `remote/github.rs` | wiremock 测试 | 1.5h |
| T7.3d | [x] | wiremock 离线测试套件：首次写、条件写冲突、大文件路径、429 重试、401 Auth、404 NotFound | `tests/remote_github.rs` | 绿（无需真实网络） | 1.5h |
| T7.3e | [x] | `GitHubConfig` 用户配置化（映射自通用 Git `RemoteConfig`，`provider` 固定 GitHub）：owner/repo/branch/path 不设内置默认（不再有 vince6799/caskdb 的 `default_preset()`）；branch 默认 `main`、path 模板 `vaults/<vault_id>.cblob`；缺 owner/repo 报错 + 单测 | `remote/github.rs` | 单测 | 0.25h |
| T7.4a | [x] | `WebDavStore`：PROPFIND/HEAD/GET、ETag 作 rev、错误映射 | `remote/webdav.rs` | wiremock 测试 | 1.25h |
| T7.4b | [x] | `put` 带 `If-Match:<etag>`（新建 `If-None-Match:*`）、MKCOL 建目录、Basic Auth、重定向与 404/412 处理 | `remote/webdav.rs` | wiremock 测试 | 1.5h |
| T7.4c | [x] | wiremock 测试套件：条件写/ETag 变化/404/412/MKCOL | `tests/remote_webdav.rs` | 绿 | 1h |
| T7.5a | [x] | 真实 GitHub 手动联调（可选；用户通过环境变量/配置提供自己的私有仓库 owner/repo，不内置 `caskdb`；脚本 `scripts/gh_smoke_check.sh` 或文档步骤，不跑 CI） | `docs/REMOTES.md` 操作步骤 | 用户确认后手测 | 0.75h |
| T7.6a | [x] | `docs/REMOTES.md` 编写：三种后端（LocalFolder/WebDAV/用户自配 GitHub）配置、token 权限（细粒度 contents 读写）、同步文件夹+LocalFolder 推荐、MVP 单 remote 限制、已知限制（git 历史/元数据） | docs | 完整可操作 | 0.5h |

## E8 CLI `passwdcask`（16 个微任务，≈20h）

| ID | 状态 | 微任务 | 交付物 / 改动 | 验收 | 估算 |
|---|---|---|---|---|---|
| T8.1a | [ ] | clap 最终骨架：全局 `--home/--json/--verbose`、子命令声明、退出码（0/2/3/4/5） | `cli/src/main.rs` + `cli/src/cli.rs` | `passwdcask --help` 列全命令 | 0.75h |
| T8.1b | [ ] | 错误输出封装（不泄漏密钥/密码）+ 帮助文本快照测试 | `cli/src/error.rs`、`tests/cli_help.rs` | 绿 | 0.5h |
| T8.2a | [ ] | 主密码输入（rpassword 无回显；env `PASSWDCASK_PASSWORD` 仅 `--allow-env-password`）+ 每命令解锁助手（读 config+本地 blob） | `cli/src/context.rs` | 单测 | 1h |
| T8.2b | [ ] | `init` 命令（交互两次输入+强度校验；非交互测试；生成并写 kit + 本地库 + config） | `cli/src/cmd/init.rs` | e2e init 测试 | 1.25h |
| T8.2c | [ ] | `emergency-kit` 命令（解锁后重新导出） | `cli/src/cmd/kit.rs` | e2e | 0.5h |
| T8.3a | [ ] | `list`（过滤：分类/标签/搜索；默认隐藏 concealed）与 `show`（默认掩码，`--reveal` 显示，`--json`） | `cli/src/cmd/show.rs` | 单测 | 1h |
| T8.3b | [ ] | `add`/`edit`/`rm`（软删 tombstone）/`search` | `cli/src/cmd/edit.rs` | 单测 | 1.25h |
| T8.3c | [ ] | CRUD 集成测试（临时 HOME） | `cli/tests/crud.rs` | 绿 | 0.75h |
| T8.4a | [ ] | `gen` 命令（`--preset/--len/--passphrase/--pin/--json`；`--copy` 可选） | `cli/src/cmd/gen.rs` | 单测 | 0.75h |
| T8.4b | [ ] | `totp <item>` 命令（`--once`、周期刷新或剩余秒） | `cli/src/cmd/totp.rs` | 单测 | 0.75h |
| T8.5a | [ ] | `config remote add/list/rm`（local/github/webdav，token 走 creds/env；MVP 每 vault 仅允许 1 个 remote，add 第 2 个明确报错；Git 非 GitHub provider 提示未实现） | `cli/src/cmd/remote.rs` | e2e | 1h |
| T8.5b | [ ] | `sync [--remote] [--dry-run]`：输出 merge report（文本表 + `--json`）；冲突非 0 退出码 | `cli/src/cmd/sync.rs` | e2e | 1h |
| T8.5c | [ ] | 双 home 目录 + 本地远端 e2e：init→add→sync→第二 home 拉取解密→双向合并 | `cli/tests/sync_e2e.rs` | 绿 | 1.25h |
| T8.6a | [ ] | `export --encrypted <file>` 与 `export --csv`（强提示 + `--i-understand-plaintext-risk` + 确认） | `cli/src/cmd/export.rs` | 单测 | 0.75h |
| T8.6b | [ ] | `import --csv`（通用列 + 1Password/Bitwarden/Chrome 列名映射、错误行报告不中断） | `cli/src/cmd/import.rs` | 单测 | 1h |
| T8.6c | [ ] | 导入/导出测试（5 行真实字段假数据 CSV；导出后重新 import 幂等） | `cli/tests/import_export.rs` | 绿 | 0.75h |
| T8.7a | [ ] | 全流程 e2e（init→add×20→sync→第二 home→show→totp→export→kit 恢复） | `cli/tests/full_e2e.rs` | 绿 | 1.25h |
| T8.7b | [ ] | `docs/CLI.md` 全命令手册（含示例、退出码、安全提示） | docs | 完整 | 0.75h |

## E9 Emergency Kit（4 个微任务，≈4h）

| ID | 状态 | 微任务 | 交付物 / 改动 | 验收 | 估算 |
|---|---|---|---|---|---|
| T9.1a | [ ] | `kit.rs::render_text`（account_id、Secret Key、vault 信息、恢复步骤、警告）+ 快照测试 | `core/src/kit.rs` | `cargo test -p passwdcask-core kit` | 1h |
| T9.1b | [ ] | `render_html`（自包含、可打印、无外链）+ 无 `http` 引用断言 | `core/src/kit.rs` | 单测 | 0.75h |
| T9.2a | [ ] | 恢复路径：`init --restore` 或 unlock 读取 kit 恢复 Secret Key + 远端 blob 解密；e2e 测试 | `cli/src/cmd/init.rs` + `cli/tests/restore.rs` | 全新目录恢复成功 | 1.25h |
| T9.2b | [ ] | docs：HANDOVER/README 或 `docs/FORMAT.md` 记录 kit 文件格式与恢复步骤 | docs | 一致 | 0.5h |

## E10 GUI（Tauri 2 + React + TS，28 个微任务，≈30h）

| ID | 状态 | 微任务 | 交付物 / 改动 | 验收 | 估算 |
|---|---|---|---|---|---|
| T10.1a | [ ] | Tauri 2 + Vite + React + TS 脚手架（`apps/passwdcask-app/`，npm） | 目录 + `npm run dev` 可起 | 0.75h |
| T10.1b | [ ] | capabilities 最小权限 + CSP + 关闭外部导航/devtools(release) | `src-tauri/tauri.conf.json`、`capabilities/default.json` | 配置审查 | 0.75h |
| T10.2a | [ ] | IPC 基础命令：`init_vault/unlock/lock/status`（Rust `Mutex<Option<Session>>`） | `src-tauri/src/commands.rs` | `cargo check` | 1h |
| T10.2b | [ ] | IPC 条目/工具命令：`list_items/get_item/save_item/delete_item/generate/totp_now` | 同上 | 编译 + 单测 | 1.25h |
| T10.2c | [ ] | IPC 同步/配置命令：`sync_now/set_remote/test_remote/remote_list/export_kit/copy_field/reveal_field/restore_rev` | 同上 | 编译 | 1h |
| T10.2d | [ ] | TS 类型（手写 `src/lib/ipc.ts` 或 specta）+ invoke 封装 + 错误码转 toast | `src/lib/ipc.ts` | `npm run typecheck` | 0.75h |
| T10.3a | [ ] | 首启向导：创建 vault（密码+强度条+确认） | `src/routes/Onboarding.tsx` | 走通 | 1h |
| T10.3b | [ ] | Secret Key 展示 + 下载 Emergency Kit（save dialog）+ 必须勾选已保存 | 同上 | 走通 | 1h |
| T10.4a | [ ] | 解锁页（主密码、Secret Key 预填/切换 vault、错误退避倒计时） | `src/routes/Unlock.tsx` | 走通 | 1h |
| T10.4b | [ ] | 锁定回解锁页（顶栏锁定按钮 + 空闲自动锁计时） | 同上 | 走通 | 0.5h |
| T10.5a | [ ] | 侧栏分类/标签/收藏筛选 + 条目列表（标题/副标题/图标） | `src/routes/Vault.tsx`、`src/components/*` | 渲染 20 条 <100ms | 1h |
| T10.5b | [ ] | 搜索框本地过滤（标题/字段/URL） | 同上 | 走通 | 0.75h |
| T10.6a | [ ] | 详情渲染：字段按 kind（concealed 掩码+眼睛、URL 打开确认、TOTP 倒计时圈、标签） | `src/components/ItemDetail.tsx` | 走通 | 1.5h |
| T10.6b | [ ] | 复制按钮 + Rust 剪贴板写入 + 10s 后仅当仍是我们写的值才清除 | `commands.rs::copy_field` | 手工验证 | 1h |
| T10.6c | [ ] | 新建/编辑/软删 + 未保存改动提示 | 同上 | 走通 | 1.25h |
| T10.7a | [ ] | 生成器弹窗（密码/口令短语/PIN tab + 选项联动） | `src/components/GeneratorDialog.tsx` | 走通 | 1h |
| T10.7b | [ ] | 强度条 + 一键复制/填入表单 | 同上 | 走通 | 0.5h |
| T10.8a | [ ] | 设置：远端表单（MVP 单 remote；Local 目录选择 / GitHub owner+repo+path+branch+token / WebDAV url+user+pass；预留 `provider`/`api_base` 字段后续接 GitLab/Gitea）+ 测试连接 | `src/routes/Settings.tsx` | 走通 | 1.25h |
| T10.8b | [ ] | 同步按钮 + 合并报告弹窗（新增/更新/删除/冲突可视化） | 同上 | 走通 | 1h |
| T10.8c | [ ] | 启动同步开关 + 自动锁时长（5/15/30/60/never） | 同上 | 走通 | 0.5h |
| T10.9a | [ ] | 设计 token（自有配色/间距/圆角/字体栈）+ 浅/深主题切换 | `src/styles/*` | 双主题截图 | 1h |
| T10.9b | [ ] | 图标 SVG 占位 + zh-CN 文案 + en 兜底（i18n 表） | `src/i18n.ts` | 走通 | 0.75h |
| T10.10a | [ ] | zustand store + toast + 错误边界 + 锁屏覆盖层 | `src/store/*` | 无明文进 devtools 存储 | 1h |
| T10.10b | [ ] | 安全断言测试/检查：localStorage/sessionStorage/IndexedDB 无条目明文 | `src/**` | 检查清单通过 | 0.5h |
| T10.11a | [ ] | vitest 组件/纯函数关键路径测试 | `src/**/*.test.tsx` | `npm run test` 绿 | 1h |
| T10.11b | [ ] | 手工 e2e 清单写入 `docs/TESTPLAN.md` GUI 节 | docs | 完整 | 0.5h |
| T10.12a | [ ] | 前端 `npm run typecheck`/`build` 接入 CI（新增 job 或在 ci.yml 添加） | `.github/workflows/ci.yml` | CI 绿 | 0.5h |
| T10.12b | [ ] | release 安全配置收尾审查记录（devtools 关、外链禁、CSP 校验）写入 `docs/TESTPLAN.md` | docs | 记录存在 | 0.5h |

## E11 打包与五端产出（16 个微任务，≈22h）

| ID | 状态 | 微任务 | 交付物 / 改动 | 验收 | 估算 |
|---|---|---|---|---|---|
| T11.1a | [ ] | 统一 bundle id `app.passwdcask.{desktop,ios,android}`、版本 0.1.0 | `tauri.conf.json` 等 | 配置一致 | 0.5h |
| T11.1b | [ ] | 一份 SVG 生成全平台图标/启动图 | `apps/**/icons/*`、脚本 `scripts/gen_icons.*` | 尺寸齐全 | 1h |
| T11.2a | [ ] | macOS dmg 构建（universal target） | `tauri build` 产物 | 本地/CI 出 dmg | 1h |
| T11.2b | [ ] | Windows msi 构建（WiX） | 产物 | 同上（需 Windows 环境或 CI） | 1h |
| T11.2c | [ ] | Linux AppImage + deb 构建 | 产物 | 同上 | 1h |
| T11.2d | [ ] | `.github/workflows/release.yml`：tag 触发三端构建 + sha256 清单 | workflow | 配置存在 | 1.25h |
| T11.3a | [ ] | Android init（`tauri android init`）、minSdk、权限清单（仅网络+文件选择） | `gen/android` 配置 | 配置存在 | 1h |
| T11.3b | [ ] | Android apk 构建 + 签名文档（keystore 不入库） | `docs/RELEASE.md` 节 + apk | 本地构建成功 | 1.25h |
| T11.3c | [ ] | Android 模拟器/真机冒烟：解锁+同步+复制 | 记录 | 通过 | 0.75h |
| T11.4a | [ ] | iOS init（`tauri ios init`）+ Info.plist + 最低版本 | `gen/apple` 配置 | 配置存在 | 1h |
| T11.4b | [ ] | iOS 模拟器运行（无账号路径） | 记录 | xcodebuild/模拟器通过 | 1h |
| T11.4c | [ ] | TestFlight/ipa 流程文档（有 Apple 账号时执行） | `docs/RELEASE.md` 节 | 文档存在 | 0.5h |
| T11.5a | [ ] | 移动端适配：安全区、软键盘、触控目标尺寸 | 前端样式 | 竖屏走通 | 1h |
| T11.5b | [ ] | 移动端 LocalFolder 语义（app 私有目录 + 导入/导出路径选择） | 前端/命令层 | 走通 | 0.75h |
| T11.6a | [ ] | `docs/RELEASE.md` 发布检查单（各端签名/公证待办、校验、回滚） | docs | 可勾选 | 1h |

## E12 QA、安全与文档（9 个微任务，≈14h）

| ID | 状态 | 微任务 | 交付物 / 改动 | 验收 | 估算 |
|---|---|---|---|---|---|
| T12.1a | [ ] | 验收 A1 脚本/步骤：新建 20 条 → 同步 → 另一设备拉取解密 | `docs/ACCEPTANCE.md` | 可执行 | 1h |
| T12.1b | [ ] | 验收 A2 负例：错 Secret Key / 翻转字节 / seq 回退检测 | 同上 | 全过 | 1h |
| T12.1c | [ ] | 验收 A3：离线读写→恢复网络→合并无丢失 | 同上 | 全过 | 0.75h |
| T12.1d | [ ] | 验收 A4：5 次失败退避 + 未解锁内存无明文检查（进程内存扫描/代码审计） | 同上 | 全过 | 0.75h |
| T12.2a | [ ] | cargo-fuzz targets：容器解析、otpauth 解析、CSV 导入 | `fuzz/` | 可运行 | 1h |
| T12.2b | [ ] | fuzz 跑 10 分钟无 crash 并记录 | 记录 | 报告 | 0.75h |
| T12.2c | [ ] | `cargo audit` + `cargo deny` + 日志/落盘审计（grep 无 secret 打印；SQLite/配置/日志/临时目录无明文扫描） | 记录 | 无高危 | 0.75h |
| T12.3a | [ ] | `docs/TESTPLAN.md` 四层测试清单（单测/property/e2e/手工） | docs | 覆盖全部微任务 | 0.75h |
| T12.4a | [ ] | README/SECURITY/LIMITATIONS 定稿 + CRYPTO/FORMAT/SYNC/CLI 一致性核对 | docs | 一致 | 1h |
| T12.5a | [ ] | `docs/BACKLOG.md`（Phase 2+ 标题级 + 前置依赖） | docs | 存在 | 0.75h |

---

## 里程碑

| 里程碑 | 完成定义（微任务） | 估算 |
|---|---|---|
| M1 | E2 全部 [x] | ~62h（累计） |
| M2 | E5 + E6 全部 [x] | ~110h |
| M3 | E3 + E4 + E7 + E8 + E9 全部 [x] | ~178h |
| M4 | E10 全部 [x] | ~208h |
| M5 | E11 全部 [x] | ~230h |
| M6 | E12 全部 [x] | ~244h |

**3 周冲刺可砍**：T11.4b/c（iOS 打包仅留可编译工程文档）、T12.2a/b（fuzz）、T10.11a（前端单测）≈ 省 30h。

## 默认决策（8 条，已按默认执行；改动需用户确认并在 HANDOVER 记录）

1. Secret Key 160 bit（20B，Crockford Base32 32 字符 8 组）。
2. 容器规范 JSON（magic `PWCK`、`format:1`），payload 整包一次 XChaCha20-Poly1305（不做字段级）；每次 seal 生成新随机 VK 由 AK 包裹。
3. MVP 不做设备签名 / OPAQUE / 服务端；防回退用 `seq` + `rev=sha256(文件)` + 本地 `last_seq`。
4. 凭据进 OS keyring（fail 时 0600 文件 + 提示）；CLI env 覆盖需 `--allow-env-password`（GITHUB_TOKEN/WEBDAV_PASSWORD 仅显式使用）。
5. 许可证 MIT OR Apache-2.0；英文词表 EFF（CC-BY 3.0）。
6. iOS 无 Apple 开发者账号时交可编译工程 + 模拟器运行。
7. GUI zh-CN 主文案 + en 兜底；浅/深主题；无托盘/Quick Access/扩展。
8. S3 不进 MVP，仅留 trait 兼容。

## Backlog（Phase 2+ 仅标题）

- 浏览器扩展 MV3（填充/保存/更新、eTLD+1 匹配安全用例）、桌面 Quick Access、iOS AutoFill Credential Provider、Android AutofillService
- 多用户/团队/共享、分享链接、家庭恢复代理
- 服务端（账户/OPAQUE/设备审批/审计）与官方托管
- 加密 op-log 同步 + 快照 compaction
- Passkey/WebAuthn、SSH agent、CLI 注入、Service Account
- Watchtower（HIBP k-匿名）、历史版本 UI、附件
- 导入：1pux / Bitwarden JSON / KDBX4 / LastPass CSV
- 生物识别解锁（Touch ID / Windows Hello / Android BiometricPrompt）
- SSO/SCIM、审计导出、自托管发行、S3 后端
- 代码签名/公证/可复现构建/外部密码学审计
