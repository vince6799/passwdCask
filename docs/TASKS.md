# passwdCask — MVP-0 Task Breakdown v1

> 依据 `docs/PLAN.md` §11（MVP-0）。**本文档仅拆解 MVP-0**；Phase 2+ 只列 backlog 标题。
> 每条任务给出：交付物、依赖、验收标准、预估（人时）。确认后按 ID 顺序实现。
>
> 估算：P0 总计 ≈ 150–180 h（约 4–5 周单人；若按 3 周冲刺，需砍掉标 `P2` 的任务）。

## 进度

| Epic | 状态 | 备注 |
|---|---|---|
| E0 仓库与工程基线 | ✅ 2026-12-24（commit 73f3f37） | 2026-12-24 已按用户决定改名为 **passwdCask**；等用户 push |
| E1 密码学密钥体系 | ✅ 2026-12-24 | crypto/{mod,keys,kdf,aead,policy}.rs；向量/属性测试 30 个；docs/CRYPTO.md |
| E2 Vault 容器格式 | ⏳ 下一项 | — |

### 已知环境事实
- 代码仓 `github.com/vince6799/passwdCask`（SSH 已推送，remote origin=git@github.com:vince6799/passwdCask.git）；数据仓 `github.com/vince6799/caskdb`（私有，已初始化并推送 README）。
- 本机 Rust 1.100.1 / cargo / clippy / rustfmt 均就绪；无 `gh` CLI；需用户 push 或提供凭据。
- 容器 magic 已从 `PCAS` 改为 `PWCK`。


- 每个任务完成时 push 到 `passwdcask`（origin=`https://github.com/vince6799/passwdCask.git`, 分支 `main`）；本地无凭据时仅 local commit，由用户 push。
- 加密数据仓：`https://github.com/vince6799/caskdb`（要求 private）；默认 vault 路径 `vaults/<vault_id>.cblob`。

## 0. 执行约定（实现阶段遵守）

1. 每个任务以「代码 + 单元测试 + 对应文档小节」为完成定义（DoD）；`cargo clippy -- -D warnings` 与 `cargo fmt --check` 必须通过。
2. 所有 crypto/同步测试用固定向量或 property test，**CI 不访问真实网络**（GitHub/WebDAV 用本地 mock）。
3. 明文、主密码、Secret Key、解密后的 Vault **不得写入日志、SQLite、临时文件或 panic message**；Rust 侧启用 `zeroize` + `secrecy`。
4. 提交信息前缀 `E<epic>-T<task>:`，一个 task 一个或多个原子 commit。
5. 依赖版本先写通当前最新稳定，`Cargo.lock` 入库；每加一个依赖在 `docs/DEPENDENCIES.md` 记一句用途与许可证（`cargo-deny` 检查）。

---

## E0 仓库与工程基线（≈6h，P0）

| ID | 任务 | 交付物 | 验收 / 依赖 | 估算 |
|---|---|---|---|---|
| T0.1 | 建 workspace | `Cargo.toml`（members: passwdcask-core / passwdcask-cli；app 后加）、`rust-toolchain.toml`（stable + rustfmt/clippy）、`.gitignore`、`.editorconfig` | `cargo check` 通过 | 1h |
| T0.2 | core crate 骨架 | `crates/passwdcask-core/{Cargo.toml,src/lib.rs}`，模块占位：crypto/format/vault/totp/generator/session/store/sync/remote | `cargo test` 空测试通过 | 1h |
| T0.3 | CLI crate 骨架 | `crates/passwdcask-cli/`，`[[bin]] name = "passwdcask"` | `passwdcask --version` 输出版本 | 1h |
| T0.4 | 质量门禁 | `.cargo/config.toml`（alias）、`deny.toml`、`Makefile`/`justfile`：`check/test/clippy/fmt/audit` | 本地一条命令跑全量检查 | 1.5h |
| T0.5 | CI | `.github/workflows/ci.yml`：ubuntu/macos/windows 矩阵跑 fmt+clippy+test+deny | PR 上三平台绿 | 1.5h |
| T0.6 | 基础文档 | `README.md`、`LICENSE`（MIT OR Apache-2.0）、`SECURITY.md`、`docs/DEPENDENCIES.md`、`docs/LIMITATIONS.md` 骨架 | 内容占位齐全 | 1h |

## E1 密码学原语与密钥体系（≈26h，P0，里程碑 M1）

> 规范落盘 `docs/CRYPTO.md`。参数（除非用户另行指定）：Argon2id m=64MiB, t=3, p=4, out=32B；salt=account_id(16B)；**Secret Key = 160 bit（20B）→ Crockford Base32 32 字符，4-4-4-4-4-4-4-4 分组**（比 PLAN 的 128bit 更整齐，写进 CRYPTO.md）。

| ID | 任务 | 交付物 | 验收 / 依赖 | 估算 |
|---|---|---|---|---|
| T1.1 | 原语封装 | `core/src/crypto/{mod,kdf,aead,keys}.rs`：Argon2id、HKDF-SHA512、XChaCha20-Poly1305、CSPRNG(`getrandom`)、`secrecy`/`zeroize` 类型；密钥类型实现 `Debug` 脱敏 | 所有密钥新类型有 `ZeroizeOnDrop`；`Debug` 输出 `[redacted]` | 4h |
| T1.2 | KDF 参数与校准 | `KdfParams{alg,m_kib,t,p,salt}`：serde、合法性上下界（m∈[32MiB,1GiB], t∈[1,10], p∈[1,8]）、`calibrate(target_ms=500)` 基准测试函数；参数非法直接拒绝 | 单测覆盖越界拒绝、序列化往返 | 3h |
| T1.3 | account_id / Secret Key | `account_id`=16B CSPRNG；`SecretKey::generate()` 20B；`encode()` Crockford Base32 32 字符分组显示；`parse()` 大小写/连字符容错，带校验位? 否（MVP） | 往返 parse(encode)==原值；错误字符拒绝 | 3h |
| T1.4 | 密钥派生 | `derive_muk(password,&KdfParams,&SecretKey,&account_id)->Muk`；`derive_account_key(&Muk,&account_id)->Ak`；`seal_key/open_key`（用 AK 包裹随机 VK，AAD 绑定） | 同输入派生确定；改任一输入（pw/secret/salt/params）结果不同 | 4h |
| T1.5 | 已知向量与安全测试 | `tests/crypto_vectors.rs`：HKDF RFC5869 case、XChaCha20-Poly1305 draft 向量、Argon2id 固定参数向量、加解密往返 property test、**逐字节篡改拒绝**、AAD 篡改拒绝、nonce 唯一性（1e5 次）、Debug 不泄漏 | `cargo test -p passwdcask-core crypto` 全绿 | 5h |
| T1.6 | 主密码策略 | `crypto/policy.rs`：最小长度 12、常见弱密码黑名单（内嵌 top-2000 小表）、简单评分（长度/字符种类/重复度）；返回 `Weak/Ok(score)` | 单测弱口令被拒、强弱评分区分度 | 2h |
| T1.7 | 文档 | `docs/CRYPTO.md`：密钥层级图、参数、AAD 约定、内存处理、限制 | 与实现逐条对应 | 3h |
| T1.8 | 外部复核材料 | `docs/CRYPTO.md` 中「待复核清单」清单化（算法选择理由、威胁对应） | 可选，人工评审用 | 2h |

## E2 Vault 容器格式 v1（≈18h，P0）

> 落盘 `docs/FORMAT.md`。容器=规范 JSON 文本（字段顺序固定、无多余空白，便于 hash 稳定）。**整包一次 AEAD**（MVP 简化）。

```jsonc
// vault-<vaultid>.cblob（远端与本地库都只存此对象）
{
  "magic": "PWCK", "format": 1,
  "account_id": "hex16", "vault_id": "hex16",
  "seq": 3,                                  // 单调递增，防回退
  "kdf": { "alg":"argon2id","m_kib":65536,"t":3,"p":4,"salt":"hex16" },
  "key_wrap": { "alg":"xchacha20poly1305","nonce":"hex24","ciphertext":"hex" }, // 明文=32B VK；AAD=header_hash
  "payload": { "alg":"xchacha20poly1305","nonce":"hex24","ciphertext":"hex" },
  "prev": "hex32" /* = sha256(前一版本 payload.ciphertext)，首版为 null */
}
// header_hash = sha256(前 6 个字段的规范编码)；payload AAD = header_hash
// rev = sha256(整文件字节)  → 内容地址，可作条件写 token
```

| ID | 任务 | 交付物 | 验收 / 依赖 | 估算 |
|---|---|---|---|---|
| T2.1 | 容器结构 | `core/src/format/container.rs`：结构体、规范序列化（固定顺序、拒绝未知字段/尾随字节）、`header_hash`、`rev` | 序列化确定性：重复 run 字节一致 | 4h |
| T2.2 | SealedVault 编解码 | `container.seal(&Ak,&Vault,seq,prev)` / `open(&Ak)`；版本字段校验；错误类型区分（`BadMagic/BadKeyWrap/BadPayload/Rollback`） | 往返一致；改任意字节→`BadPayload`；错误 key→`BadKeyWrap` | 4h |
| T2.3 | Vault 负载模型 | `core/src/vault/mod.rs`：`Vault{schema,vault_id,name,items,tombstones?}`、`Item{id,category,title,fields,tags,favorite,created_at,updated_at,deleted_at}`、`Field{id,name,kind,value}`、`Category`（Login/Password/SecureNote/CreditCard/Identity/ApiCredential）、`FieldKind`（Text/Concealed/Url/Email/Phone/Date/Totp/Password） | serde 往返；缺失字段给默认值；非法枚举拒绝 | 5h |
| T2.4 | 限制与校验 | 单条上限（字段≤200、附件 JSON 暂不支持、单条目≤100KiB、条目数≤50k、字符串长度上限）；解析器不 panic | fuzz 种子 100 个随机/半结构化输入不 panic（`cargo-fuzz` 目标留 hook） | 2h |
| T2.5 | 固定夹具 | `fixtures/vault_v1_*.cblob` 3 个（1/多条、含 tombstone）、`fixtures/` 读取与 golden 对比测试 | CI 上跨平台一致 | 3h |

## E3 TOTP（≈8h，P0）

| ID | 任务 | 交付物 | 验收 / 依赖 | 估算 |
|---|---|---|---|---|
| T3.1 | otpauth 解析 | `core/src/totp.rs`：`parse_otpauth_uri`（`otpauth://totp/...`，参数 secret issuer account digits period algorithm）；Base32 解码（RFC4648，无 padding 容错）；手动参数构造 | 常见 ial 示例可解析；非法 URL 明确报错 | 2h |
| T3.2 | 编码生成 | HOTP/TOTP 计算（HMAC-SHA1/256/512，digits 6/8，period 30/60），`remaining_seconds(now)` | RFC 6238 附录 B 向量全部命中（T=59 等） | 3h |
| T3.3 | 接线与测试 | `FieldKind::Totp` 值规范：存 `otpauth://` URI 或 `secret=...&issuer=...` 字符串；`TotpView{code,remaining,period}` | 时间注入可测（`now` 参数），跨 period 边界测试 | 2h |
| T3.4 | 文档 | `docs/FORMAT.md` 中 TOTP 字段规范 | — | 1h |

## E4 密码生成器（≈8h，P0）

| ID | 任务 | 交付物 | 验收 / 依赖 | 估算 |
|---|---|---|---|---|
| T4.1 | 随机密码 | `core/src/generator.rs`：`random_password(Policy{len,lower,upper,digit,symbol,exclude_ambiguous,require_each})`；用 `rand` 均匀采样（无模偏） | 属性测试：字符集/长度/必含类满足；1e5 次字符分布无统计异常 | 2.5h |
| T4.2 | 口令短语 | 内置英文词表（EFF large wordlist，CC-BY，注明来源）+ 中文可选词表（简化 2048 词，自建/来源合规）；`passphrase(count,sep,capitalize,add_number)` | 生成可读、组合熵 ≥ 需求 | 2h |
| T4.3 | PIN 与策略模板 | `pin(len)`；`Policy` presets（默认 20 位、PIN 6 位、兼容模式）；强度估计（简单熵计算） | 单测 | 1.5h |
| T4.4 | 文档与测试 | `docs/FORMAT.md` 生成策略说明；`tests/generator.rs` | — | 2h |

## E5 本地存储与会话（≈18h，P0）

> 本地 SQLite **只存密文容器与同步状态**；解锁后 `Vault` 只在内存（`ZeroizeOnDrop` 包装）。

| ID | 任务 | 交付物 | 验收 / 依赖 | 估算 |
|---|---|---|---|---|
| T5.1 | 路径与权限 | `core/src/store/paths.rs`：`dirs` 解析 config/data 目录；Unix 0600/0700 权限设置；`--home` 覆盖便于测试 | 单测目录布局 | 2h |
| T5.2 | SQLite schema | `store/db.rs`：`meta(k,v)`、`blobs(vault_id,rev,seq,source,created_at,bytes,PRIMARY KEY(vault_id,rev))`、`sync_state(vault_id,last_rev,last_seq,remote_kind,remote_json,updated_at)`、`attempts`（失败次数/锁定截止）；`PRAGMA user_version` 迁移框架；rusqlite `bundled` | 建库/迁移幂等；重开库数据在 | 4h |
| T5.3 | 会话与解锁 | `session.rs`：`unlock(password,secret_key,blob)->Session{Ak,Vault,…}`；`lock()` 调用 zeroize；错误计数与退避（5 次失败→延迟 30s 起指数增长，存 DB，重启仍在）；错误信息不带 oracle | 错密码/错 Secret Key 均失败且无差异信息 | 4h |
| T5.4 | 落盘与读取 | `store/vault_store.rs`：保存新容器（seq 增、原子写入事务）、取最新本地容器、取历史 rev（本地保留最近 10 个 blob）、`delete` 只删本地非远端；写前校验 rev | 写入后立即读回可解；事务失败回滚 | 3h |
| T5.5 | 设备配置 | `config.rs`：`DeviceConfig{account_id,vault_id,secret_key?（存 OS keychain / 文件 0600 二选一，默认文件 0600）,remotes[]}`；JSON/TOML；路径 `~/.config/passwdcask/config.toml`；不存主密码 | 无主密码字段；权限 0600 | 2.5h |
| T5.6 | 初始化流程 | `session/init.rs`：`create_vault(password, vault_name)->InitResult{account_id,secret_key,blob,kit}`；写本地 DB、config、Emergency Kit 数据；校验密码强度 | 初始化后可用 Secret Key 重开 | 2.5h |

## E6 同步引擎（≈24h，P0，里程碑 M2）

| ID | 任务 | 交付物 | 验收 / 依赖 | 估算 |
|---|---|---|---|---|
| T6.1 | RemoteStore 抽象 | `core/src/remote/mod.rs`：`#[async_trait] trait RemoteStore { head, get, put(base_rev), list_history? }`；`RemoteHead{rev,seq?,modified_at,size}`；`RemoteError{Conflict,NotFound,Auth,Network,RateLimited,Unsupported,Other}` | 对象安全、可 mock | 2h |
| T6.2 | 远端配置与凭据 | `remote/config.rs`：`RemoteConfig`（LocalFolder{path}/GitHub{owner,repo,path,branch}/WebDAV{url,username}）；凭据只进 keyring（`keyring` crate，service=`passwdcask`）或 env 回退 `PASSWDCASK_GITHUB_TOKEN` / `PASSWDCASK_WEBDAV_PASSWORD`；不写 config 明文 | 配置序列化不含 token；env 回退单测 | 3h |
| T6.3 | 合并算法 | `sync/merge.rs`：`merge(local: &Vault, base: Option<&Vault>, remote: &Vault) -> (Vault, MergeReport)`；规则：item 按 id；同 id 比较 `updated_at`（时钟偏差容忍 ±5min → 判冲突）；`deleted_at` 墓碑优先；真正双改字段级比较出 `conflicts[]` 并保留双份 `conflict_of` 标记字段；结果确定性 | property test：交换 local/remote 结果等价（除冲突标记顺序）；不丢条目 | 6h |
| T6.4 | 同步流程 | `sync/engine.rs`：`sync_once(&store,&mut session, &dyn RemoteStore) -> SyncOutcome{Added,Updated,Deleted,Conflicts,PulledRev,PushedSeq}`；流程：`head`→本地 last_rev 相等则 no-op→远端 seq<本地 last_seq → `RollbackDetected` 中止→`get`+校验 rev=sha256→`open`→merge→若变更则 `seq+1, prev=旧payload hash` seal→`put(base_rev=head.rev)`；409/Conflict → 重拉重试 ≤3 次后报 `ConflictExhausted`；网络失败保留本地变更待下次 | mock store 全场景测试 | 6h |
| T6.5 | 回退与篡改检测 | 远端 rev 不符/seq 回退/prev 链断裂（`prev != sha256(上一版 payload)` 且无法取到上一版时仅范围内检查：可选，MVP 检查 seq 单调+rev 匹配），返回明确错误码 | 单测：篡改某字节→失败；seq 回退→`RollbackDetected` | 2h |
| T6.6 | 历史 | `list_history` 默认返回最近 5 个 rev 元数据；本地回滚（选本地已存 blob 重新 seal 为 seq+1）API `restore_rev` | 可回滚到旧版本且再同步成功 | 2h |
| T6.7 | 同步测试套件 | `tests/sync_props.rs`：并发编辑、离线 7 天、删除vs编辑、乱序同步、幂等（重复 sync 无变更） | 全部绿 | 3h |

## E7 RemoteStore 实现（≈16h，P0）

| ID | 任务 | 交付物 | 验收 / 依赖 | 估算 |
|---|---|---|---|---|
| T7.1 | 通用一致性测试 | `core/src/remote/conformance.rs`：对一个 `RemoteStore` 工厂跑 CRUD/条件写冲突/不存在/历史语义 | 后续三实现共用 | 2h |
| T7.2 | LocalFolderStore | `remote/local_folder.rs`：目录 `passwdcask/vault-<id>.cblob`；原子写（tmp+rename+fsync）；条件写用 `.lock`（`fs2` 独占锁或 `O_CREAT|O_EXCL`）+ 锁内比对当前 rev==base_rev；rev=sha256(bytes)；`head` 无文件返回 NotFound | 通过 conformance；双进程并发写只有一方成功 | 4h |
| T7.3 | GitHubStore | `remote/github.rs`：细粒度 PAT；`GET /repos/{o}/{r}/contents/{path}?ref={branch}`（返回 sha 作 rev）；`PUT` 带 `sha`=base_rev（**条件写**）；>1MB 时走 Git Data API（POST /git/blobs → ref 校验 → trees → commits → PATCH ref，ref 更新前二次校验 head，冲突返回 Conflict）；错误映射（401/403→Auth，404→NotFound，409/422→Conflict，429→RateLimited 读 Retry-After）；指数退避重试 3 次；支持自定义 API base（便于 mock / GHE）；`default_preset()`：owner=`vince6799`, repo=`caskdb`, branch=`main`, path=`vaults/<vault_id>.cblob` | 基于 `wiremock` 的离线集成测试覆盖：首次写、条件写冲突、大文件路径、重试 | 6h |
| T7.4 | WebDavStore | `remote/webdav.rs`：`HEAD/PROPFIND/GET/PUT`；ETag 作 rev；`PUT` 带 `If-Match: <etag>`（新建用 `If-None-Match: *`）；`MKCOL` 建目录；Basic Auth；301/307 重定向处理；错误映射 | `wiremock` 离线测试覆盖条件写/ETag 变化/404 | 4h |

## E8 CLI `passwdcask`（≈20h，P0，里程碑 M3）

> 所有命令：主密码从 tty 无回显输入（`rpassword`，env `PASSWDCASK_PASSWORD` 仅在显式 `--allow-env-password` 时可用）；Secret Key 默认读 config；`--json` 输出机器可读；`--home <dir>` 隔离测试。

| ID | 任务 | 交付物 | 验收 / 依赖 | 估算 |
|---|---|---|---|---|
| T8.1 | 参数框架与全局配置 | `cli/src/main.rs`：clap derive，全局 `--home/--json/--verbose`，退出码约定（0 ok / 2 usage / 3 auth / 4 conflict / 5 network）；错误输出不泄漏密钥 | `passwdcask --help` 全命令可读 | 2h |
| T8.2 | init + emergency-kit | `init`（交互主密码两次+强度校验+生成 Secret Key 展示并要求输入确认"已保存"→写 kit 文件 `passwdcask-emergency-kit-<vault>.txt`+`.html`）；`emergency-kit` 重新导出（需解锁） | 脚本化（stdin/flag）可测；kit 含 account_id/secret/恢复步骤/不含主密码 | 4h |
| T8.3 | CRUD | `list`（分类/标签/搜索过滤，默认隐藏 concealed）、`show <id|title>`（默认掩码，`--reveal` 才显示）、`add`（`--category/--title/--field name=kind:value` 可多次，含 `--generate`）、`edit`、`rm`（软删 tombstone）、`search` | 每条命令测试：增删查改+软删在 list 不可见但导出可见 | 5h |
| T8.4 | gen / totp | `gen [--preset|--len ...]` 输出明文到 stdout（可 `--copy` 调 arboard 并 10s 后清除，尽力而为）；`totp <item>` 显示 code+剩余秒（非交互每 1s 刷新或 `--once`） | 单测+手工验证 | 2h |
| T8.5 | 同步与远端配置 | `config remote add --kind local|github|webdav ...`、`config remote list/rm`、`sync [--remote <name>] [--dry-run]` 输出 merge report 表；冲突时非 0 退出码并列出冲突条目 | 两个 home 目录指向同一本地远端目录完成双向同步测试 | 4h |
| T8.6 | export / import | `export --encrypted <file>`（直接拷容器+kit 说明）；`export --csv <file>`（强提示：需要 `--i-understand-plaintext-risk`+二次确认）；`import --csv <file>`（通用列 title/username/password/url/notes + 1Password/Bitwarden/Chrome CSV 列名映射）逐条重加密 | 导入 5 条 CSV 后用 list 可见；错误行出报告不中断 | 2h |
| T8.7 | 集成测试与文档 | `tests/cli_e2e.rs` 用临时 HOME + 假 tty 跑全流程：init→add×20→sync→第二 home 同步→show→totp→export→恢复；`docs/CLI.md` 全命令手册+示例 | 端到端绿 | 1h |

## E9 Emergency Kit（≈4h，P0）

| ID | 任务 | 交付物 | 验收 / 依赖 | 估算 |
|---|---|---|---|---|
| T9.1 | 生成器 | `core/src/kit.rs`：`render_text(account_id, secret_key, vault_info, remote_hint)`、`render_html()`（自包含、可打印、无外链）；包含：Secret Key（4 组展示 → 8 组）、account_id、恢复步骤、警告（不存主密码、别放邮箱同目录） | 内容固定模板可快照测试 | 2h |
| T9.2 | 恢复验证 | 新 home 仅有 kit + 远端 blob → `passwdcask init --restore` 或 `passwdcask unlock` 指定 kit 导入后能解密全部条目 | e2e 测试：全新目录恢复成功 | 2h |

## E10 GUI（Tauri 2 + React + TS，≈30h，P0，里程碑 M4）

> 约束：明文只在 Rust 侧内存；前端只拿渲染所需字符串；**不写 localStorage/IndexedDB**；CSP 严格；release 关闭 devtools。

| ID | 任务 | 交付物 | 验收 / 依赖 | 估算 |
|---|---|---|---|---|
| T10.1 | 脚手架 | `apps/passwdcask-app/`：Tauri 2 + Vite + React + TS；`src-tauri` 依赖 core；commmand 层文件；capabilities 最小权限（clipboard/dialog/fs 仅 scoped）；CSP | `cargo tauri dev` 起窗口 | 3h |
| T10.2 | IPC 接口层 | `src-tauri/src/commands.rs`：`init_vault/unlock/lock/status/list_items/get_item/save_item/delete_item/generate/totp_now/sync_now/set_remote/test_remote/export_kit/copy_field/reveal_field/remote_list/restore_rev`；错误码 → 前端可读结构 `{code,message}`；会话状态 `Mutex<Option<Session>>` | TS 侧类型自动生成（specta 或手写 d.ts 同步） | 4h |
| T10.3 | 首次运行向导 | 解锁前引导：创建 vault（主密码+强度条+确认）→ 展示 Secret Key + 强提示 + 下载 Emergency Kit（弹保存对话框）→ 勾选已保存 → 进入 | 全流程可走通 | 4h |
| T10.4 | 解锁页 | 主密码输入 + Secret Key（默认预填设备配置，可切"使用其他 vault"）；失败退避倒计时；锁定后回此页 | 错密码显示延迟；成功进主界面 | 2.5h |
| T10.5 | 条目列表与搜索 | 侧栏分类/标签/收藏筛选；搜索框本地过滤（标题/字段/URL，明文在内存）；空状态；列表项显示图标/标题/副标题（非隐藏字段） | 20 条数据流畅（<100ms） | 4h |
| T10.6 | 条目详情与编辑 | 字段按 kind 渲染（concealed 掩码+眼睛切换；URL 可点开系统浏览器带确认；TOTP 显示码+倒计时圈）；复制按钮（Rust 写剪贴板并 10s 后自动清除，仅当剪贴板仍是我们写的值）；编辑/新建/软删；未保存改动提示 | 复制 10s 后剪贴板变化；编辑保存后 `updated_at` 更新 | 6h |
| T10.7 | 生成器弹窗 | 密码/口令短语/PIN tab，选项联动、强度条、一键复制/填入表单 | 与 core 参数一致 | 2.5h |
| T10.8 | 设置 | 远端后端管理（Local 目录选择器 / GitHub owner+repo+path+branch+token（密码框）/ WebDAV url+user+password）、"测试连接"、手动同步+合并报告弹窗（新增/更新/删除/冲突列表）、启动同步开关、自动锁定时长（5/15/30/60/never）；token 走 keyring 由 Rust 处理，前端不落盘 | 配置后 sync 成功；冲突有可视化 | 4h |
| T10.9 | 视觉与主题 | 自有设计 token（不参考/不复制 1Password 素材）：色板、字体栈、间距、圆角；浅/深色切换；图标 SVG（匣+锁意象占位）；zh-CN 文案 + en 兜底 | 双主题截图 | 2.5h |
| T10.10 | 状态与错误 | zustand store、toast、全局错误边界、锁屏覆盖层 | 无明文进 devtools 存储 | 2h |
| T10.11 | 前端测试 | vitest 纯函数/组件测试；手动 e2e 清单 `docs/TESTPLAN.md` | 组件关键路径覆盖 | 2h |
| T10.12 | 安全配置收尾 | release 关闭 devtools、禁止外部导航、CSP 校验、capabilities 最小化审查 | 审查记录 | 1h |

## E11 打包与五端产出（≈22h，P1，里程碑 M5）

| ID | 任务 | 交付物 | 验收 / 依赖 | 估算 |
|---|---|---|---|---|
| T11.1 | 应用标识与图标 | 统一 bundle id `app.passwdcask.{desktop,ios,android}`、版本 0.1.0；由一份 SVG 生成全平台图标/启动图 | 各平台图标尺寸齐全 | 2h |
| T11.2 | 桌面三端构建 | `tauri.conf.json` bundle 配置；GitHub Actions `release.yml`（tag 触发）：macos(dmg, universal)、windows(msi)、linux(AppImage+deb)；产 sha256 清单 | 三端产物可下载并启动 | 5h |
| T11.3 | Android | `tauri android init`；minSdk、权限清单（仅网络+文件选择所需）；debug/release apk 签名文档（keystore 不入库）；本地构建成功 | apk 在模拟器/真机装上，能解锁+同步+复制 | 5h |
| T11.4 | iOS | `tauri ios init`；Xcode 项目配置、Info.plist、最低 iOS 版本；**如实说明：TestFlight/真机安装需 Apple Developer 账号与证书，若无账号则交付可编译工程 + xcodebuild 模拟器运行** | 模拟器可运行；有账号时出 ipa 流程文档 | 5h |
| T11.5 | 移动端适配 | 安全区、软键盘挤压、触屏目标尺寸、移动端 `LocalFolder` 默认用 app 私有目录（"本地文件夹"语义改为导出/导入路径选择）；无桌面快捷键依赖 | 手机竖屏基本流程通 | 2.5h |
| T11.6 | 发布检查单 | `docs/RELEASE.md`：各端签名/公证待办（Windows 代码签名、macOS notarization、iOS 证书）、校验、回滚 | 清单可勾选 | 2.5h |

## E12 QA、安全与文档（≈14h，P0，里程碑 M6）

| ID | 任务 | 交付物 | 验收 / 依赖 | 估算 |
|---|---|---|---|---|
| T12.1 | 验收脚本 | `docs/ACCEPTANCE.md` 对照 PLAN §11 四条逐条给操作步骤+预期：20 条跨设备、错 Secret Key、翻转字节、回退检测、离线合并、5 次失败退避、内存无明文检查 | 本地执行全过 | 3h |
| T12.2 | 模糊与静态检查 | `cargo-fuzz` targets：容器解析、otpauth 解析、CSV 导入；`cargo audit`+`cargo deny` 无高危；日志审计 grep 确认无 secret 打印 | fuzz 跑 10min 无 crash | 3h |
| T12.3 | 测试计划 | `docs/TESTPLAN.md` 单测/property/e2e/手工四层清单 | 与 CI 对应 | 2h |
| T12.4 | 文档定稿 | README（是什么/不是什么/限制）、`docs/CRYPTO.md`、`FORMAT.md`、`SYNC.md`、`CLI.md`、`SECURITY.md`（未审计、勿作唯一副本、报告渠道）、`LIMITATIONS.md`、`DEPENDENCIES.md` | 全部存在且与实现一致 | 4h |
| T12.5 | Backlog 固化 | `docs/BACKLOG.md`：Phase 2+ 标题级（扩展/MV3、自动填充、Passkey、附件、分享/团队、Watchtower、历史版本 op-log 化、导入 1pux/KDBX、服务端、SSO、S3、生物识别、混淆/代码签名、外部密码学审计等）+ 各自前置依赖 | 存在 | 2h |

---

## 里程碑与关键路径

| 里程碑 | 内容 | 截止条件 | 累计估算 |
|---|---|---|---|
| M1 | E0 + E1 + E2 | 密钥体系+容器有向量+golen 测试 | ~50h |
| M2 | E5 + E6 | 本地库 + merge + sync+mock 测试 | ~92h |
| M3 | E3 + E4 + E7 + E8 + E9 | CLI 端到端可用，双 home 目录同步通过 | ~150h |
| M4 | E10 | GUI 桌面可日常使用 | ~180h |
| M5 | E11 | 五端产出（iOS 视账号） | ~202h |
| M6 | E12 | 验收脚本全过+文档定稿 | ~216h |

关键路径：T1.4/T1.5 → T2.2 → T5.2/T5.3 → T6.3/T6.4 → T7.2 → T8.5。GUI 可与 E7/E8 并行，但 T10.2 依赖 T5/T6 接口稳定。
**若必须 3 周内完成**：砍 T11.4（iOS 交付可编译工程不打包）、T12.2 fuzz、T10.11、并压缩 E11 到仅 msi+dmg+AppImage+apk（≈省 30h）。

## 待确认的默认决策（请逐条确认或改）

1. **Secret Key 长度**：160 bit（20B，32 字符 8 组展示）替代 PLAN §4 的 128 bit，理由是分组整洁、仍远超安全需求。
2. **容器编码**：规范 JSON 文本（人可读、hash 稳定）而非 CBOR；payload 整包一次 AEAD，不做字段级加密（MVP 简化；升级路径已留 `format:1`）。
3. **MVP 不做设备签名/OPAQUE/服务端**：远端回退防护用 `seq` 单调 + `rev=sha256(文件)` + 本地 `last_seq` 记忆；设备签名与 op-log 化放入 backlog。是否接受？
4. **凭据存放**：GitHub PAT / WebDAV 密码进 OS keyring（无 keyring 的 Linux 环境 fallback 到 0600 文件并提示）；CLI 允许 env 覆盖但需显式 `--allow-env-password`。
5. **许可证**：代码 MIT OR Apache-2.0；内置英文词表用 EFF（CC-BY 3.0，注明）；中文词表自建/或找合规来源（TODO 确认）。
6. **iOS 交付形态**：无 Apple 开发者账号时只交付可编译工程+模拟器运行；有账号再出 TestFlight。
7. **GUI 范围**：仅 zh-CN 主文案 + en 兜底；深/浅主题；不做托盘/Quick Access/浏览器扩展。
8. **是否把 S3 实现放进 MVP**：默认不放（仅 trait 兼容，留待 Phase 2）。

---

## Backlog（Phase 2+ 仅标题，细节待另拆）

- M4 自动填充全链：MV3 扩展（填充/保存/更新/域名匹配 eTLD+1 安全用例）、桌面 Quick Access、iOS AutoFill Credential Provider、Android AutofillService
- 多用户/团队/共享、条目分享链接、家庭恢复代理
- 服务端（账户/OPAQUE/设备审批/审计）与官方托管
- 加密 op-log 同步 + 快照 compaction（替代整包）
- Passkey/WebAuthn、SSH agent、开发者 CLI 注入、Service Account
- Watchtower（HIBP k-匿名）、历史版本 UI、附件
- 导入：1pux / Bitwarden JSON / KDBX4 / LastPass CSV
- 生物识别解锁（Touch ID / Windows Hello / Android BiometricPrompt）
- SSO/SCIM、审计导出、自托管发行、S3 后端
- 代码签名/公证/可复现构建/外部密码学审计
