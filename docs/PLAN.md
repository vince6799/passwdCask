# passwdCask — 产品功能规划 v0.1

> 定位：零知识、端到端加密的密码与密钥管理器。对标 1Password 的能力与体验，但**独立品牌、独立代码、独立 UI/图标/文案**（不复制其任何美术资源、商标、专有格式实现细节）。

## 1. 命名

### 定名（终稿，2026-12-24 改名）

| 用途 | 名称 | 说明 |
|---|---|---|
| 短品牌（展示/图标/宣传） | **passwdCask** | `passwd`（Unix 语义里的 password）+ `Cask`；品牌视觉只用这一个名 |
| CLI 可执行文件名 | `passwdcask` | 全小写 |
| 仓库 / 包 / 域名 | `passwdcask` | 代码仓 `github.com/vince6799/passwdCask`（需用户将原 `passCask` 改名或新建）；域名 `passwdcask.com` / `passwdcask.app`（需注册商确认） |
| 核心 crate | `passwdcask-core` | Rust、无 UI 依赖 |
| CLI crate | `passwdcask-cli`（bin = `passwdcask`） | |
| GUI | `passwdcask-app` | Tauri 2，一套前端五端 |
| bundle id | `app.passwdcask.desktop` / `.ios` / `.android` | |
| 容器 magic | `PWCK` | 旧 `PCAS` 已弃用 |
| 后续 | `passwdcask-extension`、`passwdcask-server`、`passwdcask-mobile` | |

- 商标注意：`PASS` / `PASSWD` / `PASSWORD` 均为描述性词，显著性弱；注册以 **passwdCask** 组合图/文字申请，图形与图标突出 C 与匣子意象。
- 规范：代码、文件名、路径一律小写 `passwdcask`；品牌展示写 `passwdCask`；**旧名 `passCask` / `passwordCask` 不再使用**。
- 仓库根目录：`/Volumes/DATA/project/passwdcask`。
- 备份：`pwdCask` 已被否决（Unix 中 `pwd` = print working directory，歧义）。

#### 历史候选（已弃用，仅记录）

| 候选项 | 中文名 | 词源与意象 | 优点 | 风险点 |
|---|---|---|---|---|
| **Cask** | 秘匣 | 藏物的木桶/酒桶 | 短、硬朗、可做动词化品牌 | cask.com 已被占；与 Homebrew Cask 撞生态词 |
| **Coffer** | 宝匣 | 中古保险柜/雕饰宝箱 | 语义精准、气质高级 | 发音双音节偏长 |
| **Sesame** | 芝麻 | "芝麻开门" | 记忆度极高、有故事性 | 已有同名小产品，需检索 |
| **Tumbler** | 锁芯 | 弹子锁的锁芯 | 双关（锁芯+容器） | 有酒具/保温杯品牌 |
| **Ward** | 守 | ward = 锁内防撬闩 + 守护 | 极短、4 字母、陌生感好 | word 一词联想弱 |
| **Locket** | 吊坠匣 | 贴身小盒 | 温润、家庭感 | 偏女性向、已有同名应用 |
| **Vessel** | 器 | 容器/舟 | 简洁国际化 | 大词，商标拥挤 |
| **Hush** | 缄 | 嘘/缄默 | 双关「沉默的密码」 | 词太常见 |

定名评估标准：4–7 字母、非通用词、可注册 `.app/.com`、App Store / Google Play / npm / crates.io 无重名。

## 2. 目标与非目标

### 目标
1. **零知识**：服务端永远拿不到明文、主密码、解密后的密钥。
2. **全平台覆盖**：桌面（macOS/Windows/Linux）、浏览器扩展、移动、CLI、Web。
3. **自动填充体验接近 1Password**：内联菜单、键盘 Quick Access、生物解锁。
4. **可靠的同步与版本历史**，支持离线使用。
5. **可自托管**，同时提供官方托管服务。

### 非目标（v1 不做）
- 企业 SSO/SCIM、审计 SIEM 集成（v3）
- 硬件钱包/Passkey 全链路（v2 起）
- 原生 iOS/Android 双端各自从零写的 UI（先用共享层）

## 3. 威胁模型（Crypto 设计的前提）

要防的：
- 服务端数据库/对象存储被拖库 → **密文 + 无法离线爆破**（Argon2id + Secret Key 双因子派生）
- 服务端被攻陷后主动作恶 → 客户端验证签名/公钥、透明度日志（可选）
- 网络中间人 → 强制 TLS + 证书固定（移动端）
- 本地设备被他人短暂使用 → 自动锁定 + 生物识别 + 内存清零
- 本地磁盘/备份/配置/日志/临时文件/崩溃转储/WebView 存储被读取 → **默认禁止敏感数据明文落盘**（见 7.4），持久化只存 AEAD 密文与非密元数据，显式明文导出需二次确认与强提示
- 恶意网页窃取填充 → 严格按 eTLD+1 匹配、不在 iframe 中填充、防点击劫持
- 剪贴板嗅探 → 剪贴板自动清除、标记为"机密"类型
- 供应链/恶意更新 → 代码签名、可复现构建、更新签名校验

不防（要写进文档）：已 root/jailbreak 的设备、运行时内存读取、被胁迫交出主密码（可用 duress/Travel Mode 缓解）。

## 4. 密钥体系（Key Hierarchy）

```
用户主密码 + 账号邮箱 + 本地随机 Secret Key(128bit, 存在 Emergency Kit)
        │
        ├─ KDF: Argon2id(pwd, salt=email||account_id, m=64MB, t=3, p=4, out=256bit)
        │        → 本地只用于"解密主密钥"和"派生认证密钥"
        │
        ├─ Auth: OPAQUE（或 SRP-6a）——服务端只存验证器，永不见密码
        │
        └─ Master Unlock Key (MUK) = HKDF(KDF_out, secret_key)
                 │
                 ├─ Account Key(AK) = HKDF(MUK, "account-key")  // 账户级根密钥
                 │       └─ Vault Key(VK) = 随机 256bit，被 AK 包裹(AEAD)
                 │               └─ Item Key(IK) = 随机 256bit，被 VK 包裹
                 │                       └─ Field/附件密文 = XChaCha20-Poly1305(IK, nonce, aad=item_id+field_id+version)
                 └─ Session/Device Key：设备私钥(Sign/ECDH)用于设备审批与新设备登录
```

要点：
- **Secret Key** 是 1Password 式"第二把钥匙"：只在本机与 Emergency Kit，服务端只存其 hash 用于校验。掉主密码也需 Secret Key 才能解密，掉 Secret Key 需主密码。
- 算法栈：Argon2id（KDF，参数随设备能力自适应并写入密文头）；HKDF-SHA512；XChaCha20-Poly1305（AEAD，256bit 随机 nonce，冲突概率可忽略）；Ed25519（设备签名）；X25519（设备间密钥协商/共享包裹）；HMAC-SHA1/SHA256（TOTP）。
- 所有密文头带 `v`（版本）、`kdf`参数、`alg`，为算法升级留路。
- 密钥轮换：改主密码只需重包裹 AK（不重加密数据）；改 Secret Key 同；清空"已泄露项"用 item key rewrap。
- 内存安全：Rust `secrecy`/`zeroize`，锁定即清空；不写 swap（mlock 或按需）；不落日志；`Debug` 实现脱敏。
- 新设备加入：主密码 + Secret Key + **已有设备审批**（邮件/设备内确认码）或 Emergency Kit 自助恢复。

## 5. 数据模型（服务端只见密文）

| 实体 | 关键字段 |
|---|---|
| `Account` | id, email, kdf_param(头), auth_verifier(OPAQUE), secret_key_hash, created_at, plan |
| `User` | id, account_id, display_name, pubkey(Ed25519), enc_private_key, role |
| `Device` | id, user_id, name, pubkey, 设备状态(trusted/pending), last_seen, ip/ua 摘要 |
| `Vault` | id, account_id, owner, enc_vault_key, permissions, name_enc |
| `VaultMember` | vault_id, user_id, role(owner/editor/viewer), wrapped_vault_key |
| `Item` | id, vault_id, category, key_version, enc_blob(含全部字段), rev, updated_at, deleted_at, prev_version_id |
| `ItemHistory` | item_id, rev, enc_blob, editor_id, ts（保留 N 个版本/90 天） |
| `Attachment` | id, item_id, enc_meta, object_key, size_cipher, sha256_cipher |
| `Share` | id, item_id, enc_item_key_for_sharee, expire_at, max_views, one_time |
| `AuditEvent` | id, account_id, actor, action(login/item_edit/share/...), device_id, ts, meta_enc |

冲突处理：每个 Item 有 `rev`（服务端单调递增）+ 客户端 `base_rev`。同步时 rev 不匹配 → 服务端返回两条密文，客户端解密后做**字段级三方合并**（本地 base 版本参与），冲突字段保留双份并提示用户选择。附件/大文件走对象存储预签名 URL，分片加密上传。

## 6. 功能模块清单（含优先级）

### M1 账户与安全（P0）
- 注册：邮箱 → 生成 Secret Key → **强制下载 Emergency Kit（.pdf/.txt + QR）**
- 登录：OPAQUE 认证 → 本地派生解锁 → 可选生物识别缓存（Keychain/Keystore 包裹 MUK）
- 新设备审批、设备列表与远程登出
- 自动锁定（超时/休眠/切屏/浏览器空闲）、强制锁定快捷键
- 改主密码、轮换 Secret Key、账号恢复

### M2 保险库与条目（P0）
- 内置分类：Login、Password、Secure Note、Credit Card、Identity、API Credential、SSH Key、Software License、Database、Passkey（v2）
- 字段类型：文本、隐藏(concealed)、URL、邮箱、电话、日期、一次性验证码(TOTP)、密码、文件附件
- 自定义字段、标签、收藏、归档、回收站（30 天）
- 搜索（本地解密后全文索引，仅内存/加密索引）、排序、筛选
- 条目历史版本与恢复
- 富文本备注、Markdown 安全渲染（禁外链自动加载）

### M3 密码生成与工具（P0）
- 随机密码（长度/字符集/排除易混字符/可发音）
- 口令短语（EFF wordlist，本地化中文词表可选）
- PIN、自定义策略模板、批量替换弱密码（v2）
- 密码强度估计（zxcvbn 类）
- 内置工具：TOTP 生成器、SSH key 生成、UUID/随机串

### M4 自动填充（P0，体验核心）
- 浏览器扩展（MV3，Chrome/Edge/Firefox/Safari）
  - 页面内联菜单、键盘快捷键（⌘\\ / Ctrl+\\）填充
  - 保存/更新提示（检测提交响应）、密码修改检测
  - 严格域名匹配（eTLD+1 精确/子域策略）、iframe 拒绝、不填隐藏字段
  - 扩展不联网：所有加解密在扩展内，通过本机 IPC 或直连 API（仅密文）
- 桌面 Quick Access（全局快捷键浮层，搜索 + 复制/填充）
- 系统级自动填充：macOS/iOS AutoFill Credential Provider；Windows 无障碍/UI Automation；Android AutofillService
- CLI 注入（`passwdcask inject` / 模板渲染）与 SSH agent

### M5 安全监控 Watchtower（P1）
- 弱密码 / 重复使用 / 已泄露（HIBP k-匿名，`/range/[prefix]` 仅发 hash 前 5 位）
- 无 2FA 项、过期项、不安全 URL（http）
- 报告按严重度排序，一键跳转修复
- 全部在本地计算，结果不上传

### M6 同步与共享（P1）
- 离线优先（本地加密库 + 同步队列），增量同步（游标/游程）
- 条目/保险库共享：家庭成员、团队角色（Owner/Editor/Viewer）
- 单条分享链接（加密 item key 放 URL fragment，服务端不可见；过期/次数限制）
- 家庭代理人（Family Organizer）应急恢复流程

### M7 导入导出（P1）
- 导入：1Password（.1pux / CSV 通用字段）、Bitwarden JSON、LastPass CSV、KeePass KDBX4（只读）、Chrome/Edge/Safari CSV
- 导出：加密备份（Cask Backup 格式，可用 Emergency Kit 恢复）、CSV（强提示明文风险）
- 导入时逐条重加密、重复检测、报告导入失败清单

### M8 开发者与高级（P2）
- CLI 完整能力（CRUD、生成、TOTP、注入、SSH agent）
- Service Account / API Token（scoped，仅能读指定保险库，密文在服务端二次包裹）
- Secrets 注入到 CI（GitHub Actions / GitLab）
- 开发模式本地 vault（不建账号可用）

### M9 团队与合规（P3）
- 管理员控制台：席位、策略（主密码强度、锁定时间、禁用导出）、用量
- SSO（OIDC/SAML）+ SCIM 预留
- 审计日志导出、法定保留
- 服务端可自托管（Docker Compose / Helm）、数据驻留区域选择
- 合规目标：SOC 2 / ISO 27001（长期），GDPR 数据主体权利

### M10 Passkey（P2）
- 存储与同步 WebAuthn 凭证（FIDO2 resident credential）
- 作为平台认证器（Chrome/macOS/iOS 的 credential provider 接口）
- 签名计数、备份标志（BE/BS）正确实现

## 7. 技术选型建议

### 7.1 五端覆盖策略（Linux / Windows / macOS / iOS / Android）

原则：**一套 Rust 核心 + 一套 UI，不做五份重写。**

| 层 | 选型 | 说明 |
|---|---|---|
| 核心库 `passwdcask-core` | Rust（无 UI 依赖） | 加密、KDF、vault 模型、同步合并、导入导出、TOTP、生成器；`no_std` 友好、零化可控 |
| 跨端绑定 | **UniFFI**（Swift/Kotlin 绑定）| iOS 用 Swift，Android 用 Kotlin 调核心；桌面与 CLI 直接链接 |
| 统一 UI | **Tauri 2（同一前端、原位打包五端）** | 桌面三系统成熟；Tauri 2 移动端支持 iOS/Android，前端复用 React+TS |
| 备选 UI | SwiftUI / Jetpack Compose + Dioxus(RS) | 若 Tauri 移动端在生物识别、文件选择等处不够顺手，iOS/Android 可退到原生壳，核心与逻辑不变 |
| 自动填充 | 各平台原生模块（后置） | 桌面用辅助功能/输入法桥，iOS 用 AutoFill Credential Provider（需 Swift 扩展），Android 用 AutofillService（Kotlin），浏览器用 MV3 扩展 |
| 服务端 | Rust（axum）或 Go | **只做密文存储与认证**，仅托管模式需要，MVP 可完全不要 |
| 本地存储 | SQLite（仅存密文 blob / 索引，密钥不落盘） | 明文只存在于解锁后的内存会话 |

结论：**Rust 是可行的**，但「Rust 写全部 UI 到五端」现在仍不成熟；正确切法是 Rust 核心占 80% 逻辑、UI 走 Tauri 2 统一壳、移动端系统扩展（自动填充）用原生。

### 7.2 存储后端抽象（可插拔）

```rust
trait RemoteStore {                    // 同步层唯一依赖
  async fn head(&self) -> Result<RemoteHead>;            // 远端版本/etag
  async fn get(&self, rev: &str) -> Result<VaultBlob>;    // 取密文
  async fn put(&self, base: &str, blob: &VaultBlob, msg: &str) -> Result<RemoteHead>; // 条件写
  async fn list_history(&self) -> Result<Vec<RemoteHead>>; // 可选：服务端历史
}
```

统一模型：**远端存的是「加密后的 vault 文件」**，与本地数据库解耦。启动 → 拉远端密文 → 与本地密文库比对 → 更新本地 → 用户输入主密码 + Secret Key（或生物解锁）→ 内存解密 → 读条目。

**长期候选的远程保存方式**

> 原则：远程目标由用户自行配置；产品不内置任何账号、仓库或路径默认值。`caskdb` 仅作为开发期手动联调示例（见下），不是产品默认存储。

**已确认决策（2026-12-29）**：

1. **用户自配 GitHub 定案**：MVP-0 唯一 Git 后端为 GitHub 私有仓库（用户填 owner/repo/branch/path 与 PAT），无内置默认仓库/账号。
2. **预留 GitLab/Gitea 通用配置**：Git 远端配置结构预留 `provider`（GitHub / GitLab / Gitea）与 `api_base`（可选）+ owner/repo/branch/path 等通用字段；MVP-0 只实现 GitHub 适配器，其他 provider 在配置/构造阶段明确提示未实现（`Unsupported`），后续新增适配器不改配置与存储格式。
3. **消费级网盘**：现阶段不接原生 API，官方方案为「同步文件夹 + LocalFolder」（用户用网盘的桌面/移动客户端同步本地文件夹）；Google Drive/OneDrive/Dropbox/iCloud 的原生 OAuth API 仅放长期路线。
4. **远端数量**：每个 vault 当前只允许绑定 **1 个 remote**；配置结构保留 `remotes[]` 列表以便后续扩展「主 + 备（镜像恢复）」，MVP-0 不做自动双写/多主并发。

| 方式 | 条件写与并发 | 认证与配置 | 优点 | 风险/限制 | 阶段建议 |
|---|---|---|---|---|---|
| **LocalFolder**：本机目录 / NAS 挂载 / iCloud·OneDrive·Dropbox 等「同步文件夹」 | 同目录 `.lock` 独占锁 + 锁内比对 `rev == base_rev`；tmp+fsync+rename 原子写 | 本地路径/目录权限；Unix 0700/0600 | 零服务依赖、离线优先、桌面三端通用；同步盘可复用现有客户端 | 跨设备同步文件夹没有原子 CAS，可能产生冲突副本；NFS/SMB 锁语义不一致；移动端需 app 私有目录 + 导入导出 | **MVP-0** |
| **WebDAV**（Nextcloud / ownCloud / 其他自托管） | `ETag` + `If-Match` / `If-None-Match`（`MKCOL` 建目录） | URL + 用户名 + app password（进 keyring）；TLS | 可自托管、无厂商锁定、权限可收窄 | 各实现 ETag/条件写语义有差异，部分服务端不支持条件写需返回 `Unsupported`；自签证书与移动端配置体验一般 | **MVP-0** |
| **Git 私有仓库**（MVP 仅 GitHub Contents/Blob API 适配器；配置预留 GitLab/Gitea 的 `provider`/`api_base`） | 小文件（≤1MB）PUT 带 `sha` 做 CAS；大文件走 Git Data API（blob→tree→commit→ref，以 base commit 作 parent 或二次校验防竞态） | 用户配置 owner/repo/branch/path；细粒度 PAT（仅 contents 读写）进 keyring；仓库必须私有 | 开发者熟悉、自带提交历史、可审计 | 1MB 分界与 API 复杂度、rate limit；Git 历史永久保留旧密文；仓库误设为公开的风险；移动端 token 体验一般 | **MVP-0（仅 GitHub 实现，用户自配）** |
| **S3 兼容对象存储**（AWS S3 / R2 / MinIO / B2 / OSS 等） | 新版 S3 逐步支持条件写（`If-None-Match` / `If-Match`），各兼容服务差异大；需能力探测，不支持时返回 `Unsupported`；可用对象版本/生命周期辅助历史与恢复 | endpoint + bucket + access key/secret 或临时凭证；权限收窄到单桶/单前缀 | 对象语义可靠、多端/自动化友好、版本与生命周期成熟 | 配置门槛与成本概念；条件写兼容性需逐后端验证；密钥管理要求高 | Phase 2+（MVP-0 按既有默认决策「S3 不进 MVP，仅留 trait 兼容」） |
| **消费级网盘原生 API**（Google Drive / OneDrive / Dropbox / iCloud Drive） | 条件写/修订号语义各异，跨设备冲突处理复杂 | OAuth + refresh token，各平台 SDK/应用审核/商店配置差异大 | 普通用户最熟悉、触达广 | 集成与维护成本高、移动端授权与审核复杂；客户端可能扫描/压缩文件（仍必须整体加密） | 长期（原生 OAuth API 不进近期）；**现阶段用「同步文件夹 + LocalFolder」** |
| **passwdCask 官方/自托管服务端** | 可自设计条件写、版本、审计与共享 | 未来账号体系（OPAQUE/设备审批等） | 体验最好，可支持共享/团队/审计 | 超出 MVP 的「无服务端」范围，需单独立项与运维投入 | Phase 3+（Backlog） |

**结论：把任何远程都当不可信中转，只放密文。** 需要设好的三道闸：

1. **密钥不出设备**：远端只有 AEAD 密文（`.cblob`）；路径默认 `vaults/<vault_id>.cblob`（`vault_id` 为随机 16B hex），不包含账户邮箱等身份信息。
2. **防降级/篡改**：容器头 KDF 参数纳入 `header_hash`（作为 `key_wrap`/`payload` 的 AAD）；`rev=sha256(整文件字节)` 校验；`seq`/`prev` 防回退（MVP-0 无设备签名/服务端认证，见 `CRYPTO.md` §8）。
3. **防覆盖丢数据**：写入必须带 `base_rev` 条件写 / 乐观锁；冲突不覆盖，转合并并保留冲突双份；后端不支持条件写时明确报错，不静默降级。

**横切设计原则**

- **统一能力边界**：`RemoteStore`（`head`/`get`/`put(base_rev)`/`list_history`）+ `RemoteError{Conflict,NotFound,Auth,Network,RateLimited,Unsupported,Other}`。各后端把自身错误映射到该错误集合并通过同一套一致性（conformance）测试。
- **单文件整包 vs 未来的不可变版本布局**：MVP-0 保持单 `.cblob` 整包更新；Phase 2 升级加密 op-log（`ops/<device>-<seq>.cblob`，见 7.3）；对没有可靠 CAS 的同步盘可再评估「不可变版本文件 + 按 seq 选最新」的降级布局。
- **凭据**：`DeviceConfig` 只存非密字段（类型/路径/owner/repo/branch/endpoint 等）；token/password 一律进 OS keyring（移动端 Keychain/Keystore），env 回退需显式 flag；绝不写配置文件或日志。
- **元数据最小化**：只存密文；需在 `LIMITATIONS.md` 说明仍暴露的信息（文件大小、更新时间、Git 历史中的旧密文、vault_id 随机文件名等）。
- **测试**：E7 用内存 mock / wiremock 做离线一致性测试；真实网络只做手动冒烟（脚本由用户通过环境变量/配置提供自己的仓库、WebDAV 或 S3，不内置 `caskdb`，不跑 CI）。
- **配置与 UX**：`config remote add/list/rm` + GUI 表单 + 「测试连接」；**MVP-0 每个 vault 只允许 1 个 remote**（`remotes[]` 结构预留），后续扩展「主 + 备/镜像」；MVP-0 不做多 remote 自动同步。

**项目开发仓库（仅开发期）**

| 用途 | 仓库 | 说明 |
|---|---|---|
| 代码 | `https://github.com/vince6799/passwdCask` | 原 `vince6799/passCask`（空仓）**需在 GitHub 侧改名/新建**；默认分支 `main`；本地工作目录 `/Volumes/DATA/project/passwdcask` |
| 数据（仅手动冒烟示例） | `https://github.com/vince6799/caskdb` | **仅开发期临时使用**，不是产品默认配置；若用于手动联调必须私有、只存 `.cblob` 密文；正式存储由用户自行配置（见上表） |

> 注意：任何仓库/远端只允许写入 `.cblob` 密文容器；**任何明文/Secret Key/主密码不得写入远端或 caskdb**。`GitHubStore` 不再内置 `vince6799/caskdb` 默认值：`GitHubConfig` 的 owner/repo/branch/path 由用户配置（路径模板默认 `vaults/<vault_id>.cblob`），`caskdb` 只允许出现在手动冒烟文档的可选示例中。

### 7.3 同步算法（MVP 简化版，可升级）

- 远端文件 = 单个密文容器：`{version, kdf_params, salt, nonce, ciphertext}`（首版整包上传）。
- 本地库 = 密文缓存 + 解密后的内存索引；**明文不落盘**。
- 同步：`head()` 取远端 rev → 若 > 本地 rev 则 `get` → 解密 → 与本地合并（按 item id + updated_at，冲突字段双份保留）→ `put(base_rev=...)`。
- 升级路线：Phase 2 改 **加密 op-log**（每变更一个不可变小文件：`ops/<device>-<seq>.cblob`），天然适配 GitHub 提交历史、无需覆盖写、支持增量与多设备并发；单 blob 仅留作快照/compaction。
- 备份/恢复：Emergency Kit + 任意一份远端密文即可恢复；Secret Key 不存远端。

### 7.4 落盘数据安全（硬性要求）

> 总则：**默认拒绝明文落盘**。除用户显式发起的导出（CSV / Emergency Kit）外，任何写入磁盘或持久存储的数据——本地 SQLite、配置文件、日志、临时/锁文件、缓存、崩溃转储、WebView/前端存储、测试夹具、远端/备份/历史——都不得包含：主密码、Secret Key、MUK/AK/VK/IK、条目字段/备注/附件明文、TOTP secret/code、远端 token/password、解密后的 Vault 或明文索引。落盘只允许 `.cblob` AEAD 密文 + 同步/结构所需的非密元数据。

| 数据位置 | 强制要求 |
|---|---|
| 本地 SQLite（`store/`） | 只存 `.cblob` 密文 blob 及 `rev`/`seq`/时间戳/来源等同步元数据；禁止明文条目、备注、搜索索引；WAL/journal/temp 不得接触明文（必要时 `temp_store=MEMORY`、`secure_delete`）；数据库文件 0600、目录 0700 |
| 配置文件 TOML（`~/.config/passwdcask/config.toml`） | 只存 `account_id`/`vault_id`/`remotes[]` 等非密字段，0600 创建；**禁止**主密码、Secret Key、任何密钥、TOTP secret、GitHub/WebDAV token/password。Secret Key 存 OS keyring/Keychain/Keystore；无 keyring 时必须用户每次输入或显式选择受限方式，不得默认写明文 |
| 远端/同步存储 | 只上传 `.cblob` 密文；不存明文索引/明文历史；文档需说明 Git 历史、文件大小/更新时间的残留暴露（见 §7.2 与 `LIMITATIONS.md`） |
| 日志 / 错误 / Debug / 遥测 | 任何级别（含 `--verbose`）不得打印主密码、Secret Key、派生密钥、条目字段、TOTP secret/code、token/password；`Debug` 脱敏、错误消息脱敏；崩溃转储关闭或脱敏；遥测默认关闭且不含 vault 内容；日志/错误/panic 消息不得携带明文缓冲 |
| 临时文件 / 原子写 / 锁文件 | 临时文件只写密文；必须在私有目录（0700）内创建且 0600，写入后 fsync+rename，失败清理；禁止把明文放进 `/tmp` 或标准缓存目录；`.lock` 不写秘密内容 |
| 前端 / WebView / IPC | `localStorage`/`sessionStorage`/`IndexedDB`/Cache/DevTools/console 不得出现条目明文、字段值或密钥；仅内存 store（zustand）且锁定时清空；禁止记录 IPC 请求/响应明文；CSP 禁外链与 eval |
| 剪贴板 / 系统集成 | 复制敏感字段后 10s 清除（且只清自己写入的值）；不写 shell history、最近文件、通知、系统搜索索引、自动补全或云剪贴板（平台能力允许时） |
| 显式导出例外（强制提示） | 加密导出（`.cblob`）无额外风险；**CSV 明文导出**必须 `--i-understand-plaintext-risk` + 交互二次确认 + 强警告，文件 0600 且不自动同步/缓存；**Emergency Kit** 只含 `account_id`/Secret Key/恢复步骤与警告，绝不含主密码、Vault 明文或 token，生成需显式用户操作并提示妥善保管；导出路径/文件名不得进入日志 |
| 测试 / 夹具 / CI | 只用假数据，禁止真实密钥/密码/条目写进代码、夹具、日志或 CI 输出；测试须包含「SQLite/配置/日志/临时文件/前端存储无明文」断言（如扫描公开文本标记） |
| 内存 / 崩溃的补充 | 虽非落盘，密钥与会话明文仍以 `secrecy`/`zeroize` 用后清零、锁定即清空；不主动写 swap/崩溃转储，并在 `LIMITATIONS.md` 说明无法完全控制的平台限制 |

**执行与验收**：
- 任何新增持久化能力（新表/新配置字段/缓存/日志/导出/临时文件）先做威胁评估并在此节登记，默认按「不得明文落盘」设计。
- 每个持久化模块必须有「无明文落盘」测试或检查（T12.2c / T12.3a / T10.10b 等）；安全验收 A4 增补对 SQLite、配置文件、日志、临时目录、WebView 存储的扫描与代码审计。
- 需要保存任意秘密时，优先 OS keyring/Keychain/Keystore；其次会话内存；无法满足时要求用户输入或显式选择，不得静默降级为明文文件。

## 8. 里程碑

| 阶段 | 内容 | 预估 |
|---|---|---|
| **Phase 0 — 地基** | 名字/商标核查、威胁模型定稿、密码学方案评审（外部专家）、`passwdcask-core` 密钥体系 + 已知向量测试、协议设计（API v1 文档） | 3–4 周 |
| **Phase 1 — 可自用 MVP** | 服务端（账户/认证/vault/条目同步）+ 桌面端（解锁、CRUD、生成器、搜索、TOTP）+ Emergency Kit | 8–10 周 |
| **Phase 2 — 体验闭环** | 浏览器扩展（填充/保存/更新）、Quick Access、自动锁定/生物识别、导入（CSV/1pux/Bitwarden） | 6–8 周 |
| **Phase 3 — 安全与共享** | Watchtower、历史版本、条目分享、家庭成员、附件 | 6–8 周 |
| **Phase 4 — 全平台** | 移动端（原生自动填充）、Passkey、CLI + SSH agent | 8–12 周 |
| **Phase 5 — 企业与合规** | 团队控制台、SSO/SCIM、审计导出、自托管发布、渗透测试与第三方审计 | 10–14 周 |

单人节奏按 ×1.8 折算；关键路径是 **Phase 0 的密码学评审** 与 **扩展自动填充的域名匹配安全**。

## 9. 测试与验证

- **密码学**：RFC 向量（HKDF/Argon2id/XChaCha20-Poly1305/Ed25519）、属性测试（加解密往返、nonce 唯一）、篡改检测（AAD 绑定 item/field/version）、模糊测试（导入解析器、协议解码）
- **跨端一致性**：core 的 WASM 与 native 构建跑同一套向量，保证客户端互通
- **协议**：属性测试同步合并（乱序、并发、离线 7 天后合并）
- **安全**：扩展权限最小化审查、CSP、XSS/注入用例；每年至少一次第三方渗透测试，核心加密实现争取外部审计
- **合规边界（重要）**：不反向工程 1Password 专有协议、不复制其图标/字体/截图/文案；1pux 只按公开格式规范做导入，或请用户导出 CSV 兜底

## 10. 风险清单

| 风险 | 影响 | 缓解 |
|---|---|---|
| 加密设计出错 = 产品死刑 | 极高 | 不自创算法；只用标准原语；外部评审；不省略 Secret Key 与 OPAQUE |
| 自动填充域名匹配被钓鱼绕过 | 高 | eTLD+1 精确匹配 + 拒绝子域默认 + PSL 库 + 安全测试用例库 |
| Secret Key 丢失导致用户永久失数据 | 高 | 强制 Emergency Kit + 注册时校验用户已保存 + 支持设备审批恢复 |
| 服务端同步冲突丢数据 | 中高 | 字段级合并 + 版本历史 + 回收站 + 服务端永不物理删除即删 |
| 苹果/谷歌商店对密码管理器审核要求 | 中 | 提前读审核指南（需说明加密、无第三方 SDK 采集） |
| 单人/小团队进度风险 | 中 | MVP 只做桌面+扩展+自托管，砍掉移动与 Passkey |
| 商标/名称冲突 | 中 | Phase 0 完成检索与注册 |

## 11. 最小交付（MVP-0，建议 3 周）

目标：**一个能真实保管密码、且五端都能装上的最小可用品**，先验证加密与同步两条命门。

### 做
- `passwdcask-core`（Rust）：Argon2id + Secret Key → MUK → AK → VK → IK；XChaCha20-Poly1305 加解密；vault 容器格式 v1；TOTP；密码生成器；已知向量测试
- 同步：`RemoteStore` trait + 三个实现：`LocalFolder`、`WebDAV`、`GitHub 私有仓库（Contents/Blob API，用户自行配置 owner/repo/branch/path，不内置默认仓库）`；带 `base_rev` 条件写与冲突拒绝
- CLI（`passwdcask`）：`init` / `unlock` / `add` / `get` / `list` / `gen` / `totp` / `sync` / `export` —— 在五端零成本可跑，也是密码学回归测试入口
- GUI（Tauri 2 一套前端）：解锁页（主密码 + Secret Key）、条目列表/详情/搜索、复制隐藏字段（剪贴板 10s 自动清除）、密码生成、TOTP、设置里的同步后端配置与手动同步、Emergency Kit 导出
- 平台产出：macOS(.dmg) / Windows(.msi) / Linux(.AppImage/.deb) / iOS(TestFlight) / Android(.apk)

### 不做（留到 Phase 2+）
- 浏览器扩展与任何自动填充（先手动复制）
- Passkey、附件、分享、多用户/团队、Watchtower、历史版本
- 官方云服务（先自托管/用户自带云盘）
- 账号注册体系（MVP 无服务端账号：本地生成 Secret Key + 远端点对点密文）

### MVP 验收标准
1. 在 macOS 建 20 条条目 → 同步到用户自行配置的私有仓库（如自建 GitHub 私有仓库）→ 在 Windows 和 Android 上拉下来能正确解密显示。
2. 用错误的 Secret Key 无法解密；改一个密文字节解封失败；远端被回退到旧版本时客户端能发现并提示。
3. 断网可读写，恢复网络后增量合并，不丢条目。
4. 主密码错误 5 次无信息泄漏；未解锁内存中无明文。

## 12. 立即下一步（待你确认）

1. 定名：Cask / Coffer / Ward / Sesame 里选一个（或继续加候选）
2. 确认 MVP-0 范围（上述 3 周版）
3. 确认云盘后端优先级：GitHub + 本地文件夹 + WebDAV 是否够，S3 是否要进 MVP
4. 确认后我立即开工：建 workspace（`passwdcask-core` / `passwdcask-cli` / `passwdcask-app`）+ 加密模块 + 已知向量测试 + `RemoteStore` trait 与 LocalFolder 实现
