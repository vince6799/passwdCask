# passwdCask 容器格式（FORMAT.md）— v1

> 状态：**定稿 v1（E2 完成，T2.5a）**。对应实现：`crates/passwdcask-core/src/format/`（`container.rs`/`error.rs`/`mod.rs`）与 `src/vault.rs`；测试：`tests/format_vectors.rs`、`tests/format_golden.rs`、`tests/format_props.rs`、`tests/fixtures_gen.rs`。
> 任何改动必须同步本文档与夹具/向量测试；不兼容改动必须提升 `format`/`schema` 版本。

## 1. Vault 负载（T2.1a）

容器 `payload` 经 AEAD 解密后得到 UTF-8 编码的 JSON 文档，即 `Vault`。
所有结构体严格反序列化：**未知字段拒绝**（`deny_unknown_fields`）；枚举值未知也拒绝（防静默丢数据）。
时间戳一律为 Unix 秒（UTC，`u64`）。

### 1.1 `Vault`

| 字段 | 类型 | 必填 | 默认 | 说明 |
|---|---|---|---|---|
| `schema` | `u32` | 否 | `1` | 负载 schema 版本；当前 `VAULT_SCHEMA_VERSION = 1` |
| `id` | string | 是 | — | vault 标识；须与容器 `vault_id` 一致 |
| `account_id` | string | 是 | — | 账户标识；须与容器 `account_id` 一致 |
| `name` | string | 是 | — | 人类可读名称 |
| `items` | `Item[]` | 否 | `[]` | 全部条目（含 tombstone） |
| `created_at` | `u64` | 否 | `0` | 创建时间 |
| `updated_at` | `u64` | 否 | `0` | 最后修改时间 |

### 1.2 `Item`

| 字段 | 类型 | 必填 | 默认 | 说明 |
|---|---|---|---|---|
| `id` | string | 是 | — | 条目标识（vault 内唯一） |
| `title` | string | 是 | — | 标题 |
| `category` | `Category` | 否 | `"login"` | 内置分类（snake_case） |
| `fields` | `Field[]` | 否 | `[]` | 有序字段列表 |
| `tags` | string[] | 否 | `[]` | 标签 |
| `favorite` | bool | 否 | `false` | 收藏标记 |
| `notes` | string | 否 | `""` | 备注 |
| `created_at` | `u64` | 否 | `0` | 创建时间 |
| `updated_at` | `u64` | 否 | `0` | 最后修改时间（合并时新者胜） |
| `deleted_at` | `u64?` | 否 | 省略 | tombstone 时间；非空表示软删（同步合并中 tombstone 优先） |
| `conflict_of` | string? | 否 | 省略 | 冲突副本所对应的原条目 id（同步合并标记） |
| `conflict` | bool | 否 | 省略/`false` | 是否为保留的冲突副本（同步合并标记） |

序列化优化：`None` 的可选字段与 `conflict=false` 不写入 JSON。

### 1.3 `Category`

`login` / `password` / `secure_note` / `credit_card` / `identity` / `api_credential` / `ssh_key` / `software_license` / `database` / `passkey`（预留 v2）。
未知值拒绝。

### 1.4 `Field`

| 字段 | 类型 | 必填 | 默认 | 说明 |
|---|---|---|---|---|
| `id` | string | 是 | — | 字段标识（item 内唯一） |
| `kind` | `FieldKind` | 否 | `"text"` | 字段类型（snake_case） |
| `label` | string | 否 | `""` | 显示标签 |
| `value` | string | 否 | `""` | 字段值，语义由 `kind` 决定 |

### 1.5 `FieldKind`

`text` / `concealed` / `url` / `email` / `phone` / `date` / `totp` / `password` / `attachment`。
未知值拒绝。
`totp` 的 `value` 存放 `otpauth://` URI 或 `key=value&...`（详见 §5 TOTP 字段规范）。
`attachment` 只存引用，附件内容不进负载（MVP-0 不支持附件）。

### 1.6 限制与校验（T2.3a）

`Vault::validate()` 与 `seal`/`open` 都会校验以下限制（冲突/越界返回 `VaultError`，容器层映射为 `BadPayload`）：

| 常量 | 值 | 说明 |
|---|---|---|
| `MAX_ITEMS` | 50 000 | 条目总数（含 tombstone） |
| `MAX_FIELDS_PER_ITEM` | 200 | 单条目字段数 |
| `MAX_ITEM_SERIALIZED_BYTES` | 100 KiB（102 400 B） | 单条目紧凑 JSON 序列化字节数 |
| `MAX_VAULT_NAME_LEN` | 256 B | vault `name`（UTF-8 字节） |
| `MAX_ID_LEN` | 64 B | `vault.id`/`account_id`/`item.id`/`field.id` |
| `MAX_TITLE_LEN` | 1024 B | `item.title` |
| `MAX_NOTES_LEN` | 16 KiB | `item.notes` |
| `MAX_FIELD_LABEL_LEN` | 256 B | `field.label` |
| `MAX_FIELD_VALUE_LEN` | 64 KiB | `field.value` |
| `MAX_TAG_LEN` | 128 B | 单个 tag |

- 长度均按 UTF-8 字节计。校验顺序：条目总数 → vault 字符串 → 逐条目（字符串、标签、字段数、字段字符串、单条序列化大小）。
- `VaultError`：`TooManyItems{count,max}` / `TooManyFields{item_id,count,max}` / `ItemTooLarge{item_id,size,max}` / `StringTooLong{field,len,max}` / `Serialize(String)`。错误消息只含长度/数量/字段名，不含字段值。

### 1.7 示例（假数据）

```json
{"schema":1,"id":"ffeeddccbbaa99887766554433221100","account_id":"00112233445566778899aabbccddeeff","name":"Personal","items":[{"id":"item-1","title":"Example","category":"login","fields":[{"id":"f-username","kind":"text","label":"Username","value":"alice"},{"id":"f-password","kind":"password","label":"Password","value":"not-a-real-secret"}],"tags":[],"favorite":false,"notes":"","created_at":1700000001,"updated_at":1700000001}],"created_at":1700000000,"updated_at":1700000001}
```

## 2. 容器结构（T2.1b / T2.1c）

### 2.1 文件布局

`.cblob` 文件是**规范 JSON**（字段顺序固定、无多余空白、无尾随字节/换行），字段顺序如下：

```
magic, format, account_id, vault_id, seq, prev, kdf, key_wrap, payload
```

```json
{"magic":"PWCK","format":1,"account_id":"<32 hex>","vault_id":"<32 hex>","seq":1,"prev":null,"kdf":{"m_kib":65536,"t":3,"p":4,"salt":"<32 hex>"},"key_wrap":{"nonce":"<48 hex>","ciphertext":"<hex>"},"payload":{"nonce":"<48 hex>","ciphertext":"<hex>"}}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `magic` | string | 固定 `"PWCK"`，否则 `BadMagic` |
| `format` | u32 | 固定 `1`，否则 `BadFormat` |
| `account_id` | string | 32 位小写 hex（16 B），与 Vault 负载 `account_id` 一致 |
| `vault_id` | string | 32 位小写 hex（16 B），与 Vault 负载 `id` 一致 |
| `seq` | u64 | 单调版本号，首版为 `1` |
| `prev` | string? | 上一版 `payload_hash`（64 位小写 hex）；首版为 `null` |
| `kdf` | `KdfParams` | `{m_kib, t, p, salt}`；`salt` 32 位 hex |
| `key_wrap` | `KeyWrap` | `{nonce, ciphertext}`，被 AK 包裹的随机 32 B Vault Key（XChaCha20-Poly1305，密文含 16 B tag） |
| `payload` | `PayloadBlob` | `{nonce, ciphertext}`，整包 Vault 负载（XChaCha20-Poly1305，密文含 16 B tag） |

- 所有 `nonce` 均为 24 B（48 位 hex）；`ciphertext` 为 hex 编码的密文+tag（`key_wrap.ciphertext` 正常为 32 B VK + 16 B tag = 48 B；`payload.ciphertext` ≥ 16 B）。
- 规范编码由 `serde_json` 紧凑序列化产生：UTF-8、固定字段顺序、无空白/尾随换行；非 ASCII 字符按 UTF-8 原样输出（仅控制字符/引号/反斜杠转义）。
- 所有字段始终出现；`prev` 首版写 `null`（不用省略/`skip_serializing_if`）。
- 严格解析：拒绝未知字段（含嵌套 `kdf`/`key_wrap`/`payload`）、重复字段、未知枚举值、尾随字节，并要求输入字节与重新规范编码**逐字节一致**（多余空白/换行/不同字段顺序均拒绝，归为 `InvalidJson`）。

### 2.2 哈希与 AAD

- `header_hash = SHA-256(前 7 个字段的规范编码)`，覆盖 `magic, format, account_id, vault_id, seq, prev, kdf`（**kdf 必须纳入**，防止参数降级篡改；与 `CRYPTO.md` §3/§4 一致）。
- `key_wrap` 的 AEAD AAD = `header_hash`（32 B 原始字节）。
- `payload` 的 AEAD AAD = `header_hash`（32 B 原始字节）。
- `payload_hash = SHA-256(payload.ciphertext)`（**只哈希密文字节，不含 nonce**，hex 输出）。
- 下一版的 `prev = 上一版 payload_hash`（hex）；首版 `prev = null`。
- `rev = SHA-256(整文件字节)`（hex，64 字符）。不在文件内存储，由读取方对原始字节计算；用于远端条件写与拉取校验。
- `seq`/`prev`：首版 `seq=1, prev=null`；每次内容变更生成新容器 `seq+1` 且 `prev=上一版 payload_hash`；回退/链校验由同步引擎（E6 `T6.5a`）负责。

### 2.3 测试固定向量（T2.1c）

| 输入 | 期望（hex） |
|---|---|
| `sample_header`（account `001122…eeff`，vault `ffeedd…1100`，seq=1，prev=null，kdf 65536/3/4 salt=`ab`×16）规范编码 | `header_hash = 921cf21925298e395e33fa15914838c884a31010456a223b690513d232bfa060` |
| payload ciphertext = `0x44` × 70 | `payload_hash = 288ee68caf2301bbf6eee2e5ec088d579a9210ad37196fefeac3d7f2cec02266` |
| `sample_container` 完整规范 JSON（628 B；key_wrap nonce=`11`×24、ct=`22`×48；payload nonce=`33`×24、ct=`44`×70） | `rev = 93bba5acacbfdc0da11321e5e2f4019c357ea62f68de40c52277c582a6480bf4` |

> 注：这些是假数据测试向量，不含任何真实密钥。

### 2.4 封装（seal，T2.2a）

`seal(ak, kdf, vault, seq, prev)`：

1. 构造并校验 header（`magic/format/account_id/vault_id/prev` 编码）→ 计算 `header_hash`。
2. 生成随机 32 B Vault Key（VK）→ `wrap_key(ak, VK, aad=header_hash)` → `key_wrap`。
3. `Vault` 以紧凑 JSON 序列化为明文 → `seal(VK, plaintext, aad=header_hash)` → `payload`。
4. 组装 `VaultContainer`（VK 用后清零）。

每版都生成新的随机 VK 与新的随机 nonce；`prev` 传上一版 `payload_hash`（首版 `None`/`null`）。

### 2.5 解封（open，T2.2b）

`open(ak, bytes) -> OpenedContainer { vault, seq, prev, payload_hash, rev }`：

1. 严格解析容器（规范 JSON、无未知字段、无尾随字节、header 校验）。
2. 计算 `rev = sha256(bytes)` 与 `header_hash`。
3. `unwrap_key(ak, key_wrap, aad=header_hash)` 得到 VK（失败 `BadKeyWrap`）。
4. `open_sealed(VK, payload, aad=header_hash)` 解出负载明文（失败 `BadPayload`），明文缓冲用后清零。
5. 严格解析 `Vault`（未知字段拒绝）；校验 `schema == 1`、`Vault::validate()`、`vault.id == vault_id`、`vault.account_id == account_id`（失败 `BadPayload`）。
6. 返回 `OpenedContainer`：`seq`、`prev` 来自 header，`payload_hash = sha256(payload.ciphertext)`（hex），`rev = sha256(整文件字节)`（hex）。

### 2.6 错误映射（T2.2c）

| `FormatError` | 触发条件 |
|---|---|
| `BadMagic` | `magic != "PWCK"` |
| `BadFormat(u32)` | `format != 1` |
| `BadKeyWrap(String)` | `key_wrap` 格式/长度非法、VK unwrap 失败（错 AK、header 任一字段被改、`key_wrap` nonce/ciphertext 被改） |
| `BadPayload(String)` | `payload` 解密失败（payload nonce/ciphertext 被改）、负载 JSON 非法、schema 不支持、`Vault::validate()` 越限、`vault.id`/`account_id` 与容器头不一致 |
| `InvalidJson(String)` | 非规范 JSON（空白/字段顺序/尾随字节/截断）、未知字段（含嵌套）、重复字段 |
| `InvalidLength(String)` | `account_id`/`vault_id` 非 32 位小写 hex、`prev` 非 64 位小写 hex、nonce 非 24 B 等 |

篡改矩阵测试见 `crates/passwdcask-core/tests/format_vectors.rs`（每个字段篡改/截断/尾随字节/单字节翻转/错 AK/错 account/未知字段/非规范编码；错误消息不含密钥或明文）。

## 3. 夹具（T2.4a）

`crates/passwdcask-core/tests/fixtures/` 提交 3 个确定性 `.cblob`（全部为假数据，固定测试密钥/随机数）：

| 文件 | seq | prev | 内容 |
|---|---|---|---|
| `single.cblob` | 1 | `null` | 1 个 Login 条目（username/password/url/TOTP 字段） |
| `multi.cblob` | 2 | `single` 的 `payload_hash` | 3 个条目（Login、SecureNote、CreditCard，含标签/收藏/备注） |
| `tombstone.cblob` | 3 | `multi` 的 `payload_hash` | 同上，其中 SecureNote 为 tombstone（`deleted_at` 非空） |

- 固定输入（`tests/support/mod.rs`）：`account_id=001122…eeff`、`vault_id=ffeedd…1100`、AK=`0x42`×32、VK=`0x56`×32、KDF 65536/3/4 salt=`ab`×16、nonces `0x11/0x12`（single）、`0x21/0x22`（multi）、`0x31/0x32`（tombstone，依次为 wrap/payload）。
- 使用 `format::seal_deterministic`（`#[doc(hidden)]`，仅夹具/向量用；生产必须用 `seal`）。
- 重新生成：`cargo test -p passwdcask-core --test fixtures_gen -- --ignored`；
  常规测试 `fixtures_are_deterministic` 校验已提交夹具与重新计算结果逐字节一致。

## 4. 兼容性与测试映射（T2.5a 定稿）

- **版本**：`format=1` 为容器格式版本；`Vault.schema=1` 为负载 schema 版本。字段顺序/含义或 AAD 计算变化必须提升 `format`；负载新增不兼容字段/枚举必须提升 `schema`。未知枚举/未知字段一律拒绝，不做静默降级。
- **安全绑定**：`header_hash` 覆盖 7 个头部字段（含 `kdf`、`seq`、`prev`），同时作为 `key_wrap` 与 `payload` 两处 AEAD 的 AAD；任何头部字段篡改都会导致 VK 解包失败。
- **封印失败语义**：`seal` 对不合法的 vault（越限）返回 `BadPayload("vault validation failed: …")`；`open` 对任何解析/认证/校验失败都返回 `Err`，不 panic（property 测试覆盖）。
- **测试覆盖**：
  - 单元/固定向量：`format/container.rs`（规范编码、字段顺序、`header_hash`/`payload_hash`/`rev` 固定向量、seal/open、AAD/篡改、确定性密封）。
  - 集成矩阵：`tests/format_vectors.rs`（错误映射 + 每字段篡改/截断/尾随字节/逐字节翻转/错 AK/错 account/非规范 JSON/未知字段/错误消息脱敏）。
  - 属性测试：`tests/format_props.rs`（任意字节/类 JSON/截断/单字节与多字节变更/2 MiB 超大输入均不 panic，返回 Err）。
  - 夹具与 golden：`tests/fixtures/*.cblob` + `tests/format_golden.rs`；生成器：`tests/fixtures_gen.rs`（`--ignored` 重新生成，普通测试校验逐字节确定性）。
  - 上限校验：`src/vault.rs` 单元测试（字段数/条目数/字符串/单条序列化上限）与 `format_vectors` 的越限拒绝用例。

## 5. TOTP 字段规范（T3.4a）

对应实现与测试：`crates/passwdcask-core/src/totp.rs`、`tests/totp_vectors.rs`。

### 5.1 字段值格式

`FieldKind::Totp` 的 `value` 字符串接受两种形式（首尾空白忽略）：

1. **完整 URI**：`otpauth://totp/LABEL?PARAMS`
   - scheme 与 host 大小写不敏感；仅支持 `totp`（`hotp` 拒绝）。
   - `LABEL` 为 `Issuer:account` 或 `account`（percent 编码解码；`+` 在路径中按字面量处理）。
     若含 `:`，左侧为 issuer（空则无），右侧为 account；account 不能为空。
   - `?PARAMS` 见 5.1.1；不能含 `#fragment`。
2. **参数串**：`key=value&key=value...`（可带前导 `?`；无 URI 前缀）
   - 与 URI 的 query 参数相同；必须包含 `secret`；不含 account/issuer 概念，只解析为 `TotpConfig`。

#### 5.1.1 参数

| 参数 | 必填 | 默认 | 取值 |
|---|---|---|---|
| `secret` | 是 | — | Base32（见 5.2）；解码后 1..=128 字节 |
| `issuer` | 否 | 无 | 任意字符串；URI 中若与 label 前缀同时存在，以 query 参数为准 |
| `digits` | 否 | `6` | `6` 或 `8` |
| `period` | 否 | `30` | 整数秒，`1..=3600`（生成器/UI 常规用 30/60） |
| `algorithm` | 否 | `SHA1` | `SHA1` / `SHA256` / `SHA512`（大小写不敏感） |

- 参数名大小写不敏感；值按 percent 编码解码，query 中 `+` 表示空格。
- 未知参数忽略（向前兼容）；已知参数重复出现 → `InvalidParameter`。
- 数值参数非数字或越界 → `InvalidParameter` / `InvalidDigits(n)` / `InvalidPeriod(n)`。
- 缺少 `secret` 或参数为空 → `InvalidUri` / `InvalidSecret`。
- 错误消息不回显 secret；`TotpConfig` 与 `TotpView` 的 `Debug` 分别对 secret 与 code 脱敏（`[REDACTED]`）。

### 5.2 Base32 解码

RFC 4648 字母表 `A-Z2-7`，容错规则：

- 容忍：无 `=` padding（或任意尾部 `=`）、小写、任意 ASCII 空白（空格/制表/换行）；
- 拒绝：非字母表字符、`=` 后仍有数据字符、数据长度 mod 8 ∈ {1,3,6}、尾部未用填充位非 0（`InvalidBase32`）；
- 解码结果为空 → `InvalidSecret`；超过 128 字节 → `InvalidSecret`。

### 5.3 计算（RFC 4226 / RFC 6238）

- `counter = floor(now_secs / period)`；`now_secs` 由调用方注入（Cli/UI/测试）。
- HMAC-SHA1/256/512(key=secret, msg=counter 的 8 字节大端表示)。
- 动态截断：`offset = mac[last] & 0x0f`；取 `mac[offset..offset+4]` 大端 u32，屏蔽最高位（`& 0x7fff_ffff`），`code = value % 10^digits`，十进制零填充到 `digits` 位。
- RFC 4226（HOTP）与 RFC 6238 附录 B（SHA1/SHA256/SHA512，8 位）向量全部在 `tests/totp_vectors.rs` 验证；含 `10^6` 与 `10^8` 截断关系与零填充检查。

### 5.4 `TotpView`

`TotpConfig::totp_view(now_secs) -> TotpView { code, remaining, period }`：

- `code`：当前周期的零填充验证码（同 `totp_code`）。
- `remaining = period - (now_secs % period)`，范围 **`1..=period`**（周期边界 `now % period == 0` 时显示新周期的完整秒数 `period`，不出现 0）。
- `period`：配置的周期秒数。
- 验证码在 `now_secs` 为 `period` 整数倍时精确切换（边界前后测试见 `tests/totp_vectors.rs`）。

### 5.5 错误码（`TotpError`）

`InvalidUri(String)` / `InvalidBase32(String)` / `InvalidParameter(String)` / `InvalidSecret(String)` /
`InvalidDigits(u8)` / `InvalidPeriod(u64)` / `InvalidAlgorithm(String)`。

## 6. 生成器输出与词表许可（T4.3b）

对应实现与测试：`crates/passwdcask-core/src/generator.rs`、`src/wordlists/`、`tests/generator_props.rs`。
生成器输出属于敏感凭据：默认只写入加密后的 Vault 或直接展示/复制，不落明文日志、配置或临时文件（见 `PLAN.md` §7.4）。

### 6.1 随机密码

- **策略 [`PasswordPolicy`]**：`len`（1..=1024）、`charsets`（`lowercase` / `uppercase` / `digits` / `symbols` 四个开关）、`exclude_ambiguous`、`require_each`。
- **字符集常量**：
  - `LOWERCASE_CHARS = a-z`（26）
  - `UPPERCASE_CHARS = A-Z`（26）
  - `DIGIT_CHARS = 0-9`（10）
  - `SYMBOL_CHARS = !#$%&()*+,-./:;<=>?@[]^_{|}~`（28；不含引号、反斜杠、反引号与空白）
  - `AMBIGUOUS_CHARS = Il1O0`（`exclude_ambiguous=true` 时从各集合过滤；数字保留 `2-9`）
- **3 个 preset**：
  | preset | len | charsets | exclude_ambiguous | require_each |
  |---|---|---|---|---|
  | `default_preset()` | 20 | ALL（4 类） | true | true |
  | `pin_preset()` | 6 | DIGITS_ONLY | false（保留 0/1） | false |
  | `compatible_preset()` | 16 | ALPHANUMERIC（字母+数字，无符号） | true | true |
- **校验**（`PasswordPolicy::validate`）顺序：长度越界 → 无字符集 → 启用集合过滤后为空 → `require_each` 时 `len` 小于有效字符集数。错误类型 `GeneratorError`（消息不含密码内容）。
- **采样**：`random_password` 使用 OS CSPRNG（`getrandom`）256 字节缓冲流 + 拒绝采样选取字符下标（无模偏）；CSPRNG 失败返回 `GeneratorError::Random`，**绝不降级到弱随机**。`require_each=true` 时对缺少任一有效字符集的候选整串拒绝重抽，因此输出在所有满足约束的密码上均匀分布。
- **熵估计**：`estimate_entropy_bits(&PasswordPolicy)`：无 `require_each` 时为 `len * log2(A)`（`A` = 有效字符集并集大小）；`require_each=true` 时用容斥计算精确合法串数 `N` 并返回 `log2(N)`（对数域避免溢出）；无效策略返回 `0.0`。默认 preset 约 `127.97 bits`。该值衡量生成器输出分布，**不是**用户自选密码的强度（自选强度用 `crypto::policy::assess_password`）。

### 6.2 口令短语（EFF Large Wordlist）

- `passphrase(count, sep, capitalize, add_number)`：`count` ∈ 1..=64；`sep` 非空、≤8 字节、不含控制字符；`capitalize=true` 时每个词首字母大写（仅首字符，如 `drop-down` → `Drop-down`）；`add_number=true` 时末尾追加一位均匀随机的 `0-9` 数字（无分隔符）。
- **词表**：EFF Large Wordlist（7,776 words），嵌入文件 `crates/passwdcask-core/src/wordlists/eff_large_wordlist.txt`（`include_str!`，原样未修改）。来源：<https://www.eff.org/dice> / <https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt>；作者 Electronic Frontier Foundation；许可 **CC BY 3.0 US**；SHA-256 `addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e`；署名与许可见 `src/wordlists/EFF-LICENSE.md` 与 `docs/DEPENDENCIES.md`。
- **采样**：`getrandom` 两字节拒绝采样从 7776 词中均匀独立抽取（有放回，无模偏）；大写/数字选项不改变词选择均匀性。
- **熵估计**：`estimate_passphrase_entropy_bits(count, add_number)` = `count * log2(7776)`（每词 ≈12.925 bit）+ `add_number ? log2(10) : 0`；`count == 0` 返回 `0.0`。
- **中文词表**：来源/许可待确认；当前只预留接口 `wordlists::WordlistKind::Chinese` / `wordlists::zh::zh_words() -> None`、`ZH_WORDLIST_AVAILABLE = false`，未打包任何中文词表。

### 6.3 PIN

- `pin(len)`：`len` ∈ `MIN_PIN_LEN..=MAX_PIN_LEN`（4..=12）；仅数字 `0-9`，保留 `0`/`1`（不做易混过滤），均匀无模偏采样。
- `PasswordPolicy::pin_policy(len)`：PIN 模式策略，强制 digits-only、`exclude_ambiguous=false`、`require_each=false`（覆盖密码模式开关）；`pin_preset()` = `pin_policy(6)`。
- 越界返回 `GeneratorError::PinLengthOutOfRange { len, min, max }`。
