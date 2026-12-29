# passwdCask 容器格式（FORMAT.md）— v1

> 状态：草稿（E2 进行中；T2.5a 定稿）。对应实现：`crates/passwdcask-core/src/format/` 与 `src/vault.rs`。
> 任何改动必须同步本文档与夹具/向量测试。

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
`totp` 的 `value` 存放 `otpauth://` URI 或 `key=value&...`（详见 E3 的 TOTP 规范节）。
`attachment` 只存引用，附件内容不进负载（MVP-0 不支持附件）。

### 1.6 当前限制

T2.3a 将加入并校验：字段数 ≤ 200、条目 ≤ 50 000、字符串长度上限、单条序列化 ≤ 100 KiB。
`Vault::validate()` 在 T2.3a 实现。

### 1.7 示例（假数据）

```json
{"schema":1,"id":"vault-1","account_id":"account-1","name":"Personal","items":[{"id":"item-1","title":"Example","category":"login","fields":[{"id":"f-username","kind":"text","label":"Username","value":"alice"},{"id":"f-password","kind":"password","label":"Password","value":"not-a-real-secret"}],"tags":[],"favorite":false,"notes":"","created_at":1700000001,"updated_at":1700000001}],"created_at":1700000000,"updated_at":1700000001}
```
