# 密码学设计（CRYPTO.md）— v1

对应实现：`crates/passwdcask-core/src/crypto/`（E1）。任何改动必须同步本文档与 `T1.5` 向量测试。

## 1. 原语选择（全部为标准原语，不自创）

| 用途 | 算法 | Rust crate | 说明 |
|---|---|---|---|
| 口令 KDF | **Argon2id** v0x13 | `argon2 0.5` | 64 MiB / t=3 / p=4 / out=32B（可校准，见下） |
| KDF 组合 | **HKDF-SHA512** | `hkdf 0.12` + `sha2 0.10` | extract-then-expand，info 域分离 |
| AEAD | **XChaCha20-Poly1305** | `chacha20poly1305 0.10` | 256-bit key，192-bit 随机 nonce，16B tag |
| 随机源 | OS CSPRNG | `getrandom 0.3` | 失败即报错，不降级 |
| 内存清零 | `zeroize` 1 + `secrecy` 0.10 | — | 密钥类型 Drop 清零、Debug 脱敏 |

显式不做（MVP-0）：设备签名（Ed25519/X25519）、OPAQUE、字段级加密、服务端认证。

## 2. 密钥层级

```
口令分词：master password 先做 Unicode NFC 归一
                      │
account_id (16B) ──▶ Argon2id(pwd_nfc, salt) ──▶ password_hash (32B, 永不存盘)
secret_key (20B) ─┐
account_id (16B) ─┴─▶ HKDF-SHA512(
                         ikm  = password_hash || secret_key,
                         salt = account_id,
                         info = "passwdCask/v1/muk")  ──▶ MUK (32B)
                       ─▶ HKDF-SHA512(
                         ikm  = MUK,
                         salt = account_id,
                         info = "passwdCask/v1/account-key") ──▶ AK (32B)

AK ──▶ wrap(VK)  AAD = "passwdCask/v1/vault-key|<account_id>|<vault_id>"  （E2 使用）
```

- **Secret Key**：160 bit（20 B），Crockford Base32 32 字符，展示为 8 组 4 字符（39 字符含连字符）。字母表 `0123456789ABCDEFGHJKMNPQRSTVWXYZ`（无 I/L/O/U）。解析容忍小写/连字符/空格，`I/L→1`、`O→0`。
- **account_id**：16 B 随机，32 hex 字符。同时作为 Argon2id 的 salt 与 HKDF salt（启动时 `KdfParams::for_account()`；容器头中仍独立存 salt 并与 `account_id` 比对）。
- **password_hash**：仅内存，派生 MUK 后即丢弃（`SymKey` 在 drop 时清零）。
- **AK/MUK**：`SymKey`（32B），Debug 输出 `[REDACTED]`，drop 清零。

## 3. KDF 参数与防降级

`KdfParams { m_kib, t, p, salt }`（序列化：`m_kib/t/p/salt(hex)`，`deny_unknown_fields`）。

- 默认：`m_kib=65536`（64 MiB），`t=3`，`p=4`，`salt=account_id(16B)`。
- 允许范围：`m_kib ∈ [32768, 1048576]`，`t ∈ [1, 10]`，`p ∈ [1, 8]`。**任何派生调用都先 `validate()`**，越界直接 `InvalidKdfParams`（防止篡改容器头把 KDF 降到 8 MiB / 1 轮）。
- `KdfParams::calibrate(salt, target_ms)`：用默认参数测一次本机耗时，按比例缩放 `m_kib`（夹在允许范围内；`t`/`p` 保持默认）。仅用于新账户初始化。
- 参数在 E2 容器中随 `kdf` 字段存储，并被纳入 header hash → 进而作为 `key_wrap` 的 AAD，篡改参数会导致解包失败（T2.2 实现）。

## 4. AEAD 使用约定

```rust
pub fn seal(key: &SymKey, plaintext: &[u8], aad: &[u8]) -> Result<Sealed, CryptoError>
pub fn open(key: &SymKey, nonce: &[u8;24], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError>
pub fn wrap_key(wrapping: &SymKey, key_to_wrap: &SymKey, aad: &[u8]) -> Result<Sealed, CryptoError>
pub fn unwrap_key(wrapping: &SymKey, sealed: &Sealed, aad: &[u8]) -> Result<SymKey, CryptoError>
```

- **nonce**：每次 `seal` 从 OS CSPRNG 取 24B 随机 nonce（`Sealed{nonce, ciphertext}`，ciphertext 含 tag）。不使用计数器/不重用，跨设备也不需协调。
- **AAD**（E2 起）：
  - `key_wrap`：`header_hash`（容器头 7 个字段 `magic, format, account_id, vault_id, seq, prev, kdf` 规范编码的 SHA-256）。
  - `payload`：`header_hash`。
  - `wrap_key/unwrap_key`：`"passwdCask/v1/vault-key|<account_id_hex>|<vault_id_hex>"`。
- `open` 失败统一返回 `OpenFailed`（不含 oracle 细节）；`unwrap_key` 额外校验 unwrap 明文恰为 32B。
- 确定性 `seal_with_nonce` 仅测试内部可见（已知向量用），生产 API 不暴露。

## 5. 主密码策略（T1.6）

`assess_password` / `check_password`（`crypto/policy.rs`）：

- 最短 12 字符（`MIN_PASSWORD_LEN`），推荐 ≥16。
- 内嵌常见弱密码黑名单（小写精确匹配、字母数字去噪匹配、≥6 字符子串匹配、leet/尾部数字变体识别）。
- 评分（0–100）：长度×2（上限 48）+ 字符种类×8 + ≥16 字符且≥3 类 +12；命中黑名单 −40、3 连重复 −8、4 位连续（abcd/1234）−8。
- 分档：`Weak`（<40 或命中黑名单或长度不足）/ `Fair`（40–69）/ `Strong`（≥70）。
- `check_password`：长度不足→`TooShort`；命中黑名单→`TooCommon`；否则 `Weak`→`TooWeak`；返回 `Ok(assessment)`。

## 6. 内存处理

- `SymKey` / `SecretKey`：`ZeroizeOnDrop`；`Debug` 固定输出 `[REDACTED]`；`SecretKey` 相等比较为常数时间。
- `MasterPassword`：`secrecy::SecretBox<str>`，`Debug` 脱敏。
- NFC 归一产生的临时 `String` 与中间 KDF/HKDF 输出在函数返回前显式 `zeroize()`（成功与失败路径都清零）。
- 限制：未做 `mlock`，无法防 swap/崩溃转储/CPU 缓存残留（见 `LIMITATIONS.md`）。

## 7. 已知答案测试（`T1.5`）

| 测试 | 位置 | 内容 |
|---|---|---|
| Argon2id RFC 9106 KAT | `tests/crypto_vectors.rs::argon2id_rfc9106_kat` | 直接调用 `argon2` crate：m=32KiB,t=3,p=4,secret,AD → tag `0d640df5…e659` |
| HKDF-SHA512 交叉实现向量 | `tests/crypto_vectors.rs::hkdf_sha512_cross_implementation_vectors` | Python `hmac/hashlib` 独立计算 MUK=`7a0e3738…f9ae`、AK=`243685e0…4465`，Rust 实现必须命中 |
| XChaCha20-Poly1305 draft 向量 | `src/crypto/aead.rs::rfc_xchacha20_poly1305_vector` | draft-irtf-cfrg-xchacha-03 A.1：密文 `bd6d179d…acf49` + tag |
| 逐字节篡改 | `aead.rs::any_single_byte_tamper_fails` | ciphertext/nonce/AAD/key/截断 全部 `OpenFailed` |
| nonce 唯一 | `aead.rs::nonces_are_unique_and_fresh` | 10 万次 seal，nonce 无碰撞 |
| 派生确定性/敏感性 | `tests/crypto_vectors.rs`、`kdf.rs` 单测 | 同输入相同；改口令/Secret Key/salt/参数结果不同；NFC 等价；越界参数拒绝 |
| 属性测试 | `tests/crypto_props.rs` | seal/open 往返、AAD 错即失败、Secret Key 编解码往返、KdfParams serde 往返、Debug 不泄漏 |
| 脱敏 | `keys.rs::debug_redacts_secrets` | `SymKey/SecretKey/MasterPassword` Debug 均无明文 |

## 8. 待外部复核清单（T1.8）

1. `password_hash` 与 `secret_key` 直接串联后 HKDF（而非先分别派生再组合）是否接受？结论：串联 32B+20B 作为 HKDF ikm 等价强度；Salt=account_id 保证每账户不同；info 域分离 MUK/AK。
2. Argon2id 参数 min m=32MiB / t=1 作为下限是否足够（防止装置太慢时不可用）？建议发布前按目标平台再评估默认 64MiB/t=3/p=4。
3. 整包 AEAD（E2）意味着条目级更新要重写整包；MVP 可接受，Phase 2 升级字段/条目级或 op-log。
4. 无 OPAQUE/设备签名：MVP 无服务端，远端为不可信存储；回退防护依赖容器 `seq`+`rev`（E2/E6），可被主动 MITM 重放旧容器打回退——已由 `seq` 单调检测，但本地状态丢失后无法检出。接受该风险并写入 `LIMITATIONS.md`。
5. 口令强度黑名单仅内置小表（非 top-10k），是否需要扩大或引入 zxcvbn（MVP 后）。

## 9. 升级与兼容

- 所有密文域带 `v1` info/AAD 前缀与容器 `format:1`；更换算法/参数时新增 info 前缀与 format 版本，解密端按版本分派。
- 改主密码 = 用新 KDF 重算 `password_hash → MUK → AK`，再用新 AK 重新 wrap 既有随机 `VK`（payload 不重加密；E2/E5 实现）。

## 10. 随机密码 / 口令短语 / PIN 生成（E4）

对应实现：`crates/passwdcask-core/src/generator.rs`、`src/wordlists/`；策略细节见 `docs/FORMAT.md` §6。

- **随机源**：只用 OS CSPRNG（`getrandom`，失败即 `GeneratorError::Random` 返回错误，不降级、不重试弱源）。字节按 256B 缓冲批量取用。
- **无偏采样**：字符/词表索引采用拒绝采样：
  - 单字节集合（`n <= 256`）：取 `b < 256 - (256 % n)` 后 `b % n`；
  - 词表集合（`n = 7776`）：取 16-bit 值 `v < 65536 - (65536 % n)` 后 `v % n`。
  因此不存在 `% n` 模偏；`require_each` 通过整串拒绝重抽（条件均匀分布）实现必含各类字符。
- **字符集与易混字符**：固定 ASCII 集合（lower/upper/digits/symbols，符号集不含引号/反斜杠/反引号/空白）；`exclude_ambiguous` 过滤 `Il1O0`；PIN 模式不使用该过滤（保留 0/1）。
- **口令短语词表**：EFF Large Wordlist（7,776 词，CC BY 3.0 US，EFF；嵌入原样文件，SHA-256 与署名见 `src/wordlists/EFF-LICENSE.md`、`docs/DEPENDENCIES.md`）。中文词表仅预留接口、尚未打包。
- **熵估计**：`estimate_entropy_bits(policy)` 对随机密码按有效字符集并集及 `require_each` 约束精确计算（容斥，对数域）；`estimate_passphrase_entropy_bits(count, add_number)` = `count*log2(7776)+add_number*log2(10)`。默认 20 位全字符集密码约 127.97 bits，4 词口令短语约 51.70 bits（加随机数字约 55.02 bits）。
- **落盘约束**：生成结果不得写入日志/配置/临时文件；只有插入 Vault 并整包加密后允许落盘（`PLAN.md` §7.4）。
