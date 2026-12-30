# 依赖清单与许可

> 每新增一个直接依赖记一行（用途 + 许可证）。由 `cargo deny check` 在 CI 校验许可证/公告。

## workspace 直接依赖（E0）

| crate | 版本要求 | 用途 | 许可证 | 引入 task |
|---|---|---|---|---|
| `clap` | 4（derive, env） | CLI 参数解析 | MIT OR Apache-2.0 | E0 / T0.3 |
| `anyhow` | 1 | CLI 错误聚合 | MIT OR Apache-2.0 | E0 / T0.3 |
| `thiserror` | 1 | core 错误类型 | MIT OR Apache-2.0 | E0 / T1.x |
| `serde` / `serde_json` | 1 | 容器与配置序列化 | MIT OR Apache-2.0 | E0 / T2.x |
| `secrecy` | 0.10 | 密钥类型防泄漏 | MIT OR Apache-2.0 | E1 / T1.1 |
| `zeroize` | 1（derive） | 内存清零 | Apache-2.0 OR MIT | E1 / T1.1 |

## 已引入（E1）

| crate | 版本 | 用途 | 许可证 |
|---|---|---|---|
| `argon2` | 0.5 | Argon2id KDF | MIT OR Apache-2.0 |
| `chacha20poly1305` | 0.10 | XChaCha20-Poly1305 AEAD | MIT OR Apache-2.0 |
| `hkdf` / `sha2` | 0.12 / 0.10 | HKDF-SHA512 | MIT OR Apache-2.0 |
| `getrandom` | 0.3 | OS CSPRNG | MIT OR Apache-2.0 |
| `hex` | 0.4 | 容器/配置 hex 编解码 | MIT OR Apache-2.0 |
| `unicode-normalization` | 0.1 | 主密码 NFC 归一 | MIT OR Apache-2.0 |
| `proptest`（dev） | 1 | 属性测试 | MIT OR Apache-2.0 |

## 已引入（E3）

| crate | 版本 | 用途 | 许可证 |
|---|---|---|---|
| `hmac` | 0.12 | HOTP/TOTP HMAC（配 sha1/sha2） | MIT OR Apache-2.0 |
| `sha1` | 0.10 | HOTP/TOTP HMAC-SHA1 | MIT OR Apache-2.0 |

## 规划中（后续 task 引入时更新）

`argon2`（Argon2id）、`hkdf`、`chacha20poly1305`（XChaCha20-Poly1305）、`getrandom`、`rand`、
`keyring`、`tokio` / `async-trait`、`reqwest`、
`fs2`、`wiremock`（dev）、`proptest`（dev）、`rpassword`、`arboard`、`uuid`、`time`、
`unicode-normalization`（NFC 归一主密码）、`base32`、
`tauri` 2、`react`、`vite`、`zustand`。

## 已引入（E5）

| crate | 版本 | 用途 | 许可证 |
|---|---|---|---|
| `dirs` | 5 | 平台 config/data 目录解析（T5.1a） | MIT OR Apache-2.0 |
| `rusqlite`（bundled） | 0.31 | 本地 SQLite 密文库（T5.2a；内置 SQLite 源码） | MIT（crate）/ SQLite 公有领域 |
| `toml` | 0.8 | 设备配置 `config.toml` 序列化（T5.5a） | MIT OR Apache-2.0 |
| `keyring` | 3 | OS 密钥链凭据存储（T5.5b；平台特性 apple-native/windows-native/linux-native） | MIT OR Apache-2.0 |
| `base64` | 0.22 | GitHub Contents API base64 编解码（T7.3a） | MIT OR Apache-2.0 |
| `reqwest` | 0.12（blocking/json/rustls-tls） | 远端 HTTP 客户端（T7.3a/T7.4a） | MIT OR Apache-2.0 |
| `wiremock`（dev） | 0.6 | 离线 HTTP mock 测试（T7.3/T7.4） | MIT OR Apache-2.0 |
| `tokio`（dev） | 1（rt-multi-thread/macros） | wiremock 测试运行时（T7.3） | MIT |

## 词表

- **EFF Large Wordlist**（7,776 words，**CC BY 3.0 US**，Electronic Frontier Foundation；来源 <https://www.eff.org/dice> / <https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt>；嵌入为 `crates/passwdcask-core/src/wordlists/eff_large_wordlist.txt`，原样未修改，SHA-256 `addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e`；署名与许可全文说明见 `src/wordlists/EFF-LICENSE.md`；引入 T4.2a）。
- **中文词表**：来源/许可待确认，当前未打包；仅预留接口 `wordlists::WordlistKind::Chinese` / `wordlists::zh::zh_words() -> None`（T4.2a）。
