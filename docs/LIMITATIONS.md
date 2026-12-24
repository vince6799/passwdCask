# 已知限制（MVP-0）

> 本清单在 MVP-0 期间逐步补齐；对外文档以此为准，禁止静默忽略。

## 密码学与协议

- **未经第三方密码学审计**。不要作为唯一的密码副本；请保留 Emergency Kit 与加密备份。
- 无设备签名、无 OPAQUE 服务端认证（MVP 无服务端）。防远端回退靠容器 `seq` 单调 + `rev=sha256(文件)` + 本地 `last_seq` 记忆；攻击者若能同时控制远端与篡改客户端，可绕过。
- 容器整包一次 AEAD（非字段级），合并需要在内存中解密两份 Vault。
- Secret Key 160-bit 存于设备 `0600` 文件（可后续迁移 OS keychain）。
- 依赖作者对 Argon2id / XChaCha20-Poly1305 / HKDF / CSPRNG 等 Rust 生态实现的信任。

## 功能范围

- 无浏览器扩展、无自动填充（仅手动复制，剪贴板 10s 清除为尽力而为）。
- 无 Passkey / SSH agent / 附件 / 团队共享 / Watchtower / 历史版本 UI。
- 导入仅通用 CSV（1Password / Bitwarden / Chrome 列名映射）；不支持 1pux、KDBX4。
- 无官方云服务；远端自选（本地文件夹 / GitHub 私有仓库 / WebDAV）。
- 移动端（iOS/Android）为 Tauri 2 壳 + 基础功能，不做系统级自动填充扩展。

## 平台

- Windows / macOS 代码签名与公证、iOS TestFlight 证书待办（见 `docs/RELEASE.md`）。
- 未审计代码在真机/商店分发时需如实标注。

## 本地存储

- 本地 SQLite 仅存密文容器；明文仅在解锁会话内存中（`zeroize` on lock）。
- 内存清零尽力而为，无法保证 CPU 缓存 / swap / 崩溃转储（`mlock` 未做）。
