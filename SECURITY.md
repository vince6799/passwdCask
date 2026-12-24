# Security Policy

## 报告漏洞

请**不要**通过公开 issue 报告安全漏洞。请使用 GitHub 仓库的私密漏洞报告（Security → Report a vulnerability），或邮件联系维护者（地址待补）。

请包含：受影响版本/提交、复现步骤、影响评估（是否需要设备访问、是否需要恶意远端）。

## 安全模型摘要（MVP-0）

- 服务端/云盘（如 GitHub `caskdb`）只存 AEAD 密文容器 `.cblob`，看不到主密码、Secret Key、Vault 明文。
- 密钥派生：Argon2id(主密码) + 本地 160-bit Secret Key → MUK → AK → Vault Key → 整包加密负载。
- 本地 SQLite 只存密文与同步状态；明文只存在于解锁后的内存会话。
- 已知限制见 `docs/LIMITATIONS.md`：**MVP-0 尚未经过第三方密码学审计**，未做设备签名/服务端认证/生物识别解锁。

## 支持范围

仅最新 `0.1.x`（MVP-0）版本。修复策略随 MVP 发布更新此文档。
