# passwdCask

> **passwdCask — your passwords, locked in a cask.**
> 零知识、端到端加密的密码与密钥管理器（Rust core + CLI + Tauri 2 GUI，五端：Linux / Windows / macOS / iOS / Android）。

## 状态

MVP-0 进行中（E0/E1/E2/E3/E4 完成）。微任务与验收见 [`docs/TASKS.md`](docs/TASKS.md)，产品规划见 [`docs/PLAN.md`](docs/PLAN.md)，开发协作规则（AFP 监控/交接/提交）见 [`docs/AGENT_RULES.md`](docs/AGENT_RULES.md)，每轮交接见 [`docs/HANDOVER.md`](docs/HANDOVER.md)。

```bash
bash scripts/afp.sh            # 查 Agent Plan Personal Small AFP（5h+weekly）；exit 0 ok / 2 soft / 3 hard / 1 查询失败
bash scripts/install-pi-ext.sh # 把 AFP 状态栏扩展装进 pi（~/.pi/agent/extensions/）
```

pi 状态栏扩展：安装后在 pi 里 `/reload`，footer 显示 `AFP 5h X% (used/total) · wk Y%`，`/afp` 强刷看明细。
换机器安装步骤：见 `scripts/install-pi-ext.sh --help`（`--symlink` / `--project` / `--uninstall`）。

> ⚠️ **尚未完成第三方密码学审计，不要把它作为你唯一一份密码副本。** 见 [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) 与 [`SECURITY.md`](SECURITY.md)。

## 结构

```
crates/passwdcask-core   核心库：加密、vault 容器、TOTP、生成器、本地密文库、同步引擎
crates/passwdcask-cli    CLI，可执行文件名 passwdcask
apps/passwdcask-app      Tauri 2 GUI（E10 加入）
docs/                  PLAN.md / TASKS.md / CRYPTO.md / FORMAT.md / SYNC.md / CLI.md
```

## 仓库

| 用途 | 地址 |
|---|---|
| 代码 | <https://github.com/vince6799/passwdCask> |
| 加密数据（仅 `.cblob` 密文） | <https://github.com/vince6799/caskdb>（私有） |

## 开发

```bash
make verify      # fmt-check + clippy + test
make check
make test
make run-cli
```

要求 Rust stable ≥ 1.75（开发用 1.100 验证）。

## 许可证

MIT OR Apache-2.0。
