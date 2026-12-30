# 远程存储配置（REMOTES.md）

> 本文件说明 passwdCask MVP-0 支持的三种远程后端（LocalFolder / WebDAV / 用户自配 GitHub）与手动联调步骤。
> 安全总则见 `docs/PLAN.md` §7.4：远程只允许 `.cblob` AEAD 密文；任何明文、主密码、Secret Key、派生密钥、TOTP secret、token/password 都不得写入远端、配置或日志。

## 1. GitHub 手动联调（可选，T7.5a；不跑 CI）

> 不在仓库内置任何默认仓库/账号（不使用 `vince6799/caskdb` 作为产品默认）。
> 仓库**必须为 private**，仅存放 `vaults/<vault_id>.cblob` 密文。

### 前置

- 在 GitHub 创建你自己的私有仓库（例如 `your-account/your-private-vault`）。
- 创建 fine-grained PAT，仅授予该仓库 **Contents: Read and write**（最小权限）；不要把 token 写入任何文件。
- 预检脚本（只读、不写入、CI 不执行）：

```bash
export PASSWDCASK_GH_OWNER="your-account"
export PASSWDCASK_GH_REPO="your-private-vault"
export PASSWDCASK_GH_BRANCH="main"            # 可选，默认 main
export PASSWDCASK_GH_TOKEN="github_pat_..."    # fine-grained PAT
# export PASSWDCASK_GH_API_BASE="https://ghe.example.com/api/v3"  # GitHub Enterprise 可选
scripts/gh_smoke_check.sh
```

脚本会验证仓库可访问、**private=true**（公开仓库直接拒绝）、分支可读；任何 HTTP/权限错误会给出非零退出码。

### 手动同步冒烟步骤（CLI 就绪后）

1. `passwdcask init` 创建 vault（生成 `account_id` / `vault_id` / Secret Key，保存 Emergency Kit）。
2. 配置远程（示例字段；凭据走 keyring，env 仅在显式 flag 下允许）：

```toml
# ~/.config/passwdcask/config.toml（0600，禁止写入 token）
account_id = "<32 hex>"
vault_id = "<32 hex>"

[[remotes]]
kind = "git"
provider = "github"
owner = "your-account"
repo = "your-private-vault"
branch = "main"
path = "vaults/<vault_id>.cblob"
# api_base 可省略（默认 https://api.github.com；GHE 填其 API base）
```

3. 添加条目后执行 `passwdcask sync`；在 GitHub 仓库确认仅出现 `vaults/<vault_id>.cblob` 密文（无明文、无明文文件名）。
4. 在第二台设备用主密码 + Secret Key（或 Emergency Kit 恢复）执行 pull/sync，确认能正确解密且内容一致。
5. 验证冲突/回退：旧 token 或错误 SHA 的条件写应收到 `Conflict`；不要把错误日志贴到公开位置（日志不应含密钥）。
