# 远程存储配置（REMOTES.md）

> 本文件说明 passwdCask MVP-0 支持的三种远程后端（LocalFolder / WebDAV / 用户自配 GitHub）与手动联调步骤。
> 安全总则见 `docs/PLAN.md` §7.4：远程只允许 `.cblob` AEAD 密文；任何明文、主密码、Secret Key、派生密钥、TOTP secret、token/password 都不得写入远端、配置或日志。

## 0. 总览与统一约定

| 后端 | `kind` | rev 语义 | 条件写 | 凭据 |
|---|---|---|---|---|
| LocalFolder | `local` | `sha256(bytes)` | `.lock` 独占锁内比对当前 rev | 无 |
| WebDAV | `webdav` | `ETag` 响应头 | `PUT` + `If-Match:<etag>` / 新建 `If-None-Match:*` | 用户名（配置）+ 密码/app password（keyring 或显式 env） |
| GitHub（私有仓库） | `git` + `provider = "github"` | Contents API 的 blob `sha` | `PUT sha=<base_rev>`（新建无 `sha` + `If-None-Match:*`）；大文件 Git Data API + ref 更新前二次校验 head | PAT（keyring 或显式 env） |

- **MVP-0 每个 vault 仅允许 1 个 remote**（`remotes[]` 列表结构为后续主+备预留，`DeviceConfig::validate` 在 >1 时直接报错）。
- 远端配置只存非密字段于 `~/.config/passwdcask/config.toml`（0600，`deny_unknown_fields`），不内置任何默认仓库/账号；`Remotes` 写入 `DeviceConfig::remotes`。
- 凭据只进 OS keyring；env 回退必须显式开关（`allow_env = true`，CLI 对应显式 flag），默认关闭：
  - GitHub：`PASSWDCASK_GITHUB_TOKEN`
  - WebDAV：`PASSWDCASK_WEBDAV_PASSWORD`
  - Secret Key：`secret-key:<account_id>`（无 env 回退；重开需 keyring 或每次输入）
- 写入远端的内容永远是规范 JSON `.cblob` 容器（整包 AEAD 密文），后端不解密、不索引内容。
- Git 通用配置结构预留 `provider = github | gitlab | gitea` 与可选 `api_base`；MVP-0 只实现 GitHub，GitLab/Gitea 返回 `RemoteError::Unsupported`（配置本身可保存，不会被误当作可用后端）。

## 1. LocalFolder（推荐给消费级网盘/离线/局域网）

适用于本机目录、NAS 挂载、以及 iCloud Drive / OneDrive / Dropbox / Google Drive 等「同步文件夹」桌面客户端目录（官方方案是同步文件夹 + LocalFolder，不接原生网盘 OAuth API）。

```toml
[[remotes]]
kind = "local"
path = "/Users/alice/passwdcask-sync"   # 根目录；实际文件在 <path>/vaults/<vault_id>.cblob
```

- **布局**：`<path>/vaults/<vault_id>.cblob`，同目录 `.cblob.lock` 为 O_EXCL 独占锁（写完即删，60s 以上视为陈旧锁）。
- **原子写**：同目录 tmp 文件 `write_all → fsync → rename → 目录 fsync`；Unix 目录 0700 / 文件 0600。
- **rev**：`sha256(bytes)`，写入前锁内比对 `base_rev`；不匹配或新建已存在 → `Conflict`。
- `list_history` 仅返回当前 head（无服务端历史）。
- 已知限制：NFS/SMB 锁语义可能不一致；同步盘没有原子 CAS，可能产生冲突副本；移动端需 app 私有目录 + 导入/导出。

## 2. WebDAV（Nextcloud / ownCloud / 自托管）

```toml
[[remotes]]
kind = "webdav"
url = "https://cloud.example.com/remote.php/dav/files/alice/passwdcask"
username = "alice"          # 密码/app password 存 keyring（WEBDAV_PASSWORD_CRED）或显式 env
```

- **布局**：`<url>/vaults/<vault_id>.cblob`；首次 `put` 先 `MKCOL <url>/vaults/`（已存在 HTTP 405 视为正常）。
- **读**：`HEAD`（存在性/ETag） + `GET`（下载并读取容器 seq；不解密）；`rev` 取 `ETag`（缺失时回退 `sha256(bytes)`）。
- **写**：`PUT` + `If-Match: <etag>`（更新）或 `If-None-Match: *`（新建），Basic Auth；成功返回响应 ETag，缺失时回退 `HEAD`。
- **错误映射**：401/403→`Auth`；404→`NotFound`；409/412→`Conflict`（带入当前 ETag 作 actual）；429→`RateLimited`（带 `Retry-After`）；其他 4xx/5xx→`Other` 或按实现映射。
- **重定向**：手动跟随 301/302/303/307/308，最多 5 跳，**仅允许同源（scheme/host/port 一致）**，跨源拒绝以防 Basic Auth 泄漏。
- **已知限制**：部分 WebDAV 服务端不支持条件写（`If-Match`/`If-None-Match`）或 ETag 不稳定，此时应返回 `Conflict`/`Unsupported`，不要禁用条件写；自签证书/TLS 配置由部署环境处理。

## 3. GitHub 私有仓库（用户自配 PAT）

```toml
[[remotes]]
kind = "git"
provider = "github"
owner = "your-account"
repo = "your-private-vault"
branch = "main"                     # 默认 main
path = "vaults/<vault_id>.cblob"    # 默认模板；不含内置仓库/账号
# api_base = "https://api.github.com"             # 默认；GitHub Enterprise 填其 API base
```

- **无默认仓库**：`owner`/`repo` 必须由用户填写（缺失/空 → 配置校验失败）；不内置 `vince6799/caskdb` 或任何账号。
- **PAT 权限**：fine-grained PAT，仅授予目标私有仓库 **Contents: Read and write**；仓库必须为 **private**；token 只进 keyring（`github-token`）或显式 env `PASSWDCASK_GITHUB_TOKEN`。
- **读（T7.3a）**：`GET /repos/{owner}/{repo}/contents/{path}?ref={branch}`；base64 解码；`rev = response.sha`；缺失/异常分别映射 `NotFound`/`Auth`/`Other`。
- **小文件写 ≤1 MiB（T7.3b）**：`PUT` Contents API；更新带 `sha = base_rev`，新建无 `sha` 并带 `If-None-Match: *`；401/403→`Auth`、404→`NotFound`、409/422→`Conflict`、429 按 `Retry-After`/指数退避重试最多 3 次后 `RateLimited`。
- **大文件写 >1 MiB（T7.3c）**：Git Data API：校验当前文件 sha（CAS）→ 读当前 branch ref 与 commit tree → `POST blobs` → `POST trees`（`base_tree`）→ `POST commits`（parent = 当前 commit）→ **更新 ref 前二次校验 branch head 未变化**（变化→`Conflict`）→ `PATCH refs/heads/<branch>`（`force=false`）。返回 `RemoteHead.rev = 新 blob sha`。
- **list_history**：目前仅返回当前 head（Git 历史保留旧密文，后续可扩展）。
- **已知限制**：Git 提交历史会永久保留旧版 `.cblob` 密文（密钥轮换/主密码更换不能清除旧密文，需评估仓库历史重写）；GitHub API 速率限制；大文件路径多一次 head 校验；仓库误设为公开是最高风险（预检脚本强制 private）。

## 4. GitHub 手动联调（可选，T7.5a；不跑 CI）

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
