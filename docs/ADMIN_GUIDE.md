# API Key 与权限管理系统使用说明（Web + CLI）

`meyay-email-mcp` 内置了一套基于 SQLite 的 **邮箱账户、API Key、权限、审计与网络绑定管理系统**，同时提供：

- **Web 管理控制台**（`http://<Bind-IP>:<Port>/admin`）：需要用户名密码登录（**没有默认密码**，先用本地 CLI 创建）。
- **本地 CLI 管理工具**（`npm run admin -- ...`）：**无需密码**，适合 SSH 登录服务器、自动化脚本、忘记 Web 密码时应急重置。

所有 API Key 的新增、权限修改、启用/禁用、轮换、删除均**实时写入 SQLite，立即对 `/mcp` 生效，无需重启服务**。

---

## 一、核心增强功能一览

| 功能 | 说明 |
| --- | --- |
| **实时热生效** | `/mcp` 每次请求直接校验 SQLite `api_keys`，改权限或吊销即刻生效 |
| **无默认密码** | 未设置密码前登录返回 `503 ADMIN_SETUP_REQUIRED`；若用 `ADMIN_DEFAULT_PASSWORD` 初始化，首次登录强制改密，改密前管理 API 返回 `403 PASSWORD_CHANGE_REQUIRED` |
| **安全密码存储** | `crypto.scryptSync` + 随机 16 字节盐值，恒定时间比对 |
| **防暴力破解 + CSRF 防护** | 同一 IP 连续失败 5 次自动锁定 5 分钟；修改密码时输错当前密码也计入；所有写接口强制校验 `X-CSRF-Token` 与 `HttpOnly; SameSite=Strict` Session Cookie |
| **改密踢出旧会话** | 修改密码后自动吊销其他所有浏览器/设备的登录会话 |
| **Token 仅显示一次** | 服务端只保存 `token_sha256` 与非敏感前缀 `emcp_xxxx...` |
| **一键轮换 (Rotate)** | 保留原 `clientId`、邮箱权限和 scopes，生成新 Token 并立刻作废旧 Token |
| **启用 / 禁用开关** | 临时暂停可疑或闲置 Bot，无需删除其权限配置和历史统计 |
| **过期时间 (`expiresAt`)** | 可设置 UTC 过期时间，到期自动拒绝 (`401 TOKEN_EXPIRED`) |
| **IP 白名单 (`allowedIps`)** | 支持精确 IP（`127.0.0.1`）或前缀通配（`100.64.*`），非常适配 Tailscale |
| **每分钟限流 (`rateLimitPerMin`)** | 防止失控循环 Bot 刷爆 Microsoft Graph / Gmail API，超限返回 `429` |
| **使用统计** | 记录 `lastUsedAt`、`lastUsedIp`、`requestCount` |
| **角色预设 + 配置片段导出** | 内置 5 套最小权限预设，一键复制 OpenCode MCP JSON 配置 |
| **Bind IP & Port 管理** | 支持在 Web 和 CLI 修改并校验 `bind_ip` / `port` / `listen_host`，可选自动同步 `.env` |
| **统一审计日志** | 记录登录、改密、Key 增删改查/轮换、网络配置变更，以及邮件操作审计 |

---

## 二、Web 管理控制台使用说明

### 1. 打开控制台并首次登录

1. 启动服务后，在服务器本机创建管理员密码（至少 8 位）：
   ```bash
   docker compose exec meyay-email-mcp node dist/cli/admin.js password set
   ```
2. 访问控制台，用户名为 `admin`：
   ```text
   http://<你的 Bind IP>:<端口>/admin
   ```
   （例如本地：`http://127.0.0.1:3840/admin`，或 Tailscale：`http://100.x.y.z:3840/admin`）
3. 如果改用 `.env` 中的 `ADMIN_DEFAULT_PASSWORD` 初始化，首次登录会进入 **「首次登录：请修改管理员密码」** 页面，改密后才能使用控制台。

> **升级说明**：旧版本自动创建且从未改过密码的 `admin` / `admin` 账号会在启动时被移除，请按第 1 步重新设置密码。已改过密码的账号不受影响。

> **安全建议**：管理员密码和邮箱的应用专用密码都会经过这个页面。如果从局域网其他电脑访问 `/admin`，请走 **Tailscale**（自带 WireGuard 加密），或者在前端挂 Caddy HTTPS 反向代理。

### 2. API Keys 与权限管理

进入 **「API Keys 与权限」** 标签页：

- **新增 API Key**：
  1. 点击右上角 **「+ 新增 API Key」**。
  2. 填写唯一 `Client ID`（例如 `triage-bot`、`home-assistant`）。
  3. 可通过 **「快速套用角色预设」** 一键勾选推荐 scopes（如 `triage-bot`、`assistant-agent`、`approved-sender`、`policy-admin`、`security-auditor`）。
  4. 勾选允许访问的邮箱账户（例如 `work`、`hotmail`，或用 `*` 表示全部）。
  5. 可选设置：
     - **过期时间**（UTC，留空表示永不过期）
     - **每分钟限流**（例如 `60`）
     - **IP 白名单**（例如 `127.0.0.1, 100.64.*`）
  6. 保存后弹出 **「API Key 已生成（仅显示一次）」** 窗口，立即复制 **Bearer Token** 或 **OpenCode MCP 配置 JSON**。
- **修改权限**：点击行内 **「权限」**，可随时增减邮箱、scopes、过期时间、限流、IP 白名单。
- **轮换 Token**：点击 **「轮换」**，确认后会生成新 Token 并立刻作废旧 Token。
- **启用 / 禁用**：点击 **「禁用」** 立即切断该 Bot 访问 `/mcp`（返回 `403 TOKEN_DISABLED`），不影响配置保留。
- **查看示例**：点击 **「示例」** 复制对应 `clientId` 的 MCP 连接 JSON。
- **删除**：点击 **「删除」** 永久移除该 Key，立即返回 `401`。

### 3. 邮箱账户

进入 **「邮箱账户」** 标签页，所有修改立即生效，无需重启：

- **添加账户**：点击 **「+ 添加账户」**，选择类型并填写设置。
  - **IMAP / SMTP**：选择服务商会自动填好服务器，再填应用专用密码（或授权码）。服务端先用它登录 IMAP 和 SMTP，都成功才添加账户，失败则什么都不保存。143 端口默认用 STARTTLS，也可以自己选加密方式；不支持加密的服务器会被拒绝。Proton Bridge 和自建服务器的证书可以粘贴到「额外信任的证书」，没有关闭证书校验的开关。
  - **IMAP / SMTP（OAuth 登录）**：需要你在邮箱服务商那里登记的应用，填写客户端 ID、权限范围和登录地址。保存后用设备码或浏览器登录，两个邮件服务器都接受令牌才保存。详见 `scripts/setup-imap-notes.md`。
  - **其他类型**：保存后自动打开登录窗口。
- **登录 / 重新登录**：
  - **Outlook.com / Hotmail**：点「获取代码」，在任意设备上打开微软的页面输入代码并登录，网页会自动显示结果。
  - **Gmail**：选择自己的 `client_secret_….json`（以后重新登录可以不选），再打开 Google 的页面授权。如果浏览器就在服务器这台电脑上，完成后会自动更新；否则浏览器最后会停在一个打不开的 `http://127.0.0.1…` 地址，把完整地址粘贴回来即可。
  - **Microsoft 365**：显示并下载公钥证书，请租户管理员按 `scripts/setup-m365-app-notes.md` 登记，再填写租户 ID 和应用程序 ID。只有用这个证书能打开邮箱时才会启用。账户在用时可以在这里生成新证书，旧证书会一直用到新证书启用为止。
  - 登录的邮箱必须和账户填写的一致，否则不会保存。
- **登录失效提示**：令牌或密码被服务商拒绝、证书过期时，页面顶部会显示提示，账户显示「已失效」；证书到期前 30 天也会提示。失效期间 `/health` 返回 `503`，重新登录后恢复。
- **测试**：用已保存的凭据打开邮箱；IMAP 账户还会检查能否登录 SMTP 服务器。不会发送邮件。
- **编辑**：账户名和类型不能改。修改 IMAP 或 SMTP 服务器、额外信任的证书或 OAuth 应用后，已保存的密码或令牌会被删除，需要重新登录，这样即使有人登录了控制台，也不能把密码发到别的服务器。
- **停用 / 启用**：停用后所有 API Key 都不能访问该邮箱，设置和登录凭据保留。
- **删除**：同时删除登录凭据、该账户的规则和未发送草稿的记录，并收回指定了该账户的 API Key 的访问权。审计日志和邮箱里的邮件不受影响。换成另一个邮箱时请用新的账户名，因为审计日志按账户名保存。

如果页面打开后账户已被别处修改，保存或删除会返回 `ACCOUNT_CHANGED`，页面会刷新，核对后再操作。

### 4. 修改管理员密码

点击右上角 **「修改密码」** → 输入当前密码与新密码（≥ 8 位）→ 保存。保存后其他设备上的旧登录会话会自动失效。

### 5. 修改 Bind IP 与端口

进入 **「网络绑定 (Bind IP & Port)」** 标签页：
- **Host Bind IP**：建议设为 `127.0.0.1` 或服务器的 **Tailscale IP**（如 `100.x.y.z`）。若实际对外的地址是 `0.0.0.0`（Docker 看 Bind IP，裸机看进程监听地址），页面会显示安全警告。
- **端口 (Port)**：`1–65535`。
- **进程监听地址 (HOST)**：Docker 容器内通常保持 `0.0.0.0`，以便宿主机端口映射转发；裸机运行可改为具体 IP。
- 保存后：
  - **Docker Compose 部署**：如果挂载了 `./.env:/app/.env` 并设置了 `ENV_FILE_PATH=/app/.env`，服务端会自动同步 `BIND_IP=` / `PORT=` 到宿主机 `.env`；随后执行：
    ```bash
    docker compose up -d --force-recreate
    ```
  - **裸机 / systemd 部署**：修改会同步到 `.env`，重启服务后生效：
    ```bash
    systemctl restart meyay-email-mcp
    ```

### 6. 查看审计日志

进入 **「审计日志」** 标签页，可实时查看最近 100 条操作记录（含管理员登录/失败、改密、API Key 增删改查/轮换、网络绑定变更，以及邮件移动/草稿/发信记录）。

---

## 三、CLI 管理工具使用说明（无需密码）

CLI 直接操作本地 SQLite 数据库（默认 `./data/email-mcp.db`），**不需要输入任何密码**。

### Docker 环境中运行 CLI

```bash
docker compose exec meyay-email-mcp node dist/cli/admin.js help
```

### 裸机 / 开发环境中运行 CLI

```bash
npm run admin -- help
```

*(以下示例均使用 `npm run admin --` 写法；用 npm 安装时替换为 `meyay-email-mcp`，Docker 内替换为 `docker compose exec meyay-email-mcp node dist/cli/admin.js`)*

### 0. 邮箱账户管理命令

增删改立即生效，不用重启服务。

```bash
# 查看账户
npm run admin -- account list

# 添加账户，然后用 account sign-in 登录。各类型的设置见 help
npm run admin -- account add yahoo --provider imap_password --email you@yahoo.com \
  --imap-host imap.mail.yahoo.com --smtp-host smtp.mail.yahoo.com
npm run admin -- account sign-in yahoo

# 用已保存的凭据打开邮箱，检查能否连接
npm run admin -- account test yahoo

# 修改 / 停用 / 启用
npm run admin -- account update yahoo --daily-send-limit 10
npm run admin -- account disable yahoo
npm run admin -- account enable yahoo

# 删除账户
npm run admin -- account remove yahoo --yes
```

删除账户时，会一并删除它保存的登录凭据、黑白名单规则和未发送的草稿记录，并从 API Key 的授权列表里移除；审计日志和邮箱里的邮件不受影响。授权为 `*` 的 Key 不变。审计日志和每日发信计数按账户名保存，所以换成另一个邮箱时请用新的账户名，否则有 `audit:read` 权限的 Key 会看到旧邮箱的记录。

### 1. API Key 管理命令

```bash
# 查看所有 API Keys
npm run admin -- key list
npm run admin -- key list --json

# 查看单个 Key 详情
npm run admin -- key get triage-bot

# 新增 API Key（使用角色预设）
npm run admin -- key add triage-bot \
  --preset triage-bot \
  --accounts work,hotmail \
  --rate-limit 60 \
  --allowed-ips 127.0.0.1,100.64.*

# 新增 API Key（自定义 scopes 与过期时间）
npm run admin -- key add custom-bot \
  --accounts hotmail \
  --scopes mail:read,mail:analyze,mail:move \
  --desc "Only cleans Hotmail spam" \
  --expires-at 2027-12-31T00:00:00Z

# 修改权限（增量增删 scope）
npm run admin -- key update custom-bot --add-scope mail:update --remove-scope mail:move

# 修改权限（覆盖 scopes / 邮箱 / 清空限制）
npm run admin -- key update custom-bot \
  --preset assistant-agent \
  --accounts work,hotmail \
  --rate-limit none \
  --allowed-ips none \
  --expires-at none

# 轮换 Token（旧 Token 立即失效）
npm run admin -- key rotate custom-bot

# 禁用 / 启用
npm run admin -- key disable custom-bot
npm run admin -- key enable custom-bot

# 删除
npm run admin -- key delete custom-bot

# 生成 MCP 客户端连接配置 JSON
npm run admin -- key snippet custom-bot

# 同一台电脑上的客户端（如 Claude Desktop）自行启动服务器时的配置（stdio，不需要 Token）
npm run -s admin -- key snippet custom-bot --stdio
```

### 2. 修改 / 重置 Web 管理员密码

```bash
# 查看管理员账号状态（是否仍需首次改密）
npm run admin -- password status

# 交互式修改密码（无需旧密码）
npm run admin -- password set

# 从文件读取新密码（用于脚本；密码不要写在命令行里，本机其他用户能看到）
npm run -s admin -- password set --user admin < new-password.txt

# 重置后强制对方下次 Web 登录再改一次密码
npm run admin -- password set --user admin --require-change
```

> 执行 `password set` 后，所有现有的 Web 登录会话会被立即注销。

### 3. 查看 / 修改 Bind IP 与端口

```bash
# 查看当前配置
npm run admin -- network show

# 修改 Bind IP 和端口（自动尝试同步 .env）
npm run admin -- network set --bind-ip 100.64.0.10 --port 3840

# 修改裸机进程监听地址
npm run admin -- network set --listen-host 127.0.0.1 --port 4000
```

> 启动时，环境变量或 `.env` 里写明的 `BIND_IP`、`PORT`、`HOST` 优先。与之不同的已保存设置会被清除，并记录 `saved_network_settings_dropped`。因此加上 `--no-env-sync` 后，只有 `.env` 里没有写的项目才会生效。

### 4. 其他辅助命令

```bash
# 查看所有内置角色预设
npm run admin -- presets list

# 查看所有可用权限 Scope
npm run admin -- scopes list

# 查看审计日志
npm run admin -- audit list --limit 50
npm run admin -- audit list --account admin --limit 30
```

---

## 四、环境变量说明

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `ADMIN_UI_ENABLED` | `true` | 设为 `false` 可完全关闭 `/admin` Web 控制台（CLI 仍可用） |
| `ADMIN_DEFAULT_USER` | `admin` | 仅在 `admin_users` 表为空时初始化默认管理员用户名 |
| `ADMIN_DEFAULT_PASSWORD` | *(未设置)* | 可选。仅在没有管理员时用作初始化密码（至少 8 位，首次登录强制修改）；过短则忽略 |
| `ADMIN_SESSION_TTL_HOURS` | `24` | Web 登录 Session 有效小时数（1–720） |
| `BIND_IP` | `127.0.0.1` | 宿主机/Docker 暴露 IP，建议设为 Tailscale IP |
| `ALLOWED_HOSTS` | 空 | 打开控制台和 `/health` 时用的带点域名（逗号分隔），如反向代理或完整的 Tailscale 域名；IP、`localhost` 和不带点的名称始终可用，其他域名返回 `UNKNOWN_HOST` |
| `PORT` | `3840` | 服务端口 |
| `HOST` | 同 `BIND_IP` | 裸机运行时的监听地址；Docker 内由 `docker-compose.yml` 固定为 `0.0.0.0` |
| `APP_UID` / `APP_GID` | `1000` | 仅 Docker：容器运行用户，须与宿主机 `data/`、`config/` 的所有者一致 |
| `EMAIL_MCP_HOME` | *(未设置)* | 仅用于不用 Docker 的部署，只能在环境变量中设置。指定存放 `.env`、`config/`、`data/` 的文件夹。未指定时用系统的标准位置（见 README）；只有在源码文件夹中运行、且其中已有部署时才用源码文件夹。其他当前目录里的部署会被忽略。`npm run admin -- init` 会创建这个文件夹并显示位置 |
| `ENV_FILE_PATH` | *(未设置)* | 若指定（例如 `/app/.env`），修改 Bind IP / Port 时同步更新 `.env`。不用 Docker 时，服务和 CLI 启动时也从这个文件读取设置，未指定则读上述文件夹中的 `.env`；已有的环境变量优先 |

---

## 五、兼容说明：从 `config/clients.json` 迁移

首次启动服务时，如果 SQLite 中从未有过 API Key，服务端会自动读取 `config/clients.json` 中有效的 64 位 SHA-256 客户端记录并导入 SQLite（示例文件中的占位条目会被跳过）。导入只发生一次：即使之后删除了全部 Key，重启也不会重新导入。此后请统一使用 **Web `/admin` 或 CLI** 管理 API Key。

---

## 六、常见排障

- **忘记 Web 管理员密码**：直接在服务器终端执行 `npm run admin -- password set`（或 `docker compose exec ...`），无需旧密码。
- **Web 登录提示锁定 (`429`)**：同一 IP 连续输错 5 次密码会锁定 5 分钟，等待即可自动解除。
- **修改 Bind IP / Port 后端口没变**：Docker Compose 部署需要 `docker compose up -d --force-recreate` 才会重建端口映射；确认已取消 `docker-compose.yml` 中 `.env` 挂载和 `ENV_FILE_PATH` 的注释，或手动更新 `.env`。
- **不想暴露 Web 控制台，只想用 CLI**：在 `.env` 设置 `ADMIN_UI_ENABLED=false` 并重启。
- **邮件工具返回 `GMAIL_API_ERROR`**：用 `docker compose logs meyay-email-mcp | grep gmail_request_failed` 查看原因，其余规则与下面的 Graph 相同。Gmail 的授权与配置见 `scripts/setup-gmail-notes.md`。
- **邮件工具返回 `IMAP_ERROR`、`SMTP_ERROR` 或 `MAIL_AUTH_FAILED`**：用 `docker compose logs meyay-email-mcp | grep -E 'imap_request_failed|smtp_send_failed'` 查看原因（日志只含错误码）。密码录入与配置见 `scripts/setup-imap-notes.md`。
- **发送返回 `SEND_RESULT_UNKNOWN`**：邮件可能已经发出。先查看“已发送”文件夹，不要直接重发；除非修改草稿，否则 7 天内再次发送相同内容会被拒绝（`SEND_BLOCKED`），重启服务器也不会解除，且不计入每日限额。
- **日志出现 `files_readable_by_others`**：同一台电脑的其他用户可以读取列出的文件，其中有邮箱凭据的密钥。Linux/macOS 执行 `chmod 600 .env`、`chmod 700 data`（旧版本留下的 `certs` 也一样）；Windows 建议把文件夹移到自己的用户目录下。
- **邮件工具返回 `MESSAGE_NOT_FOUND`**：邮件已不存在，或在移动、编辑后换了 ID。重新列出邮件，使用新的 ID。
- **邮件工具返回 `GRAPH_API_ERROR`**：用 `docker compose logs meyay-email-mcp | grep graph_request_failed` 查看状态码、Graph 错误码和 `requestId`（日志不含邮箱地址、邮件 ID、搜索词或正文）。读取请求遇到网络错误或 `429/500/502/503/504` 时最多尝试 3 次；`Retry-After` 超过 5 秒则直接返回错误。写操作和发送从不自动重试，以免重复执行。每个邮箱最多同时发出 4 个请求（微软的上限），其余排队；若仍见 `ApplicationThrottled`，检查是否有其他程序共用同一个应用。

## 七、兼容说明：从 `config/accounts.json` 和 `certs/` 迁移

更新前请先备份 `data/` 和 `config/`。首次启动新版本时，服务端会把 `config/accounts.json` 里的账户导入 SQLite，只导入一次。此后再修改这个文件不会生效（日志里会出现 `accounts_file_ignored`），请改用 `account` 命令；确认账户都正常后可以删除该文件，前提是文件夹里还有 `.env` 或 `data/email-mcp.db`（不用 Docker 时，服务靠这些文件认出自己的文件夹）。

Microsoft 365 账户的私钥现在存进加密的 `data/credentials.enc`，不再使用 `certs/`。`.env` 里需要有 `CREDENTIALS_MASTER_KEY`。先备份 `data/`、`certs/` 和 `.env`，并停掉所有旧版本的进程，因为旧版本读不了改过的账户。不用 Docker 时，下次启动会自动移入；使用 Docker 时执行：

```bash
docker compose build
docker compose down
docker compose run --rm -v "$PWD/certs:/app/certs:ro" meyay-email-mcp meyay-email-mcp account list
docker compose up -d
```

第三条命令会为每个账户显示 `private_key_moved`；如果显示 `private_key_not_moved`，后面会写明原因，账户在不用 Docker 时继续使用原来的文件。没有移入的私钥仍会从原文件读取，所以只凭 `account test` 成功不能说明已经移入。请在看到该账户的 `private_key_moved`、并且 `account test` 正常之后，再自行删除私钥文件。
