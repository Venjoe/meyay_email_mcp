# meyay-email-mcp

[English](README.md)

自己部署的邮件 MCP 服务器。AI 助手可以通过它读取、整理邮件，起草并发送邮件。支持 Microsoft 365、Outlook.com、Gmail，以及使用 IMAP/SMTP 的邮箱（如 Yahoo、QQ、163 和自建服务器）。可以在 Windows、macOS 和 Linux 上用 Node.js 运行，也可以用 Docker。

目前是早期版本（0.x），以后的版本可能会改动设置。网页管理界面是中文，命令行和大部分文档是英文。

> **不要暴露到公网。** 服务器默认只监听 `127.0.0.1`，使用不加密的 HTTP，而且能读取和发送你的邮件，所以不要把端口开放到互联网。从其他电脑访问时，请用 Tailscale 之类的私有网络。确实需要公网地址时，请用 Cloudflare Tunnel 加访问控制，做法见[部署指南（英文）](docs/SETUP_GUIDE.md#if-you-need-a-public-address)。

## 主要特点

- **先起草，再发送**：没有直接发信的工具。起草和发送是两种权限；发送时必须提供审阅过的草稿的哈希，草稿改过就会被拒绝。
- **不会永久删除**：删除只是移到回收站，移动可以撤销。
- **每个客户端一个 API Key**：可以限定账户、权限、有效期、来源 IP 和调用频率。
- **黑白名单和钓鱼检查**：按固定规则判断，不调用大模型，也不访问邮件里的链接。
- **凭据加密保存**：密码和令牌用 AES-256-GCM 加密，存在你自己的电脑上。

## 快速开始

需要 Node.js 22.13 或更新版本，以及 Git。

> **还没有发布到 npm。** 在这条说明删除之前，请不要从 npm 仓库安装 `meyay-email-mcp`：那里的同名包不是本项目发布的。请按下面的步骤从源码安装。

```bash
git clone https://github.com/Venjoe/meyay_email_mcp.git
cd meyay_email_mcp
npm ci
npm pack
npm install -g ./meyay-email-mcp-0.1.0.tgz
meyay-email-mcp init
meyay-email-mcp password set
meyay-email-mcp start
```

然后打开 <http://127.0.0.1:3840/admin>，在「邮箱账户」里添加邮箱并登录，再创建 API Key。如果 PowerShell 提示禁止运行脚本，请改用 `npm.cmd` 和 `meyay-email-mcp.cmd`。

QQ 和 163 要先在邮箱设置里开启 IMAP，并使用它们给出的授权码，不是登录密码。

Claude Desktop 等本机客户端也可以自己启动服务器，不需要运行 `start`：

```bash
meyay-email-mcp key add desktop --preset assistant-agent --accounts "*"
meyay-email-mcp key snippet desktop --stdio
```

把输出的 `email` 一项加到客户端配置的 `mcpServers` 里，再重启客户端。

用 Docker 部署请看 [README（英文）](README.md#quick-start)。

## 用真实邮件服务器试过的情况

| 邮箱 | 情况 |
| --- | --- |
| Gmail、个人 Outlook.com | 用真实账号试过读取、移动、草稿和发信 |
| Yahoo | 首次发布前的版本用真实账号试过读取、移动、草稿和发信 |
| Microsoft 365 企业邮箱 | 首次发布前的版本用真实账号试过读取 |
| Stalwart 1.3 | 在自建服务器上试过读取、移动、草稿和发信 |
| Forward Email、163、QQ、iCloud、Fastmail、AOL、Proton Bridge | 已准备好设置，还没有用真实账号试过 |

所有功能都有对模拟服务器的自动测试。

## 更多文档

- [网页和命令行管理说明（中文）](docs/ADMIN_GUIDE.md)
- [部署指南（英文）](docs/SETUP_GUIDE.md)
- [IMAP/SMTP 邮箱（英文）](scripts/setup-imap-notes.md)、[Gmail（英文）](scripts/setup-gmail-notes.md)、[Microsoft 365（英文）](scripts/setup-m365-app-notes.md)
- [架构和威胁模型（英文）](docs/ARCHITECTURE.md)
- [报告安全漏洞（英文）](SECURITY.md)

## 许可证

[MIT](LICENSE)
