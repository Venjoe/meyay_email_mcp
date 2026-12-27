export function renderAdminUiHtml(): string {
  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Email MCP Server — API Key &amp; Permission Admin</title>
  <style>
    :root {
      --bg: #0b1020;
      --panel: #131b31;
      --panel-2: #192340;
      --border: #2a375c;
      --text: #e8eefc;
      --muted: #93a3c7;
      --accent: #4f8cff;
      --accent-hover: #3b78f0;
      --ok: #22c55e;
      --warn: #f59e0b;
      --danger: #ef4444;
      --radius: 10px;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    .hidden { display: none !important; }
    a { color: #8fb8ff; }
    .container { max-width: 1180px; margin: 0 auto; padding: 24px 20px 60px; }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 20px;
      margin-bottom: 16px;
    }
    .auth-wrap {
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .auth-card { width: 100%; max-width: 420px; }
    h1, h2, h3 { margin: 0 0 12px; font-weight: 650; }
    h1 { font-size: 22px; }
    h2 { font-size: 17px; }
    h3 { font-size: 14px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
    p { margin: 6px 0 12px; color: var(--muted); font-size: 14px; }
    label { display: block; font-size: 13px; color: var(--muted); margin-bottom: 6px; font-weight: 500; }
    input[type="text"], input[type="password"], input[type="number"], input[type="datetime-local"], input[type="file"], textarea, select {
      width: 100%;
      padding: 9px 11px;
      background: var(--panel-2);
      border: 1px solid var(--border);
      border-radius: 8px;
      color: var(--text);
      font-size: 14px;
      outline: none;
    }
    input:focus, textarea:focus, select:focus { border-color: var(--accent); }
    .field { margin-bottom: 14px; }
    .row { display: flex; gap: 12px; flex-wrap: wrap; align-items: center; }
    .row > .col { flex: 1; min-width: 200px; }
    .btn {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 8px 14px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--panel-2);
      color: var(--text);
      font-size: 13px;
      font-weight: 550;
      cursor: pointer;
      white-space: nowrap;
      text-decoration: none;
    }
    .btn:hover { border-color: var(--accent); }
    .btn-primary { background: var(--accent); border-color: var(--accent); color: #fff; }
    .btn-primary:hover { background: var(--accent-hover); }
    .btn-danger { background: rgba(239, 68, 68, .15); border-color: rgba(239, 68, 68, .45); color: #fca5a5; }
    .btn-danger:hover { background: rgba(239, 68, 68, .28); }
    .btn-warn { background: rgba(245, 158, 11, .14); border-color: rgba(245, 158, 11, .45); color: #fcd34d; }
    .btn-sm { padding: 5px 10px; font-size: 12px; }
    .topbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 18px;
      padding-bottom: 14px;
      border-bottom: 1px solid var(--border);
    }
    .tabs { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }
    .tab {
      padding: 8px 14px;
      border-radius: 8px;
      border: 1px solid transparent;
      background: transparent;
      color: var(--muted);
      font-size: 14px;
      cursor: pointer;
      font-weight: 550;
    }
    .tab.active { background: var(--panel); border-color: var(--border); color: var(--text); }
    .badge {
      display: inline-block;
      padding: 2px 7px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 600;
      margin: 2px 3px 2px 0;
      border: 1px solid var(--border);
      background: var(--panel-2);
      color: var(--muted);
      font-family: var(--mono);
    }
    .badge-ok { color: #86efac; border-color: rgba(34, 197, 94, .4); background: rgba(34, 197, 94, .12); }
    .badge-warn { color: #fde68a; border-color: rgba(245, 158, 11, .4); background: rgba(245, 158, 11, .12); }
    .badge-danger { color: #fca5a5; border-color: rgba(239, 68, 68, .4); background: rgba(239, 68, 68, .12); }
    .badge-scope { color: #93c5fd; border-color: rgba(79, 140, 255, .35); background: rgba(79, 140, 255, .1); }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: .03em; }
    .table-wrap { overflow-x: auto; }
    code, pre {
      font-family: var(--mono);
      font-size: 12px;
      background: #080c18;
      border: 1px solid var(--border);
      border-radius: 6px;
    }
    code { padding: 2px 5px; }
    pre { padding: 12px; overflow-x: auto; margin: 8px 0; white-space: pre-wrap; word-break: break-all; }
    .alert {
      padding: 10px 14px;
      border-radius: 8px;
      font-size: 13px;
      margin-bottom: 14px;
      border: 1px solid var(--border);
    }
    .alert-ok { background: rgba(34, 197, 94, .12); border-color: rgba(34, 197, 94, .4); color: #bbf7d0; }
    .alert-warn { background: rgba(245, 158, 11, .12); border-color: rgba(245, 158, 11, .45); color: #fde68a; }
    .alert-err { background: rgba(239, 68, 68, .12); border-color: rgba(239, 68, 68, .45); color: #fecaca; }
    .check-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(210px, 1fr));
      gap: 6px;
      margin-top: 6px;
    }
    .check-item {
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 6px 9px;
      background: var(--panel-2);
      border: 1px solid var(--border);
      border-radius: 7px;
      font-size: 12.5px;
      cursor: pointer;
    }
    .check-item input { width: auto; margin: 0; }
    .modal-bg {
      position: fixed;
      inset: 0;
      background: rgba(5, 8, 18, .78);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      z-index: 50;
    }
    .modal {
      width: 100%;
      max-width: 720px;
      max-height: 92vh;
      overflow-y: auto;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 22px;
    }
    .modal-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; }
    .muted { color: var(--muted); font-size: 12px; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 16px; }
    .stat { background: var(--panel); border: 1px solid var(--border); border-radius: var(--radius); padding: 14px 16px; }
    .stat-num { font-size: 24px; font-weight: 700; margin-top: 4px; }
  </style>
</head>
<body>

  <!-- Login View -->
  <div id="loginView" class="auth-wrap hidden">
    <div class="card auth-card">
      <h1>Email MCP 管理控制台</h1>
      <p>请输入管理员用户名和密码登录（管理 API Key、权限、审计日志与网络绑定）。</p>
      <div id="loginAlert" class="alert alert-err hidden"></div>
      <form id="loginForm">
        <div class="field">
          <label for="loginUser">用户名</label>
          <input id="loginUser" type="text" autocomplete="username" required value="admin">
        </div>
        <div class="field">
          <label for="loginPass">密码</label>
          <input id="loginPass" type="password" autocomplete="current-password" required>
        </div>
        <button class="btn btn-primary" style="width:100%;justify-content:center;" type="submit">登录</button>
      </form>
    </div>
  </div>

  <!-- Forced Password Change View -->
  <div id="forcePassView" class="auth-wrap hidden">
    <div class="card auth-card">
      <h1>首次登录：请修改管理员密码</h1>
      <div class="alert alert-warn">当前使用的是初始化密码。修改密码后才能进入管理控制台。</div>
      <div id="forcePassAlert" class="alert alert-err hidden"></div>
      <form id="forcePassForm">
        <div class="field">
          <label for="fpCurrent">当前密码</label>
          <input id="fpCurrent" type="password" autocomplete="current-password" required>
        </div>
        <div class="field">
          <label for="fpNew">新密码（至少 8 位）</label>
          <input id="fpNew" type="password" autocomplete="new-password" minlength="8" required>
        </div>
        <div class="field">
          <label for="fpConfirm">确认新密码</label>
          <input id="fpConfirm" type="password" autocomplete="new-password" minlength="8" required>
        </div>
        <div class="row">
          <button class="btn btn-primary" type="submit" style="flex:1;justify-content:center;">保存新密码</button>
          <button class="btn" type="button" id="fpLogoutBtn">退出</button>
        </div>
      </form>
    </div>
  </div>

  <!-- Main Console -->
  <div id="appView" class="container hidden">
    <div class="topbar">
      <div>
        <h1 style="margin:0;">Email MCP Server — 管理控制台</h1>
        <div class="muted">当前管理员：<strong id="whoami"></strong></div>
      </div>
      <div class="row">
        <button class="btn" id="openChangePassBtn">修改密码</button>
        <button class="btn btn-danger" id="logoutBtn">退出登录</button>
      </div>
    </div>

    <div id="globalAlert" class="alert hidden"></div>

    <div id="expiredAlert" class="alert alert-warn hidden"></div>

    <div class="stats">
      <div class="stat"><div class="muted">API Keys 总数</div><div class="stat-num" id="statTotal">0</div></div>
      <div class="stat"><div class="muted">启用中</div><div class="stat-num" id="statEnabled" style="color:var(--ok);">0</div></div>
      <div class="stat"><div class="muted">已禁用 / 已过期</div><div class="stat-num" id="statInactive" style="color:var(--warn);">0</div></div>
      <div class="stat"><div class="muted">当前 Bind / Port</div><div class="stat-num" id="statNet" style="font-size:17px;font-family:var(--mono);">-</div></div>
    </div>

    <div class="tabs">
      <button class="tab active" data-tab="keys">API Keys 与权限</button>
      <button class="tab" data-tab="accounts">邮箱账户</button>
      <button class="tab" data-tab="network">网络绑定 (Bind IP &amp; Port)</button>
      <button class="tab" data-tab="audit">审计日志</button>
      <button class="tab" data-tab="guide">使用说明</button>
    </div>

    <!-- Tab: API Keys -->
    <div id="tab-keys" class="card">
      <div class="row" style="justify-content:space-between;margin-bottom:14px;">
        <div>
          <h2 style="margin:0;">API Keys 列表</h2>
          <div class="muted">所有修改实时写入 SQLite，立即对 <code>/mcp</code> 生效，无需重启服务。</div>
        </div>
        <div class="row">
          <button class="btn" id="refreshKeysBtn">刷新</button>
          <button class="btn btn-primary" id="newKeyBtn">+ 新增 API Key</button>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Client ID / 描述</th>
              <th>Token 前缀</th>
              <th>状态</th>
              <th>邮箱权限</th>
              <th>Scopes 权限</th>
              <th>限制 (IP / 限流 / 过期)</th>
              <th>最近使用</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody id="keysTbody"></tbody>
        </table>
      </div>
    </div>

    <!-- Tab: Accounts -->
    <div id="tab-accounts" class="card hidden">
      <div class="row" style="justify-content:space-between;margin-bottom:14px;">
        <div>
          <h2 style="margin:0;">邮箱账户</h2>
          <div class="muted">所有修改立即生效，无需重启服务。</div>
        </div>
        <div class="row">
          <button class="btn" id="refreshAccountsBtn">刷新</button>
          <button class="btn btn-primary" id="newAccountBtn">+ 添加账户</button>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>账户名 / 显示名称</th><th>邮箱</th><th>类型</th><th>状态</th><th>登录凭据</th><th>每日发信上限</th><th>操作</th></tr>
          </thead>
          <tbody id="accountsTbody"></tbody>
        </table>
      </div>
    </div>

    <!-- Tab: Network Settings -->
    <div id="tab-network" class="card hidden">
      <h2>网络绑定设置 (Bind IP &amp; Port)</h2>
      <p>建议绑定到 <code>127.0.0.1</code> 或服务器的 <strong>Tailscale IP</strong>（例如 <code>100.x.y.z</code>）。请勿将端口直接暴露到公网。</p>
      <div id="netWarnBox" class="alert alert-warn hidden"></div>
      <form id="networkForm" style="max-width:560px;">
        <div class="field">
          <label for="netBindIp">Host Bind IP（宿主机/Docker 暴露 IP）</label>
          <input id="netBindIp" type="text" placeholder="127.0.0.1 或 100.x.y.z" required>
        </div>
        <div class="field">
          <label for="netPort">端口 (Port, 1-65535)</label>
          <input id="netPort" type="number" min="1" max="65535" required>
        </div>
        <div class="field">
          <label for="netListenHost">进程监听地址 (HOST，Docker 内通常保持 0.0.0.0)</label>
          <input id="netListenHost" type="text" placeholder="0.0.0.0 或 127.0.0.1" required>
        </div>
        <button class="btn btn-primary" type="submit">保存网络设置</button>
      </form>
      <div id="netSaveResult" class="alert alert-ok hidden" style="margin-top:14px;"></div>
      <div style="margin-top:16px;">
        <h3>生效方式说明</h3>
        <pre>Docker Compose 部署：修改后会尝试同步到挂载的 .env（若配置了 ENV_FILE_PATH），然后执行：
docker compose up -d --force-recreate

裸机 / systemd 部署：修改会同步到 .env，重启进程后生效。环境变量或 .env 中的值优先：
systemctl restart meyay-email-mcp</pre>
      </div>
    </div>

    <!-- Tab: Audit Logs -->
    <div id="tab-audit" class="card hidden">
      <div class="row" style="justify-content:space-between;margin-bottom:12px;">
        <h2 style="margin:0;">审计日志（最近 100 条）</h2>
        <button class="btn" id="refreshAuditBtn">刷新</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>时间 (UTC)</th>
              <th>操作者</th>
              <th>目标 / 账户</th>
              <th>动作</th>
              <th>状态</th>
              <th>详情</th>
            </tr>
          </thead>
          <tbody id="auditTbody"></tbody>
        </table>
      </div>
    </div>

    <!-- Tab: Built-in Guide -->
    <div id="tab-guide" class="card hidden">
      <h2>Web 与 CLI 快速使用说明</h2>
      <p>完整文档位于仓库中的 <code>docs/ADMIN_GUIDE.md</code>。</p>
      <h3>1. 角色建议（最小权限原则）</h3>
      <ul style="color:var(--muted);font-size:13.5px;padding-left:20px;">
        <li><strong>triage-bot</strong>：仅读取、分析垃圾/欺诈邮件、移动（Inbox ↔ Junk）、打标签；不能删到垃圾箱、不能建草稿、不能发信。</li>
        <li><strong>assistant-agent</strong>：可整理、软删除到垃圾箱、撤销误移动、建/改草稿；<strong>不能发信</strong>。</li>
        <li><strong>approved-sender</strong>：持有 <code>draft:send</code>，只能发送已创建并经过 SHA-256 核对的草稿。</li>
        <li><strong>policy-admin</strong>：管理白名单/黑名单，并可在授权下覆盖白名单保护。</li>
        <li><strong>security-auditor</strong>：只读 + 安全分析 + 审计查看。</li>
      </ul>
      <h3>2. CLI 管理命令（无需密码）</h3>
      <p>用 npm 安装时，把 <code>npm run admin --</code> 换成 <code>meyay-email-mcp</code>。</p>
      <pre>npm run admin -- account list
npm run admin -- account add yahoo --provider imap_password --email you@yahoo.com --imap-host imap.mail.yahoo.com --smtp-host smtp.mail.yahoo.com
npm run admin -- account sign-in yahoo
npm run admin -- account test yahoo
npm run admin -- account remove yahoo --yes
npm run admin -- key list
npm run admin -- key add my-bot --preset triage-bot --accounts work,hotmail --rate-limit 60
npm run admin -- key update my-bot --add-scope mail:trash --expires-at 2027-12-31T00:00:00Z
npm run admin -- key rotate my-bot
npm run admin -- key disable my-bot
npm run admin -- key enable my-bot
npm run admin -- key delete my-bot
npm run admin -- password set
npm run admin -- network set --bind-ip 100.64.0.10 --port 3840</pre>
      <h3>3. 安全提醒</h3>
      <ul style="color:var(--muted);font-size:13.5px;padding-left:20px;">
        <li>API Key 明文仅在<strong>新增或轮换（Rotate）</strong>时显示一次，数据库仅保存 SHA-256 哈希。</li>
        <li>发信始终分离为“建草稿”与“<code>send_draft</code>”，且无直发工具。</li>
        <li>若忘记 Web 管理员密码，可在宿主机直接用 CLI 重置（无需旧密码）。</li>
      </ul>
    </div>
  </div>

  <!-- Key Create / Edit Modal -->
  <div id="keyModal" class="modal-bg hidden">
    <div class="modal">
      <div class="modal-head">
        <h2 id="keyModalTitle" style="margin:0;">新增 API Key</h2>
        <button class="btn btn-sm" id="closeKeyModalBtn">关闭</button>
      </div>
      <div id="keyModalAlert" class="alert alert-err hidden"></div>
      <form id="keyForm">
        <div class="row">
          <div class="col field">
            <label for="kfClientId">Client ID（唯一标识，如 triage-bot）</label>
            <input id="kfClientId" type="text" required pattern="[A-Za-z0-9_.\\-]+">
          </div>
          <div class="col field">
            <label for="kfPreset">快速套用角色预设</label>
            <select id="kfPreset"><option value="">-- 手动选择 --</option></select>
          </div>
        </div>
        <div class="field">
          <label for="kfDesc">描述 / 备注</label>
          <input id="kfDesc" type="text" placeholder="用途说明">
        </div>
        <div class="field">
          <label>允许访问的邮箱账户</label>
          <div id="kfAccounts" class="check-grid"></div>
        </div>
        <div class="field">
          <label>权限 Scopes</label>
          <div id="kfScopes" class="check-grid"></div>
        </div>
        <div class="row">
          <div class="col field">
            <label for="kfExpires">过期时间（留空=永不过期，UTC）</label>
            <input id="kfExpires" type="datetime-local">
          </div>
          <div class="col field">
            <label for="kfRateLimit">每分钟限流（留空=不限）</label>
            <input id="kfRateLimit" type="number" min="1" max="10000" placeholder="例如 60">
          </div>
        </div>
        <div class="field">
          <label for="kfAllowedIps">IP 白名单（逗号分隔，支持 100.64.*，留空=不限）</label>
          <input id="kfAllowedIps" type="text" placeholder="127.0.0.1, 100.64.*">
        </div>
        <div class="row" style="justify-content:flex-end;margin-top:16px;">
          <button class="btn" type="button" id="cancelKeyModalBtn">取消</button>
          <button class="btn btn-primary" type="submit" id="saveKeyBtn">保存</button>
        </div>
      </form>
    </div>
  </div>

  <!-- Account Create / Edit Modal -->
  <div id="accountModal" class="modal-bg hidden">
    <div class="modal">
      <div class="modal-head">
        <h2 id="accountModalTitle" style="margin:0;">添加账户</h2>
        <button class="btn btn-sm" id="closeAccountModalBtn">关闭</button>
      </div>
      <div id="accountModalAlert" class="alert alert-err hidden"></div>
      <form id="accountForm" autocomplete="off">
        <div class="row">
          <div class="col field">
            <label for="afAlias">账户名（唯一标识，如 work，保存后不能改）</label>
            <input id="afAlias" type="text" required pattern="[A-Za-z0-9_\\-]+">
          </div>
          <div class="col field">
            <label for="afProvider">类型</label>
            <select id="afProvider"></select>
          </div>
        </div>
        <div id="afPresetWrap" class="field">
          <label for="afPreset">邮箱服务商</label>
          <select id="afPreset"></select>
          <div id="afPresetNote" class="muted" style="margin-top:6px;"></div>
        </div>
        <div id="afFields" class="row" style="align-items:flex-end;"></div>
        <div id="afPasswordWrap" class="field">
          <label for="afPassword">应用专用密码（不是平时的登录密码）</label>
          <input id="afPassword" type="password" autocomplete="new-password">
          <div class="muted" style="margin-top:6px;">保存前会用它登录上面的两个服务器，都成功才添加账户。密码加密保存，之后不再显示。</div>
          <div class="alert alert-warn insecure-note hidden" style="margin-top:8px;">这一页没有使用 HTTPS，密码会以明文经过网络。只在本机、Tailscale 或可信的内网里继续。</div>
        </div>
        <div class="field">
          <label class="check-item" style="display:inline-flex;"><input id="afAutoCc" type="checkbox"><span>发信时自动抄送给自己</span></label>
        </div>
        <div id="afServerNote" class="muted hidden">修改服务器、额外信任的证书、OAuth 应用或权限范围后，已保存的登录会被删除，需要重新登录。</div>
        <div class="row" style="justify-content:flex-end;margin-top:16px;">
          <button class="btn" type="button" id="cancelAccountModalBtn">取消</button>
          <button class="btn btn-primary" type="submit" id="saveAccountBtn">保存</button>
        </div>
      </form>
    </div>
  </div>

  <!-- Sign-in Modal -->
  <div id="signInModal" class="modal-bg hidden">
    <div class="modal">
      <div class="modal-head">
        <h2 id="signInTitle" style="margin:0;">登录</h2>
        <button class="btn btn-sm" id="closeSignInModalBtn">关闭</button>
      </div>
      <div id="signInAlert" class="alert hidden"></div>
      <div id="signInBody"></div>
      <details style="margin-top:16px;">
        <summary class="muted">改用命令行</summary>
        <pre id="signInOut"></pre>
        <p>用 npm 安装时，在命令前加 <code>meyay-email-mcp</code>；用 Docker 时加 <code>docker compose exec meyay-email-mcp meyay-email-mcp</code>。</p>
      </details>
    </div>
  </div>

  <!-- One-time Raw Token / Snippet Modal -->
  <div id="tokenModal" class="modal-bg hidden">
    <div class="modal">
      <div class="modal-head">
        <h2 id="tokenModalTitle" style="margin:0;">API Key 已生成（仅显示一次）</h2>
        <button class="btn btn-sm" id="closeTokenModalBtn">关闭</button>
      </div>
      <div id="tokenOnceWarn" class="alert alert-warn">请立即复制并妥善保存此 Bearer Token。关闭窗口后服务端无法再次显示明文。</div>
      <div class="field">
        <label>Bearer Token</label>
        <div class="row">
          <pre id="rawTokenOut" style="flex:1;margin:0;"></pre>
          <button class="btn btn-primary" type="button" id="copyRawTokenBtn">复制</button>
        </div>
      </div>
      <div class="field">
        <label>OpenCode MCP 配置示例</label>
        <pre id="snippetOut"></pre>
        <button class="btn btn-sm" type="button" id="copySnippetBtn">复制配置</button>
      </div>
    </div>
  </div>

  <!-- Change Password Modal -->
  <div id="passModal" class="modal-bg hidden">
    <div class="modal" style="max-width:440px;">
      <div class="modal-head">
        <h2 style="margin:0;">修改管理员密码</h2>
        <button class="btn btn-sm" id="closePassModalBtn">关闭</button>
      </div>
      <div id="passModalAlert" class="alert alert-err hidden"></div>
      <form id="passForm">
        <div class="field">
          <label for="pmCurrent">当前密码</label>
          <input id="pmCurrent" type="password" autocomplete="current-password" required>
        </div>
        <div class="field">
          <label for="pmNew">新密码（至少 8 位）</label>
          <input id="pmNew" type="password" autocomplete="new-password" minlength="8" required>
        </div>
        <div class="field">
          <label for="pmConfirm">确认新密码</label>
          <input id="pmConfirm" type="password" autocomplete="new-password" minlength="8" required>
        </div>
        <div class="row" style="justify-content:flex-end;">
          <button class="btn" type="button" id="cancelPassModalBtn">取消</button>
          <button class="btn btn-primary" type="submit">保存新密码</button>
        </div>
      </form>
    </div>
  </div>

<script>
(() => {
  const state = {
    csrfToken: '',
    username: '',
    meta: { scopes: [], accounts: [], presets: {} },
    keys: [],
    editingClientId: null,
    accounts: [],
    editingAccount: null,
    signIn: null,
    network: { bindIp: '127.0.0.1', port: 3840, listenHost: '0.0.0.0' },
    docker: false,
  };

  const $ = (id) => document.getElementById(id);

  function show(el) { el.classList.remove('hidden'); }
  function hide(el) { el.classList.add('hidden'); }
  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function flash(msg, type = 'ok') {
    const el = $('globalAlert');
    el.className = 'alert ' + (type === 'err' ? 'alert-err' : type === 'warn' ? 'alert-warn' : 'alert-ok');
    el.textContent = msg;
    show(el);
    setTimeout(() => hide(el), 5500);
  }

  async function api(path, options = {}) {
    const headers = Object.assign({ 'Content-Type': 'application/json' }, options.headers || {});
    if (options.method && options.method !== 'GET' && state.csrfToken) {
      headers['X-CSRF-Token'] = state.csrfToken;
    }
    const res = await fetch('/admin/api' + path, Object.assign({}, options, { headers, credentials: 'same-origin' }));
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.message || data.error || ('HTTP ' + res.status));
      err.status = res.status;
      err.code = data.code;
      throw err;
    }
    return data;
  }

  function showView(name) {
    hide($('loginView'));
    hide($('forcePassView'));
    hide($('appView'));
    if (name === 'login') show($('loginView'));
    if (name === 'force') show($('forcePassView'));
    if (name === 'app') show($('appView'));
  }

  async function bootstrap() {
    try {
      const me = await api('/auth/me');
      state.username = me.username;
      state.csrfToken = me.csrfToken;
      if (me.mustChangePassword) {
        showView('force');
        return;
      }
      $('whoami').textContent = me.username;
      showView('app');
      await loadAll();
    } catch {
      showView('login');
    }
  }

  async function loadAll() {
    const [meta, accountsRes, keysRes, netRes] = await Promise.all([
      api('/meta'),
      api('/accounts'),
      api('/keys'),
      api('/network'),
    ]);
    state.meta = meta;
    state.accounts = accountsRes.accounts;
    state.keys = keysRes.keys;
    state.network = netRes.settings;
    state.docker = netRes.docker;
    renderPresetOptions();
    renderKeys();
    renderAccounts();
    renderNetwork();
    await loadAudit();
  }

  function renderPresetOptions() {
    const sel = $('kfPreset');
    sel.innerHTML = '<option value="">-- 手动选择 --</option>';
    for (const [id, p] of Object.entries(state.meta.presets || {})) {
      const opt = document.createElement('option');
      opt.value = id;
      opt.textContent = p.label + ' (' + id + ')';
      sel.appendChild(opt);
    }
  }

  function isExpired(k) {
    return Boolean(k.expiresAt && Date.parse(k.expiresAt) <= Date.now());
  }

  function renderKeys() {
    const total = state.keys.length;
    const active = state.keys.filter((k) => k.enabled && !isExpired(k)).length;
    $('statTotal').textContent = String(total);
    $('statEnabled').textContent = String(active);
    $('statInactive').textContent = String(total - active);
    $('statNet').textContent = state.network.bindIp + ':' + state.network.port;

    const tbody = $('keysTbody');
    if (state.keys.length === 0) {
      tbody.innerHTML = '<tr><td colspan="8" class="muted">暂无 API Key，点击右上角「+ 新增 API Key」。</td></tr>';
      return;
    }

    tbody.innerHTML = state.keys.map((k) => {
      const exp = isExpired(k);
      const statusBadge = !k.enabled
        ? '<span class="badge badge-danger">已禁用</span>'
        : exp
          ? '<span class="badge badge-warn">已过期</span>'
          : '<span class="badge badge-ok">启用中</span>';
      const accBadges = k.accounts.map((a) => '<span class="badge">' + esc(a) + '</span>').join('');
      const scopeBadges = k.scopes.map((s) => '<span class="badge badge-scope">' + esc(s) + '</span>').join('');
      const limits = [
        k.allowedIps && k.allowedIps.length ? 'IP: ' + esc(k.allowedIps.join(', ')) : 'IP: 不限',
        k.rateLimitPerMin ? '限流: ' + esc(k.rateLimitPerMin) + '/分' : '限流: 不限',
        k.expiresAt ? '过期: ' + esc(k.expiresAt.slice(0, 16).replace('T', ' ')) + 'Z' : '过期: 永不',
      ].join('<br>');
      const lastUsed = k.lastUsedAt
        ? esc(k.lastUsedAt.slice(0, 19).replace('T', ' ')) + 'Z<br><span class="muted">' + esc(k.lastUsedIp || '') + ' · ' + k.requestCount + ' 次</span>'
        : '<span class="muted">未使用</span>';

      return '<tr>' +
        '<td><strong>' + esc(k.clientId) + '</strong><br><span class="muted">' + esc(k.description || '') + '</span></td>' +
        '<td><code>' + esc(k.tokenPrefix) + '...</code></td>' +
        '<td>' + statusBadge + '</td>' +
        '<td>' + accBadges + '</td>' +
        '<td>' + scopeBadges + '</td>' +
        '<td class="muted">' + limits + '</td>' +
        '<td class="muted">' + lastUsed + '</td>' +
        '<td><div class="row" style="gap:5px;">' +
          '<button class="btn btn-sm" data-act="edit" data-id="' + esc(k.clientId) + '">权限</button>' +
          '<button class="btn btn-sm btn-warn" data-act="rotate" data-id="' + esc(k.clientId) + '">轮换</button>' +
          '<button class="btn btn-sm" data-act="toggle" data-id="' + esc(k.clientId) + '">' + (k.enabled ? '禁用' : '启用') + '</button>' +
          '<button class="btn btn-sm" data-act="snippet" data-id="' + esc(k.clientId) + '">示例</button>' +
          '<button class="btn btn-sm btn-danger" data-act="del" data-id="' + esc(k.clientId) + '">删除</button>' +
        '</div></td>' +
      '</tr>';
    }).join('');
  }

  const PROVIDERS = {
    imap_password: 'IMAP / SMTP（应用专用密码）',
    imap_oauth: 'IMAP / SMTP（OAuth 登录）',
    gmail_oauth: 'Gmail',
    graph_delegated_oauth: 'Outlook.com / Hotmail（个人）',
    graph_app_cert: 'Microsoft 365（证书）',
  };
  // [setting, label, placeholder or default, required]
  const COMMON_FIELDS = [
    ['email', '邮箱地址', 'you@example.com', true],
    ['displayName', '显示名称（留空则用邮箱地址）', '', false],
    ['dailySendLimit', '每日发信上限', '20', false],
  ];
  const SERVER_FIELDS = [
    ['imapHost', 'IMAP 服务器', 'imap.example.com', true],
    ['imapPort', 'IMAP 端口', '993', false],
    ['imapSecurity', 'IMAP 加密方式', '自动（143 端口用 STARTTLS，其他用 TLS）', false],
    ['smtpHost', 'SMTP 服务器', 'smtp.example.com', true],
    ['smtpPort', 'SMTP 端口', '465', false],
    ['smtpSecurity', 'SMTP 加密方式', '自动（465 端口用 TLS，其他用 STARTTLS）', false],
    ['trustedAuthservId', '可信的收信服务器名（可选，用于白名单保护）', '', false],
    ['tlsCertificate', '额外信任的证书（可选，PEM 格式，用于 Proton Bridge 或自建服务器）', '-----BEGIN CERTIFICATE-----', false],
  ];
  const ACCOUNT_FIELDS = {
    imap_password: SERVER_FIELDS,
    imap_oauth: [
      ...SERVER_FIELDS,
      ['clientId', '应用程序（客户端）ID', '', true],
      ['scopes', '权限范围（用空格分隔）', '', true],
      ['tokenUrl', '令牌地址（token endpoint）', 'https://', true],
      ['deviceUrl', '设备码地址（有就填，优先使用）', 'https://', false],
      ['authorizeUrl', '授权页地址（没有设备码时必填）', 'https://', false],
    ],
    gmail_oauth: [],
    graph_delegated_oauth: [['clientId', '应用程序（客户端）ID', '', true]],
    graph_app_cert: [
      ['tenantId', '租户 ID（可在登记证书后填写）', '', false],
      ['clientId', '应用程序（客户端）ID（可在登记证书后填写）', '', false],
    ],
  };
  // [name, mail domains, IMAP server, SMTP server, SMTP port, where to get the password, IMAP port and security if unusual]
  const PRESETS = [
    ['Yahoo', ['yahoo.com', 'ymail.com', 'rocketmail.com'], 'imap.mail.yahoo.com', 'smtp.mail.yahoo.com', 465, '在 Yahoo 的「账户安全」页面生成应用密码。'],
    ['iCloud', ['icloud.com', 'me.com', 'mac.com'], 'imap.mail.me.com', 'smtp.mail.me.com', 587, '在 account.apple.com 的「登录与安全」里生成 App 专用密码。'],
    ['QQ 邮箱', ['qq.com', 'foxmail.com'], 'imap.qq.com', 'smtp.qq.com', 465, '先在 QQ 邮箱的设置里开启 IMAP 服务，再用它给出的授权码。'],
    ['163 邮箱', ['163.com'], 'imap.163.com', 'smtp.163.com', 465, '先在 163 邮箱的设置里开启 IMAP 服务，再用它给出的授权密码。'],
    ['Forward Email', [], 'imap.forwardemail.net', 'smtp.forwardemail.net', 465, '在 Forward Email 的 Aliases 页面为这个地址生成密码。'],
    ['Fastmail', ['fastmail.com', 'fastmail.fm'], 'imap.fastmail.com', 'smtp.fastmail.com', 465, '在 Fastmail 的「Privacy & Security」里生成应用密码。'],
    ['Proton Bridge', [], '127.0.0.1', '127.0.0.1', 1025, '用 Bridge 里显示的密码，不是 Proton 的登录密码。再从 Bridge 的高级设置导出 TLS 证书，把 cert.pem 的内容粘贴到「额外信任的证书」。Bridge 只接受本机连接，所以本服务要直接在同一台电脑上运行，默认的 Docker 部署连不上它。', 1143, 'starttls'],
    ['AOL', ['aol.com'], 'imap.aol.com', 'smtp.aol.com', 465, '在 AOL 的「账户安全」页面生成应用密码。'],
  ];
  const NUMBER_FIELDS = ['dailySendLimit', 'imapPort', 'smtpPort'];
  const SECURITY = { tls: 'TLS', starttls: 'STARTTLS' };

  /** A certificate cannot be renewed at the last minute: it has to be registered first. */
  function endsSoon(signIn) {
    return signIn.ok && signIn.expiresAt && Date.parse(signIn.expiresAt) < Date.now() + 30 * 86400000;
  }

  function signInBadge(signIn) {
    const day = signIn.expiresAt ? signIn.expiresAt.slice(0, 10) : '';
    if (signIn.expired) return '<span class="badge badge-danger" title="' + esc(signIn.detail) + '">已失效</span>';
    if (!signIn.ok) return '<span class="badge badge-warn" title="' + esc(signIn.detail) + '">未登录</span>';
    if (endsSoon(signIn)) return '<span class="badge badge-warn">证书 ' + esc(day) + ' 到期</span>';
    return '<span class="badge badge-ok">已保存</span>' + (day ? '<br><span class="muted">证书 ' + esc(day) + ' 到期</span>' : '');
  }

  function renderExpired() {
    const names = (test) => state.accounts.filter((a) => a.account.enabled && test(a.signIn)).map((a) => a.account.alias).join('、');
    const expired = names((signIn) => signIn.expired);
    const ending = names(endsSoon);
    $('expiredAlert').textContent = [
      expired && '这些账户的登录已失效，邮件暂时读不了也发不了：' + expired + '。请到「邮箱账户」点「重新登录」。',
      ending && '这些账户的证书快到期了：' + ending + '。请到「邮箱账户」点「登录」换新证书。',
    ].filter(Boolean).join(' ');
    if (expired || ending) show($('expiredAlert'));
    else hide($('expiredAlert'));
  }

  function renderAccounts() {
    renderExpired();
    const tbody = $('accountsTbody');
    if (state.accounts.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="muted">还没有账户，点击右上角「+ 添加账户」。</td></tr>';
      return;
    }
    tbody.innerHTML = state.accounts.map(({ account: a, signIn }) => {
      const button = (act, label, cls = '') =>
        '<button class="btn btn-sm ' + cls + '" data-act="' + act + '" data-id="' + esc(a.alias) + '">' + label + '</button>';
      return '<tr>' +
        '<td><strong>' + esc(a.alias) + '</strong><br><span class="muted">' + esc(a.displayName) + '</span></td>' +
        '<td>' + esc(a.email) + '</td>' +
        '<td class="muted">' + esc(PROVIDERS[a.provider] || a.provider) + '</td>' +
        '<td>' + (a.enabled ? '<span class="badge badge-ok">启用中</span>' : '<span class="badge badge-danger">已停用</span>') + '</td>' +
        '<td>' + signInBadge(signIn) + '</td>' +
        '<td class="muted">' + esc(a.dailySendLimit) + '</td>' +
        '<td><div class="row" style="gap:5px;">' +
          button('test', '测试') +
          button('edit', '编辑') +
          button('signin', signIn.expired ? '重新登录' : '登录', signIn.ok ? '' : 'btn-warn') +
          button('toggle', a.enabled ? '停用' : '启用') +
          button('del', '删除', 'btn-danger') +
        '</div></td>' +
      '</tr>';
    }).join('');
  }

  /** What the form shows for a setting. PENDING stands for an ID that is not known yet. */
  function accountValue(account, field) {
    const value = account ? account[field] : undefined;
    return value === undefined || value === 'PENDING' ? '' : Array.isArray(value) ? value.join(' ') : String(value);
  }

  function renderAccountFields() {
    const provider = $('afProvider').value;
    const account = state.editingAccount && state.editingAccount.account;
    // What was typed stays when the type changes
    const typed = Object.fromEntries(Array.from($('afFields').querySelectorAll('[data-field]'), (el) => [el.dataset.field, el.value]));
    $('afFields').innerHTML = [...COMMON_FIELDS, ...ACCOUNT_FIELDS[provider]].map(([field, label, hint, required]) => {
      const value = account ? accountValue(account, field) : typed[field] || '';
      const id = 'id="af-' + field + '" data-field="' + field + '"';
      const hinted = ' placeholder="' + esc(hint) + '"';
      const isLong = field === 'tlsCertificate';
      const control = field.endsWith('Security')
        ? '<select ' + id + '><option value="">' + esc(hint) + '</option>' +
          Object.entries(SECURITY).map(([key, name]) => '<option value="' + key + '"' + (key === value ? ' selected' : '') + '>' + name + '</option>').join('') + '</select>'
        : isLong
          ? '<textarea ' + id + hinted + ' rows="3" spellcheck="false">' + esc(value) + '</textarea>'
          : '<input ' + id + hinted + ' type="' + (NUMBER_FIELDS.includes(field) ? 'number' : 'text') + '" value="' + esc(value) + '"' + (required ? ' required' : '') + '>';
      return '<div class="col field"' + (isLong ? ' style="flex-basis:100%;"' : '') + '><label for="af-' + field + '">' + esc(label) + '</label>' + control + '</div>';
    }).join('');
    if (account && provider.startsWith('imap_')) show($('afServerNote'));
    else hide($('afServerNote'));
    const isNewImap = !account && provider === 'imap_password';
    $('afPassword').required = isNewImap;
    for (const id of ['afPresetWrap', 'afPasswordWrap']) {
      if (isNewImap) show($(id));
      else hide($(id));
    }
  }

  function applyPreset() {
    const preset = PRESETS[$('afPreset').value];
    $('afPresetNote').textContent = preset ? preset[5] : '';
    if (!preset) return;
    $('af-imapHost').value = preset[2];
    $('af-imapPort').value = preset[6] || 993;
    $('af-imapSecurity').value = preset[7] || '';
    $('af-smtpSecurity').value = '';
    $('af-smtpHost').value = preset[3];
    $('af-smtpPort').value = preset[4];
  }

  function closeAccountModal() {
    $('afPassword').value = '';
    if (state.adding) state.adding.abort();
    hide($('accountModal'));
  }

  function openAccountModal(entry = null) {
    hide($('accountModalAlert'));
    state.editingAccount = entry;
    $('accountModalTitle').textContent = entry ? ('编辑账户：' + entry.account.alias) : '添加账户';
    $('afAlias').value = entry ? entry.account.alias : '';
    $('afAlias').disabled = Boolean(entry);
    $('afProvider').innerHTML = Object.entries(PROVIDERS).map(([id, label]) => '<option value="' + id + '">' + esc(label) + '</option>').join('');
    $('afProvider').value = entry ? entry.account.provider : 'imap_password';
    $('afProvider').disabled = Boolean(entry);
    $('afAutoCc').checked = entry ? entry.account.autoCcSelf : true;
    $('afFields').innerHTML = '';
    $('afPassword').value = '';
    $('afPreset').innerHTML = '<option value="">其他（手动填写服务器）</option>' + PRESETS.map((preset, i) => '<option value="' + i + '">' + esc(preset[0]) + '</option>').join('');
    renderAccountFields();
    applyPreset();
    show($('accountModal'));
  }

  // ---- Signing in to a mailbox ----

  const ERROR_TEXT = {
    MAIL_AUTH_FAILED: '邮件服务器拒绝了登录。请确认已开启 IMAP；用密码时，确认用的是应用专用密码（或授权码）。',
    UNTRUSTED_CERTIFICATE: '服务器的证书不受信任，没有登录。如果是自建服务器或 Proton Bridge，请把它的证书粘贴到「额外信任的证书」；否则请检查服务器名是否填对。',
    UNSUPPORTED_MAIL_SERVER: '这个邮件服务器不支持这种登录方式。',
    WRONG_MAILBOX: '登录的不是这个账户填写的邮箱，或者无法确认，没有保存。',
    SIGN_IN_EXPIRED: '登录已超时，没有保存。请重新开始。',
    SIGN_IN_UNREACHABLE: '连不上登录服务，没有保存。请检查服务器的网络。',
    INVALID_GOOGLE_CLIENT: '这不是可用的 OAuth 客户端文件。请从 Google Cloud 下载「桌面应用」类型的 client_secret JSON 文件。',
    MISSING_GOOGLE_CLIENT: '这个账户还没有保存 OAuth 客户端，请先提供 JSON 文件。',
    INVALID_SIGN_IN_ANSWER: '这不是本次登录的地址。请复制浏览器地址栏里的完整地址，要包含 code= 和 state=。',
    GMAIL_NOT_GRANTED: '没有授予 Gmail 权限，没有保存。请重新开始，并在 Google 的页面上勾选 Gmail 权限。',
    CERTIFICATE_CHANGED: '刚才又生成了新的证书，没有做任何改动。请关闭后重新打开，登记现在显示的证书。',
    CERTIFICATE_REFUSED: '用这个证书打不开邮箱，没有做任何改动。刚登记的证书和权限可能要等几分钟才生效。',
    INVALID_ID: '租户 ID 或客户端 ID 的格式不对。',
    SIGN_IN_SHARED: '另一个账户也用同一个凭据名保存登录，继续会覆盖它，所以没有保存。请先给这个账户换一个凭据名。',
    TOO_MANY_SIGN_INS: '尝试太频繁，请一分钟后再试。',
    MISSING_MASTER_KEY: '服务器没有设置 CREDENTIALS_MASTER_KEY，不能保存登录凭据。',
  };

  function errorText(err) {
    const text = ERROR_TEXT[err.code];
    return text ? text + '（' + err.message + '）' : err.message;
  }

  function signInAlert(message, type) {
    const el = $('signInAlert');
    el.className = 'alert alert-' + type;
    el.textContent = message;
    if (!message) hide(el);
  }

  function insecureNote() {
    return window.isSecureContext ? '' : '<div class="alert alert-warn">这一页没有使用 HTTPS，填写的内容会以明文经过网络。只在本机、Tailscale 或可信的内网里继续。</div>';
  }

  function openSignInModal(entry) {
    closeSignInModal();
    const { alias, email, provider } = entry.account;
    state.signIn = { entry, path: '/accounts/' + encodeURIComponent(alias), abort: new AbortController() };
    $('signInTitle').textContent = '登录：' + alias + '（' + email + '）';
    $('signInOut').textContent = entry.signInStep;
    signInAlert('', 'ok');
    ({ imap_password: showPassword, imap_oauth: showMail, graph_delegated_oauth: showMicrosoft, gmail_oauth: showGoogle, graph_app_cert: showCertificate })[provider](entry);
    show($('signInModal'));
  }

  function closeSignInModal() {
    const current = state.signIn;
    state.signIn = null;
    // The server saves nothing for a request that was given up
    if (current) current.abort.abort();
    // Also removes what was typed
    $('signInBody').innerHTML = '';
    hide($('signInModal'));
    if (current && current.id) api(current.path + '/sign-in/' + current.id, { method: 'DELETE' }).catch(() => {});
  }

  /** Runs a step of the sign-in with its button disabled. What comes back after the dialog was closed is dropped. */
  async function signInStep(button, task) {
    const current = state.signIn;
    button.disabled = true;
    signInAlert('', 'ok');
    try {
      await task(current);
    } catch (err) {
      if (state.signIn !== current) return;
      if (err.code === 'ACCOUNT_CHANGED' || err.code === 'ACCOUNT_NOT_FOUND') {
        closeSignInModal();
        flash(err.message, 'err');
        loadAll().catch(() => {});
        return;
      }
      signInAlert(errorText(err), 'err');
    } finally {
      button.disabled = false;
    }
  }

  async function signedIn(current) {
    if (state.signIn !== current) return;
    current.id = null;
    closeSignInModal();
    flash(current.entry.account.alias + '：登录成功，已加密保存。');
    await loadAll();
  }

  /** Asks how the sign-in on the other page is going, until it has ended or the dialog is closed. */
  async function waitForSignIn(current, id, restart) {
    current.id = id;
    while (state.signIn === current && current.id === id) {
      const res = await api(current.path + '/sign-in/' + id).catch((err) => (err.status ? { status: 'failed', code: err.code, message: err.message } : { status: 'waiting' }));
      if (state.signIn !== current || current.id !== id) return;
      if (res.status === 'done') return signedIn(current);
      if (res.status === 'failed') {
        current.id = null;
        restart();
        signInAlert(errorText(res), 'err');
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 2500));
    }
  }

  function showPassword({ account: a, version }) {
    $('signInBody').innerHTML =
      '<p>密码会发给 <code>' + esc(a.imapHost) + '</code> 和 <code>' + esc(a.smtpHost) + '</code> 验证，都登录成功才加密保存。如果这不是你的邮箱服务商的服务器，请不要填写。</p>' + insecureNote() +
      '<form id="siForm"><div class="field"><label for="siPassword">应用专用密码（不是平时的登录密码）</label><input id="siPassword" type="password" autocomplete="new-password" required></div>' +
      '<button class="btn btn-primary" id="siGo">验证并保存</button></form>';
    $('siForm').addEventListener('submit', (e) => {
      e.preventDefault();
      signInStep($('siGo'), async (current) => {
        await api(current.path + '/password', { method: 'POST', body: JSON.stringify({ version, password: $('siPassword').value }), signal: current.abort.signal });
        await signedIn(current);
      });
    });
  }

  function showMicrosoft(entry) {
    $('signInBody').innerHTML =
      '<p>会得到一个代码。在任意一台设备的浏览器里打开微软的页面，输入代码，并用 <strong>' + esc(entry.account.email) + '</strong> 登录。登录了别的邮箱不会保存。</p>' +
      '<button class="btn btn-primary" id="siGo">获取代码</button><div id="siCode"></div>';
    $('siGo').addEventListener('click', () => signInStep($('siGo'), async (current) => {
      const res = await api(current.path + '/microsoft', { method: 'POST', body: JSON.stringify({ version: entry.version }) });
      if (state.signIn !== current) return;
      showUserCode(current, res, () => showMicrosoft(entry));
    }));
  }

  function showMail(entry) {
    const a = entry.account;
    $('signInBody').innerHTML =
      '<p>用 <strong>' + esc(a.email) + '</strong> 在 <code>' + esc(new URL(a.tokenUrl).hostname) + '</code> 登录，得到的令牌只会发给 <code>' + esc(a.imapHost) + '</code> 和 <code>' + esc(a.smtpHost) + '</code>。两个服务器都接受才加密保存。</p>' + insecureNote() +
      '<div class="field"><label for="siSecret">客户端密钥（很多服务不需要；不填则继续用上次保存的）</label><input id="siSecret" type="password" autocomplete="new-password"></div>' +
      '<button class="btn btn-primary" id="siGo">下一步</button><div id="siCode"></div>';
    $('siGo').addEventListener('click', () => signInStep($('siGo'), async (current) => {
      const res = await api(current.path + '/mail', { method: 'POST', body: JSON.stringify({ version: entry.version, clientSecret: $('siSecret').value }) });
      if (state.signIn !== current) return;
      $('siSecret').value = '';
      const restart = () => showMail(entry);
      if (res.userCode) showUserCode(current, res, restart);
      else showSignInPage(current, res, $('siCode'), '打开登录页面，用 ' + a.email + ' 登录并同意授权', restart);
    }));
  }

  function showUserCode(current, res, restart) {
    hide($('siGo'));
    $('siCode').innerHTML =
      '<div class="field"><label>1. 复制代码</label><div class="row"><pre id="siUserCode" style="margin:0;font-size:20px;">' + esc(res.userCode) + '</pre><button class="btn" id="siCopy">复制</button></div></div>' +
      '<div class="field"><label>2. 打开这个页面并输入代码</label><a class="btn btn-primary" target="_blank" rel="noopener noreferrer" href="' + esc(res.verificationUri) + '">' + esc(res.verificationUri) + '</a></div>' +
      '<p>正在等待登录，完成后这里会自动更新。代码在 ' + esc(new Date(res.expiresAt).toLocaleTimeString()) + ' 之前有效。</p>';
    $('siCopy').addEventListener('click', (e) => copyFrom('siUserCode', e.currentTarget));
    waitForSignIn(current, res.id, restart);
  }

  function showGoogle(entry) {
    const hasClient = entry.signIn.ok || entry.signIn.expired;
    $('signInBody').innerHTML =
      '<p>需要你自己的 Google OAuth 客户端：在 <a target="_blank" rel="noopener noreferrer" href="https://console.cloud.google.com/auth/overview/personal">Google Cloud</a> 用这个 Gmail 账号创建「桌面应用」客户端，启用 Gmail API，再下载 JSON 文件。详细步骤见 <code>scripts/setup-gmail-notes.md</code>。</p>' + insecureNote() +
      '<div class="field"><label for="siFile">1. 选择 client_secret_….json 文件' + (hasClient ? '（不选则继续用上次保存的客户端）' : '') + '</label><input id="siFile" type="file" accept=".json,application/json"></div>' +
      '<div class="field"><label for="siJson">或者粘贴文件内容</label><textarea id="siJson" rows="3" spellcheck="false" autocomplete="off"></textarea></div>' +
      '<button class="btn btn-primary" id="siGo">下一步</button><div id="siGoogle"></div>';
    $('siFile').addEventListener('change', async (e) => {
      const file = e.target.files[0];
      const text = file ? await file.text() : '';
      if ($('siJson')) $('siJson').value = text;
    });
    $('siGo').addEventListener('click', () => signInStep($('siGo'), async (current) => {
      const res = await api(current.path + '/google', { method: 'POST', body: JSON.stringify({ version: entry.version, clientJson: $('siJson').value }) });
      if (state.signIn !== current) return;
      $('siJson').value = '';
      showSignInPage(current, res, $('siGoogle'), '打开 Google 的页面，用 ' + entry.account.email + ' 登录并勾选 Gmail 权限', () => showGoogle(entry));
    }));
  }

  /** The page of the provider, and the address at the end of it for when the browser cannot reach this server. */
  function showSignInPage(current, res, target, label, restart) {
    target.innerHTML =
      '<div class="field" style="margin-top:16px;"><label>2. ' + esc(label) + '</label><a class="btn btn-primary" target="_blank" rel="noopener noreferrer" href="' + esc(res.url) + '">打开登录页面</a></div>' +
      '<p>' + (res.automatic
        ? '完成后这里会自动更新。如果没有更新，请把浏览器最后跳转到的地址粘贴到下面。'
        : '最后浏览器会打开一个以 <code>' + esc(res.redirectUri) + '</code> 开头的地址，并提示无法访问。这是正常的：请复制地址栏里的完整地址，粘贴到下面。') + '</p>' +
      '<div class="field"><label for="siAddress">3. ' + (res.automatic ? '（仅在需要时）' : '') + '粘贴地址</label><input id="siAddress" type="text" autocomplete="off" spellcheck="false"></div>' +
      '<button class="btn" id="siFinish">完成登录</button>';
    $('siFinish').addEventListener('click', () => signInStep($('siFinish'), async (now) => {
      // The result arrives through waitForSignIn
      await api(now.path + '/sign-in/' + res.id, { method: 'POST', body: JSON.stringify({ address: $('siAddress').value }) });
    }));
    waitForSignIn(current, res.id, restart);
  }

  function showCertificate(entry) {
    const a = entry.account;
    $('signInBody').innerHTML = '<p>证书由服务器生成，私钥加密保存在服务器上，不会显示。</p><button class="btn btn-primary" id="siGo">显示证书</button><div id="siCert"></div>';
    const load = (renew) => signInStep($('siGo'), async (current) => {
      const res = await api(current.path + '/certificate', { method: 'POST', body: JSON.stringify({ version: entry.version, renew }) }).catch((err) => {
        if (err.code !== 'CERTIFICATE_UNKNOWN') throw err;
        return null;
      });
      if (state.signIn !== current) return;
      if (!res) {
        hide($('siGo'));
        $('siCert').innerHTML = '<p>这个账户只保存了私钥，没有对应的证书。可以生成一对新的，旧私钥会一直用到新证书启用为止。</p><button class="btn btn-warn" id="siRenew">生成新证书</button>';
        $('siRenew').addEventListener('click', () => load(true));
        return;
      }
      // Older accounts get a place for the key at this moment, which counts as a change
      entry.version = res.version;
      hide($('siGo'));
      const day = esc(res.expiresAt.slice(0, 10));
      const isRunning = res.inUse && a.enabled;
      $('siCert').innerHTML =
        '<p>指纹 <code>' + esc(res.thumbprint) + '</code>，有效期到 ' + day + '。</p>' +
        '<pre id="siPem" style="max-height:180px;overflow:auto;">' + esc(res.certificate) + '</pre>' +
        '<div class="row" style="margin-bottom:14px;"><button class="btn" id="siCopy">复制</button><button class="btn" id="siSave">下载 .crt 文件</button></div>' +
        (isRunning
          ? '<p>账户正在使用这个证书。换新证书时，旧证书会一直用到新证书启用为止。</p><button class="btn btn-warn" id="siRenew">生成新证书</button>'
          : '<p>请租户管理员把这个证书登记到 Entra 应用，并限制应用只能访问这个邮箱。步骤和脚本见 <code>scripts/setup-m365-app-notes.md</code>。登记后在这里填写两个 ID：</p>' +
            '<form id="siForm"><div class="row">' +
            '<div class="col field"><label for="siTenant">租户 ID</label><input id="siTenant" type="text" required value="' + esc(accountValue(a, 'tenantId')) + '"></div>' +
            '<div class="col field"><label for="siClient">应用程序（客户端）ID</label><input id="siClient" type="text" required value="' + esc(accountValue(a, 'clientId')) + '"></div>' +
            '</div><button class="btn btn-primary" id="siEnable">验证并启用</button></form>' + (res.inUse ? '<p>证书已过期或想换一个：</p><button class="btn btn-warn" id="siRenew">生成新证书</button>' : ''));
      $('siCopy').addEventListener('click', (e) => copyFrom('siPem', e.currentTarget));
      $('siSave').addEventListener('click', () => {
        const link = document.createElement('a');
        link.href = URL.createObjectURL(new Blob([res.certificate], { type: 'application/x-x509-ca-cert' }));
        link.download = 'meyay-email-mcp-' + a.alias + '.crt';
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 1000);
      });
      if (res.inUse) $('siRenew').addEventListener('click', () => load(true));
      if (isRunning) return;
      $('siForm').addEventListener('submit', (e) => {
        e.preventDefault();
        signInStep($('siEnable'), async (now) => {
          await api(now.path + '/certificate/enable', {
            method: 'POST',
            body: JSON.stringify({ version: entry.version, tenantId: $('siTenant').value, clientId: $('siClient').value, thumbprint: res.thumbprint }),
            signal: now.abort.signal,
          });
          await signedIn(now);
        });
      });
    });
    $('siGo').addEventListener('click', () => load(false));
  }

  function renderNetwork() {
    $('netBindIp').value = state.network.bindIp;
    $('netPort').value = String(state.network.port);
    $('netListenHost').value = state.network.listenHost;
    $('statNet').textContent = state.network.bindIp + ':' + state.network.port;
    const warn = $('netWarnBox');
    // In Docker the published address counts, otherwise the one the process listens on
    const open = state.docker ? state.network.bindIp : state.network.listenHost;
    if (open === '0.0.0.0' || open === '::') {
      warn.textContent = '注意：当前' + (state.docker ? ' Host Bind IP ' : '进程监听地址') + '为 ' + open + '，会监听所有网卡。请确认防火墙/Tailscale ACL 已限制访问。';
      show(warn);
    } else {
      hide(warn);
    }
  }

  async function loadAudit() {
    const res = await api('/audit?limit=100');
    const tbody = $('auditTbody');
    if (!res.logs || res.logs.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="muted">暂无审计日志。</td></tr>';
      return;
    }
    tbody.innerHTML = res.logs.map((l) => {
      const cls = l.status === 'ok' ? 'badge-ok' : l.status === 'blocked' ? 'badge-warn' : 'badge-danger';
      return '<tr>' +
        '<td class="muted" style="white-space:nowrap;">' + esc((l.timestamp || '').slice(0, 19).replace('T', ' ')) + '</td>' +
        '<td><code>' + esc(l.clientId) + '</code></td>' +
        '<td>' + esc(l.account) + '</td>' +
        '<td><code>' + esc(l.action) + '</code></td>' +
        '<td><span class="badge ' + cls + '">' + esc(l.status) + '</span></td>' +
        '<td class="muted" style="max-width:340px;word-break:break-all;">' + esc(l.detailsJson || '') + '</td>' +
      '</tr>';
    }).join('');
  }

  function renderCheckboxes(containerId, items, selected) {
    const selSet = new Set(selected || []);
    $(containerId).innerHTML = items.map((item) => {
      const checked = selSet.has(item) ? 'checked' : '';
      return '<label class="check-item"><input type="checkbox" value="' + esc(item) + '" ' + checked + '><span>' + esc(item) + '</span></label>';
    }).join('');
  }

  function getChecked(containerId) {
    return Array.from($(containerId).querySelectorAll('input[type="checkbox"]:checked')).map((el) => el.value);
  }

  function openKeyModal(existing = null) {
    hide($('keyModalAlert'));
    state.editingClientId = existing ? existing.clientId : null;
    state.editingAccounts = existing ? existing.accounts : [];
    $('keyModalTitle').textContent = existing ? ('修改权限：' + existing.clientId) : '新增 API Key';
    $('kfClientId').value = existing ? existing.clientId : '';
    $('kfClientId').disabled = Boolean(existing);
    $('kfPreset').value = '';
    $('kfDesc').value = existing ? (existing.description || '') : '';
    $('kfExpires').value = existing && existing.expiresAt ? existing.expiresAt.slice(0, 16) : '';
    $('kfRateLimit').value = existing && existing.rateLimitPerMin ? String(existing.rateLimitPerMin) : '';
    $('kfAllowedIps').value = existing && existing.allowedIps ? existing.allowedIps.join(', ') : '';

    const accountChoices = ['*', ...(state.meta.accounts || []).map((a) => a.alias)];
    renderCheckboxes('kfAccounts', accountChoices, existing ? existing.accounts : (state.meta.accounts || []).map((a) => a.alias));
    state.openedAccounts = getChecked('kfAccounts').join();
    renderCheckboxes('kfScopes', state.meta.scopes || [], existing ? existing.scopes : ['mail:read']);
    show($('keyModal'));
  }

  function showTokenModal(clientId, rawToken, isSnippetOnly = false) {
    const url = 'http://' + state.network.bindIp + ':' + state.network.port + '/mcp';
    const tokenDisplay = isSnippetOnly ? '<YOUR_' + clientId.toUpperCase().replace(/[^A-Z0-9]/g, '_') + '_TOKEN>' : rawToken;
    const snippet = JSON.stringify({
      mcp: {
        email: {
          type: 'remote',
          url,
          headers: {
            Authorization: 'Bearer ' + tokenDisplay,
          },
        },
      },
    }, null, 2);

    $('tokenModalTitle').textContent = isSnippetOnly ? ('连接示例：' + clientId) : ('API Key 已生成：' + clientId);
    if (isSnippetOnly) {
      hide($('tokenOnceWarn'));
    } else {
      show($('tokenOnceWarn'));
    }
    $('rawTokenOut').textContent = tokenDisplay;
    $('snippetOut').textContent = snippet;
    show($('tokenModal'));
  }

  // Event listeners
  $('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    hide($('loginAlert'));
    try {
      const res = await api('/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username: $('loginUser').value.trim(), password: $('loginPass').value }),
      });
      $('loginPass').value = '';
      state.username = res.username;
      state.csrfToken = res.csrfToken;
      if (res.mustChangePassword) {
        showView('force');
        return;
      }
      $('whoami').textContent = res.username;
      showView('app');
      await loadAll();
    } catch (err) {
      $('loginAlert').textContent = err.message;
      show($('loginAlert'));
    }
  });

  async function doLogout() {
    try { await api('/auth/logout', { method: 'POST' }); } catch {}
    state.csrfToken = '';
    showView('login');
  }
  $('logoutBtn').addEventListener('click', doLogout);
  $('fpLogoutBtn').addEventListener('click', doLogout);

  $('forcePassForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    hide($('forcePassAlert'));
    if ($('fpNew').value !== $('fpConfirm').value) {
      $('forcePassAlert').textContent = '两次输入的新密码不一致。';
      show($('forcePassAlert'));
      return;
    }
    try {
      await api('/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ currentPassword: $('fpCurrent').value, newPassword: $('fpNew').value }),
      });
      $('fpCurrent').value = $('fpNew').value = $('fpConfirm').value = '';
      $('whoami').textContent = state.username;
      showView('app');
      await loadAll();
      flash('密码已更新，其他旧会话已全部注销。');
    } catch (err) {
      $('forcePassAlert').textContent = err.message;
      show($('forcePassAlert'));
    }
  });

  $('openChangePassBtn').addEventListener('click', () => {
    hide($('passModalAlert'));
    $('pmCurrent').value = $('pmNew').value = $('pmConfirm').value = '';
    show($('passModal'));
  });
  $('closePassModalBtn').addEventListener('click', () => hide($('passModal')));
  $('cancelPassModalBtn').addEventListener('click', () => hide($('passModal')));
  $('passForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    hide($('passModalAlert'));
    if ($('pmNew').value !== $('pmConfirm').value) {
      $('passModalAlert').textContent = '两次输入的新密码不一致。';
      show($('passModalAlert'));
      return;
    }
    try {
      await api('/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ currentPassword: $('pmCurrent').value, newPassword: $('pmNew').value }),
      });
      hide($('passModal'));
      flash('管理员密码修改成功。');
    } catch (err) {
      $('passModalAlert').textContent = err.message;
      show($('passModalAlert'));
    }
  });

  document.querySelectorAll('.tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
      btn.classList.add('active');
      const target = btn.dataset.tab;
      ['keys', 'accounts', 'network', 'audit', 'guide'].forEach((name) => {
        if (name === target) show($('tab-' + name));
        else hide($('tab-' + name));
      });
      if (target === 'audit') loadAudit().catch((e) => flash(e.message, 'err'));
    });
  });

  $('refreshKeysBtn').addEventListener('click', () => loadAll().catch((e) => flash(e.message, 'err')));
  $('refreshAccountsBtn').addEventListener('click', () => loadAll().catch((e) => flash(e.message, 'err')));
  $('newAccountBtn').addEventListener('click', () => openAccountModal());
  $('closeAccountModalBtn').addEventListener('click', closeAccountModal);
  $('cancelAccountModalBtn').addEventListener('click', closeAccountModal);
  $('closeSignInModalBtn').addEventListener('click', closeSignInModal);
  $('afPreset').addEventListener('change', applyPreset);
  $('afFields').addEventListener('change', (e) => {
    // Fills in the servers of a known address, unless some were typed
    if (e.target.id !== 'af-email' || state.editingAccount || $('afProvider').value !== 'imap_password') return;
    if ($('af-imapHost').value || $('af-smtpHost').value) return;
    const index = PRESETS.findIndex((preset) => preset[1].includes(e.target.value.trim().toLowerCase().split('@')[1]));
    if (index === -1) return;
    $('afPreset').value = index;
    applyPreset();
  });
  if (!window.isSecureContext) document.querySelectorAll('.insecure-note').forEach(show);
  $('afProvider').addEventListener('change', () => {
    renderAccountFields();
    if ($('afProvider').value === 'imap_password') applyPreset();
  });

  $('accountForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    hide($('accountModalAlert'));
    const entry = state.editingAccount;
    const account = entry && entry.account;
    const settings = {};
    for (const el of $('afFields').querySelectorAll('[data-field]')) {
      const field = el.dataset.field;
      const value = el.value.trim();
      // Only changes are sent. Clearing a setting brings back its default
      if (value === accountValue(account, field)) continue;
      settings[field] = value === '' ? (field === 'displayName' ? $('af-email').value.trim() : null) : NUMBER_FIELDS.includes(field) ? Number(value) : value;
    }
    const autoCcSelf = $('afAutoCc').checked;
    if (!account || account.autoCcSelf !== autoCcSelf) settings.autoCcSelf = autoCcSelf;
    const adding = account ? null : new AbortController();
    state.adding = adding;
    try {
      if (account && Object.keys(settings).length === 0) {
        closeAccountModal();
        return;
      }
      const alias = account ? account.alias : $('afAlias').value.trim();
      const provider = $('afProvider').value;
      const password = provider === 'imap_password' ? $('afPassword').value : undefined;
      $('saveAccountBtn').disabled = true;
      $('saveAccountBtn').textContent = password && !account ? '正在验证…' : '保存中…';
      const res = account
        ? await api('/accounts/' + encodeURIComponent(alias), { method: 'PATCH', body: JSON.stringify({ version: entry.version, settings }) })
        : await api('/accounts', { method: 'POST', body: JSON.stringify({ alias, provider, settings, password }), signal: adding.signal });
      closeAccountModal();
      await loadAll();
      const saved = state.accounts.find((a) => a.account.alias === alias);
      if (saved && (account ? res.passwordDeleted : provider !== 'imap_password')) openSignInModal(saved);
      flash(account ? '账户已更新并立即生效。' : '已添加账户：' + alias);
    } catch (err) {
      // The dialog was closed, which also stops the server
      if (err.name === 'AbortError') return;
      if (err.code === 'ACCOUNT_CHANGED' || err.code === 'ACCOUNT_NOT_FOUND') {
        // Saving again would only repeat this: start from what the account is now
        closeAccountModal();
        flash(err.message, 'err');
        loadAll().catch(() => {});
        return;
      }
      $('accountModalAlert').textContent = errorText(err);
      show($('accountModalAlert'));
    } finally {
      $('saveAccountBtn').disabled = false;
      $('saveAccountBtn').textContent = '保存';
    }
  });

  $('accountsTbody').addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-act]');
    if (!btn) return;
    const act = btn.dataset.act;
    const alias = btn.dataset.id;
    const entry = state.accounts.find((a) => a.account.alias === alias);
    if (!entry) return;
    const path = '/accounts/' + encodeURIComponent(alias);
    try {
      if (act === 'edit') {
        openAccountModal(entry);
      } else if (act === 'signin') {
        openSignInModal(entry);
      } else if (act === 'test') {
        btn.disabled = true;
        btn.textContent = '测试中…';
        try {
          const res = await api(path + '/test', { method: 'POST', body: JSON.stringify({ version: entry.version }) });
          flash(res.ok ? alias + '：连接成功。' : alias + '：连接失败。' + res.detail, res.ok ? 'ok' : 'err');
        } finally {
          btn.disabled = false;
          btn.textContent = '测试';
        }
        // It may have found out that the sign-in no longer works
        await loadAll();
      } else if (act === 'toggle') {
        const enabled = !entry.account.enabled;
        await api(path, { method: 'PATCH', body: JSON.stringify({ version: entry.version, settings: { enabled } }) });
        await loadAll();
        flash((enabled ? '已启用 ' : '已停用 ') + alias);
      } else if (act === 'del') {
        if (!confirm('确认删除账户 "' + alias + '"（' + entry.account.email + '）？\\n\\n它保存的登录凭据、黑白名单规则和未发送草稿的记录会一并删除，指定了它的 API Key 将失去访问权。邮箱里的邮件不受影响。此操作不可撤销。')) return;
        const res = await api(path + '?version=' + encodeURIComponent(entry.version), { method: 'DELETE' });
        await loadAll();
        if (res.credential === 'not_deleted') flash('已删除账户 ' + alias + '，但它保存的登录凭据没能删除，请到邮箱服务商处撤销。', 'warn');
        else flash('已删除账户：' + alias);
      }
    } catch (err) {
      flash(err.message, 'err');
      if (err.code === 'ACCOUNT_CHANGED' || err.code === 'ACCOUNT_NOT_FOUND') loadAll().catch(() => {});
    }
  });

  $('refreshAuditBtn').addEventListener('click', () => loadAudit().catch((e) => flash(e.message, 'err')));
  $('newKeyBtn').addEventListener('click', () => openKeyModal(null));
  $('closeKeyModalBtn').addEventListener('click', () => hide($('keyModal')));
  $('cancelKeyModalBtn').addEventListener('click', () => hide($('keyModal')));
  $('closeTokenModalBtn').addEventListener('click', () => hide($('tokenModal')));

  $('kfPreset').addEventListener('change', () => {
    const preset = state.meta.presets[$('kfPreset').value];
    if (preset) {
      renderCheckboxes('kfScopes', state.meta.scopes || [], preset.scopes);
      if (!$('kfDesc').value) $('kfDesc').value = preset.description;
    }
  });

  $('keyForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    hide($('keyModalAlert'));
    const accounts = getChecked('kfAccounts');
    const scopes = getChecked('kfScopes');
    const expiresVal = $('kfExpires').value ? new Date($('kfExpires').value + 'Z').toISOString() : null;
    const rateVal = $('kfRateLimit').value ? Number.parseInt($('kfRateLimit').value, 10) : null;
    const allowedIps = $('kfAllowedIps').value.split(',').map((s) => s.trim()).filter(Boolean);

    try {
      if (state.editingClientId) {
        await api('/keys/' + encodeURIComponent(state.editingClientId), {
          method: 'PATCH',
          body: JSON.stringify({
            description: $('kfDesc').value,
            // Unchanged ones stay out: an account may have been removed since the form was opened
            ...(accounts.join() === state.openedAccounts ? {} : { accounts, expectedAccounts: state.editingAccounts }),
            scopes,
            expiresAt: expiresVal,
            rateLimitPerMin: rateVal,
            allowedIps,
          }),
        });
        hide($('keyModal'));
        await loadAll();
        flash('权限已更新并立即生效。');
      } else {
        const res = await api('/keys', {
          method: 'POST',
          body: JSON.stringify({
            clientId: $('kfClientId').value.trim(),
            description: $('kfDesc').value,
            accounts,
            scopes,
            expiresAt: expiresVal,
            rateLimitPerMin: rateVal,
            allowedIps,
          }),
        });
        hide($('keyModal'));
        await loadAll();
        showTokenModal(res.key.clientId, res.rawToken, false);
      }
    } catch (err) {
      $('keyModalAlert').textContent = err.message;
      show($('keyModalAlert'));
    }
  });

  $('keysTbody').addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-act]');
    if (!btn) return;
    const act = btn.dataset.act;
    const id = btn.dataset.id;
    const key = state.keys.find((k) => k.clientId === id);
    if (!key) return;

    try {
      if (act === 'edit') {
        openKeyModal(key);
      } else if (act === 'snippet') {
        showTokenModal(key.clientId, '', true);
      } else if (act === 'toggle') {
        await api('/keys/' + encodeURIComponent(id), {
          method: 'PATCH',
          body: JSON.stringify({ enabled: !key.enabled }),
        });
        await loadAll();
        flash((key.enabled ? '已禁用 ' : '已启用 ') + id);
      } else if (act === 'rotate') {
        if (!confirm('确认轮换 ' + id + ' 的 API Key？旧 Token 将立即失效！')) return;
        const res = await api('/keys/' + encodeURIComponent(id) + '/rotate', { method: 'POST' });
        await loadAll();
        showTokenModal(res.key.clientId, res.rawToken, false);
      } else if (act === 'del') {
        if (!confirm('确认永久删除 API Key "' + id + '"？此操作不可撤销。')) return;
        await api('/keys/' + encodeURIComponent(id), { method: 'DELETE' });
        await loadAll();
        flash('已删除 API Key：' + id);
      }
    } catch (err) {
      flash(err.message, 'err');
    }
  });

  $('networkForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    hide($('netSaveResult'));
    try {
      const res = await api('/network', {
        method: 'PUT',
        body: JSON.stringify({
          bindIp: $('netBindIp').value.trim(),
          port: Number.parseInt($('netPort').value, 10),
          listenHost: $('netListenHost').value.trim(),
        }),
      });
      state.network = res.settings;
      renderNetwork();
      let msg = '网络设置已保存到 SQLite（' + res.settings.bindIp + ':' + res.settings.port + '）。';
      if (res.envSync) msg += ' ' + res.envSync.detail;
      if (res.restartRequired) msg += ' 重启服务或重建容器后生效。';
      $('netSaveResult').textContent = msg;
      show($('netSaveResult'));
    } catch (err) {
      flash(err.message, 'err');
    }
  });

  // navigator.clipboard only exists in secure contexts, not on plain HTTP over LAN/Tailscale.
  // Fall back to execCommand, and leave the text selected so it can always be copied by hand.
  async function copyFrom(outputId, button) {
    const el = $(outputId);
    let copied = false;
    if (navigator.clipboard && window.isSecureContext) {
      copied = await navigator.clipboard.writeText(el.textContent).then(() => true, () => false);
    }
    if (!copied) {
      window.getSelection().selectAllChildren(el);
      try { copied = document.execCommand('copy'); } catch { copied = false; }
    }
    const label = button.dataset.label || (button.dataset.label = button.textContent);
    button.textContent = copied ? '已复制' : '已选中，请按 Ctrl/⌘+C';
    setTimeout(() => { button.textContent = label; }, 4000);
  }
  $('copyRawTokenBtn').addEventListener('click', (e) => copyFrom('rawTokenOut', e.currentTarget));
  $('copySnippetBtn').addEventListener('click', (e) => copyFrom('snippetOut', e.currentTarget));

  bootstrap();
})();
</script>
</body>
</html>`;
}
