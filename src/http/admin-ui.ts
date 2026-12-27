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
    input[type="text"], input[type="password"], input[type="number"], input[type="datetime-local"], textarea, select {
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

    <div class="stats">
      <div class="stat"><div class="muted">API Keys 总数</div><div class="stat-num" id="statTotal">0</div></div>
      <div class="stat"><div class="muted">启用中</div><div class="stat-num" id="statEnabled" style="color:var(--ok);">0</div></div>
      <div class="stat"><div class="muted">已禁用 / 已过期</div><div class="stat-num" id="statInactive" style="color:var(--warn);">0</div></div>
      <div class="stat"><div class="muted">当前 Bind / Port</div><div class="stat-num" id="statNet" style="font-size:17px;font-family:var(--mono);">-</div></div>
    </div>

    <div class="tabs">
      <button class="tab active" data-tab="keys">API Keys 与权限</button>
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

裸机 / systemd 部署：直接重启进程即可读取 SQLite 中的新 bind_ip 与 port：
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
npm run admin -- account test yahoo
npm run admin -- account remove yahoo --yes
npm run admin -- key list
npm run admin -- key add my-bot --preset triage-bot --accounts work,hotmail --rate-limit 60
npm run admin -- key update my-bot --add-scope mail:trash --expires-at 2027-12-31T00:00:00Z
npm run admin -- key rotate my-bot
npm run admin -- key disable my-bot
npm run admin -- key enable my-bot
npm run admin -- key delete my-bot
npm run admin -- password set --password "YourStrongNewPassword"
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
            <input id="kfClientId" type="text" required pattern="[A-Za-z0-9_.-]+">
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
    network: { bindIp: '127.0.0.1', port: 3840, listenHost: '0.0.0.0' },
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
    const [meta, keysRes, netRes] = await Promise.all([
      api('/meta'),
      api('/keys'),
      api('/network'),
    ]);
    state.meta = meta;
    state.keys = keysRes.keys;
    state.network = netRes.settings;
    renderPresetOptions();
    renderKeys();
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

  function renderNetwork() {
    $('netBindIp').value = state.network.bindIp;
    $('netPort').value = String(state.network.port);
    $('netListenHost').value = state.network.listenHost;
    $('statNet').textContent = state.network.bindIp + ':' + state.network.port;
    const warn = $('netWarnBox');
    if (state.network.bindIp === '0.0.0.0' || state.network.bindIp === '::') {
      warn.textContent = '注意：当前 Host Bind IP 为 ' + state.network.bindIp + '，会监听所有网卡。请确认防火墙/Tailscale ACL 已限制访问。';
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
      ['keys', 'network', 'audit', 'guide'].forEach((name) => {
        if (name === target) show($('tab-' + name));
        else hide($('tab-' + name));
      });
      if (target === 'audit') loadAudit().catch((e) => flash(e.message, 'err'));
    });
  });

  $('refreshKeysBtn').addEventListener('click', () => loadAll().catch((e) => flash(e.message, 'err')));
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
