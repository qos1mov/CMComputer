/**
 * Local web dashboard for CMC.
 * Port: process.env.DASHBOARD_PORT || 3847
 * Routes:
 *   GET  /dashboard          — HTML panel
 *   GET  /api/status         — server status + start time
 *   GET  /api/commands?limit — recent commands
 *   GET  /api/pending        — pending confirmation list
 *   POST /api/pending/:id/approve — approve & run command
 *   POST /api/pending/:id/deny    — deny pending command
 */

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { readFile } from "node:fs/promises";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import crypto from "node:crypto";
import { getRecentCommands } from "./audit.js";
import { listPending, getPending, setPendingStatus, removePending } from "./pending.js";
import { runCommand } from "./run_command.js";
import { touchActivity, getSessionInfo, getIdleTimeoutMs, readSession } from "./session.js";
import { setupShellWebSocket } from "./shell.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/server";
import { createCmcMcpServer } from "./mcp-server.js";
import { handleOAuthRoute, verifyBearerAccessToken, sendUnauthorized } from "./oauth.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const INDEX_HTML_PATH = join(__dirname, "..", "index.html");
const PORT = Number(process.env.DASHBOARD_PORT) || 3847;
const HOST = process.env.DASHBOARD_HOST || "0.0.0.0";
const STARTED_AT = new Date().toISOString();

function json(res: ServerResponse, status: number, body: unknown): void {
  const data = JSON.stringify(body, null, 2);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Cache-Control": "no-store",
  });
  res.end(data);
}

function html(res: ServerResponse, body: string): void {
  res.writeHead(200, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(body);
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function dashboardHtml(): string {
  return `<!doctype html>
<html lang="uz">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>CMC Dashboard</title>
<style>
  :root {
    --bg: #0d0e14;
    --card: #161b22;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --green: #3fb950;
    --red: #f85149;
    --yellow: #d29922;
    --blue: #58a6ff;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 0;
    font-family: "JetBrains Mono", Menlo, Consolas, monospace;
    background: var(--bg); color: var(--text);
    min-height: 100vh;
  }
  header {
    display: flex; align-items: center; justify-content: space-between;
    padding: 16px 24px; border-bottom: 1px solid var(--border);
    background: var(--card);
  }
  header h1 { margin: 0; font-size: 18px; font-weight: 600; }
  header h1 span { color: var(--green); }
  .status-pill {
    display: inline-flex; align-items: center; gap: 8px;
    padding: 6px 12px; border-radius: 999px;
    font-size: 12px; border: 1px solid var(--border);
  }
  .status-pill .dot {
    width: 8px; height: 8px; border-radius: 50%;
    background: var(--green); box-shadow: 0 0 6px var(--green);
  }
  .status-pill.off .dot { background: var(--red); box-shadow: 0 0 6px var(--red); }
  main { padding: 24px; max-width: 960px; margin: 0 auto; }
  section { margin-bottom: 28px; }
  section h2 {
    margin: 0 0 12px; font-size: 14px; color: var(--muted);
    text-transform: uppercase; letter-spacing: 0.06em;
  }
  .card {
    background: var(--card); border: 1px solid var(--border);
    border-radius: 10px; padding: 16px; overflow: hidden;
  }
  .meta { font-size: 12px; color: var(--muted); margin-bottom: 12px; }
  .empty { color: var(--muted); font-size: 13px; padding: 8px 0; }
  .cmd-list { list-style: none; margin: 0; padding: 0; }
  .cmd-item {
    padding: 12px 0; border-bottom: 1px solid var(--border);
    font-size: 13px;
  }
  .cmd-item:last-child { border-bottom: none; }
  .cmd-line { word-break: break-all; }
  .cmd-line code {
    background: #0d1117; padding: 2px 6px; border-radius: 4px;
    color: var(--blue);
  }
  .cmd-meta {
    margin-top: 6px; font-size: 11px; color: var(--muted);
    display: flex; flex-wrap: wrap; gap: 10px;
  }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 4px;
    font-size: 11px; font-weight: 600;
  }
  .badge.success { background: rgba(63,185,80,0.15); color: var(--green); }
  .badge.error { background: rgba(248,81,73,0.15); color: var(--red); }
  .badge.pending { background: rgba(210,153,34,0.15); color: var(--yellow); }
  .badge.dangerous { background: rgba(248,81,73,0.2); color: var(--red); }
  .badge.hard_write { background: rgba(210,153,34,0.2); color: var(--yellow); }
  .actions { margin-top: 10px; display: flex; gap: 8px; }
  button {
    font: 12px monospace; border: none; border-radius: 6px;
    padding: 8px 14px; cursor: pointer;
  }
  button.approve { background: var(--green); color: #0d0e14; }
  button.approve:hover { filter: brightness(1.1); }
  button.deny { background: transparent; color: var(--red); border: 1px solid var(--red); }
  button.deny:hover { background: rgba(248,81,73,0.1); }
  button:disabled { opacity: 0.5; cursor: default; }
  .refresh {
    background: transparent; color: var(--muted);
    border: 1px solid var(--border); padding: 6px 12px;
  }
  .refresh:hover { color: var(--text); border-color: var(--muted); }
  footer {
    text-align: center; padding: 16px; font-size: 11px; color: var(--muted);
  }
</style>
</head>
<body>
<header>
  <h1><span>CMC</span> Dashboard</h1>
  <div style="display:flex;align-items:center;gap:12px">
    <div id="statusPill" class="status-pill">
      <span class="dot"></span>
      <span id="statusText">...</span>
    </div>
    <button class="refresh" id="refreshBtn" title="Yangilash">↻</button>
  </div>
</header>
<main>
  <section>
    <h2>Server holati</h2>
    <div class="card">
      <div class="meta" id="serverMeta">Yuklanmoqda...</div>
    </div>
  </section>

  <section>
    <h2>Tasdiq kutayotgan buyruqlar</h2>
    <div class="card">
      <ul class="cmd-list" id="pendingList">
        <li class="empty">Yuklanmoqda...</li>
      </ul>
    </div>
  </section>

  <section>
    <h2>Oxirgi buyruqlar</h2>
    <div class="card">
      <ul class="cmd-list" id="cmdList">
        <li class="empty">Yuklanmoqda...</li>
      </ul>
    </div>
  </section>
</main>
<footer>CMC local dashboard · faqat localhost</footer>
<script>
(function () {
  const statusPill = document.getElementById("statusPill");
  const statusText = document.getElementById("statusText");
  const serverMeta = document.getElementById("serverMeta");
  const pendingList = document.getElementById("pendingList");
  const cmdList = document.getElementById("cmdList");
  const refreshBtn = document.getElementById("refreshBtn");

  function esc(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function riskBadge(level) {
    if (!level) return "";
    const cls = level === "dangerous" || level === "hard_write" ? level : "";
    return '<span class="badge ' + cls + '">' + esc(level) + "</span>";
  }

  function resultBadge(r) {
    const cls = r === "success" ? "success" : "error";
    return '<span class="badge ' + cls + '">' + esc(r) + "</span>";
  }

  async function loadStatus() {
    try {
      const res = await fetch("/api/status");
      const data = await res.json();
      statusPill.classList.remove("off");
      statusText.textContent = "ON";
      const started = data.startedAt ? new Date(data.startedAt).toLocaleString() : "—";
      let sessionLine = "";
      if (data.session) {
        const last = data.session.lastActivityAt
          ? new Date(data.session.lastActivityAt).toLocaleString()
          : "—";
        sessionLine =
          "<br>Sessiya: " + esc(data.session.tokenPreview || "—") +
          " · Oxirgi faollik: " + esc(last) +
          " · Idle limit: " + esc(data.session.idleTimeoutMin) + " min";
      }
      serverMeta.innerHTML =
        "Holat: <strong style=\"color:var(--green)\">ON</strong> · " +
        "Ishga tushgan: " + esc(started) + " · " +
        "Port: " + esc(data.port) + sessionLine;
    } catch (e) {
      statusPill.classList.add("off");
      statusText.textContent = "OFF";
      serverMeta.textContent = "Serverga ulanish imkonsiz.";
    }
  }

  async function loadPending() {
    try {
      const res = await fetch("/api/pending");
      const data = await res.json();
      const items = data.pending || [];
      if (items.length === 0) {
        pendingList.innerHTML = '<li class="empty">Tasdiq kutayotgan buyruq yo\\'q.</li>';
        return;
      }
      pendingList.innerHTML = items.map(function (p) {
        return (
          '<li class="cmd-item" data-id="' + esc(p.id) + '">' +
            '<div class="cmd-line"><code>' + esc(p.command) + "</code></div>" +
            '<div class="cmd-meta">' +
              riskBadge(p.riskLevel) +
              "<span>cwd: " + esc(p.cwd) + "</span>" +
              "<span>" + esc(new Date(p.createdAt).toLocaleString()) + "</span>" +
            "</div>" +
            '<div class="actions">' +
              '<button class="approve" data-action="approve">Ruxsat berish</button>' +
              '<button class="deny" data-action="deny">Rad etish</button>' +
            "</div>" +
          "</li>"
        );
      }).join("");
    } catch (e) {
      pendingList.innerHTML = '<li class="empty">Xato: ' + esc(e.message) + "</li>";
    }
  }

  async function loadCommands() {
    try {
      const res = await fetch("/api/commands?limit=30");
      const data = await res.json();
      const items = data.commands || [];
      if (items.length === 0) {
        cmdList.innerHTML = '<li class="empty">Hali buyruq bajarilmagan.</li>';
        return;
      }
      // eng yangisi yuqorida
      const ordered = items.slice().reverse();
      cmdList.innerHTML = ordered.map(function (r) {
        return (
          '<li class="cmd-item">' +
            '<div class="cmd-line"><code>' + esc(r.command) + "</code></div>" +
            '<div class="cmd-meta">' +
              resultBadge(r.result) +
              (r.riskLevel ? riskBadge(r.riskLevel) : "") +
              "<span>" + esc(r.durationMs) + "ms</span>" +
              "<span>cwd: " + esc(r.cwd) + "</span>" +
              "<span>" + esc(new Date(r.ts).toLocaleString()) + "</span>" +
              (r.reason ? "<span>" + esc(r.reason) + "</span>" : "") +
            "</div>" +
          "</li>"
        );
      }).join("");
    } catch (e) {
      cmdList.innerHTML = '<li class="empty">Xato: ' + esc(e.message) + "</li>";
    }
  }

  async function act(id, action) {
    const btn = pendingList.querySelector('[data-id="' + id + '"]');
    if (btn) {
      btn.querySelectorAll("button").forEach(function (b) { b.disabled = true; });
    }
    try {
      const res = await fetch("/api/pending/" + encodeURIComponent(id) + "/" + action, {
        method: "POST",
      });
      const data = await res.json();
      if (!res.ok) {
        alert(data.error || "Xato");
      }
    } catch (e) {
      alert(e.message);
    }
    await loadPending();
    await loadCommands();
  }

  pendingList.addEventListener("click", function (e) {
    const t = e.target;
    if (!(t instanceof HTMLElement)) return;
    const action = t.getAttribute("data-action");
    if (!action) return;
    const item = t.closest("[data-id]");
    if (!item) return;
    const id = item.getAttribute("data-id");
    if (id) act(id, action);
  });

  async function refresh() {
    await Promise.all([loadStatus(), loadPending(), loadCommands()]);
  }

  refreshBtn.addEventListener("click", refresh);
  refresh();
  setInterval(refresh, 5000);
})();
</script>
</body>
</html>`;
}

function cleanVal(v: unknown): string {
  let s = String(v || "").trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1).trim();
  }
  return s;
}

function safeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function safeEqualHex(gotHex: string, expectedHex: string): boolean {
  try {
    const a = Buffer.from(gotHex, "hex");
    const b = Buffer.from(expectedHex, "hex");
    return a.length === 32 && b.length === 32 && crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

function checkEmail(inputEmail: string, envList: string[]): boolean {
  const input = cleanVal(inputEmail).toLowerCase();
  if (!input) return false;
  const inputUser = input.split("@")[0];

  for (const raw of envList) {
    const env = cleanVal(raw);
    if (!env) continue;
    if (input === env.toLowerCase()) return true;
    const envUser = env.toLowerCase().split("@")[0];
    if (inputUser && envUser && inputUser === envUser) return true;
    if (env.length === 64) {
      const shaFull = crypto.createHash("sha256").update(input, "utf8").digest("hex");
      const shaUser = crypto.createHash("sha256").update(inputUser, "utf8").digest("hex");
      if (safeEqualHex(shaFull, env.toLowerCase()) || safeEqualHex(shaUser, env.toLowerCase())) return true;
    }
  }
  return false;
}

function checkPassword(inputPass: string, envList: string[]): boolean {
  const input = String(inputPass || "");
  if (!input) return false;

  for (const raw of envList) {
    const env = cleanVal(raw);
    if (!env) continue;
    if (safeEqualString(input, env) || input === env) return true;
    if (env.length === 64) {
      const sha = crypto.createHash("sha256").update(input, "utf8").digest("hex");
      if (safeEqualHex(sha, env.toLowerCase())) return true;
    }
  }
  return false;
}

async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
  touchActivity();
  const url = new URL(req.url || "/", `http://127.0.0.1:${PORT}`);
  const path = url.pathname;
  const method = (req.method || "GET").toUpperCase();

  // CORS preflight
  if (method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
    });
    res.end();
    return;
  }

  // OAuth 2.1 + PKCE routes
  if (
    path === "/.well-known/oauth-protected-resource" ||
    path === "/.well-known/oauth-authorization-server" ||
    path.startsWith("/api/oauth/") ||
    path === "/oauth/authorize"
  ) {
    const rawBody = method === "POST" ? await readBody(req) : "";
    const handled = await handleOAuthRoute(req, res, path, url, rawBody);
    if (handled) return;
  }

  // Streamable HTTP MCP endpoint (100% OAuth 2.1 + PKCE Bearer token only; legacy ?token= rejected)
  if (path === "/mcp") {
    const auth = await verifyBearerAccessToken(req);
    if (!auth) {
      sendUnauthorized(res, req, "invalid_token", "Valid OAuth 2.1 Bearer access token required");
      return;
    }
    if (method !== "POST") {
      res.writeHead(405, { "Content-Type": "application/json; charset=utf-8", "Allow": "POST" });
      res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32000, message: "Method not allowed" }, id: null }));
      return;
    }
    const rawBody = await readBody(req);
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (typeof v === "string") headers.set(k, v);
      else if (Array.isArray(v)) headers.set(k, v.join(", "));
    }
    const webReq = new Request(url.toString(), {
      method: "POST",
      headers,
      body: rawBody,
    });
    const server = createCmcMcpServer();
    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    await server.connect(transport);
    const webRes = await transport.handleRequest(webReq);
    const resHeaders: Record<string, string> = {};
    webRes.headers.forEach((v, k) => { resHeaders[k] = v; });
    res.writeHead(webRes.status, resHeaders);
    const text = await webRes.text();
    res.end(text);
    void transport.close();
    void server.close();
    return;
  }

  if (method === "GET" && path === "/favicon.ico") {
    try {
      const ico = await readFile(join(__dirname, "..", "favicon.ico"));
      res.writeHead(200, { "Content-Type": "image/x-icon" });
      res.end(ico);
      return;
    } catch {
      res.writeHead(204);
      res.end();
      return;
    }
  }

  if (method === "GET" && (path === "/" || path === "/index.html")) {
    try {
      const content = await readFile(INDEX_HTML_PATH, "utf8");
      html(res, content);
      return;
    } catch {
      html(res, dashboardHtml());
      return;
    }
  }

  if (method === "GET" && path === "/dashboard") {
    html(res, dashboardHtml());
    return;
  }

  // POST /api/login and POST /api/mcp-url
  if (method === "POST" && (path === "/api/login" || path === "/api/mcp-url")) {
    const raw = await readBody(req);
    let body: any = {};
    try { body = JSON.parse(raw); } catch {}
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");

    const envEmails = [
      process.env.LOGIN_EMAIL,
      process.env.EMAIL,
      process.env.ADMIN_EMAIL,
      process.env.USER_EMAIL,
      process.env.USERNAME,
    ].filter(Boolean) as string[];

    const session = await readSession().catch(() => null);
    const sessionToken = session?.token || process.env.ACCESS_TOKEN || process.env.MCP_TOKEN || "cmc-session-token";

    const envPasswords = [
      process.env.PASSWORD_HASH,
      process.env.PASSWORD,
      process.env.LOGIN_PASSWORD,
      process.env.ADMIN_PASSWORD,
      process.env.CMC_PASSWORD,
      process.env.CMC_TOKEN,
      process.env.ACCESS_TOKEN,
      process.env.MCP_TOKEN,
      sessionToken,
    ].filter(Boolean) as string[];

    let authOk = false;
    if (envEmails.length > 0 || envPasswords.length > 0) {
      const emailOk = envEmails.length === 0 || checkEmail(email, envEmails);
      const passOk = envPasswords.length === 0 || checkPassword(password, envPasswords);
      authOk = emailOk && passOk;
    } else {
      // Local development or first run: accept session token or any non-empty password
      authOk = (password.length > 0 && email.length > 0) || (password === sessionToken);
    }

    if (!authOk) {
      json(res, 401, { ok: false, error: "Email yoki parol noto'g'ri" });
      return;
    }

    const hostHeader = req.headers.host || `localhost:${PORT}`;
    const cleanHost = String(process.env.CMC_WS_HOST || hostHeader).replace(/^https?:\/\//, "").replace(/\/$/, "");
    const proto = /^(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(cleanHost) ? "http" : "https";
    const mcpUrl = `${proto}://${cleanHost}/mcp`;

    json(res, 200, {
      ok: true,
      url: mcpUrl,
      mcpUrl: mcpUrl,
      host: cleanHost,
      oauth: true,
    });
    return;
  }

  if (method === "GET" && path === "/api/status") {
    const session = getSessionInfo();
    json(res, 200, {
      status: "on",
      startedAt: STARTED_AT,
      port: PORT,
      uptimeMs: Date.now() - new Date(STARTED_AT).getTime(),
      session: session
        ? {
            startedAt: session.startedAt,
            lastActivityAt: session.lastActivityAt,
            hasToken: true,
            tokenPreview: session.token.slice(0, 8) + "…",
            idleTimeoutMin: getIdleTimeoutMs() / 60000,
          }
        : null,
    });
    return;
  }

  if (method === "GET" && path === "/api/commands") {
    const limit = Number(url.searchParams.get("limit")) || 20;
    const commands = await getRecentCommands(limit);
    json(res, 200, { commands });
    return;
  }

  if (method === "GET" && path === "/api/pending") {
    json(res, 200, { pending: listPending() });
    return;
  }

  // POST /api/pending/:id/approve | deny
  const pendingMatch = path.match(/^\/api\/pending\/([^/]+)\/(approve|deny)$/);
  if (method === "POST" && pendingMatch) {
    const id = decodeURIComponent(pendingMatch[1]);
    const action = pendingMatch[2] as "approve" | "deny";
    const entry = getPending(id);

    if (!entry || entry.status !== "pending") {
      json(res, 404, { error: "Pending buyruq topilmadi yoki allaqachon yopilgan." });
      return;
    }

    if (action === "deny") {
      setPendingStatus(id, "denied");
      removePending(id);
      json(res, 200, { ok: true, action: "denied", id });
      return;
    }

    // approve → confirmed:true bilan ishga tushirish
    setPendingStatus(id, "approved");
    try {
      const result = await runCommand({
        command: entry.command,
        reason: "Dashboard orqali tasdiqlangan",
        cwd: entry.cwd,
        confirmed: true,
      });
      removePending(id);
      json(res, 200, {
        ok: result.ok,
        action: "approved",
        id,
        result: {
          exitCode: result.exitCode,
          durationMs: result.durationMs,
          stdout: result.stdout?.slice(0, 2000),
          stderr: result.stderr?.slice(0, 2000),
          error: result.error,
        },
      });
    } catch (err) {
      removePending(id);
      json(res, 500, {
        error: (err as Error).message,
        action: "approved",
        id,
      });
    }
    return;
  }

  json(res, 404, { error: "Not found" });
}

export function startDashboard(): void {
  const server = createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      console.error("[dashboard]", err);
      if (!res.headersSent) {
        json(res, 500, { error: "Internal error" });
      }
    });
  });

  // Attach interactive WebSocket shell handler
  setupShellWebSocket(server);

  server.listen(PORT, HOST, () => {
    console.error(`CMC Web App (Shell & MCP): http://${HOST === "0.0.0.0" ? "localhost" : HOST}:${PORT}/`);
    console.error(`CMC Dashboard: http://${HOST === "0.0.0.0" ? "localhost" : HOST}:${PORT}/dashboard`);
  });

  server.on("error", (err: NodeJS.ErrnoException) => {
    if (err.code === "EADDRINUSE") {
      console.error(`Dashboard port ${PORT} band — dashboard o‘chirib qo‘yildi.`);
    } else {
      console.error("[dashboard] error:", err.message);
    }
  });
}
