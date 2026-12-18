/**
 * Local web server for CMC (Shell, Telemetry, SSE, MCP OAuth 2.1, PWA).
 * Port: process.env.DASHBOARD_PORT || 3847
 */

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join, dirname, basename } from "node:path";
import { fileURLToPath } from "node:url";
import crypto from "node:crypto";
import { getRecentCommands } from "./audit.js";
import { listPending, getPending, setPendingStatus, removePending } from "./pending.js";
import { runCommand, getDefaultCwd } from "./run_command.js";
import { touchActivity, getSessionInfo, getIdleTimeoutMs, readSession } from "./session.js";
import { setupShellWebSocket, listShellSessions, killShellSession, verifyShellToken } from "./shell.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/server";
import { createCmcMcpServer } from "./mcp-server.js";
import { handleOAuthRoute, verifyBearerAccessToken, sendUnauthorized } from "./oauth.js";
import { collectTelemetry } from "./telemetry.js";
import { cmcEvents, type CmcEvent } from "./events.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const INDEX_HTML_PATH = join(__dirname, "..", "index.html");
const PORT = Number(process.env.DASHBOARD_PORT) || 3847;
const HOST = process.env.DASHBOARD_HOST || "0.0.0.0";
const STARTED_AT = new Date().toISOString();
const MAX_UPLOAD_BYTES = 15 * 1024 * 1024; // 15MB

function json(res: ServerResponse, status: number, body: unknown): void {
  const data = JSON.stringify(body);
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

function readBody(req: IncomingMessage, maxBytes = MAX_UPLOAD_BYTES + 2 * 1024 * 1024): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (c: Buffer) => {
      total += c.length;
      if (total > maxBytes) {
        reject(new Error("Payload juda katta (maksimal 15MB)"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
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

async function authorizeApiRequest(req: IncomingMessage, url: URL): Promise<boolean> {
  const authHeader = String(req.headers["authorization"] || "").trim();
  const bearer = /^Bearer\s+(.+)$/i.exec(authHeader)?.[1]?.trim() || "";
  const queryToken = url.searchParams.get("token") || "";
  const token = bearer || queryToken;
  if (!token) return false;
  return verifyShellToken(token, req);
}

function manifestJson(): string {
  return JSON.stringify(
    {
      name: "CMC — Remote Computer Shell",
      short_name: "CMC",
      description: "Pure OLED #000000 remote interactive PTY terminal & Claude MCP gateway",
      start_url: "/#/shell",
      scope: "/",
      display: "standalone",
      orientation: "any",
      background_color: "#000000",
      theme_color: "#000000",
      icons: [
        {
          src: "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 192 192'%3E%3Crect width='192' height='192' rx='40' fill='%23000000' stroke='%2330ff91' stroke-width='6'/%3E%3Cpath d='M52 68L92 96L52 124M104 124H140' stroke='%2330ff91' stroke-width='12' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E",
          sizes: "192x192",
          type: "image/svg+xml",
          purpose: "any maskable",
        },
        {
          src: "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 512 512'%3E%3Crect width='512' height='512' rx='108' fill='%23000000' stroke='%2330ff91' stroke-width='14'/%3E%3Cpath d='M138 180L246 256L138 332M278 332H374' stroke='%2330ff91' stroke-width='30' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E",
          sizes: "512x512",
          type: "image/svg+xml",
          purpose: "any maskable",
        },
      ],
    },
    null,
    2
  );
}

function serviceWorkerJs(): string {
  return `// CMC Minimal PWA Service Worker (network-first, zero stale cache)
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", (e) => {
  if (e.request.method !== "GET") return;
  e.respondWith(fetch(e.request).catch(() => new Response("Offline", { status: 503 })));
});
`;
}

// Track active SSE clients for telemetry broadcast
const sseClients = new Set<ServerResponse>();
let telemetryTimer: ReturnType<typeof setInterval> | null = null;

function ensureTelemetryBroadcast(): void {
  if (telemetryTimer) return;
  telemetryTimer = setInterval(async () => {
    if (sseClients.size === 0) {
      if (telemetryTimer) {
        clearInterval(telemetryTimer);
        telemetryTimer = null;
      }
      return;
    }
    try {
      const data = await collectTelemetry();
      const payload = `event: telemetry\ndata: ${JSON.stringify(data)}\n\n`;
      for (const client of sseClients) {
        if (!client.writableEnded) {
          client.write(payload);
        }
      }
    } catch {}
  }, 1500);
  if (telemetryTimer.unref) telemetryTimer.unref();
}

cmcEvents.on("cmc", (ev: CmcEvent) => {
  if (sseClients.size === 0) return;
  const payload = `event: ${ev.type}\ndata: ${JSON.stringify(ev.data)}\n\n`;
  for (const client of sseClients) {
    if (!client.writableEnded) {
      client.write(payload);
    }
  }
});

async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
  touchActivity();
  const url = new URL(req.url || "/", `http://127.0.0.1:${PORT}`);
  const path = url.pathname;
  const method = (req.method || "GET").toUpperCase();

  // CORS preflight
  if (method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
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

  // Streamable HTTP MCP endpoint
  if (path === "/mcp") {
    const auth = await verifyBearerAccessToken(req);
    if (!auth) {
      sendUnauthorized(res, req, "invalid_token", "Valid OAuth 2.1 Bearer access token required");
      return;
    }
    if (method !== "POST") {
      res.writeHead(405, { "Content-Type": "application/json; charset=utf-8", Allow: "POST" });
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
    webRes.headers.forEach((v, k) => {
      resHeaders[k] = v;
    });
    res.writeHead(webRes.status, resHeaders);
    const text = await webRes.text();
    res.end(text);
    void transport.close();
    void server.close();
    return;
  }

  // PWA manifest & service worker
  if (method === "GET" && path === "/manifest.json") {
    res.writeHead(200, {
      "Content-Type": "application/manifest+json; charset=utf-8",
      "Cache-Control": "no-store",
    });
    res.end(manifestJson());
    return;
  }

  if (method === "GET" && path === "/sw.js") {
    res.writeHead(200, {
      "Content-Type": "application/javascript; charset=utf-8",
      "Cache-Control": "no-store",
    });
    res.end(serviceWorkerJs());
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

  // Unified SPA on /, /index.html, and /dashboard
  if (method === "GET" && (path === "/" || path === "/index.html" || path === "/dashboard")) {
    const content = await readFile(INDEX_HTML_PATH, "utf8");
    html(res, content);
    return;
  }

  // Health check
  if (method === "GET" && path === "/api/health") {
    json(res, 200, { ok: true, status: "on", startedAt: STARTED_AT });
    return;
  }

  // POST /api/login and POST /api/mcp-url
  if (method === "POST" && (path === "/api/login" || path === "/api/mcp-url")) {
    const raw = await readBody(req);
    let body: any = {};
    try {
      body = JSON.parse(raw);
    } catch {}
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
    const sessionToken = session?.token || process.env.ACCESS_TOKEN || process.env.MCP_TOKEN || "";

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
      authOk = (password.length > 0 && email.length > 0) || (Boolean(sessionToken) && password === sessionToken);
    }

    if (!authOk) {
      json(res, 401, { ok: false, error: "Email yoki parol noto'g'ri" });
      return;
    }

    const hostHeader = String(req.headers["x-forwarded-host"] || req.headers.host || `localhost:${PORT}`).split(",")[0].trim();
    const cleanHost = hostHeader.replace(/^https?:\/\//, "").replace(/\/$/, "");
    const rawWsHost = process.env.NGROK_DOMAIN || process.env.CMC_WS_HOST || cleanHost;
    const wsHost = cleanVal(rawWsHost).replace(/^(https?|wss?):\/\//i, "").replace(/\/$/, "");
    const proto = String(
      req.headers["x-forwarded-proto"] ||
        (/^(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(cleanHost) ? "http" : "https")
    )
      .split(",")[0]
      .trim();
    const mcpUrl = `${proto}://${cleanHost}/mcp`;
    const wsToken =
      sessionToken ||
      cleanVal(process.env.CMC_RELAY_TOKEN || process.env.CMC_TOKEN || process.env.ACCESS_TOKEN || process.env.MCP_TOKEN || "");

    json(res, 200, {
      ok: true,
      host: cleanHost,
      wsHost,
      wsToken,
      token: wsToken,
      oauth: true,
      mcpUrl,
      url: mcpUrl,
    });
    return;
  }

  // --- Protected /api/* routes below ---
  if (path.startsWith("/api/")) {
    const authed = await authorizeApiRequest(req, url);
    if (!authed) {
      json(res, 401, { ok: false, error: "Unauthorized: Bearer token required" });
      return;
    }
  }

  // GET /api/events (Real-time SSE stream)
  if (method === "GET" && path === "/api/events") {
    res.writeHead(200, {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-store, must-revalidate",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ ts: new Date().toISOString() })}\n\n`);
    sseClients.add(res);
    ensureTelemetryBroadcast();

    const keepAlive = setInterval(() => {
      if (!res.writableEnded) {
        res.write(": ping\n\n");
      }
    }, 20000);
    if (keepAlive.unref) keepAlive.unref();

    req.on("close", () => {
      clearInterval(keepAlive);
      sseClients.delete(res);
    });
    return;
  }

  // GET /api/telemetry
  if (method === "GET" && path === "/api/telemetry") {
    const data = await collectTelemetry();
    json(res, 200, data);
    return;
  }

  // GET /api/sessions
  if (method === "GET" && path === "/api/sessions") {
    const sessions = await listShellSessions();
    json(res, 200, { ok: true, sessions });
    return;
  }

  // DELETE /api/sessions/:name
  const sessionDelMatch = path.match(/^\/api\/sessions\/([^/]+)$/);
  if (method === "DELETE" && sessionDelMatch) {
    const name = decodeURIComponent(sessionDelMatch[1]);
    const ok = await killShellSession(name);
    json(res, ok ? 200 : 404, { ok, name });
    return;
  }

  // POST /api/upload
  if (method === "POST" && path === "/api/upload") {
    try {
      const raw = await readBody(req);
      const body = JSON.parse(raw || "{}");
      const rawName = String(body.filename || "").trim();
      const b64 = String(body.contentBase64 || "").trim();
      if (!rawName || !b64) {
        json(res, 400, { ok: false, error: "filename va contentBase64 majburiy" });
        return;
      }
      const safeName = basename(rawName).replace(/[^\w.\-()+ ]/g, "_");
      if (!safeName || safeName === "." || safeName === "..") {
        json(res, 400, { ok: false, error: "Noto'g'ri fayl nomi" });
        return;
      }
      const buf = Buffer.from(b64, "base64");
      if (buf.length > MAX_UPLOAD_BYTES) {
        json(res, 413, { ok: false, error: "Fayl hajmi 15MB dan oshmasligi kerak" });
        return;
      }
      const requestedDir = typeof body.targetDir === "string" && body.targetDir.trim() ? body.targetDir.trim() : "";
      const targetDir = requestedDir && existsSync(requestedDir) ? requestedDir : getDefaultCwd();
      await mkdir(targetDir, { recursive: true });
      const destPath = join(targetDir, safeName);
      await writeFile(destPath, buf);
      json(res, 200, { ok: true, path: destPath, size: buf.length });
    } catch (err) {
      json(res, 400, { ok: false, error: (err as Error).message || "Yuklashda xato" });
    }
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
    const limit = Number(url.searchParams.get("limit")) || 30;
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

    setPendingStatus(id, "approved");
    try {
      const result = await runCommand({
        command: entry.command,
        reason: entry.reason || "Web terminal orqali tasdiqlangan",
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

  setupShellWebSocket(server);

  server.listen(PORT, HOST, () => {
    console.error(`CMC Web Terminal & MCP: http://${HOST === "0.0.0.0" ? "localhost" : HOST}:${PORT}/`);
  });

  server.on("error", (err: NodeJS.ErrnoException) => {
    if (err.code === "EADDRINUSE") {
      console.error(`Port ${PORT} band — web server o‘chirib qo‘yildi.`);
    } else {
      console.error("[dashboard] error:", err.message);
    }
  });
}
