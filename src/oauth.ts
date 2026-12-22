import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { readSession } from "./session.js";

const SECRET_SALT = "cmc-oauth-2.1-pkce-v1";
const CODE_TTL_MS = 5 * 60 * 1000;
const ACCESS_TTL_SEC = Number(process.env.CMC_ACCESS_TTL_SEC) || 30 * 24 * 60 * 60;
const ACCESS_TTL_MS = ACCESS_TTL_SEC * 1000;
const REFRESH_TTL_DAYS = Number(process.env.CMC_REFRESH_TTL_DAYS) || 365;
const REFRESH_TTL_MS = REFRESH_TTL_DAYS * 24 * 60 * 60 * 1000;

const usedCodeJtis = new Map<string, number>();
const revokedTokens = new Map<string, number>();

function cleanupCaches(): void {
  const now = Date.now();
  for (const [k, exp] of usedCodeJtis) if (exp <= now) usedCodeJtis.delete(k);
  for (const [k, exp] of revokedTokens) if (exp <= now) revokedTokens.delete(k);
}

function escHtml(s: string): string {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function sha256Hex(s: string): string {
  return createHash("sha256").update(s, "utf8").digest("hex");
}

function safeEqual(a: string, b: string): boolean {
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}

function safeEqualHex(gotHex: string, expectedHex: string): boolean {
  try {
    const a = Buffer.from(gotHex, "hex");
    const b = Buffer.from(expectedHex, "hex");
    return a.length === 32 && b.length === 32 && timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

function cleanVal(v: unknown): string {
  let s = String(v || "").trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1).trim();
  }
  return s;
}

async function getSigningKey(): Promise<Buffer> {
  const session = await readSession().catch(() => null);
  const seed =
    process.env.CMC_OAUTH_SECRET ||
    process.env.ACCESS_TOKEN ||
    process.env.CMC_TOKEN ||
    process.env.MCP_TOKEN ||
    process.env.PASSWORD_HASH ||
    process.env.PASSWORD ||
    session?.token ||
    "cmc-local-dev-secret-key";
  return createHash("sha256").update(`${SECRET_SALT}:${seed}`, "utf8").digest();
}

async function signPayload(payload: Record<string, unknown>): Promise<string> {
  const key = await getSigningKey();
  const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = createHash("sha256").update(key).update(".").update(body).digest("base64url");
  return `${body}.${sig}`;
}

async function verifyPayload(token: string): Promise<Record<string, unknown> | null> {
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  if (!body || !sig) return null;
  const key = await getSigningKey();
  const expected = createHash("sha256").update(key).update(".").update(body).digest("base64url");
  if (!safeEqual(sig, expected)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export function getOrigin(req: IncomingMessage): string {
  const protoHeader = req.headers["x-forwarded-proto"];
  const rawHost = (req.headers["x-forwarded-host"] || req.headers["host"] || "localhost") as string;
  const host = String(rawHost).split(",")[0].trim();
  const isLocal = /^(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(host);
  const proto =
    typeof protoHeader === "string" && protoHeader
      ? protoHeader.split(",")[0].trim()
      : isLocal
      ? "http"
      : "https";
  return `${proto}://${host}`;
}

export function sendUnauthorized(res: ServerResponse, req: IncomingMessage, error = "invalid_token", description?: string): void {
  const metaUrl = `${getOrigin(req)}/.well-known/oauth-protected-resource`;
  const parts = [`Bearer resource_metadata="${metaUrl}"`, `error="${error}"`];
  if (description) parts.push(`error_description="${description.replace(/"/g, "")}"`);
  res.writeHead(401, {
    "Content-Type": "application/json; charset=utf-8",
    "WWW-Authenticate": parts.join(", "),
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify({ error, error_description: description || "OAuth 2.1 Bearer access token required" }));
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify(body));
}

function matchesRedirectUri(registeredUri: string, requestedUri: string): boolean {
  if (!registeredUri || !requestedUri) return false;
  if (registeredUri === requestedUri) return true;
  try {
    const a = new URL(registeredUri);
    const b = new URL(requestedUri);
    const isLoopback = (h: string) => h === "localhost" || h === "127.0.0.1" || h === "[::1]";
    if (a.protocol === "http:" && b.protocol === "http:" && isLoopback(a.hostname) && isLoopback(b.hostname)) {
      return a.pathname === b.pathname && a.search === b.search;
    }
  } catch {}
  return false;
}

async function resolveOAuthClient(clientId: string, redirectUri = ""): Promise<Record<string, unknown> | null> {
  if (!clientId || typeof clientId !== "string") return null;
  if (clientId.startsWith("cmc_cid_")) {
    const client = await verifyPayload(clientId.slice("cmc_cid_".length));
    if (!client || client.typ !== "client") return null;
    if (redirectUri && (!Array.isArray(client.uris) || !client.uris.some((u: unknown) => matchesRedirectUri(String(u), redirectUri)))) {
      return null;
    }
    return client;
  }
  if (redirectUri && !isValidRedirectUri(redirectUri)) return null;
  let name = "MCP Client";
  if (/^https:\/\//i.test(clientId)) {
    try { name = new URL(clientId).hostname || name; } catch {}
  } else {
    name = clientId.slice(0, 80);
  }
  return {
    typ: "client",
    name,
    uris: redirectUri ? [redirectUri] : [],
    am: "none",
  };
}

function isValidRedirectUri(uri: string): boolean {
  try {
    const u = new URL(uri);
    if (u.hash) return false;
    if (u.protocol === "https:") return true;
    if (u.protocol === "http:" && (u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]")) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export function verifyPkceS256(verifier: string, challenge: string): boolean {
  if (!verifier || !challenge || verifier.length < 43 || verifier.length > 128) return false;
  const digest = createHash("sha256").update(verifier, "ascii").digest("base64url");
  return safeEqual(digest, challenge);
}

export async function verifyAdminCredentials(emailInput: string, passwordInput: string): Promise<boolean> {
  const email = cleanVal(emailInput).toLowerCase();
  const password = String(passwordInput || "");
  if (!password) return false;

  const session = await readSession().catch(() => null);
  const envEmails = [
    process.env.LOGIN_EMAIL,
    process.env.EMAIL,
    process.env.ADMIN_EMAIL,
    process.env.USER_EMAIL,
    process.env.USERNAME,
  ].filter(Boolean) as string[];

  const envPasswords = [
    process.env.PASSWORD_HASH,
    process.env.PASSWORD,
    process.env.LOGIN_PASSWORD,
    process.env.ADMIN_PASSWORD,
    process.env.CMC_PASSWORD,
    process.env.CMC_TOKEN,
    process.env.ACCESS_TOKEN,
    process.env.MCP_TOKEN,
    session?.token,
  ].filter(Boolean) as string[];

  if (envEmails.length === 0 && envPasswords.length === 0) {
    return email.length > 0 && password.length > 0;
  }

  let emailOk = envEmails.length === 0;
  if (!emailOk && email) {
    const inputUser = email.split("@")[0];
    for (const raw of envEmails) {
      const env = cleanVal(raw);
      if (!env) continue;
      if (email === env.toLowerCase()) { emailOk = true; break; }
      const envUser = env.toLowerCase().split("@")[0];
      if (inputUser && envUser && inputUser === envUser) { emailOk = true; break; }
      if (env.length === 64) {
        if (safeEqualHex(sha256Hex(email), env.toLowerCase()) || safeEqualHex(sha256Hex(inputUser), env.toLowerCase())) {
          emailOk = true;
          break;
        }
      }
    }
  }

  let passOk = envPasswords.length === 0;
  if (!passOk) {
    for (const raw of envPasswords) {
      const env = cleanVal(raw);
      if (!env) continue;
      if (safeEqual(password, env) || password === env) { passOk = true; break; }
      if (env.length === 64 && safeEqualHex(sha256Hex(password), env.toLowerCase())) {
        passOk = true;
        break;
      }
    }
  }

  return emailOk && passOk;
}

export async function verifyBearerAccessToken(req: IncomingMessage): Promise<{ clientId: string; sub: string } | null> {
  cleanupCaches();
  const auth = req.headers["authorization"];
  if (typeof auth !== "string") return null;
  const m = /^Bearer\s+(.+)$/i.exec(auth.trim());
  if (!m) return null;
  const token = m[1].trim();
  if (!token.startsWith("cmc_at_")) return null;
  if (revokedTokens.has(sha256Hex(token))) return null;
  const payload = await verifyPayload(token.slice("cmc_at_".length));
  if (!payload || payload.typ !== "access") return null;
  if (typeof payload.exp !== "number" || payload.exp <= Date.now()) return null;
  return { clientId: String(payload.cid || ""), sub: String(payload.sub || "cmc-admin") };
}

function parseBody(raw: string): Record<string, unknown> {
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object") return parsed as Record<string, unknown>;
  } catch {}
  if (raw.includes("=")) {
    return Object.fromEntries(new URLSearchParams(raw).entries());
  }
  return {};
}

export async function handleOAuthRoute(
  req: IncomingMessage,
  res: ServerResponse,
  pathname: string,
  url: URL,
  rawBody: string
): Promise<boolean> {
  const method = (req.method || "GET").toUpperCase();
  const origin = getOrigin(req);

  if (pathname === "/.well-known/oauth-protected-resource") {
    if (method !== "GET") { sendJson(res, 405, { error: "method_not_allowed" }); return true; }
    sendJson(res, 200, {
      resource: `${origin}/mcp`,
      authorization_servers: [origin],
      scopes_supported: ["mcp"],
      bearer_methods_supported: ["header"],
    });
    return true;
  }

  if (pathname === "/.well-known/oauth-authorization-server") {
    if (method !== "GET") { sendJson(res, 405, { error: "method_not_allowed" }); return true; }
    sendJson(res, 200, {
      issuer: origin,
      authorization_endpoint: `${origin}/oauth/authorize`,
      token_endpoint: `${origin}/api/oauth/token`,
      registration_endpoint: `${origin}/api/oauth/register`,
      revocation_endpoint: `${origin}/api/oauth/revoke`,
      scopes_supported: ["mcp"],
      response_types_supported: ["code"],
      response_modes_supported: ["query"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
      code_challenge_methods_supported: ["S256"],
      client_id_metadata_document_supported: false,
    });
    return true;
  }

  if (pathname === "/api/oauth/register") {
    if (method !== "POST") { sendJson(res, 405, { error: "method_not_allowed" }); return true; }
    const b = parseBody(rawBody);
    const redirectUris = Array.isArray(b.redirect_uris) ? b.redirect_uris.map((u) => String(u)) : [];
    if (redirectUris.length === 0 || !redirectUris.every(isValidRedirectUri)) {
      sendJson(res, 400, { error: "invalid_redirect_uri", error_description: "redirect_uris must be valid https or localhost http URLs" });
      return true;
    }
    const rawName = typeof b.client_name === "string" ? b.client_name.trim() : "";
    let fallbackHost = "";
    try { fallbackHost = new URL(redirectUris[0]).hostname; } catch {}
    const clientName = (rawName || (fallbackHost ? `MCP Client (${fallbackHost})` : "MCP Client")).slice(0, 120);
    const authMethod = (b.token_endpoint_auth_method === "client_secret_post" || b.token_endpoint_auth_method === "client_secret_basic") ? b.token_endpoint_auth_method : "none";
    const clientSecret = authMethod !== "none" ? `cmc_cs_${randomBytes(24).toString("hex")}` : undefined;
    const cidToken = await signPayload({
      typ: "client",
      name: clientName,
      uris: redirectUris,
      am: authMethod,
      csh: clientSecret ? sha256Hex(clientSecret) : undefined,
      iat: Date.now(),
    });
    const clientId = `cmc_cid_${cidToken}`;
    const resp: Record<string, unknown> = {
      client_id: clientId,
      client_name: clientName,
      redirect_uris: redirectUris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: authMethod,
    };
    if (clientSecret) resp.client_secret = clientSecret;
    sendJson(res, 201, resp);
    return true;
  }

  if (pathname === "/oauth/authorize") {
    if (method !== "GET") { sendJson(res, 405, { error: "method_not_allowed" }); return true; }
    const clientId = url.searchParams.get("client_id") || "";
    const redirectUri = url.searchParams.get("redirect_uri") || "";
    const responseType = url.searchParams.get("response_type") || "";
    const codeChallenge = url.searchParams.get("code_challenge") || "";
    const codeChallengeMethod = url.searchParams.get("code_challenge_method") || "";
    const state = url.searchParams.get("state") || "";
    const scope = url.searchParams.get("scope") || "mcp";

    if (responseType !== "code" || codeChallengeMethod !== "S256" || !codeChallenge) {
      res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("OAuth 2.1 requires response_type=code and PKCE S256 code_challenge");
      return true;
    }
    const client = await resolveOAuthClient(clientId, redirectUri);
    if (!client) {
      res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Invalid client_id or redirect_uri");
      return true;
    }

    const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Authorize ${escHtml(String(client.name || "MCP Client"))} — CMComputer</title>
<style>
  body{font-family:system-ui,-apple-system,sans-serif;background:#0d0e14;color:#e6edf3;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px}
  .card{background:#161b22;border:1px solid #30363d;border-radius:14px;max-width:400px;width:100%;padding:24px}
  h1{font-size:18px;margin:0 0 8px}
  p{font-size:13px;color:#8b949e;margin:0 0 16px;line-height:1.5}
  label{display:block;font-size:12px;color:#c9d1d9;margin:10px 0 4px}
  input{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:8px;border:1px solid #30363d;background:#0d1117;color:#f0f6fc;font-size:13px}
  button{width:100%;margin-top:16px;padding:11px;border:0;border-radius:8px;background:#238636;color:#fff;font-weight:600;font-size:14px;cursor:pointer}
  .err{color:#f85149;font-size:12px;margin-top:10px;min-height:16px}
</style>
</head>
<body>
<div class="card">
  <h1>Connect ${escHtml(String(client.name || "MCP Client"))}</h1>
  <p>Authorize OAuth 2.1 + PKCE access to CMComputer MCP.</p>
  <form id="f">
    <label>Email or Username</label>
    <input id="email" type="text" required autocomplete="username" />
    <label>Password or Session Token</label>
    <input id="password" type="password" required autocomplete="current-password" />
    <button type="submit" id="btn">Approve Access</button>
    <div class="err" id="err"></div>
  </form>
</div>
<script>
const params = ${JSON.stringify({ clientId, redirectUri, codeChallenge, codeChallengeMethod, state, scope })};
document.getElementById("f").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = document.getElementById("btn");
  const err = document.getElementById("err");
  btn.disabled = true; err.textContent = "";
  try {
    const r = await fetch("/api/oauth/authorize-approve", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ...params,
        email: document.getElementById("email").value.trim(),
        password: document.getElementById("password").value,
      }),
    });
    const d = await r.json();
    if (!r.ok || !d.redirect_to) {
      err.textContent = d.error_description || d.error || "Authorization failed";
      btn.disabled = false;
      return;
    }
    window.location.href = d.redirect_to;
  } catch (ex) {
    err.textContent = String(ex);
    btn.disabled = false;
  }
});
</script>
</body>
</html>`;
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
    res.end(html);
    return true;
  }

  if (pathname === "/api/oauth/authorize-approve") {
    if (method !== "POST") { sendJson(res, 405, { error: "method_not_allowed" }); return true; }
    const b = parseBody(rawBody);
    const clientId = String(b.clientId ?? b.client_id ?? "");
    const redirectUri = String(b.redirectUri ?? b.redirect_uri ?? "");
    const codeChallenge = String(b.codeChallenge ?? b.code_challenge ?? "");
    const codeChallengeMethod = String(b.codeChallengeMethod ?? b.code_challenge_method ?? "");
    const state = String(b.state ?? "");
    const scope = String(b.scope ?? "mcp");
    const email = String(b.email ?? "");
    const password = String(b.password ?? "");

    if (!clientId || !redirectUri || codeChallengeMethod !== "S256" || !codeChallenge) {
      sendJson(res, 400, { error: "invalid_request", error_description: "Missing PKCE OAuth parameters" });
      return true;
    }
    const client = await resolveOAuthClient(clientId, redirectUri);
    if (!client) {
      sendJson(res, 400, { error: "invalid_client" });
      return true;
    }

    if (!(await verifyAdminCredentials(email, password))) {
      sendJson(res, 401, { error: "access_denied", error_description: "Invalid credentials" });
      return true;
    }

    const codeToken = await signPayload({
      typ: "code",
      jti: randomBytes(16).toString("hex"),
      cid: clientId,
      uri: redirectUri,
      cc: codeChallenge,
      sub: email || "cmc-admin",
      scope,
      exp: Date.now() + CODE_TTL_MS,
    });

    const target = new URL(redirectUri);
    target.searchParams.set("code", `cmc_code_${codeToken}`);
    if (state) target.searchParams.set("state", state);
    sendJson(res, 200, { ok: true, redirect_to: target.toString() });
    return true;
  }

  if (pathname === "/api/oauth/token") {
    if (method !== "POST") { sendJson(res, 405, { error: "method_not_allowed" }); return true; }
    cleanupCaches();
    const p = parseBody(rawBody);
    const grantType = String(p.grant_type || "");

    const parseBasic = (): { clientId: string; clientSecret: string } => {
      const auth = String(req.headers["authorization"] || "");
      if (!auth.toLowerCase().startsWith("basic ")) return { clientId: "", clientSecret: "" };
      try {
        const decoded = Buffer.from(auth.slice(6).trim(), "base64").toString("utf8");
        const idx = decoded.indexOf(":");
        const dec = (s: string) => { try { return decodeURIComponent(s.replace(/\+/g, " ")); } catch { return s; } };
        if (idx === -1) return { clientId: dec(decoded), clientSecret: "" };
        return { clientId: dec(decoded.slice(0, idx)), clientSecret: dec(decoded.slice(idx + 1)) };
      } catch {
        return { clientId: "", clientSecret: "" };
      }
    };
    const basic = parseBasic();

    if (grantType === "authorization_code") {
      const code = String(p.code || "");
      const redirectUri = String(p.redirect_uri || "");
      const clientId = String(basic.clientId || p.client_id || "");
      const codeVerifier = String(p.code_verifier || "");

      if (!code.startsWith("cmc_code_") || !redirectUri || !clientId || !codeVerifier) {
        sendJson(res, 400, { error: "invalid_request", error_description: "Missing code, redirect_uri, client_id, or code_verifier" });
        return true;
      }

      const payload = await verifyPayload(code.slice("cmc_code_".length));
      if (!payload || payload.typ !== "code" || typeof payload.exp !== "number" || payload.exp <= Date.now()) {
        sendJson(res, 400, { error: "invalid_grant", error_description: "Invalid or expired authorization code" });
        return true;
      }
      const jti = String(payload.jti || "");
      if (!jti || usedCodeJtis.has(jti)) {
        sendJson(res, 400, { error: "invalid_grant", error_description: "Authorization code already used" });
        return true;
      }
      if (payload.cid !== clientId || !matchesRedirectUri(String(payload.uri || ""), redirectUri)) {
        sendJson(res, 400, { error: "invalid_grant", error_description: "Client or redirect_uri mismatch" });
        return true;
      }
      if (!verifyPkceS256(codeVerifier, String(payload.cc || ""))) {
        sendJson(res, 400, { error: "invalid_grant", error_description: "PKCE code_verifier mismatch" });
        return true;
      }

      usedCodeJtis.set(jti, payload.exp);
      const sub = String(payload.sub || "cmc-admin");
      const scope = String(payload.scope || "mcp");
      const accessToken = `cmc_at_${await signPayload({ typ: "access", cid: clientId, sub, scope, exp: Date.now() + ACCESS_TTL_MS })}`;
      const refreshToken = `cmc_rt_${await signPayload({ typ: "refresh", jti: randomBytes(16).toString("hex"), cid: clientId, sub, scope, exp: Date.now() + REFRESH_TTL_MS })}`;

      sendJson(res, 200, {
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: Math.floor(ACCESS_TTL_MS / 1000),
        refresh_token: refreshToken,
        scope,
      });
      return true;
    }

    if (grantType === "refresh_token") {
      const rt = String(p.refresh_token || "");
      const clientId = String(basic.clientId || p.client_id || "");
      if (!rt.startsWith("cmc_rt_")) {
        sendJson(res, 400, { error: "invalid_request", error_description: "Missing or invalid refresh_token" });
        return true;
      }
      const rtHash = sha256Hex(rt);
      if (revokedTokens.has(rtHash)) {
        sendJson(res, 400, { error: "invalid_grant", error_description: "Refresh token revoked or already rotated" });
        return true;
      }
      const payload = await verifyPayload(rt.slice("cmc_rt_".length));
      if (!payload || payload.typ !== "refresh" || typeof payload.exp !== "number" || payload.exp <= Date.now()) {
        sendJson(res, 400, { error: "invalid_grant", error_description: "Invalid or expired refresh_token" });
        return true;
      }
      if (clientId && payload.cid !== clientId) {
        sendJson(res, 400, { error: "invalid_grant", error_description: "client_id mismatch" });
        return true;
      }
      revokedTokens.set(rtHash, payload.exp);
      const cid = String(payload.cid || "");
      const sub = String(payload.sub || "cmc-admin");
      const scope = String(payload.scope || "mcp");
      const nextAccess = `cmc_at_${await signPayload({ typ: "access", cid, sub, scope, exp: Date.now() + ACCESS_TTL_MS })}`;
      const nextRefresh = `cmc_rt_${await signPayload({ typ: "refresh", jti: randomBytes(16).toString("hex"), cid, sub, scope, exp: Date.now() + REFRESH_TTL_MS })}`;

      sendJson(res, 200, {
        access_token: nextAccess,
        token_type: "Bearer",
        expires_in: Math.floor(ACCESS_TTL_MS / 1000),
        refresh_token: nextRefresh,
        scope,
      });
      return true;
    }

    sendJson(res, 400, { error: "unsupported_grant_type" });
    return true;
  }

  if (pathname === "/api/oauth/revoke") {
    if (method !== "POST") { sendJson(res, 405, { error: "method_not_allowed" }); return true; }
    const p = parseBody(rawBody);
    const token = String(p.token || "");
    if (token) revokedTokens.set(sha256Hex(token), Date.now() + REFRESH_TTL_MS);
    sendJson(res, 200, { ok: true });
    return true;
  }

  return false;
}
