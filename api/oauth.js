import crypto from "node:crypto";

const SECRET_SALT = "cmc-oauth-2.1-pkce-v1";
const CODE_TTL_MS = 5 * 60 * 1000;
const ACCESS_TTL_SEC = Number(process.env.CMC_ACCESS_TTL_SEC) || 30 * 24 * 60 * 60;
const ACCESS_TTL_MS = ACCESS_TTL_SEC * 1000;
const REFRESH_TTL_DAYS = Number(process.env.CMC_REFRESH_TTL_DAYS) || 365;
const REFRESH_TTL_MS = REFRESH_TTL_DAYS * 24 * 60 * 60 * 1000;
const usedCodeJtis = new Map();
const revokedTokens = new Map();

function sha256Hex(s) {
  return crypto.createHash("sha256").update(String(s), "utf8").digest("hex");
}

function cleanVal(v) {
  let s = String(v || "").trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1).trim();
  }
  return s;
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a), "utf8");
  const bb = Buffer.from(String(b), "utf8");
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function safeEqualHex(gotHex, expectedHex) {
  try {
    const a = Buffer.from(gotHex, "hex");
    const b = Buffer.from(expectedHex, "hex");
    return a.length === 32 && b.length === 32 && crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

function getSigningKey() {
  const seed =
    process.env.CMC_OAUTH_SECRET ||
    process.env.ACCESS_TOKEN ||
    process.env.CMC_TOKEN ||
    process.env.MCP_TOKEN ||
    process.env.PASSWORD_HASH ||
    process.env.PASSWORD ||
    "cmc-vercel-oauth-secret";
  return crypto.createHash("sha256").update(`${SECRET_SALT}:${seed}`, "utf8").digest();
}

function signPayload(payload) {
  const key = getSigningKey();
  const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = crypto.createHash("sha256").update(key).update(".").update(body).digest("base64url");
  return `${body}.${sig}`;
}

function verifyPayload(token) {
  const parts = String(token || "").split(".");
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  if (!body || !sig) return null;
  const key = getSigningKey();
  const expected = crypto.createHash("sha256").update(key).update(".").update(body).digest("base64url");
  if (!safeEqual(sig, expected)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

function getOrigin(req) {
  const protoHeader = req.headers["x-forwarded-proto"];
  const rawHost = req.headers["x-forwarded-host"] || req.headers["host"] || "localhost";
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

function matchesRedirectUri(registeredUri, requestedUri) {
  if (!registeredUri || !requestedUri) return false;
  if (registeredUri === requestedUri) return true;
  try {
    const a = new URL(registeredUri);
    const b = new URL(requestedUri);
    const isLoopback = (h) => h === "localhost" || h === "127.0.0.1" || h === "[::1]";
    if (a.protocol === "http:" && b.protocol === "http:" && isLoopback(a.hostname) && isLoopback(b.hostname)) {
      return a.pathname === b.pathname && a.search === b.search;
    }
  } catch {}
  return false;
}

function resolveOAuthClient(clientId, redirectUri = "") {
  if (!clientId || typeof clientId !== "string") return null;
  if (clientId.startsWith("cmc_cid_")) {
    const client = verifyPayload(clientId.slice("cmc_cid_".length));
    if (!client || client.typ !== "client") return null;
    if (redirectUri && (!Array.isArray(client.uris) || !client.uris.some((u) => matchesRedirectUri(String(u), redirectUri)))) {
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

function isValidRedirectUri(uri) {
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

function verifyPkceS256(verifier, challenge) {
  if (!verifier || !challenge || verifier.length < 43 || verifier.length > 128) return false;
  const digest = crypto.createHash("sha256").update(verifier, "ascii").digest("base64url");
  return safeEqual(digest, challenge);
}

function verifyAdmin(emailInput, passwordInput) {
  const email = cleanVal(emailInput).toLowerCase();
  const password = String(passwordInput || "");
  if (!password) return false;

  const envEmails = [
    process.env.LOGIN_EMAIL,
    process.env.EMAIL,
    process.env.ADMIN_EMAIL,
    process.env.USER_EMAIL,
    process.env.USERNAME,
  ].filter(Boolean);

  const envPasswords = [
    process.env.PASSWORD_HASH,
    process.env.PASSWORD,
    process.env.LOGIN_PASSWORD,
    process.env.ADMIN_PASSWORD,
    process.env.CMC_PASSWORD,
    process.env.CMC_TOKEN,
    process.env.ACCESS_TOKEN,
    process.env.MCP_TOKEN,
  ].filter(Boolean);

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

function escHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

async function parseBody(req) {
  const b = req.body;
  if (b && typeof b === "object" && !Buffer.isBuffer(b)) return b;
  let text = "";
  if (typeof b === "string") {
    text = b;
  } else if (Buffer.isBuffer(b)) {
    text = b.toString("utf8");
  } else {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    text = Buffer.concat(chunks).toString("utf8");
  }
  if (!text.trim()) return {};
  const ct = String(req.headers["content-type"] || "").toLowerCase();
  if (ct.includes("application/x-www-form-urlencoded")) {
    return Object.fromEntries(new URLSearchParams(text).entries());
  }
  try {
    const parsed = JSON.parse(text);
    if (parsed && typeof parsed === "object") return parsed;
  } catch {}
  if (text.includes("=")) return Object.fromEntries(new URLSearchParams(text).entries());
  return {};
}

function safeDecodeFormComp(s) {
  try {
    return decodeURIComponent(String(s).replace(/\+/g, " "));
  } catch {
    return String(s);
  }
}

function parseBasicAuth(req) {
  const auth = String(req.headers["authorization"] || "");
  if (!auth.toLowerCase().startsWith("basic ")) return { clientId: "", clientSecret: "" };
  try {
    const decoded = Buffer.from(auth.slice(6).trim(), "base64").toString("utf8");
    const idx = decoded.indexOf(":");
    if (idx === -1) return { clientId: safeDecodeFormComp(decoded), clientSecret: "" };
    return {
      clientId: safeDecodeFormComp(decoded.slice(0, idx)),
      clientSecret: safeDecodeFormComp(decoded.slice(idx + 1)),
    };
  } catch {
    return { clientId: "", clientSecret: "" };
  }
}

export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("Cache-Control", "no-store");

  if (req.method === "OPTIONS") {
    res.status(204).end();
    return;
  }

  const u = new URL(req.url || "/", getOrigin(req));
  const action = (req.query && req.query.action) || u.searchParams.get("action") || "";
  const origin = getOrigin(req);

  if (action === "protected-resource") {
    res.status(200).json({
      resource: `${origin}/mcp`,
      authorization_servers: [origin],
      scopes_supported: ["mcp"],
      bearer_methods_supported: ["header"],
    });
    return;
  }

  if (action === "authorization-server") {
    res.status(200).json({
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
    return;
  }

  if (action === "register") {
    if (req.method !== "POST") return res.status(405).json({ error: "method_not_allowed" });
    const b = await parseBody(req);
    const redirectUris = Array.isArray(b.redirect_uris) ? b.redirect_uris.map(String) : [];
    if (redirectUris.length === 0 || !redirectUris.every(isValidRedirectUri)) {
      return res.status(400).json({ error: "invalid_redirect_uri" });
    }
    const rawName = typeof b.client_name === "string" ? b.client_name.trim() : "";
    let fallbackHost = "";
    try { fallbackHost = new URL(redirectUris[0]).hostname; } catch {}
    const clientName = (rawName || (fallbackHost ? `MCP Client (${fallbackHost})` : "MCP Client")).slice(0, 120);
    const authMethod = (b.token_endpoint_auth_method === "client_secret_post" || b.token_endpoint_auth_method === "client_secret_basic") ? b.token_endpoint_auth_method : "none";
    const clientSecret = authMethod !== "none" ? `cmc_cs_${crypto.randomBytes(24).toString("hex")}` : undefined;
    const clientId = `cmc_cid_${signPayload({
      typ: "client",
      name: clientName,
      uris: redirectUris,
      am: authMethod,
      csh: clientSecret ? sha256Hex(clientSecret) : undefined,
      iat: Date.now(),
    })}`;
    const resp = {
      client_id: clientId,
      client_name: clientName,
      redirect_uris: redirectUris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: authMethod,
    };
    if (clientSecret) resp.client_secret = clientSecret;
    return res.status(201).json(resp);
  }

  if (action === "authorize") {
    const clientId = u.searchParams.get("client_id") || "";
    const redirectUri = u.searchParams.get("redirect_uri") || "";
    const responseType = u.searchParams.get("response_type") || "";
    const codeChallenge = u.searchParams.get("code_challenge") || "";
    const codeChallengeMethod = u.searchParams.get("code_challenge_method") || "";
    const state = u.searchParams.get("state") || "";
    const scope = u.searchParams.get("scope") || "mcp";

    if (responseType !== "code" || codeChallengeMethod !== "S256" || !codeChallenge || !clientId) {
      res.status(400).send("Invalid OAuth 2.1 PKCE request");
      return;
    }
    const client = resolveOAuthClient(clientId, redirectUri);
    if (!client) {
      res.status(400).send("Invalid client_id or redirect_uri");
      return;
    }
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.status(200).send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>CMComputer · Authorize</title>
  <style>
    :root{--bg:#000;--panel:#070708;--line:#1c1c1e;--line-hi:#2c2c30;--fg:#f4f4f5;--muted:#71717a;--err:#f7768e;--mono:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;}
    *{box-sizing:border-box;}
    html,body{margin:0;padding:0;height:100%;background:var(--bg);color:var(--fg);font-family:var(--mono);font-size:11.5px;-webkit-font-smoothing:antialiased;}
    body{display:flex;flex-direction:column;}
    header{height:32px;flex:0 0 32px;display:flex;align-items:center;justify-content:space-between;padding:0 12px;background:#000;border-bottom:1px solid var(--line);}
    .brand{display:flex;align-items:center;gap:7px;font-weight:600;color:var(--fg);font-size:11.5px;}
    .dot{width:6px;height:6px;border-radius:50%;background:var(--fg);}
    .muted{color:var(--muted);font-weight:400;}
    main{flex:1 1 auto;display:flex;align-items:center;justify-content:center;padding:16px;}
    form{width:100%;max-width:360px;background:var(--panel);border:1px solid var(--line);border-radius:6px;overflow:hidden;}
    .pane-head{height:36px;padding:0 14px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);background:#000;color:var(--muted);font-size:10.5px;}
    .pane-head strong{color:var(--fg);font-weight:600;font-size:12px;}
    .pane-body{padding:16px 14px;display:flex;flex-direction:column;gap:12px;}
    .client{font-size:10.5px;color:var(--muted);border:1px solid var(--line);border-radius:4px;background:#000;padding:7px 10px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
    .client strong{color:var(--fg);font-weight:500;}
    label{display:flex;flex-direction:column;gap:5px;color:#a1a1aa;font-size:10.5px;text-transform:uppercase;letter-spacing:0.05em;}
    input{width:100%;height:34px;padding:0 10px;background:#000;border:1px solid var(--line-hi);border-radius:4px;color:var(--fg);font-family:var(--mono);font-size:12px;outline:none;}
    input:focus{border-color:#71717a;}
    .err{display:none;font-size:11px;color:var(--err);padding:7px 9px;border:1px solid rgba(247,118,142,0.35);border-radius:4px;background:rgba(247,118,142,0.08);}
    .err.show{display:block;}
    button{height:36px;width:100%;display:flex;align-items:center;justify-content:center;gap:8px;padding:0 12px;background:#f4f4f5;border:1px solid #f4f4f5;border-radius:4px;color:#000;font-family:var(--mono);font-size:12px;font-weight:600;cursor:pointer;}
    button:hover:not(:disabled){background:#e4e4e7;border-color:#e4e4e7;}
    button:disabled{opacity:0.6;cursor:default;}
    .spin{display:inline-block;width:12px;height:12px;border:1.5px solid rgba(0,0,0,0.22);border-top-color:#000;border-radius:50%;animation:sp .6s linear infinite;flex-shrink:0;}
    @keyframes sp{to{transform:rotate(360deg);}}
  </style>
</head>
<body>
  <header>
    <div class="brand"><span class="dot"></span><span>CMComputer</span><span class="muted">/ authorize</span></div>
    <span class="muted">oauth 2.1</span>
  </header>
  <main>
    <form id="f" autocomplete="off">
      <div class="pane-head"><strong>Authorize MCP client</strong><span>${escHtml(scope || "mcp")}</span></div>
      <div class="pane-body">
        <div class="client">Client: <strong>${escHtml(client.name)}</strong></div>
        <label>Email or username<input id="email" name="cmc_oauth_user" type="text" autocomplete="off" autocapitalize="none" spellcheck="false" data-lpignore="true" data-protonpass-ignore="true" data-1p-ignore="true" required autofocus /></label>
        <label>Password<input id="password" name="cmc_oauth_secret" type="password" autocomplete="new-password" data-lpignore="true" data-protonpass-ignore="true" data-1p-ignore="true" required /></label>
        <div id="err" class="err"></div>
        <button id="btn" type="submit"><span id="bt">Authorize &amp; Connect</span></button>
      </div>
    </form>
  </main>
  <script>
    const p=${JSON.stringify({ clientId, redirectUri, codeChallenge, codeChallengeMethod, state, scope })};
    const f=document.getElementById("f"),err=document.getElementById("err"),btn=document.getElementById("btn"),bt=document.getElementById("bt");
    try{localStorage.removeItem("cmc_email");}catch{}
    f.addEventListener("submit",async e=>{
      e.preventDefault();err.classList.remove("show");btn.disabled=true;bt.innerHTML='<span class="spin"></span> Authorizing...';
      try{
        const em=document.getElementById("email").value.trim(),pw=document.getElementById("password").value;
        const r=await fetch("/api/oauth/authorize-approve",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({...p,email:em,password:pw})});
        const d=await r.json().catch(()=>({}));
        if(!r.ok||!d.redirect_to)throw new Error(d.error||"Authorization failed");
        location.href=d.redirect_to;
      }catch(ex){
        err.textContent=ex?.message||"Authorization failed";err.classList.add("show");btn.disabled=false;bt.textContent="Authorize & Connect";
      }
    });
  </script>
</body>
</html>`);
    return;
  }

  if (action === "authorize-approve") {
    if (req.method !== "POST") return res.status(405).json({ error: "method_not_allowed" });
    const b = await parseBody(req);
    const clientId = String(b.clientId ?? b.client_id ?? "");
    const redirectUri = String(b.redirectUri ?? b.redirect_uri ?? "");
    const codeChallenge = String(b.codeChallenge ?? b.code_challenge ?? "");
    const codeChallengeMethod = String(b.codeChallengeMethod ?? b.code_challenge_method ?? "");
    const state = String(b.state ?? "");
    const scope = String(b.scope ?? "mcp");
    if (!clientId || !redirectUri || codeChallengeMethod !== "S256" || !codeChallenge) {
      return res.status(400).json({ error: "invalid_request" });
    }
    const client = resolveOAuthClient(clientId, redirectUri);
    if (!client) {
      return res.status(400).json({ error: "invalid_client" });
    }
    const rawRelay = String(process.env.CMC_RELAY_URL || process.env.NGROK_DOMAIN || "").trim();
    if (rawRelay) {
      const base = (/^https?:\/\//i.test(rawRelay) ? rawRelay : `https://${rawRelay}`).replace(/\/mcp\/?$/i, "").replace(/\/+$/, "");
      try {
        const up = await fetch(`${base}/api/login`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "ngrok-skip-browser-warning": "1" },
          body: JSON.stringify({ email: String(b.email || ""), password: String(b.password || "") }),
        });
        if (!up.ok) return res.status(401).json({ error: "access_denied" });
      } catch {
        return res.status(502).json({ error: "host_offline" });
      }
    } else if (!verifyAdmin(b.email, b.password)) {
      return res.status(401).json({ error: "access_denied" });
    }
    const code = `cmc_code_${signPayload({
      typ: "code",
      jti: crypto.randomBytes(16).toString("hex"),
      cid: clientId,
      uri: redirectUri,
      cc: codeChallenge,
      sub: String(b.email || "cmc-admin"),
      scope,
      exp: Date.now() + CODE_TTL_MS,
    })}`;
    const target = new URL(redirectUri);
    target.searchParams.set("code", code);
    if (state) target.searchParams.set("state", state);
    return res.status(200).json({ ok: true, redirect_to: target.toString() });
  }

  if (action === "token") {
    if (req.method !== "POST") return res.status(405).json({ error: "method_not_allowed" });
    const p = await parseBody(req);
    const grantType = String(p.grant_type || "");
    if (grantType === "authorization_code") {
      const code = String(p.code || "");
      const redirectUri = String(p.redirect_uri || "");
      const basic = parseBasicAuth(req);
      const clientId = String(basic.clientId || p.client_id || "");
      const codeVerifier = String(p.code_verifier || "");
      if (!code.startsWith("cmc_code_") || !redirectUri || !clientId || !codeVerifier) {
        return res.status(400).json({ error: "invalid_request" });
      }
      const payload = verifyPayload(code.slice("cmc_code_".length));
      if (!payload || payload.typ !== "code" || payload.exp <= Date.now()) {
        return res.status(400).json({ error: "invalid_grant" });
      }
      if (usedCodeJtis.has(payload.jti) || payload.cid !== clientId || !matchesRedirectUri(payload.uri, redirectUri) || !verifyPkceS256(codeVerifier, payload.cc)) {
        return res.status(400).json({ error: "invalid_grant" });
      }
      usedCodeJtis.set(payload.jti, payload.exp);
      const accessToken = `cmc_at_${signPayload({ typ: "access", cid: clientId, sub: payload.sub, scope: payload.scope || "mcp", exp: Date.now() + ACCESS_TTL_MS })}`;
      const refreshToken = `cmc_rt_${signPayload({ typ: "refresh", jti: crypto.randomBytes(16).toString("hex"), cid: clientId, sub: payload.sub, scope: payload.scope || "mcp", exp: Date.now() + REFRESH_TTL_MS })}`;
      return res.status(200).json({ access_token: accessToken, token_type: "Bearer", expires_in: ACCESS_TTL_SEC, refresh_token: refreshToken, scope: payload.scope || "mcp" });
    }
    if (grantType === "refresh_token") {
      const rt = String(p.refresh_token || "");
      const basic = parseBasicAuth(req);
      const reqClientId = String(basic.clientId || p.client_id || "");
      if (!rt.startsWith("cmc_rt_")) return res.status(400).json({ error: "invalid_request" });
      const rtHash = sha256Hex(rt);
      if (revokedTokens.has(rtHash)) return res.status(400).json({ error: "invalid_grant" });
      const payload = verifyPayload(rt.slice("cmc_rt_".length));
      if (!payload || payload.typ !== "refresh" || payload.exp <= Date.now()) return res.status(400).json({ error: "invalid_grant" });
      if (reqClientId && payload.cid && reqClientId !== payload.cid) return res.status(400).json({ error: "invalid_grant" });
      revokedTokens.set(rtHash, payload.exp);
      const accessToken = `cmc_at_${signPayload({ typ: "access", cid: payload.cid, sub: payload.sub, scope: payload.scope || "mcp", exp: Date.now() + ACCESS_TTL_MS })}`;
      const refreshToken = `cmc_rt_${signPayload({ typ: "refresh", jti: crypto.randomBytes(16).toString("hex"), cid: payload.cid, sub: payload.sub, scope: payload.scope || "mcp", exp: Date.now() + REFRESH_TTL_MS })}`;
      return res.status(200).json({ access_token: accessToken, token_type: "Bearer", expires_in: ACCESS_TTL_SEC, refresh_token: refreshToken, scope: payload.scope || "mcp" });
    }
    return res.status(400).json({ error: "unsupported_grant_type" });
  }

  if (action === "revoke") {
    const p = await parseBody(req);
    if (p.token) revokedTokens.set(sha256Hex(p.token), Date.now() + REFRESH_TTL_MS);
    return res.status(200).json({ ok: true });
  }

  return res.status(404).json({ error: "not_found" });
}
