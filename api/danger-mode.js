import crypto from "node:crypto";

const SECRET_SALT = "cmc-oauth-2.1-pkce-v1";

function safeEqual(a, b) {
  const ba = Buffer.from(String(a), "utf8");
  const bb = Buffer.from(String(b), "utf8");
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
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

function verifyPayload(token) {
  const parts = String(token || "").split(".");
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  if (!body || !sig) return null;
  const expected = crypto.createHash("sha256").update(getSigningKey()).update(".").update(body).digest("base64url");
  if (!safeEqual(sig, expected)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch { return null; }
}

function isAuthorized(req) {
  const auth = String(req.headers["authorization"] || "").trim();
  const m = /^Bearer\s+(.+)$/i.exec(auth);
  const token = m ? m[1].trim() : "";
  if (!token) return false;
  if (token.startsWith("cmc_at_")) {
    const p = verifyPayload(token.slice("cmc_at_".length));
    return Boolean(p && p.typ === "access" && typeof p.exp === "number" && p.exp > Date.now());
  }
  const staticTokens = [process.env.ACCESS_TOKEN, process.env.CMC_TOKEN, process.env.MCP_TOKEN].filter(Boolean);
  return staticTokens.some((t) => safeEqual(token, String(t).trim()));
}

function getRelayBase() {
  const rawUrl = String(process.env.CMC_RELAY_URL || process.env.NGROK_DOMAIN || "").trim();
  if (!rawUrl) return null;
  const base = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
  const clean = base.replace(/\/mcp\/?$/i, "").replace(/\/+$/, "");
  const token = String(
    process.env.CMC_RELAY_TOKEN ||
    process.env.ACCESS_TOKEN ||
    process.env.CMC_TOKEN ||
    process.env.MCP_TOKEN ||
    ""
  ).trim();
  if (!token) return null;
  return { clean, token };
}

export default async function handler(req, res) {
  const origin = String(req.headers.origin || "");
  const allowed = origin === "https://cmcomputer.vercel.app" || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
  res.setHeader("Access-Control-Allow-Origin", allowed ? origin : "https://cmcomputer.vercel.app");
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("Cache-Control", "no-store");
  if (req.method === "OPTIONS") return res.status(204).end();

  const action = String(req.query.action || "").trim();
  const relay = getRelayBase();
  if (!relay) return res.status(503).json({ active: false, error: "Relay not configured" });

  // enable verifies login password using the exact same env vars & SHA-256 logic as api/login.js
  if (action === "enable" && req.method === "POST") {
    const pass = String(req.body?.password || "");
    if (!pass) return res.status(400).json({ ok: false, error: "Password is required" });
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
    const sha256hex = (t) => crypto.createHash("sha256").update(String(t), "utf8").digest("hex");
    const cleanVal = (v) => {
      let s = String(v || "").trim();
      if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) s = s.slice(1, -1).trim();
      return s;
    };
    const safeHex = (a, b) => {
      try {
        const ba = Buffer.from(a, "hex");
        const bb = Buffer.from(b, "hex");
        return ba.length === 32 && bb.length === 32 && crypto.timingSafeEqual(ba, bb);
      } catch { return false; }
    };
    const passOk = envPasswords.length > 0 && envPasswords.some((raw) => {
      const env = cleanVal(raw);
      if (!env) return false;
      if (safeEqual(pass, env)) return true;
      if (env.length === 64 && safeHex(sha256hex(pass), env.toLowerCase())) return true;
      return false;
    });
    if (envPasswords.length > 0 && !passOk) {
      await new Promise((r) => setTimeout(r, 200));
      return res.status(401).json({ ok: false, error: "Invalid login password" });
    }
    try {
      const headers = {
        "Content-Type": "application/json",
        "ngrok-skip-browser-warning": "1",
      };
      if (passOk) headers.Authorization = `Bearer ${relay.token}`;
      const r = await fetch(`${relay.clean}/api/danger-mode/enable`, {
        method: "POST",
        headers,
        body: JSON.stringify(req.body || {}),
      });
      const data = await r.json().catch(() => ({}));
      return res.status(r.status).json(data);
    } catch (e) {
      return res.status(502).json({ ok: false, error: e.message });
    }
  }

  if (!isAuthorized(req)) {
    return res.status(401).json({ active: false, error: "Unauthorized" });
  }

  if (action === "disable" && req.method === "POST") {
    try {
      const r = await fetch(`${relay.clean}/api/danger-mode/disable`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${relay.token}`,
          "ngrok-skip-browser-warning": "1",
        },
      });
      const data = await r.json().catch(() => ({}));
      return res.status(r.status).json(data);
    } catch (e) {
      return res.status(502).json({ ok: false, error: e.message });
    }
  }

  try {
    const r = await fetch(`${relay.clean}/api/danger-mode`, {
      headers: {
        Authorization: `Bearer ${relay.token}`,
        "ngrok-skip-browser-warning": "1",
      },
      cache: "no-store",
    });
    const data = await r.json().catch(() => ({ active: false, remainingSec: 0, expiresAt: null }));
    return res.status(r.status).json(data);
  } catch (e) {
    return res.status(502).json({ active: false, error: e.message });
  }
}
