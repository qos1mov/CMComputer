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
  const staticTokens = [
    process.env.CMC_RELAY_TOKEN,
    process.env.ACCESS_TOKEN,
    process.env.CMC_TOKEN,
    process.env.MCP_TOKEN,
  ].filter(Boolean);
  return staticTokens.some((t) => safeEqual(token, String(t).trim()));
}

function getCallerBearer(req) {
  const auth = String(req.headers["authorization"] || "").trim();
  const m = /^Bearer\s+(.+)$/i.exec(auth);
  return m ? m[1].trim() : "";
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
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("Cache-Control", "no-store");
  if (req.method === "OPTIONS") return res.status(204).end();

  const callerToken = getCallerBearer(req);
  if (!callerToken) return res.status(401).json({ error: "Unauthorized" });
  const vercelAuthorized = isAuthorized(req);

  const relay = getRelayBase();
  if (!relay) return res.status(503).json({ error: "Relay not configured" });

  const id = String(req.query?.id || "").replace(/[^a-zA-Z0-9_-]/g, "");
  let upstream = `${relay.clean}/api/guard-rules`;
  if (req.method === "DELETE" && id) upstream = `${relay.clean}/api/guard-rules/${encodeURIComponent(id)}`;

  try {
    const opts = {
      method: req.method,
      headers: {
        Authorization: `Bearer ${vercelAuthorized ? relay.token : callerToken}`,
        "Content-Type": "application/json",
        "ngrok-skip-browser-warning": "1",
      },
      cache: "no-store",
    };
    if (req.method === "POST") opts.body = JSON.stringify(req.body || {});
    const r = await fetch(upstream, opts);
    const data = await r.json().catch(() => ({}));
    return res.status(r.status).json(data);
  } catch (e) {
    return res.status(502).json({ error: e.message || "Upstream unreachable" });
  }
}
