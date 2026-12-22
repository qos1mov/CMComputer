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
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("Cache-Control", "no-store");
  if (req.method === "OPTIONS") return res.status(204).end();

  const callerToken = getCallerBearer(req);
  if (!callerToken) {
    return res.status(401).json({ pending: [], error: "Unauthorized" });
  }
  const vercelAuthorized = isAuthorized(req);

  const relay = getRelayBase();
  if (!relay) return res.status(503).json({ pending: [], error: "Relay not configured" });

  const url = new URL(req.url || "/api/pending", "https://cmcomputer.vercel.app");
  const q = req.query || {};
  let action = String(q.action || url.searchParams.get("action") || "").trim();
  let id = String(q.id || url.searchParams.get("id") || "").replace(/[^a-zA-Z0-9_-]/g, "");
  if (!action || !id) {
    const m = /^\/api\/pending\/([a-zA-Z0-9_-]+)\/(approve|deny)\/?$/i.exec(url.pathname || "");
    if (m) {
      id = id || m[1];
      action = action || m[2].toLowerCase();
    }
  }

  let upstreamUrl = `${relay.clean}/api/pending`;
  let method = "GET";
  if (action === "approve" && id) {
    upstreamUrl = `${relay.clean}/api/pending/${encodeURIComponent(id)}/approve`;
    method = "POST";
  } else if (action === "deny" && id) {
    upstreamUrl = `${relay.clean}/api/pending/${encodeURIComponent(id)}/deny`;
    method = "POST";
  }

  try {
    const up = await fetch(upstreamUrl, {
      method,
      headers: {
        Authorization: `Bearer ${vercelAuthorized ? relay.token : callerToken}`,
        "ngrok-skip-browser-warning": "1",
      },
    });
    const text = await up.text();
    res.status(up.status).setHeader("Content-Type", "application/json").send(text);
  } catch (err) {
    res.status(502).json({ pending: [], error: err?.message || "Upstream unreachable" });
  }
}
