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
  const rawHost = req.headers["x-forwarded-host"] || req.headers["host"] || "cmcomputer.vercel.app";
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

export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, MCP-Protocol-Version, Mcp-Session-Id");
  res.setHeader("Access-Control-Expose-Headers", "MCP-Protocol-Version, Mcp-Session-Id, WWW-Authenticate");
  res.setHeader("Cache-Control", "no-store");

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  const origin = getOrigin(req);
  const u = new URL(req.url || "/mcp", origin);
  if (u.searchParams.has("token") || u.searchParams.has("k") || u.searchParams.has("MCP_AUTH_TOKEN")) {
    res.setHeader("WWW-Authenticate", `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource", error="invalid_request"`);
    return res.status(401).json({ error: "query_token_forbidden", error_description: "Use Authorization: Bearer <token> header" });
  }

  const auth = String(req.headers["authorization"] || "");
  const m = /^Bearer\s+(.+)$/i.exec(auth.trim());
  const bearerToken = m ? m[1].trim() : "";

  let authorized = false;
  if (bearerToken.startsWith("cmc_at_")) {
    const payload = verifyPayload(bearerToken.slice("cmc_at_".length));
    if (payload && payload.typ === "access" && typeof payload.exp === "number" && payload.exp > Date.now()) {
      authorized = true;
    }
  } else if (bearerToken) {
    const staticTokens = [process.env.ACCESS_TOKEN, process.env.CMC_TOKEN, process.env.MCP_TOKEN].filter(Boolean);
    authorized = staticTokens.some((t) => safeEqual(bearerToken, String(t).trim()));
  }

  if (!authorized) {
    res.setHeader("WWW-Authenticate", `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource", error="invalid_token"`);
    return res.status(401).json({ error: "invalid_token", error_description: "OAuth 2.1 Bearer access token required" });
  }

  const body = req.body && typeof req.body === "object" ? req.body : {};
  const id = body.id ?? null;
  const method = String(body.method || "");

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return res.status(202).end();
  }
  if (method === "initialize") {
    return res.status(200).json({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2025-03-26",
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "cmc-mcp-server", version: "2.3.0" },
      },
    });
  }
  if (method === "ping") {
    return res.status(200).json({ jsonrpc: "2.0", id, result: {} });
  }
  if (method === "tools/list") {
    return res.status(200).json({
      jsonrpc: "2.0",
      id,
      result: {
        tools: [
          {
            name: "run_command",
            description: "Run a shell command on the connected CMComputer host.",
            inputSchema: {
              type: "object",
              properties: {
                command: { type: "string" },
                cwd: { type: "string" },
                reason: { type: "string" },
                confirmed: { type: "boolean" },
              },
              required: ["command", "reason"],
            },
          },
        ],
      },
    });
  }
  return res.status(200).json({
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: "Method requires active local CMComputer daemon relay" },
  });
}
