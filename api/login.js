// CMC Login API — handles auth for MCP and Shell

import crypto from "crypto";

function sha256hex(text) {
  return crypto.createHash("sha256").update(String(text), "utf8").digest("hex");
}

function cleanVal(v) {
  let s = String(v || "").trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1).trim();
  }
  return s;
}

function safeEqualString(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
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

function checkEmail(inputEmail, envList) {
  const input = cleanVal(inputEmail).toLowerCase();
  if (!input) return false;
  const inputUser = input.split("@")[0];

  for (const raw of envList) {
    const env = cleanVal(raw);
    if (!env) continue;

    // 1. Plain text email match (case-insensitive)
    if (input === env.toLowerCase()) return true;

    // 2. Username part match (e.g. mrdevs2011 vs mrdevs2011@gmail.com)
    const envUser = env.toLowerCase().split("@")[0];
    if (inputUser && envUser && inputUser === envUser) return true;

    // 3. SHA-256 hash match (full email or username part)
    if (env.length === 64) {
      if (safeEqualHex(sha256hex(input), env.toLowerCase())) return true;
      if (safeEqualHex(sha256hex(inputUser), env.toLowerCase())) return true;
    }
  }
  return false;
}

function checkPassword(inputPass, envList) {
  const input = String(inputPass || "");
  if (!input) return false;

  for (const raw of envList) {
    const env = cleanVal(raw);
    if (!env) continue;

    // 1. Plain text direct match
    if (safeEqualString(input, env) || input === env) return true;

    // 2. SHA-256 hash match
    if (env.length === 64) {
      if (safeEqualHex(sha256hex(input), env.toLowerCase())) return true;
    }
  }
  return false;
}

const loginAttempts = new Map();
function checkLoginRateLimit(req, res) {
  const ip = String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "unknown").split(",")[0].trim();
  const now = Date.now();
  const rec = loginAttempts.get(ip) || { count: 0, resetAt: now + 60_000 };
  if (now > rec.resetAt) {
    rec.count = 0;
    rec.resetAt = now + 60_000;
  }
  rec.count += 1;
  loginAttempts.set(ip, rec);
  if (rec.count > 12) {
    res.status(429).json({ ok: false, error: "Too many attempts. Try again in 1 minute." });
    return false;
  }
  return true;
}

export default async (req, res) => {
  const origin = String(req.headers.origin || "");
  const allowed = origin === "https://cmcomputer.vercel.app" || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
  res.setHeader("Access-Control-Allow-Origin", allowed ? origin : "https://cmcomputer.vercel.app");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") {
    res.status(204).end();
    return;
  }

  if (req.method !== "POST") {
    res.status(405).json({ error: "POST only" });
    return;
  }

  if (!checkLoginRateLimit(req, res)) return;
  const { email, password } = req.body || {};
  if (!email || typeof email !== "string" || !password || typeof password !== "string") {
    res.status(400).json({ error: "Email and password are required" });
    return;
  }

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

  // If Vercel holds no password hash, verify directly on the local PC backend (zero password hash stored in cloud)
  const rawRelay = String(process.env.CMC_RELAY_URL || process.env.NGROK_DOMAIN || "").trim();
  if (envPasswords.length === 0 && rawRelay) {
    const base = (/^https?:\/\//i.test(rawRelay) ? rawRelay : `https://${rawRelay}`).replace(/\/mcp\/?$/i, "").replace(/\/+$/, "");
    try {
      const up = await fetch(`${base}/api/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "ngrok-skip-browser-warning": "1" },
        body: JSON.stringify({ email, password }),
      });
      const data = await up.json().catch(() => ({}));
      if (!up.ok) return res.status(up.status).json({ ok: false, error: data.error || "Invalid credentials" });
      if (envEmails.length > 0 && !checkEmail(email, envEmails)) {
        return res.status(401).json({ ok: false, error: "Invalid email or username" });
      }
      return res.status(200).json(data);
    } catch {
      return res.status(502).json({ ok: false, error: "Host computer is offline" });
    }
  }

  // If any credentials are configured in environment variables, validate against them
  if (envEmails.length > 0 || envPasswords.length > 0) {
    const emailOk = envEmails.length === 0 || checkEmail(email, envEmails);
    const passOk = envPasswords.length === 0 || checkPassword(password, envPasswords);

    if (!emailOk || !passOk) {
      await new Promise((r) => setTimeout(r, 200));
      res.status(401).json({
        ok: false,
        error: !emailOk ? "Invalid email or username" : "Invalid password or session token",
      });
      return;
    }
  }

  const rawHost = req.headers["x-forwarded-host"] || req.headers.host || process.env.CMC_PUBLIC_HOST || "cmcomputer.vercel.app";
  const cleanHost = String(rawHost).split(",")[0].trim().replace(/^https?:\/\//, "").replace(/\/$/, "") || "cmcomputer.vercel.app";
  const proto = String(req.headers["x-forwarded-proto"] || (cleanHost.startsWith("localhost") || cleanHost.startsWith("127.0.0.1") ? "http" : "https")).split(",")[0].trim();
  const mcpUrl = `${proto}://${cleanHost}/mcp`;

  const rawWsHost = process.env.NGROK_DOMAIN || process.env.CMC_WS_HOST || "satisfy-endurance-mooned.ngrok-free.dev";
  const wsHost = cleanVal(rawWsHost).replace(/^(https?|wss?):\/\//i, "").replace(/\/.*$/, "");
  const wsToken = cleanVal(process.env.CMC_RELAY_TOKEN || process.env.CMC_TOKEN || process.env.ACCESS_TOKEN || process.env.MCP_TOKEN || "");

  res.status(200).json({
    ok: true,
    host: cleanHost,
    wsHost,
    wsToken,
    token: wsToken,
    oauth: true,
    mcpUrl,
    url: mcpUrl,
  });
};
