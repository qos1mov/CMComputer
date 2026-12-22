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
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("Cache-Control", "no-store");
  if (req.method === "OPTIONS") return res.status(204).end();

  const relay = getRelayBase();
  if (!relay) return res.status(503).json({ pending: [], error: "Relay not configured" });

  const url = new URL(req.url || "/api/pending", "https://cmcomputer.vercel.app");
  const action = url.searchParams.get("action") || "";
  const id = String(url.searchParams.get("id") || "").replace(/[^a-zA-Z0-9_-]/g, "");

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
        Authorization: `Bearer ${relay.token}`,
        "ngrok-skip-browser-warning": "1",
      },
    });
    const text = await up.text();
    res.status(up.status).setHeader("Content-Type", "application/json").send(text);
  } catch (err) {
    res.status(502).json({ pending: [], error: err?.message || "Upstream unreachable" });
  }
}
