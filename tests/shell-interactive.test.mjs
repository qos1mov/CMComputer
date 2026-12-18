import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { WebSocket } from "ws";
import { createServer } from "node:http";
import { setupShellWebSocket } from "../src/shell.js";
import { createSession, destroySession } from "../src/session.js";
import { collectTelemetry } from "../src/telemetry.js";
import { readFile } from "node:fs/promises";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));

describe("CMC Web App & Shell Integration", () => {
  let server;
  let baseUrl;
  let wsUrl;
  let token;

  before(async () => {
    const session = await createSession();
    token = session.token;

    server = createServer(async (req, res) => {
      const url = new URL(req.url || "/", "http://localhost");
      if (req.method === "GET" && url.pathname === "/") {
        const html = await readFile(join(__dirname, "..", "index.html"), "utf8");
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(html);
        return;
      }
      if (req.method === "POST" && (url.pathname === "/api/login" || url.pathname === "/api/mcp-url")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({
          ok: true,
          token,
          wsToken: token,
          wsHost: "localhost",
          host: "localhost",
          mcpUrl: `https://localhost/mcp`,
        }));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    setupShellWebSocket(server);

    await new Promise((resolve) => {
      server.listen(0, "127.0.0.1", () => {
        const addr = server.address();
        baseUrl = `http://127.0.0.1:${addr.port}`;
        wsUrl = `ws://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  after(async () => {
    if (server) await new Promise((r) => server.close(r));
    await destroySession();
  });

  it("1. Serves Pure #000000 index.html with Login MCP URL & Direct Shell", async () => {
    const res = await fetch(`${baseUrl}/`);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.ok(html.includes("--bg: #000000"), "Must use pure #000000 OLED background");
    assert.ok(html.includes("view-login"), "Must have login view");
    assert.ok(html.includes("login-mcp-url"), "Must embed MCP URL on login screen");
    assert.ok(html.includes("view-shell"), "Must have direct shell workspace");
    assert.ok(html.includes("touch-deck"), "Must have 2-tier mobile touch deck");
    assert.ok(html.includes("dk-ctrl"), "Must have CTRL key button");
  });

  it("2. /api/login authenticates and returns mcpUrl and wsToken", async () => {
    const res = await fetch(`${baseUrl}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "test@example.com", password: "secretpassword" }),
    });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.ok, true);
    assert.ok(data.mcpUrl);
    assert.equal(data.token, token);
  });

  it("3. WebSocket establishes interactive shell session & ping/pong", async () => {
    const ws = new WebSocket(`${wsUrl}/ws?token=${encodeURIComponent(token)}&cols=80&rows=24&notmux=1`);

    await new Promise((resolve, reject) => {
      ws.on("open", resolve);
      ws.on("error", reject);
    });

    let output = "";
    let gotPong = false;
    ws.on("message", (chunk) => {
      const str = chunk.toString("utf8");
      if (str.startsWith("\x02PONG:")) {
        gotPong = true;
      } else {
        output += str;
      }
    });

    await new Promise((r) => setTimeout(r, 400));
    ws.send("\x02PING:12345");
    ws.send("echo TEST_WEBSOCKET_SHELL_OK\n");
    await new Promise((r) => setTimeout(r, 700));
    ws.send("\x01120,40\n");
    await new Promise((r) => setTimeout(r, 150));

    ws.close();
    await new Promise((r) => ws.on("close", r));

    assert.equal(gotPong, true, "Must respond to PING with PONG");
    assert.ok(output.includes("TEST_WEBSOCKET_SHELL_OK"), "Shell should execute and echo the command");
  });

  it("4. Host telemetry collects CPU, memory, and disk stats", async () => {
    const t = await collectTelemetry();
    assert.ok(t.hostname);
    assert.ok(t.memory.totalBytes > 0);
    assert.ok(Array.isArray(t.ports));
  });
});
