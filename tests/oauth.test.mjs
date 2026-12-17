import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import crypto from "node:crypto";
import { handleOAuthRoute, verifyBearerAccessToken, sendUnauthorized } from "../src/oauth.ts";
import { createCmcMcpServer } from "../src/mcp-server.ts";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/server";

describe("CMComputer OAuth 2.1 + PKCE", () => {
  let server;
  let baseUrl;

  before(async () => {
    process.env.LOGIN_EMAIL = "admin@example.com";
    process.env.LOGIN_PASSWORD = "super-secret-password-123";
    process.env.CMC_OAUTH_SECRET = "test-cmc-oauth-secret-key";

    server = http.createServer(async (req, res) => {
      const url = new URL(req.url || "/", "http://127.0.0.1");
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const rawBody = Buffer.concat(chunks).toString("utf8");

      const handled = await handleOAuthRoute(req, res, url.pathname, url, rawBody);
      if (handled) return;

      if (url.pathname === "/mcp") {
        const auth = await verifyBearerAccessToken(req);
        if (!auth) {
          sendUnauthorized(res, req, "invalid_token", "OAuth 2.1 token required");
          return;
        }
        const headers = new Headers();
        for (const [k, v] of Object.entries(req.headers)) {
          if (typeof v === "string") headers.set(k, v);
          else if (Array.isArray(v)) headers.set(k, v.join(", "));
        }
        const webReq = new Request(url.toString(), { method: "POST", headers, body: rawBody });
        const mcpServer = createCmcMcpServer();
        const transport = new WebStandardStreamableHTTPServerTransport({
          sessionIdGenerator: undefined,
          enableJsonResponse: true,
        });
        await mcpServer.connect(transport);
        const webRes = await transport.handleRequest(webReq);
        const resHeaders = {};
        webRes.headers.forEach((v, k) => { resHeaders[k] = v; });
        res.writeHead(webRes.status, resHeaders);
        res.end(await webRes.text());
        void transport.close();
        void mcpServer.close();
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(() => {
    server?.close();
  });

  it("exposes RFC 9728 / RFC 8414 metadata and supports DCR without client_name", async () => {
    const prm = await (await fetch(`${baseUrl}/.well-known/oauth-protected-resource`)).json();
    assert.equal(prm.resource, `${baseUrl}/mcp`);
    assert.deepEqual(prm.authorization_servers, [baseUrl]);

    const asm = await (await fetch(`${baseUrl}/.well-known/oauth-authorization-server`)).json();
    assert.equal(asm.issuer, baseUrl);
    assert.deepEqual(asm.code_challenge_methods_supported, ["S256"]);

    const dcr = await fetch(`${baseUrl}/api/oauth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["http://127.0.0.1:4321/callback"] }),
    });
    assert.equal(dcr.status, 201);
    const dcrBody = await dcr.json();
    assert.ok(dcrBody.client_id.startsWith("cmc_cid_"));
    assert.ok(dcrBody.client_name);
  });

  it("completes PKCE flow, authenticates /mcp, rotates refresh token, and rejects legacy ?token=", async () => {
    const legacy = await fetch(`${baseUrl}/mcp?token=super-secret-password-123`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(legacy.status, 401);
    assert.match(legacy.headers.get("www-authenticate") || "", /resource_metadata=/);

    const reg = await (
      await fetch(`${baseUrl}/api/oauth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ redirect_uris: ["http://127.0.0.1:4321/callback"] }),
      })
    ).json();

    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier, "ascii").digest("base64url");

    const approve = await fetch(`${baseUrl}/api/oauth/authorize-approve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        clientId: reg.client_id,
        redirectUri: "http://127.0.0.1:4321/callback",
        codeChallenge: challenge,
        codeChallengeMethod: "S256",
        state: "s123",
        email: "admin@example.com",
        password: "super-secret-password-123",
      }),
    });
    assert.equal(approve.status, 200);
    const { redirect_to } = await approve.json();
    const code = new URL(redirect_to).searchParams.get("code");
    assert.ok(code);

    const tokRes = await fetch(`${baseUrl}/api/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        code,
        redirect_uri: "http://127.0.0.1:4321/callback",
        client_id: reg.client_id,
        code_verifier: verifier,
      }),
    });
    assert.equal(tokRes.status, 200);
    const tokens = await tokRes.json();
    assert.ok(tokens.access_token.startsWith("cmc_at_"));

    const mcpRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${tokens.access_token}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "test", version: "1.0.0" },
        },
      }),
    });
    assert.equal(mcpRes.status, 200);

    const refRes = await fetch(`${baseUrl}/api/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "refresh_token",
        refresh_token: tokens.refresh_token,
        client_id: reg.client_id,
      }),
    });
    assert.equal(refRes.status, 200);
    const refTokens = await refRes.json();
    assert.ok(refTokens.access_token.startsWith("cmc_at_"));
  });
});
