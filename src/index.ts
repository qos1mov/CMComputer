/**
 * CMC MCP Server v2.3
 *
 * Tool: run_command + get_recent_commands
 * Local dashboard: http://127.0.0.1:3847/dashboard
 * MCP HTTP endpoint: http://127.0.0.1:3847/mcp (100% OAuth 2.1 + PKCE)
 */

import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { startDashboard } from "./dashboard.js";
import { createCmcMcpServer } from "./mcp-server.js";
import {
  createSession,
  destroySession,
  startIdleWatch,
  getIdleTimeoutMs,
} from "./session.js";

async function shutdown(reason: string): Promise<void> {
  console.error(`[cmc] To‘xtatilmoqda (${reason})...`);
  await destroySession();
  process.exit(0);
}

async function main(): Promise<void> {
  const session = await createSession();
  console.error(
    `[session] token=${session.token.slice(0, 12)}…  idle=${getIdleTimeoutMs() / 60000}min`
  );

  const onSignal = (sig: string) => {
    void shutdown(sig);
  };
  process.on("SIGINT", () => onSignal("SIGINT"));
  process.on("SIGTERM", () => onSignal("SIGTERM"));

  startIdleWatch(() => {
    void shutdown("idle-timeout");
  });

  startDashboard();
  void serveStdio(createCmcMcpServer);
  console.error(
    "CMC MCP server v2.3 (run_command + confirmation + dashboard + OAuth 2.1 MCP) ishga tushdi"
  );
}

void main();
