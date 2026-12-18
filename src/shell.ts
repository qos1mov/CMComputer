/**
 * CMC Interactive Web Shell Handler
 * Bridges browser WebSocket connections to persistent tmux / PTY shell sessions.
 */

import type { Server } from "node:http";
import { spawn, execFile, type ChildProcess } from "node:child_process";
import { promisify } from "node:util";
import { existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { WebSocketServer, type WebSocket } from "ws";
import { readSession, touchActivity } from "./session.js";
import { verifyBearerAccessToken } from "./oauth.js";

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const PTY_BRIDGE = join(__dirname, "pty-bridge.py");

export interface ShellSessionInfo {
  name: string;
  windows: number;
  attached: boolean;
  createdAt: string;
}

export function sanitizeSessionName(raw: string | null | undefined): string {
  const s = String(raw || "main").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 24);
  return s || "main";
}

export async function listShellSessions(): Promise<ShellSessionInfo[]> {
  try {
    const { stdout } = await execFileAsync(
      "tmux",
      ["list-sessions", "-F", "#{session_name}\t#{session_windows}\t#{session_attached}\t#{session_created}"],
      { timeout: 1500 }
    );
    const out: ShellSessionInfo[] = [];
    for (const line of stdout.split("\n")) {
      if (!line.startsWith("cmc_")) continue;
      const [fullName, winStr, attStr, createdSec] = line.split("\t");
      const name = fullName.slice(4);
      if (!name) continue;
      out.push({
        name,
        windows: Number(winStr) || 1,
        attached: Number(attStr) > 0,
        createdAt: createdSec ? new Date(Number(createdSec) * 1000).toISOString() : new Date().toISOString(),
      });
    }
    return out;
  } catch {
    return [];
  }
}

export async function killShellSession(rawName: string): Promise<boolean> {
  const name = sanitizeSessionName(rawName);
  try {
    await execFileAsync("tmux", ["kill-session", "-t", `cmc_${name}`], { timeout: 1500 });
    return true;
  } catch {
    return false;
  }
}

export function setupShellWebSocket(server: Server): WebSocketServer {
  const wss = new WebSocketServer({ noServer: true });

  server.on("upgrade", async (req, socket, head) => {
    touchActivity();
    (socket as any).setNoDelay?.(true);
    const url = new URL(req.url || "/", "http://localhost");
    const p = url.pathname;

    if (p === "/ws" || p === "/ws/shell" || p === "/shell" || p === "/") {
      const token = url.searchParams.get("token") || "";
      const valid = await verifyShellToken(token, req);

      if (!valid) {
        socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
        socket.destroy();
        return;
      }

      wss.handleUpgrade(req, socket, head, (ws) => {
        wss.emit("connection", ws, req);
      });
    }
  });

  wss.on("connection", (ws: WebSocket, req) => {
    touchActivity();
    const url = new URL(req.url || "/", "http://localhost");
    const cols = Number(url.searchParams.get("cols")) || 80;
    const rows = Number(url.searchParams.get("rows")) || 24;
    const sessionName = sanitizeSessionName(url.searchParams.get("session"));
    const noTmux = url.searchParams.get("notmux") === "1";

    let ptyProcess: ChildProcess;

    if (existsSync(PTY_BRIDGE)) {
      const args = ["-u", PTY_BRIDGE, String(cols), String(rows), sessionName];
      if (noTmux) args.push("notmux");
      ptyProcess = spawn("python3", args, {
        cwd: process.env.HOME || "/home/muhamad",
        env: {
          ...process.env,
          TERM: "xterm-256color",
          COLORTERM: "truecolor",
          LANG: process.env.LANG || "en_US.UTF-8",
        },
        stdio: ["pipe", "pipe", "pipe"],
      });
    } else {
      ptyProcess = spawn("/bin/bash", ["-i"], {
        cwd: process.env.HOME || "/home/muhamad",
        env: {
          ...process.env,
          TERM: "xterm-256color",
        },
        stdio: ["pipe", "pipe", "pipe"],
      });
    }

    ptyProcess.stdout?.on("data", (chunk: Buffer) => {
      touchActivity();
      if (ws.readyState === ws.OPEN) {
        ws.send(chunk);
      }
    });

    ptyProcess.stderr?.on("data", (chunk: Buffer) => {
      touchActivity();
      if (ws.readyState === ws.OPEN) {
        ws.send(chunk);
      }
    });

    ws.on("message", (data: any) => {
      touchActivity();
      if (!ptyProcess.stdin || ptyProcess.stdin.destroyed) return;

      if (typeof data === "string") {
        if (data.startsWith("\x02PING:")) {
          if (ws.readyState === ws.OPEN) {
            ws.send(`\x02PONG:${data.slice(6)}`);
          }
          return;
        }
        if (data.startsWith("\x01")) {
          ptyProcess.stdin.write(data.endsWith("\n") ? data : data + "\n");
        } else {
          ptyProcess.stdin.write(data);
        }
      } else if (Buffer.isBuffer(data)) {
        if (data.length > 0 && data[0] === 0x02) {
          const str = data.toString("utf8");
          if (str.startsWith("\x02PING:") && ws.readyState === ws.OPEN) {
            ws.send(`\x02PONG:${str.slice(6)}`);
          }
          return;
        }
        if (data.length > 0 && data[0] === 0x01) {
          ptyProcess.stdin.write(data[data.length - 1] === 0x0a ? data : Buffer.concat([data, Buffer.from("\n")]));
        } else {
          ptyProcess.stdin.write(data);
        }
      } else if (data instanceof ArrayBuffer) {
        const buf = Buffer.from(data);
        if (buf.length > 0 && buf[0] === 0x02) {
          const str = buf.toString("utf8");
          if (str.startsWith("\x02PING:") && ws.readyState === ws.OPEN) {
            ws.send(`\x02PONG:${str.slice(6)}`);
          }
          return;
        }
        if (buf.length > 0 && buf[0] === 0x01) {
          ptyProcess.stdin.write(buf[buf.length - 1] === 0x0a ? buf : Buffer.concat([buf, Buffer.from("\n")]));
        } else {
          ptyProcess.stdin.write(buf);
        }
      }
    });

    const cleanup = () => {
      try {
        if (!ptyProcess.killed) {
          ptyProcess.kill("SIGTERM");
          setTimeout(() => {
            try { ptyProcess.kill("SIGKILL"); } catch {}
          }, 1000);
        }
      } catch {}
    };

    ws.on("close", cleanup);
    ws.on("error", cleanup);

    ptyProcess.on("exit", () => {
      try {
        if (ws.readyState === ws.OPEN) {
          ws.close(1000, "Shell process exited");
        }
      } catch {}
    });
  });

  return wss;
}

export async function verifyShellToken(token: string, req?: any): Promise<boolean> {
  const t = String(token || "").trim();
  if (!t) return false;

  // 1. Check CMC session token
  try {
    const session = await readSession();
    if (session?.token && session.token === t) return true;
  } catch {}

  // 2. Check environment tokens and password
  const envTokens = [
    process.env.CMC_TOKEN,
    process.env.ACCESS_TOKEN,
    process.env.MCP_TOKEN,
    process.env.CMC_RELAY_TOKEN,
    process.env.PASSWORD,
    process.env.PASSWORD_HASH,
  ].filter(Boolean);
  for (const et of envTokens) {
    if (String(et).trim() === t) return true;
  }

  // 3. Check OAuth 2.1 Bearer token if formatted as cmc_at_
  if (t.startsWith("cmc_at_") && req) {
    const fakeReq = { headers: { authorization: `Bearer ${t}` } } as any;
    const auth = await verifyBearerAccessToken(fakeReq).catch(() => null);
    if (auth) return true;
  }

  return false;
}
