/**
 * Live host telemetry & active TCP port inspector.
 * Zero external dependencies — reads /proc, /sys, and OS APIs in <15ms.
 */

import os from "node:os";
import { readFile, readdir, statfs } from "node:fs/promises";
import { existsSync, readFileSync } from "node:fs";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const LAST_CWD_PATH = join(__dirname, "..", ".state", "last-cwd");

export interface ListeningPort {
  port: number;
  proto: string;
  process: string;
  pid?: number;
}

export interface HostTelemetry {
  ts: string;
  hostname: string;
  platform: string;
  arch: string;
  uptimeSec: number;
  loadAvg: number[];
  cpu: {
    cores: number;
    usagePct: number;
    model: string;
  };
  memory: {
    totalBytes: number;
    usedBytes: number;
    freeBytes: number;
    usagePct: number;
  };
  disk: {
    totalBytes: number;
    usedBytes: number;
    freeBytes: number;
    usagePct: number;
  };
  battery: {
    present: boolean;
    percent: number | null;
    status: string | null;
  };
  lastCwd: string;
  ports: ListeningPort[];
}

let prevCpuTotal = 0;
let prevCpuIdle = 0;

async function getCpuUsagePct(): Promise<number> {
  try {
    const stat = await readFile("/proc/stat", "utf8");
    const firstLine = stat.split("\n")[0];
    if (firstLine && firstLine.startsWith("cpu ")) {
      const nums = firstLine
        .trim()
        .split(/\s+/)
        .slice(1)
        .map((n) => Number(n) || 0);
      const idle = (nums[3] || 0) + (nums[4] || 0);
      const total = nums.reduce((acc, v) => acc + v, 0);

      if (prevCpuTotal > 0 && total > prevCpuTotal) {
        const deltaTotal = total - prevCpuTotal;
        const deltaIdle = idle - prevCpuIdle;
        prevCpuTotal = total;
        prevCpuIdle = idle;
        const pct = ((deltaTotal - deltaIdle) / deltaTotal) * 100;
        return Math.max(0, Math.min(100, Math.round(pct * 10) / 10));
      }
      prevCpuTotal = total;
      prevCpuIdle = idle;
    }
  } catch {
    // fallback below
  }

  const cores = Math.max(1, os.cpus().length);
  const load = os.loadavg()[0] || 0;
  return Math.max(0, Math.min(100, Math.round((load / cores) * 1000) / 10));
}

async function getMemoryStats(): Promise<HostTelemetry["memory"]> {
  const totalBytes = os.totalmem();
  try {
    const meminfo = await readFile("/proc/meminfo", "utf8");
    const map: Record<string, number> = {};
    for (const line of meminfo.split("\n")) {
      const m = /^([A-Za-z0-9_]+):\s+(\d+)\s+kB/i.exec(line);
      if (m) map[m[1]] = Number(m[2]) * 1024;
    }
    const total = map.MemTotal || totalBytes;
    const available = map.MemAvailable ?? (map.MemFree || os.freemem());
    const used = Math.max(0, total - available);
    const usagePct = total > 0 ? Math.round((used / total) * 1000) / 10 : 0;
    return {
      totalBytes: total,
      usedBytes: used,
      freeBytes: available,
      usagePct,
    };
  } catch {
    const freeBytes = os.freemem();
    const usedBytes = Math.max(0, totalBytes - freeBytes);
    const usagePct = totalBytes > 0 ? Math.round((usedBytes / totalBytes) * 1000) / 10 : 0;
    return { totalBytes, usedBytes, freeBytes, usagePct };
  }
}

async function getDiskStats(): Promise<HostTelemetry["disk"]> {
  try {
    const s = await statfs("/");
    const blockSize = Number(s.bsize) || 4096;
    const totalBytes = Number(s.blocks) * blockSize;
    const freeBytes = Number(s.bavail) * blockSize;
    const usedBytes = Math.max(0, totalBytes - freeBytes);
    const usagePct = totalBytes > 0 ? Math.round((usedBytes / totalBytes) * 1000) / 10 : 0;
    return { totalBytes, usedBytes, freeBytes, usagePct };
  } catch {
    return { totalBytes: 0, usedBytes: 0, freeBytes: 0, usagePct: 0 };
  }
}

async function getBatteryStats(): Promise<HostTelemetry["battery"]> {
  const base = "/sys/class/power_supply";
  try {
    if (!existsSync(base)) return { present: false, percent: null, status: null };
    const entries = await readdir(base);
    const bat = entries.find((e) => /^BAT\d+$/i.test(e));
    if (!bat) return { present: false, percent: null, status: null };
    const dir = join(base, bat);
    const capRaw = await readFile(join(dir, "capacity"), "utf8").catch(() => "");
    const statusRaw = await readFile(join(dir, "status"), "utf8").catch(() => "");
    const percent = capRaw.trim() ? Number(capRaw.trim()) : null;
    return {
      present: true,
      percent: Number.isFinite(percent) ? percent : null,
      status: statusRaw.trim() || null,
    };
  } catch {
    return { present: false, percent: null, status: null };
  }
}

function getLastCwd(): string {
  try {
    if (existsSync(LAST_CWD_PATH)) {
      const val = readFileSync(LAST_CWD_PATH, "utf8").trim();
      if (val) return val;
    }
  } catch {}
  return process.env.HOME || os.homedir();
}

export async function getListeningPorts(): Promise<ListeningPort[]> {
  try {
    const { stdout } = await execFileAsync("ss", ["-tlnp"], { timeout: 1500 });
    const ports = new Map<number, ListeningPort>();
    for (const line of stdout.split("\n").slice(1)) {
      if (!line.trim()) continue;
      const cols = line.trim().split(/\s+/);
      const localAddr = cols[3] || "";
      const portMatch = /:(\d+)$/.exec(localAddr);
      if (!portMatch) continue;
      const port = Number(portMatch[1]);
      if (!port || port < 80 || port > 65535) continue;
      const procPart = cols.slice(5).join(" ");
      const procMatch = /users:\(\("([^"]+)",pid=(\d+)/.exec(procPart);
      ports.set(port, {
        port,
        proto: "tcp",
        process: procMatch ? procMatch[1] : "system",
        pid: procMatch ? Number(procMatch[2]) : undefined,
      });
    }
    return Array.from(ports.values()).sort((a, b) => a.port - b.port);
  } catch {
    return [];
  }
}

export async function collectTelemetry(): Promise<HostTelemetry> {
  const [cpuUsagePct, memory, disk, battery, ports] = await Promise.all([
    getCpuUsagePct(),
    getMemoryStats(),
    getDiskStats(),
    getBatteryStats(),
    getListeningPorts(),
  ]);

  const cpus = os.cpus();
  return {
    ts: new Date().toISOString(),
    hostname: os.hostname(),
    platform: `${os.type()} ${os.release()}`,
    arch: os.arch(),
    uptimeSec: Math.floor(os.uptime()),
    loadAvg: os.loadavg().map((n) => Math.round(n * 100) / 100),
    cpu: {
      cores: cpus.length,
      usagePct: cpuUsagePct,
      model: cpus[0]?.model?.trim() || "CPU",
    },
    memory,
    disk,
    battery,
    lastCwd: getLastCwd(),
    ports,
  };
}
