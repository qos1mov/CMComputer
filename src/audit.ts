/**
 * Audit-log moduli.
 *
 * Har bir run_command chaqiruvini logs/commands.log fayliga yozadi:
 *   ts, command, cwd, result (success/error), durationMs (+ qo'shimcha detallar)
 */

import {
  appendFile,
  mkdir,
  readFile,
  rename,
  stat,
} from "node:fs/promises";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { cmcEvents } from "./events.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const LOG_DIR = join(__dirname, "..", "logs");
const LOG_FILE = join(LOG_DIR, "commands.log");
const ARCHIVE_FILE = join(LOG_DIR, "commands.log.1");
const MAX_SIZE_BYTES = 5 * 1024 * 1024; // 5MB

export type AuditResult = "success" | "error";

export interface AuditEntry {
  command: string;
  cwd: string;
  result: AuditResult;
  durationMs: number;
  riskLevel?: string;
  confirmed?: boolean;
  exitCode?: number | null;
  reason?: string;
  error?: string;
}

export interface AuditRecord extends AuditEntry {
  ts: string;
}

async function rotateIfNeeded(): Promise<void> {
  try {
    const info = await stat(LOG_FILE);
    if (info.size >= MAX_SIZE_BYTES) {
      await rename(LOG_FILE, ARCHIVE_FILE);
    }
  } catch {
    // Fayl mavjud emas
  }
}

export async function logCommand(entry: AuditEntry): Promise<void> {
  try {
    await mkdir(LOG_DIR, { recursive: true });
    await rotateIfNeeded();

    const record: AuditRecord = {
      ts: new Date().toISOString(),
      ...entry,
    };

    await appendFile(LOG_FILE, JSON.stringify(record) + "\n", "utf8");
    cmcEvents.emitCmc("command_logged", record);
  } catch {
    // Log yozib bo'lmasa ham asosiy buyruq bajarilishi to'xtamasin.
  }
}

export async function getRecentCommands(limit = 20): Promise<AuditRecord[]> {
  const safeLimit = Number.isFinite(limit) && limit > 0 ? Math.floor(limit) : 20;

  let raw: string;
  try {
    raw = await readFile(LOG_FILE, "utf8");
  } catch {
    return [];
  }

  const lines = raw.split("\n").filter((line) => line.trim().length > 0);
  const lastLines = lines.slice(-safeLimit);

  const records: AuditRecord[] = [];
  for (const line of lastLines) {
    try {
      records.push(JSON.parse(line) as AuditRecord);
    } catch {
      // Buzilgan qator bo'lsa, o'tkazib yuboriladi.
    }
  }

  return records;
}
