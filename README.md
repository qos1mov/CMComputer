# CMComputer (`cmc`)

Pure `#000000` OLED web terminal, MCP server, multi-layer danger guard with temporary Danger Mode, real-time approval queue, and unlimited command history archive.

**Production:** `https://cmcomputer.vercel.app`

| Route | Purpose |
| --- | --- |
| `/login` | Owner-only authentication (`cmc_token`) |
| `/shell` | Zero-reload xterm.js + tmux terminal with inline approval banner and Waybar-matched live telemetry bar |
| `/access` | Real-time CMC Guard approval queue (`12s` live countdown, desktop notifications, instant optimistic approve/deny) + Danger Mode toggle |
| `/history` | Unlimited searchable command history merged from `command-history` archive + live `.state/commands.jsonl` with fish-shell syntax highlighting |
| `/settings` | Command Guard Policies (`Block` / `Approve` / `Allow` + custom regex rules modal + Policy Tester) and timed Danger Mode control |

All five routes live in a single zero-reload SPA (`index.html`), rewritten by `vercel.json`.

## MCP Endpoint & Tools

**Endpoint:** `https://cmcomputer.vercel.app/mcp`

`run_command` and `start_job` accept clean bash commands directly (no scope wrapper required).

- **Execution:** `run_command` (default timeout `5m`, max `10m`), `start_job`, `job_status`, `job_logs`, `list_jobs`, `kill_job`
- **Files & search:** `read_file`, `write_file`, `patch_file`, `list_dir`, `search_files`, `read_file_base64`, `write_file_base64`
- **Docs & history:** `get_docs`, `get_recent_commands`

- **Adaptive language rule (`docs/AI_GUIDE.md`):** AI assistants must automatically reply in whatever language the user writes in (Uzbek, English, Russian, etc.).
- **Strict autonomy rule (`docs/AI_GUIDE.md`):** AI assistants must NOT ask for permission in chat before running commands. Execute commands directly via `run_command` — if CMC Guard does not block or queue a command at `/access`, just keep working. Only pause and notify the owner when CMC Guard returns a `pendingId` or hard-blocks the command.

## Multi-Layer Guard & Approval Flow

`src/danger.js` inspects every `run_command` and `start_job` across 4 layers while leaving normal everyday commands (`ls`, `cat`, `git status`, `git diff`, `node --check`, `npm run build`) unblocked:

1. `danger-words.json` (`dangerous`, `hard_write`, regex patterns)
2. De-obfuscation (IFS tricks, hex/octal escapes, backslash letters, split empty quotes)
3. Recursive Base64 payload decoding (depth 2)
4. Pattern guards for encoded execution, remote script piping, reverse shells, secret/key paths, audit tampering, and privilege escalation

Blocked commands wait up to `12s` and update simultaneously in `/access`, `/shell` inline banner, header `!N` badge, `access (N)` nav counter, and desktop notifications. Running the same action directly in your own local terminal is automatically detected via `command-history` (`sameAction()`), clearing `/access` immediately.

## Danger Mode

Designed for leaving the desk while letting CMC finish work unattended:

- **Enable:** Requires your **login password** (`POST /api/danger-mode/enable`, timing-safe check, rate-limited `5/min`).
- **Duration:** Default `1m` (`60s`), minimum `5s`, quick presets (`5s`, `30s`, `1m`, `5m`, `15m`), or `custom` (`sec`/`min`/`hour`).
- **While active:** Guard filter is temporarily bypassed so commands run directly without blocking on `/access`. Every command is still recorded in `commands.jsonl` with `dangerMode: true`.
- **Auto-lock:** Reverts automatically to Guarded Mode when the countdown ends, or instantly via the `lock` button (`POST /api/danger-mode/disable`).

## Live Waybar Telemetry Sub-Bar

Synced via SSE (`/api/events`) with `1.5s` fallback polling:

- **Disk %** (`statfsSync("/")` using `bfree`)
- **CPU %** (`/proc/stat`)
- **RAM GB** (`/proc/meminfo`)
- **Wi-Fi %** (`/proc/net/wireless`, `nmcli` fallback)
- **Volume %** (`amixer` / `wpctl` / `pactl`)
- **Battery %** (green `#30ff91` when charging/full, red `#f7768e` at `<= 20%`)
- **Date & Time** (`ddd MMM DD HH:MM`)

## Architecture

- **Frontend (`qos1mov/CMComputer`):** Single-file OLED SPA (`index.html`), Vercel API relay (`api/`), `vercel.json`
- **Backend daemon (`cmc-backend.service`):** Express + WebSocket PTY + MCP Streamable HTTP on local port `7777`
- **History archive (`qos1mov/command-history`):** Pure archive (`2026/Month/DD.jsonl`) — unlimited, no line-count trimming

## Auth & Security

- Owner-only authentication with `crypto.timingSafeEqual`
- Strict CORS allowlist, `X-Powered-By` disabled, `HSTS`, `COOP`, `CORP`
- Rate limits on login, Danger Mode enable, pending actions, uploads, and `/exec`
- Hidden dotfile uploads blocked; local `.state/` is `0700` with `0600` files
- Configurable OAuth TTL (`30d` access / `365d` refresh)
