# CMComputer (`cmc`)

Pure `#000000` OLED web terminal, MCP server, real-time danger approval queue, and unlimited command history archive.

**Production:** `https://cmcomputer.vercel.app`

| Route | Purpose |
| --- | --- |
| `/login` | Owner-only authentication (`cmc_token`) |
| `/shell` | Zero-reload xterm.js + tmux terminal with inline approval banner and Waybar-matched live telemetry bar |
| `/access` | Real-time CMC Guard approval queue with `12s` live countdown timer, desktop notifications, and instant optimistic approve/deny |
| `/history` | Unlimited searchable command history merged from `command-history` archive + live `.state/commands.jsonl` with fish-shell syntax highlighting |

All four routes live in a single zero-reload SPA (`index.html`), rewritten by `vercel.json`.

## MCP Endpoint & Tools

**Endpoint:** `https://cmcomputer.vercel.app/mcp`

`run_command` and `start_job` accept clean bash commands directly (no scope wrapper required).

- **Execution:** `run_command` (default timeout `5m`, max `10m`), `start_job`, `job_status`, `job_logs`, `list_jobs`, `kill_job`
- **Files & search:** `read_file`, `write_file`, `patch_file`, `list_dir`, `search_files`, `read_file_base64`, `write_file_base64`
- **Docs & history:** `get_docs`, `get_recent_commands`

### Strict Guard & Approval Flow

1. AI never delegates commands to the user — it calls `run_command` directly.
2. Safe commands (`read_safe`, `write`) execute immediately without asking.
3. Guard-blocked commands (`hard_write`, `dangerous`) wait up to `12s` and appear simultaneously in:
   - `https://cmcomputer.vercel.app/access`
   - `/shell` inline approval banner
   - Header `!N` badge & `access (N)` nav counter
   - Desktop notification (when granted)
4. Running the same action directly in your own local terminal (`fish`/`bash`) is automatically detected via `command-history` (`sameAction()`), clearing `/access` immediately and notifying the AI.

## Live Waybar Telemetry Sub-Bar

Synced via SSE (`/api/events`) with `1.5s` fallback polling:

- **Disk %** (`statfsSync("/")`)
- **CPU %** (`/proc/stat`)
- **RAM GB** (`/proc/meminfo`)
- **Wi-Fi %** (`nmcli -t -f ACTIVE,SIGNAL,SSID dev wifi`, `/proc/net/wireless` fallback)
- **Volume %** (`amixer` / `wpctl` / `pactl`)
- **Battery %** (green `#30ff91` when charging/full, red `#f7768e` at `<= 20%`)
- **Date & Time** (`ddd MMM DD HH:MM`)

## Architecture

- **Frontend (`qos1mov/CMComputer`):** Single-file OLED SPA (`index.html`), Vercel API relay (`api/`), `vercel.json`
- **Backend daemon (`cmc-backend.service`):** Express + WebSocket PTY + MCP Streamable HTTP on local port `7777`
- **History archive (`mrdevs2011/command-history`):** Pure archive (`2026/`, `sessions/`, `README.md`) — unlimited, no line-count trimming

## Auth & Security

- Owner-only authentication with `crypto.timingSafeEqual`
- Strict Bearer/cookie checks (`401` on unauthorized access)
- No query-string token exposure on `/mcp`
- Configurable OAuth TTL (`30d` access / `365d` refresh)
