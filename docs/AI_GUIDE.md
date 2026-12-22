# CMC — AI Ishlash Qo'llanmasi (Claude Code Style)

CMC kompyuteringni AI (Gemini / Claude) orqali to'liq boshqarish uchun **Claude Code darajasidagi** toollar to'plamini beradi.

## Timeout Qoidasi
- `run_command`: default **5 daqiqa (300 000 ms)**, max **10 daqiqa (600 000 ms)**.
- Vercel Relay (`api/mcp.js`): **290 soniya (~5 daqiqa)** (Vercel Pro da 300s; Hobby tarifida platforma cheklovi 60s).
- Har qanday timeout bo'lsa **butun process group** to'xtatiladi — orqada `python3 -` osilib qolmaydi.

## Qaysi Toolni Qachon Ishlatish Kerak

| Vazifa | Tool | Izoh |
|---|---|---|
| Tez buyruq (< 5 daq) | `run_command` | `timeout_ms` ixtiyoriy; `cwd` saqlanadi |
| Uzoq ish (build, render, ffmpeg, test, scrape) | `start_job` | **Darhol** `jobId`, `pid`, `logPath` qaytaradi — timeout yo'q |
| Fon ish holatini ko'rish | `job_status` | `running`/`completed`/`failed`, `exitCode`, `durationSec`, log tail |
| Fon ish logini kuzatish | `job_logs` | `offset_bytes` bilan faqat yangi chiqishni o'qiydi (streaming kabi) |
| Barcha fon ishlarni ko'rish | `list_jobs` | Aktiv va oxirgi tugagan joblar |
| Fon ishni to'xtatish | `kill_job` | Process group (`SIGTERM` → `SIGKILL`) |
| Fayl o'qish | `read_file` | Qator raqamlari bilan (`start_line`, `end_line`) |
| Aniq tahrirlash | `patch_file` | `old_text` → `new_text` (bash escaping yo'q) |
| Fayl yaratish/yozish | `write_file` | To'liq yozish (papkalarni o'zi yaratadi) |
| Kod/matn qidirish | `search_files` | Tez `ripgrep` qidiruvi |
| Audit tarixi | `get_recent_commands` | Oxirgi buyruqlar jurnali |

## Tavsiya Etilgan Workflow (Javob Kutib O'tirmaslik Uchun)
1. Katta build/render/skriptni `start_job` bilan boshla (`label` ber).
2. Parallel ravishda boshqa fayllarni `read_file` / `patch_file` bilan tahrirla.
3. Har safar kerak bo'lganda `job_status(job_id)` yoki `job_logs(job_id, offset_bytes=...)` bilan progressni tekshir.
4. Agar xato yoki osilib qolish bo'lsa, `kill_job(job_id)` bilan to'xtat.
