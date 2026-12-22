# CMC — AI Ishlash Qo'llanmasi (Claude Code Style, 15 Tool)

CMC kompyuteringni AI (Gemini / Claude) orqali to'liq boshqarish uchun mo'ljallangan.
**Muhim:** yangi sessiya boshlanganda birinchi navbatda `get_docs` toolini o'qing.

## Timeout va Barqarorlik
- `run_command`: default **5 daqiqa (300 000 ms)**, max **10 daqiqa (600 000 ms)**.
- Vercel Relay (`api/mcp.js`): **290 soniya (~5 daqiqa)** (Pro tarifda to'liq 300s; Hobby'da platforma 60s da cheklaydi).
- Timeout bo'lganda **butun process group** to'xtatiladi — orqada osilib qoladigan `python3 -` jarayonlari bo'lmaydi.

## Barcha 15 ta Tool

| Vazifa | Tool | Qisqa tavsif |
|---|---|---|
| AI qo'llanma | `get_docs` | Shu hujjatni qaytaradi (boshida o'qish tavsiya etiladi) |
| Tez buyruq (< 5 daq) | `run_command` | `timeout_ms` ixtiyoriy; `cwd` saqlanadi |
| Uzoq ish boshlash | `start_job` | Build/render/ffmpeg/testni fonda darhol boshlaydi (`jobId` qaytaradi) |
| Job holati | `job_status` | `running`/`completed`/`failed`, `exitCode`, `durationSec`, log tail |
| Job loglari | `job_logs` | `offset_bytes` bilan streaming kabi faqat yangi qatorlarni o'qiydi |
| Joblar ro'yxati | `list_jobs` | Barcha aktiv va oxirgi tugagan fon joblar |
| Jobni to'xtatish | `kill_job` | Process group (`SIGTERM` → `SIGKILL`) |
| Fayl o'qish (matn) | `read_file` | Qator raqamlari bilan (`start_line`, `end_line`) |
| Fayl yozish (matn) | `write_file` | To'liq yozish (papkalarni o'zi yaratadi, escaping muammosiz) |
| Aniq tahrirlash | `patch_file` | `old_text` → `new_text` (Claude Code Edit tool kabi) |
| Kod qidirish | `search_files` | Tez `ripgrep` qidiruvi |
| Papka ko'rish | `list_dir` | Fayl/papkalar turi va hajmi bilan |
| Binary/rasm/video o'qish | `read_file_base64` | Bo'laklab (`offset_bytes`, `max_bytes`, `eof`) har qanday faylni olish |
| Binary/rasm/video yozish | `write_file_base64` | Bo'laklab (`append: true/false`) har qanday faylni yuklash |
| Audit tarixi | `get_recent_commands` | Oxirgi buyruqlar jurnali |

## Parallel AI Agentlar Uchun Qoida
- Bir vaqtda bir nechta agent ishlaganda har doim aniq `cwd` bering.
- Uzoq jarayonlarni `start_job(label="...")` bilan alohida `jobId` da boshqaring.
- Binary/rasm/video fayllarni `read_file_base64` / `write_file_base64` bilan 256 KB bo'laklarda o'tkazing.
- Xavfli/sudo buyruqlar uchun `https://cmcomputer.vercel.app/access` sahifasidan tasdiqlash kutiladi.

## 12-Second Smart Approval Flow (`/access`)
- When a dangerous or `sudo` command runs without `confirmed: true`, CMComputer queues it in `https://cmcomputer.vercel.app/access` and waits **12 seconds** (`pendingId`).
- If the owner approves within 12s, the command executes automatically and returns real `stdout`/`stderr`/`exitCode`.
- If the owner denies, stop immediately and do NOT retry.
- If 12s pass with no response (`⏳ RUXSAT KUTILYAPTI`), **do NOT loop** — tell the owner to approve on `https://cmcomputer.vercel.app/access` and wait for their reply.

## QAT'IY LINK QOIDASI (Direct URL ONLY)
- Foydalanuvchiga link berganda **HAR DOIM** to'g'ridan-to'g'ri aniq URL bering:
  - Ruxsat berish: `[https://cmcomputer.vercel.app/access](https://cmcomputer.vercel.app/access)`
  - Terminal: `https://cmcomputer.vercel.app/shell`
  - Tarix: `https://cmcomputer.vercel.app/history`
  - Login: `https://cmcomputer.vercel.app/login`
- **HECH QACHON** `https://www.google.com/search?q=...` yoki qidiruv redirect linkini bermang! Har doim faqat `https://cmcomputer.vercel.app/...` ko'rinishidagi toza, to'g'ri havolani chiqaring.

## QAT'IY AVTONOMLIK VA `/access` QOIDASI
- **Foydalanuvchiga hech qachon buyruq bajarishni aytmang!** ("o'zing `sudo systemctl restart ...` qilib qo'y" yoki shunga o'xshash gaplar taqiqlanadi.)
- Har qanday kerakli buyruqni (xavfli yoki `sudo` bo'lsa ham) **o'zingiz `run_command` orqali yuboring** — agar CMC Guard uni bloklasa, u avtomatik ravishda `https://cmcomputer.vercel.app/access` ga tushadi va 12 soniya egasining ruxsatini kutadi.
- **Oddiy narsalarga chatda qayta-qayta ruxsat so'ramang:** odatiy buyruqlarni to'g'ridan-to'g'ri bajaring. Faqat CMC Guard avtomatik bloklaganlari `/access` ga tushadi (yoki AI rostdan ham egasining tasdig'i kerak deb bilgan istisno holatda).

