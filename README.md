<div align="center">

<br />

# MBOX Webmail

**Ultra-lightweight, read-only webmail reader for `.mbox` archives — written in Rust.**  
Built for fast, private, self-hosted email archives on any server, NAS, or container platform.

<p>
  <img src="https://img.shields.io/badge/Rust-2021-000000?style=flat-square&logo=rust&logoColor=white" alt="Rust" />
  <img src="https://img.shields.io/badge/Axum-0.7-18181b?style=flat-square" alt="Axum" />
  <img src="https://img.shields.io/badge/SQLite-FTS5-09090b?style=flat-square&logo=sqlite&logoColor=white" alt="SQLite FTS5" />
  <img src="https://img.shields.io/badge/Arch-amd64%20%7C%20arm64-6366f1?style=flat-square" alt="Multi-Arch" />
  <img src="https://img.shields.io/badge/Docker-Ready-22c55e?style=flat-square&logo=docker&logoColor=white" alt="Docker Ready" />
  <img src="https://img.shields.io/badge/License-MIT-52525b?style=flat-square" alt="MIT License" />
</p>

</div>

---

## Why MBOX Webmail?

Most self-hosted email viewers require an IMAP server, PHP, PostgreSQL, or hundreds of megabytes of RAM. **MBOX Webmail** is a single static Rust binary that indexes your `.mbox` archive once into SQLite FTS5 and reads full email bodies & attachments straight from disk by byte offset — keeping idle CPU at **~0%** and memory around **15–30 MB**.

### Highlights

| Feature | Details |
| :--- | :--- |
| **Gmail-Style Search** | 48px pill search bar with instant autocomplete (contacts, messages, recent searches), quick-filter chips (`From`, `Has attachment`, `Date`, `Starred`, `Spam`, `> 1 MB`), advanced search panel, and full operators (`from:`, `to:`, `subject:`, `after:`, `before:`, `has:attachment`, `filename:`, `larger:`, `smaller:`, `is:starred`, `is:spam`, `-exclude`) |
| **Automatic Spam Folder & Warnings** | Routes high-confidence spam (`X-Pm-Spamscore >= 10`, `X-Pm-Spam-Action: spam`, `X-Spam-Flag: YES`, `DMARC` reject / `SPF+DKIM` failures, Gmail `Spam` label) directly out of **Inbox** into **Spam** (and excludes Spam from **All Mail**, just like Gmail/Proton), with 1-click **Not spam / Move to Spam** overrides and in-message warning banners |
| **Gmail-Like Productivity** | Persistent **Starred** mailbox (preserved across `.mbox` reindexes), **conversation threads** linking related replies, and full keyboard shortcuts (`/` search, `j`/`k` navigate, `s` star, `g i/s/t/a` switch folders, `?` help) |
| **Browser Drag & Drop Upload** | If no `.mbox` is detected on startup, prompts to drop/upload an `.mbox` directly in the browser — streams straight to disk with live progress and auto-indexes |
| **Modern Minimal UI** | Obsidian dark & crisp light themes, glassmorphic surfaces, sender monograms, zero external CDNs |
| **Automatic Inbox & Sent** | Reads `X-Gmail-Labels` when present and falls back to delivery headers (`Delivered-To`, `Return-Path`, `X-Pm-Spamscore`, `Received`) — works with **multi-address / custom-domain Proton Mail exports** |
| **Instant Full-Text Search** | Embedded SQLite **FTS5** searches subjects, senders, recipients, and message bodies in milliseconds |
| **Zero Attachment Duplication** | Streams `.mbox` in O(1) RAM during indexing and fetches full bodies/attachments on demand via `seek()` |
| **Safe Email Rendering** | HTML emails render inside a strictly sandboxed `<iframe sandbox="">` with CSP blocking scripts & remote tracking pixels, while still rendering inline `cid:` images |
| **Container Hardened** | Non-root (`1000:1000`), `read_only: true` root filesystem, `cap_drop: ALL`, built-in `--healthcheck` CLI flag (no `curl`/`wget`), and `/health` JSON endpoint |

---

## Resource Footprint

| Metric | Typical Usage |
| :--- | :--- |
| **Idle CPU** | `~0.0%` |
| **Idle RAM** | `15 – 30 MB` |
| **Search Latency** | `1 – 4 ms` *(SQLite FTS5)* |
| **Docker Image Size** | `~35 MB` *(multi-stage `debian:bookworm-slim`)* |

---

## Architecture

```text
  export.mbox (read-only mount or browser upload)
          │
          ▼  O(1) streaming scan (size + mtime change detection)
   ┌──────────────────────────┐
   │  Rust Core (mail-parser) │ ──▶ SQLite FTS5 index (headers + text + byte offsets)
   └──────────────────────────┘
          │
          ▼  On-demand O(1) seek() for full HTML, cid: images, attachments & .eml
   ┌──────────────────────────┐
   │  Axum Web Server (:8080) │ ──▶ Reverse Proxy (HTTPS + Auth) or Direct LAN
   └──────────────────────────┘
```

---

## Quick Start (Local Testing)

### Option 1 — Cargo (Rust)

```bash
mkdir -p mbox data
cp /path/to/export.mbox mbox/

cargo run --release -- --mbox ./mbox --db ./data/mail.db --port 8080
```

Open **`http://localhost:8080`**.

### Option 2 — Docker Compose

```bash
mkdir -p mbox data
cp /path/to/export.mbox mbox/

docker compose up --build
```

Open **`http://localhost:8080`**.

---

## Self-Hosted Docker Deployment

1. Pull the multi-arch (`linux/amd64` + `linux/arm64`) image from GHCR or build locally with `docker compose up --build`.
2. Mount your `.mbox` archive directory to `/data/mbox:ro` (or upload directly through the browser UI) and persist the SQLite index at `/data/db:rw`.
3. Place behind any reverse proxy (Traefik, Nginx, Caddy, etc.) on a subdomain pointing to port `8080`, or enable built-in Basic Auth via `BASIC_AUTH_USER` / `BASIC_AUTH_PASS`.

---

## How Inbox vs. Sent Detection Works

No manual address list required — works even if your account owns multiple email addresses, aliases, or custom domains:

1. **Explicit labels first:** If a message contains `X-Gmail-Labels` (e.g., from Gmail Takeout or an EML→MBOX converter), `Sent` / `Inbox` is used directly.
2. **Delivery header fallback:** Otherwise, messages carrying inbound delivery headers (`Delivered-To`, `X-Original-To`, `Return-Path`, `X-Pm-Spamscore`, `Authentication-Results`, `X-Pm-Origin: external`, or `>= 2` `Received` hops) are classified as **Inbox**; outbound copies without delivery headers are classified as **Sent**.

---

## Configuration

| Environment Variable | CLI Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `MBOX_PATH` | `--mbox` | `/data/mbox` | Folder containing `*.mbox` files, or path to a single `.mbox` file |
| `UPLOAD_DIR` | `--upload-dir` | `<db_dir>/uploads` | Writable directory where browser-uploaded `.mbox` files are saved |
| `DB_PATH` | `--db` | `/data/db/mail.db` | SQLite FTS5 index path (must be writable) |
| `HOST` | `--host` | `0.0.0.0` | Bind address |
| `PORT` | `--port` | `8080` | HTTP port |
| `BASIC_AUTH_USER` | — | *(disabled)* | Optional Basic Auth username *(leave empty behind an auth proxy)* |
| `BASIC_AUTH_PASS` | — | *(disabled)* | Optional Basic Auth password |
| `RUST_LOG` | — | `mbox_webmail=info` | Log level (`debug`, `info`, `warn`, `error`) |

### Endpoints

- `GET /` — Mailbox list (`?folder=inbox|sent|starred|spam|all&q=...&page=1`)
- `GET /msg/:id` — Message viewer (`?view=html|text`) with thread history
- `GET /att/:id/:idx` — Attachment download
- `GET /raw/:id` — Raw `.eml` download
- `GET /upload` & `POST /upload` — Browser `.mbox` drag & drop uploader (streams directly to disk with no body size limit)
- `GET /api/suggest?q=...` — Live autocomplete suggestions (contacts + messages)
- `POST /api/star/:id` — Persistent star toggle
- `POST /api/move/:id` — Move message between `inbox` and `spam` (persisted across reindexes)
- `POST /reindex` — Trigger background re-index
- `GET /health` — Health JSON (`{"status":"ok","indexing":false,"inbox":...,"sent":...,"starred":...,"total":...}`)

---

## Security Model

- **Read-only archive mount:** Your `.mbox` files are mounted `:ro` and never modified.
- **Sandboxed HTML emails:** Rendered inside `<iframe sandbox="">` with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:;` — blocks JavaScript, forms, popups, and remote tracking pixels.
- **Auto-disabled remote URLs on Spam:** For any flagged spam or suspicious email, remote `href`/`src`/`action` URLs in HTML are neutralized (unclickable, struck through with `[link blocked]`) and plain-text links are defanged (`hxxps://`) until you mark the message **Not spam**.
- **Hardened container:** Runs as UID/GID `1000`, `read_only: true`, `no-new-privileges:true`, and `cap_drop: ALL`.

---

## License

MIT
