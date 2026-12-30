# MailVault (`mbox-webmail`)

**Ultra-lightweight, responsive webmail reader for `.mbox` archives — written in Rust.**  
Built for fast, private, self-hosted email archives on desktop and mobile across any server, NAS, or container platform.

[![Release](https://img.shields.io/github/v/release/Revine-dev/mbox-webmail?style=flat-square&label=Version&color=3b82f6)](https://github.com/Revine-dev/mbox-webmail/releases)
![Rust](https://img.shields.io/badge/Rust-2021-000000?style=flat-square&logo=rust&logoColor=white)
![Axum](https://img.shields.io/badge/Axum-0.7-18181b?style=flat-square)
![SQLite FTS5](https://img.shields.io/badge/SQLite-FTS5-09090b?style=flat-square&logo=sqlite&logoColor=white)
![Multi-Arch](https://img.shields.io/badge/Arch-amd64%20%7C%20arm64-6366f1?style=flat-square)
![Docker Ready](https://img.shields.io/badge/Docker-Ready-22c55e?style=flat-square&logo=docker&logoColor=white)
![MIT License](https://img.shields.io/badge/License-MIT-52525b?style=flat-square)

---

## Preview

*Rendered with synthetic sample `.mbox` data.*

### Mailbox & Search

![MailVault Inbox Preview](docs/preview-inbox.png)

### Thread & Sandboxed Message View

![MailVault Message & Thread Preview](docs/preview-message.png)

---

## Why MailVault?

Most self-hosted email viewers require an IMAP server, PHP, PostgreSQL, or hundreds of megabytes of RAM. **MailVault** is a single static Rust binary that indexes your `.mbox` archive once into SQLite FTS5 and reads full email bodies, headers, and attachments straight from disk by byte offset — keeping idle CPU at **~0%** and memory around **15–30 MB**.

### Highlights

| Feature | Details |
| :--- | :--- |
| **Gmail-Style Search** | Pill search bar in the top navbar with instant autocomplete (contacts, messages, recent searches), contextual quick-filter chips (`From`, `To`, `Subject`, `Has attachment`, `Date`, `Clear`), advanced search panel, and full operators (`from:`, `to:`, `subject:`, `after:`, `before:`, `has:attachment`, `filename:`, `ext:` / `filetype:`, `larger:` / `size:`, `smaller:`, `in:`, `is:starred`, `is:verified`, `is:unverified`, `is:archived`, `is:trash`, `is:spam`, `is:suspicious`, `-exclude` & negated operators like `-from:`, `-in:`, `-has:attachment`) |
| **Phishing & Spam Protection** | Routes spam and spoofed emails (`X-Pm-Spamscore >= 10`, `X-Pm-Spam-Action: spam`, `X-Spam-Flag: YES`, `DMARC` reject / `SPF+DKIM` failures, Gmail `Spam` label, plus brand impersonation and homoglyph/confusable detection) directly out of **Inbox** into **Spam** (and excludes Spam from **All Mail**), with 1-click **Not spam / Move to Spam**, **Trust sender** global exceptions (always preserving `DMARC`/`DKIM` failure guards), and in-message warning banners |
| **Verified Brand Avatars** | Resolves official company logos over a caching SSRF-hardened HTTPS proxy (`/api/logo/:domain`) only when messages pass email authentication (`dmarc=pass` or aligned `dkim=pass`) and match an exact trusted domain allowlist; falls back to neutral gray icons for personal/unverified senders (or run `--offline-logos` / `OFFLINE_LOGOS=1` for zero external lookups); on desktop, hovering the avatar in the message view offers a **Load icon** popover that force-fetches the sender domain's icon and authorizes it globally |
| **Mobile-First Responsive UI** | Collapsible Proton-style mailbox navbar on desktop and matching slide-over drawer on mobile, compact message action bar (`Star`, `Move`, `View headers`, `Download .eml`, HTML/Plain switcher), and **Auto / Light / Dark** theme detection via `prefers-color-scheme` |
| **Gmail-Like Productivity** | Multi-select checkboxes (`Shift+Click` range & Select All) with auto-adapting bulk action bar, **right-click context menu** on mail rows (same actions as the bulk bar; acts on the selection or just the clicked row), persistent **Archive**, **Trash** (soft delete), and **Starred** mailboxes (preserved across `.mbox` reindexes), **conversation threads** linking related replies, **View headers** security inspector, and keyboard shortcuts (`/` search, `j`/`k` navigate, `Enter`/`o` open, `u`/`Esc` back, `s` star, `h` headers, `g i/s/e/t/x/a` switch folders, `?` help) |
| **Manage `.mbox` Archives** | Browser drag-and-drop uploader (`POST /manage`) streaming straight to disk with live progress, import timestamps, custom archive display names (`/manage/rename`), manual reindex (`/reindex`), confirmation-modal removal (`/manage/delete`), custom **Authorized Logo Domains**, and **Trusted Senders (Global Exceptions)** |
| **Automatic Inbox & Sent** | Reads `X-Gmail-Labels` when present and falls back to delivery headers (`Delivered-To`, `Return-Path`, `X-Pm-Spamscore`, `Received`) — works with **multi-address / custom-domain Proton Mail exports** |
| **Instant Full-Text Search** | Embedded SQLite **FTS5** searches subjects, senders, recipients, attachment filenames, and message bodies in milliseconds |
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
          ▼  On-demand O(1) seek() for full HTML, cid: images, headers, attachments & .eml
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
| `OFFLINE_LOGOS` | `--offline-logos` | `false` (`0`) | Set to `1`/`true` (or pass `--offline-logos`) to disable outbound company logo fetches |
| `BASIC_AUTH_USER` | — | *(disabled)* | Optional Basic Auth username *(leave empty behind an auth proxy)* |
| `BASIC_AUTH_PASS` | — | *(disabled)* | Optional Basic Auth password |
| `RUST_LOG` | — | `mbox_webmail=info` | Log level (`debug`, `info`, `warn`, `error`) |

### Endpoints

*(All mutating `POST` routes require same-origin headers and a valid per-instance CSRF token via `X-CSRF-Token` or `_csrf`.)*

- `GET /` — Mailbox list (`?folder=inbox|sent|archive|starred|spam|trash|all&q=...&page=1`)
- `GET /msg/:id` — Message viewer (`?view=html|text&allow_external=1`) with thread history & security summary
- `GET /headers/:id` — Raw RFC 5322 headers (`?format=json` for structured highlights + raw text)
- `GET /att/:id/:idx` — Attachment download (returns `403` on flagged spam unless `?allow_external=1` is passed)
- `GET /raw/:id` — Raw `.eml` download
- `GET /manage` & `POST /manage` — Browser `.mbox` drag & drop uploader, archive manager, and custom logo domain manager (`GET /upload` redirects to `/manage`)
- `POST /manage/rename` — Save custom archive display name
- `POST /manage/delete` — Remove uploaded `.mbox` archive and purge its indexed rows
- `POST /manage/logo-domains/add` & `POST /manage/logo-domains/delete` — Authorize or revoke private company domains for verified brand logo loading
- `POST /manage/exceptions/add` & `POST /manage/exceptions/delete` — Add or remove global trusted sender/domain exceptions (automatically exempted unless `DMARC`/`DKIM` fails)
- `POST /reindex` — Trigger background re-index
- `GET /api/suggest?q=...` — Live autocomplete suggestions (contacts + messages)
- `GET /api/logo/:domain` — SSRF-hardened, SQLite-cached raster logo proxy for exact built-in allowlisted or user-authorized custom domains (`403` otherwise; `404` on uncached domains when `--offline-logos` / `OFFLINE_LOGOS=1` is set)
- `POST /api/logo-force/:domain` — Force-fetch a sender domain's icon (ignores allowlist and cached misses), then authorize the domain globally and cache the icon (`400` when offline/invalid, `404` when no icon found)
- `POST /api/star/:id` — Persistent star toggle
- `POST /api/move/:id` — Move message between `inbox`, `archive`, `spam`, `trash`, or `restore` (persisted across reindexes)
- `POST /api/trust-sender/:id` — Trust message sender globally and clear `"Be careful with this message"` warnings for matching messages (blocked when `DMARC`/`DKIM` explicitly failed)
- `POST /api/batch` — Apply bulk action (`star`, `unstar`, `archive`, `inbox`, `spam`, `trash`, or `restore`) to selected message IDs
- `GET /health` — Health JSON (`{"status":"ok","indexing":false,"inbox":...,"sent":...,"starred":...,"spam":...,"total":...}`)

---

## Security Model

- **Read-only archive mount:** Your `.mbox` files are mounted `:ro` and never modified.
- **Sandboxed HTML emails:** Rendered inside `<iframe sandbox="">` with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:;` — blocks JavaScript, forms, popups, and remote tracking pixels.
- **Auto-disabled remote URLs & attachments on Spam:** For any flagged spam or suspicious email, remote `href`/`src`/`action` URLs in HTML are neutralized (unclickable, struck through with `[link blocked]`), plain-text links are defanged (`hxxps://`), and attachment downloads return `403` until you click **Load external content** or mark the message **Not spam**.
- **CSRF & Same-Origin protection:** Generates a 256-bit random token per server instance and validates `Sec-Fetch-Site`, `Origin`/`Referer` vs `Host`, `X-CSRF-Token`, and form `_csrf` fields across all `POST` endpoints.
- **Hardened logo proxy:** Never leaks client IP/cookies to external domains, enforces `auth_verified` (`dmarc=pass` or aligned `dkim=pass`) plus an exact domain allowlist (blocking punycode and lookalike TLDs), rejects non-public DNS resolutions, and validates raster image magic bytes (`nosniff`, `CSP: default-src 'none'`).
- **Hardened container:** Runs as UID/GID `1000`, `read_only: true`, `no-new-privileges:true`, and `cap_drop: ALL`.

---

## Building API Documentation

Generate local Rustdoc documentation for all modules with:

```bash
cargo doc --no-deps --open
```

---

## License

MIT
