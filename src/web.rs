//! Axum web server handlers, responsive HTML/CSS/JS UI, Basic Auth, and CSRF protection.

use crate::brands;
use crate::db;
use crate::mbox::{
    defang_plain_urls, discover_mbox_files, extract_attachment, extract_raw_headers,
    filter_remote_urls_html, parse_for_view, read_raw_slice, summarize_headers, HeaderHighlight,
};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Form, Multipart, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, Local};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tracing::{error, info};

const PAGE_SIZE: usize = 50;
const REPO_URL: &str = "https://github.com/Revine-dev/mbox-webmail";
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const FAVICON_SVG: &[u8] = include_bytes!("assets/favicon.svg");
const FAVICON_ICO: &[u8] = include_bytes!("assets/favicon.ico");
const APPLE_TOUCH_ICON_PNG: &[u8] = include_bytes!("assets/apple-touch-icon.png");

/// Shared server state passed to all Axum handlers and middleware.
pub struct AppState {
    pub mbox_path: PathBuf,
    pub upload_dir: PathBuf,
    pub db_path: PathBuf,
    pub indexing: AtomicBool,
    pub basic_auth: Option<(String, String)>,
    pub fetch_logos: bool,
    pub csrf_token: String,
    pub logo_locks: tokio::sync::Mutex<std::collections::HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

/// Generate a 256-bit (64-hex-character) random CSRF token for the active server process.
pub fn generate_csrf_token() -> String {
    use std::io::Read;
    let mut bytes = [0u8; 32];
    let ok = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_ok();
    if !ok {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id() as u128;
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = ((nanos.rotate_left((i as u32) * 5) ^ pid) >> ((i % 8) * 8)) as u8;
        }
    }
    let mut hex = String::with_capacity(64);
    for b in bytes {
        hex.push_str(&format!("{:02x}", b));
    }
    hex
}

/// Query parameters for the mailbox list endpoint (`GET /`).
#[derive(Deserialize, Default)]
pub struct ListParams {
    pub folder: Option<String>,
    pub q: Option<String>,
    pub page: Option<usize>,
}

/// Query parameters for the message detail viewer (`GET /msg/:id`).
#[derive(Deserialize, Default)]
pub struct MsgParams {
    pub folder: Option<String>,
    pub q: Option<String>,
    pub page: Option<usize>,
    pub view: Option<String>,
    pub allow_external: Option<u8>,
}

/// Query parameters for autocomplete suggestions (`GET /api/suggest`).
#[derive(Deserialize, Default)]
pub struct SuggestParams {
    pub q: Option<String>,
}

/// JSON request payload for moving a message between folders (`POST /api/move/:id`).
#[derive(Deserialize)]
pub struct MoveBody {
    pub folder: String,
}

/// JSON request payload for applying a bulk action to multiple messages (`POST /api/batch`).
#[derive(Deserialize)]
pub struct BatchBody {
    pub ids: Vec<i64>,
    pub action: String,
}

/// Query parameters for header inspection (`GET /headers/:id`).
#[derive(Deserialize, Default)]
pub struct HeadersParams {
    pub format: Option<String>,
}

/// Query parameters for archive management notices (`GET /manage`).
#[derive(Deserialize, Default)]
pub struct UploadParams {
    pub removed: Option<u8>,
    pub renamed: Option<u8>,
    pub logo_added: Option<u8>,
    pub logo_removed: Option<u8>,
    pub exc_added: Option<u8>,
    pub exc_removed: Option<u8>,
    pub blk_added: Option<u8>,
    pub blk_removed: Option<u8>,
    pub err: Option<String>,
}

/// Form payload for adding or removing an authorized custom logo domain (`POST /manage/logo-domains/*`).
#[derive(Deserialize)]
pub struct LogoDomainForm {
    pub domain: String,
    #[serde(default)]
    pub _csrf: String,
}

/// Form payload for adding or removing a global trusted-sender spam exception (`POST /manage/exceptions/*`).
#[derive(Deserialize)]
pub struct SpamExceptionForm {
    pub pattern: String,
    #[serde(default)]
    pub _csrf: String,
}

/// Form payload for deleting an `.mbox` archive (`POST /manage/delete`).
#[derive(Deserialize)]
pub struct DeleteArchiveForm {
    pub source: String,
    pub name: String,
    #[serde(default)]
    pub _csrf: String,
}

/// Form payload for assigning a custom archive display name (`POST /manage/rename`).
#[derive(Deserialize)]
pub struct RenameArchiveForm {
    pub source: String,
    pub name: String,
    pub new_name: String,
    #[serde(default)]
    pub _csrf: String,
}

/// Form payload carrying only a CSRF token (`POST /reindex`).
#[derive(Deserialize, Default)]
pub struct CsrfOnlyForm {
    #[serde(default)]
    pub _csrf: String,
}

/// Build the Axum [`Router`] wired with authentication and same-origin/CSRF middleware.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(handle_list))
        .route("/msg/:id", get(handle_msg))
        .route("/headers/:id", get(handle_headers))
        .route("/att/:id/:idx", get(handle_att))
        .route("/raw/:id", get(handle_raw))
        .route(
            "/manage",
            get(handle_upload_page)
                .post(handle_upload)
                .layer(DefaultBodyLimit::disable()),
        )
        .route("/upload", get(|| async { Redirect::permanent("/manage") }))
        .route("/manage/rename", post(handle_rename_archive))
        .route("/manage/delete", post(handle_delete_archive))
        .route("/manage/logo-domains/add", post(handle_add_logo_domain))
        .route(
            "/manage/logo-domains/delete",
            post(handle_delete_logo_domain),
        )
        .route("/manage/exceptions/add", post(handle_add_spam_exception))
        .route(
            "/manage/exceptions/delete",
            post(handle_delete_spam_exception),
        )
        .route("/manage/blocked/add", post(handle_add_blocked_sender))
        .route("/manage/blocked/delete", post(handle_delete_blocked_sender))
        .route("/reindex", post(handle_reindex))
        .route("/api/suggest", get(handle_suggest))
        .route("/api/logo/:domain", get(handle_logo))
        .route("/api/logo-force/:domain", post(handle_logo_force))
        .route("/api/star/:id", post(handle_toggle_star))
        .route("/api/move/:id", post(handle_move_folder))
        .route("/api/delete/:id", post(handle_delete_message))
        .route("/api/empty-trash", post(handle_empty_trash))
        .route("/api/trust-sender/:id", post(handle_trust_sender))
        .route("/api/block-sender/:id", post(handle_block_sender))
        .route("/api/batch", post(handle_batch))
        .route("/favicon.svg", get(handle_favicon_svg))
        .route("/favicon.ico", get(handle_favicon_ico))
        .route("/apple-touch-icon.png", get(handle_apple_touch_icon))
        .route("/health", get(handle_health))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .with_state(state)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_url_authority(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (Some("443"), r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (Some("80"), r)
    } else {
        return None;
    };
    let auth = rest.split(['/', '?', '#']).next()?.trim();
    if auth.is_empty() || auth.contains('@') {
        return None;
    }
    let lower = auth.to_ascii_lowercase();
    if let Some(def) = default_port {
        if let Some(stripped) = lower.strip_suffix(&format!(":{def}")) {
            return Some(stripped.to_string());
        }
    }
    Some(lower)
}

fn expected_request_host(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())?;
    let first = raw.split(',').next()?.trim().to_ascii_lowercase();
    if first.is_empty() {
        return None;
    }
    Some(first)
}

/// Validate browser same-origin signals (`Sec-Fetch-Site`, `Origin`, `Referer` vs `Host`)
/// for state-changing requests.
fn check_same_origin(headers: &HeaderMap) -> Result<(), &'static str> {
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        if !sfs.trim().eq_ignore_ascii_case("same-origin") {
            return Err("Cross-site Sec-Fetch-Site rejected");
        }
    }

    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let host = expected_request_host(headers).ok_or("Missing Host header")?;
        let origin_auth = extract_url_authority(origin).ok_or("Invalid Origin header")?;
        if origin_auth != host {
            return Err("Origin mismatch");
        }
        return Ok(());
    }

    if let Some(referer) = headers.get(header::REFERER).and_then(|v| v.to_str().ok()) {
        let host = expected_request_host(headers).ok_or("Missing Host header")?;
        let ref_auth = extract_url_authority(referer).ok_or("Invalid Referer header")?;
        if ref_auth != host {
            return Err("Referer mismatch");
        }
        return Ok(());
    }

    Ok(())
}

fn verify_csrf_token(state: &AppState, headers: &HeaderMap, form_token: Option<&str>) -> bool {
    let expected = state.csrf_token.as_bytes();
    if expected.is_empty() {
        return false;
    }
    if let Some(hdr) = headers.get("x-csrf-token").and_then(|v| v.to_str().ok()) {
        return ct_eq(hdr.trim().as_bytes(), expected);
    }
    if let Some(ft) = form_token {
        return ct_eq(ft.trim().as_bytes(), expected);
    }
    false
}

async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if matches!(
        req.uri().path(),
        "/health" | "/favicon.svg" | "/favicon.ico" | "/apple-touch-icon.png"
    ) {
        return next.run(req).await;
    }

    if let Some((ref expected_user, ref expected_pass)) = state.basic_auth {
        let authorized = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Basic "))
            .and_then(|b64| B64.decode(b64).ok())
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .and_then(|creds| {
                creds.split_once(':').map(|(u, p)| {
                    ct_eq(u.as_bytes(), expected_user.as_bytes())
                        && ct_eq(p.as_bytes(), expected_pass.as_bytes())
                })
            })
            .unwrap_or(false);

        if !authorized {
            let mut resp = (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"MBOX Webmail\""),
            );
            return resp;
        }
    }

    if !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        if let Err(msg) = check_same_origin(req.headers()) {
            return (StatusCode::FORBIDDEN, msg).into_response();
        }
        // Reject invalid X-CSRF-Token header on any mutating route, and require it on /api/*
        let hdr_val = req
            .headers()
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .map(str::trim);
        if let Some(tok) = hdr_val {
            if !ct_eq(tok.as_bytes(), state.csrf_token.as_bytes()) {
                return (StatusCode::FORBIDDEN, "Invalid CSRF token").into_response();
            }
        } else if req.uri().path().starts_with("/api/") {
            return (StatusCode::FORBIDDEN, "Missing CSRF token").into_response();
        }
    }

    next.run(req).await
}

fn static_icon_response(content_type: &'static str, bytes: &'static [u8]) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=604800"),
    );
    (StatusCode::OK, headers, bytes).into_response()
}

async fn handle_favicon_svg() -> Response {
    static_icon_response("image/svg+xml; charset=utf-8", FAVICON_SVG)
}

async fn handle_favicon_ico() -> Response {
    static_icon_response("image/x-icon", FAVICON_ICO)
}

async fn handle_apple_touch_icon() -> Response {
    static_icon_response("image/png", APPLE_TOUCH_ICON_PNG)
}

async fn handle_health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let db_path = state.db_path.clone();
    let indexing = state.indexing.load(Ordering::Relaxed);
    let counts = tokio::task::spawn_blocking(move || db::get_counts(&db_path))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();

    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "indexing": indexing,
            "inbox": counts.inbox,
            "sent": counts.sent,
            "starred": counts.starred,
            "spam": counts.spam,
            "total": counts.all,
        })),
    )
}

async fn handle_suggest(
    State(state): State<Arc<AppState>>,
    Query(params): Query<SuggestParams>,
) -> impl IntoResponse {
    let db_path = state.db_path.clone();
    let q = params.q.unwrap_or_default();
    let res = tokio::task::spawn_blocking(move || db::suggest(&db_path, &q))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(db::SuggestResponse {
            contacts: Vec::new(),
            messages: Vec::new(),
        });
    (StatusCode::OK, Json(res))
}

async fn handle_toggle_star(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let db_path = state.db_path.clone();
    match tokio::task::spawn_blocking(move || db::toggle_star(&db_path, id)).await {
        Ok(Ok(Some(starred))) => (StatusCode::OK, Json(json!({ "starred": starred }))).into_response(),
        Ok(Ok(None)) => (StatusCode::NOT_FOUND, "Message not found").into_response(),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "DB error").into_response(),
    }
}

async fn handle_move_folder(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<i64>,
    Json(body): Json<MoveBody>,
) -> Response {
    let db_path = state.db_path.clone();
    let target = body.folder;
    match tokio::task::spawn_blocking(move || db::set_folder_override(&db_path, id, &target)).await
    {
        Ok(Ok(Some(folder))) => (StatusCode::OK, Json(json!({ "folder": folder }))).into_response(),
        Ok(Ok(None)) => (StatusCode::BAD_REQUEST, "Invalid folder or message").into_response(),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "DB error").into_response(),
    }
}

async fn handle_delete_message(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let db_path = state.db_path.clone();
    match tokio::task::spawn_blocking(move || db::delete_trashed_messages(&db_path, &[id])).await {
        Ok(Ok(deleted)) if deleted > 0 => {
            (StatusCode::OK, Json(json!({ "deleted": deleted }))).into_response()
        }
        Ok(Ok(_)) => (
            StatusCode::BAD_REQUEST,
            "Only messages in Trash can be permanently deleted",
        )
            .into_response(),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "DB error").into_response(),
    }
}

async fn handle_empty_trash(State(state): State<Arc<AppState>>) -> Response {
    let db_path = state.db_path.clone();
    match tokio::task::spawn_blocking(move || db::empty_trash(&db_path)).await {
        Ok(Ok(deleted)) => (StatusCode::OK, Json(json!({ "deleted": deleted }))).into_response(),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "DB error").into_response(),
    }
}

async fn handle_batch(
    State(state): State<Arc<AppState>>,
    Json(body): Json<BatchBody>,
) -> Response {
    let db_path = state.db_path.clone();
    let ids = body.ids;
    let action = body.action;
    match tokio::task::spawn_blocking(move || db::batch_update_messages(&db_path, &ids, &action))
        .await
    {
        Ok(Ok(Some(updated))) => (StatusCode::OK, Json(json!({ "updated": updated }))).into_response(),
        Ok(Ok(None)) => (StatusCode::BAD_REQUEST, "Invalid batch action or empty selection").into_response(),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "DB error").into_response(),
    }
}

async fn handle_trust_sender(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let db_path = state.db_path.clone();
    match tokio::task::spawn_blocking(move || db::trust_sender_for_message(&db_path, id)).await {
        Ok(Ok(Ok(pattern))) => (StatusCode::OK, Json(json!({ "trusted": pattern }))).into_response(),
        Ok(Ok(Err("notfound"))) => (StatusCode::NOT_FOUND, "Message not found").into_response(),
        Ok(Ok(Err("auth_failed"))) => (
            StatusCode::BAD_REQUEST,
            "Cannot globally trust senders failing DMARC or DKIM authentication",
        )
            .into_response(),
        Ok(Ok(Err(_))) => (StatusCode::BAD_REQUEST, "Sender address cannot be trusted").into_response(),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "DB error").into_response(),
    }
}

async fn handle_block_sender(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let db_path = state.db_path.clone();
    match tokio::task::spawn_blocking(move || db::block_sender_for_message(&db_path, id)).await {
        Ok(Ok(Ok(pattern))) => (StatusCode::OK, Json(json!({ "blocked": pattern }))).into_response(),
        Ok(Ok(Err("notfound"))) => (StatusCode::NOT_FOUND, "Message not found").into_response(),
        Ok(Ok(Err("sent"))) => (StatusCode::BAD_REQUEST, "Cannot block Sent messages").into_response(),
        Ok(Ok(Err(_))) => (StatusCode::BAD_REQUEST, "Sender address cannot be blocked").into_response(),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "DB error").into_response(),
    }
}

async fn handle_reindex(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    if !verify_csrf_token(&state, &headers, Some(&form._csrf)) {
        return (StatusCode::FORBIDDEN, "Invalid or missing CSRF token").into_response();
    }
    trigger_background_reindex(state);
    Redirect::to("/manage").into_response()
}

/// Start a non-blocking background `.mbox` reindex if one is not already running.
pub fn trigger_background_reindex(state: Arc<AppState>) {
    if state
        .indexing
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }

    tokio::task::spawn_blocking(move || {
        info!("Starting background MBOX indexing...");
        let roots = vec![state.mbox_path.clone(), state.upload_dir.clone()];
        if let Err(e) = db::rebuild_index(&state.db_path, &roots) {
            error!("Indexing failed: {}", e);
        }
        state.indexing.store(false, Ordering::SeqCst);
    });
}

fn render_upload_widget(compact: bool, csrf_token: &str) -> String {
    let heading = if compact {
        "Upload an .mbox archive"
    } else {
        "No .mbox archive detected"
    };
    let sub = if compact {
        "Saved on the server and indexed automatically into Inbox &amp; Sent."
    } else {
        "Drop your <code>export.mbox</code> (or Proton/Gmail export) below — it will be saved on the server and indexed automatically."
    };

    format!(
        r##"<div class="upload-wrap">
  <form id="upload-form" class="dropzone" method="post" action="/manage" enctype="multipart/form-data">
    <input type="hidden" name="_csrf" value="{csrf}">
    <input id="mbox-file" type="file" name="file" accept=".mbox,application/mbox" hidden>
    <div class="dz-icon">{icon}</div>
    <h3>{heading}</h3>
    <p>{sub}</p>
    <div class="dz-actions">
      <button id="pick-btn" class="btn primary" type="button">Choose .mbox file</button>
    </div>
    <div id="up-progress" class="up-progress" hidden>
      <div class="up-meta"><span id="up-name">Uploading…</span><span id="up-pct" class="mono">0%</span></div>
      <div class="up-track"><div id="up-bar" class="up-bar"></div></div>
    </div>
    <div id="up-err" class="up-err" hidden></div>
  </form>
</div>"##,
        csrf = esc(csrf_token),
        icon = ICON_UPLOAD,
        heading = heading,
        sub = sub,
    )
}

struct ArchiveEntry {
    source: &'static str,
    name: String,
    display_name: String,
    size: usize,
    imported_at: String,
    msg_count: i64,
    full_path: String,
}

fn format_mtime(meta: &std::fs::Metadata) -> String {
    meta.modified()
        .ok()
        .map(|t| {
            let dt: DateTime<Local> = t.into();
            dt.format("%Y-%m-%d %H:%M").to_string()
        })
        .unwrap_or_default()
}

async fn handle_upload_page(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UploadParams>,
) -> Response {
    let indexing = state.indexing.load(Ordering::Relaxed);
    let db_path = state.db_path.clone();
    let mbox_path = state.mbox_path.clone();
    let upload_dir = state.upload_dir.clone();

    let (counts, files, custom_domains, spam_exceptions, blocked_senders) = tokio::task::spawn_blocking(move || {
        let counts = db::get_counts(&db_path).unwrap_or_default();
        let msg_counts = db::get_file_message_counts(&db_path).unwrap_or_default();
        let aliases = db::get_archive_aliases(&db_path).unwrap_or_default();
        let custom_domains = db::list_custom_logo_domains(&db_path).unwrap_or_default();
        let spam_exceptions = db::list_spam_exceptions(&db_path).unwrap_or_default();
        let blocked_senders = db::list_blocked_senders(&db_path).unwrap_or_default();
        let mut all_files = Vec::new();
        for (source, root) in [("mbox", mbox_path), ("upload", upload_dir)] {
            if let Ok(list) = discover_mbox_files(&root) {
                for p in list {
                    let meta = std::fs::metadata(&p).ok();
                    let size = meta.as_ref().map(|m| m.len() as usize).unwrap_or(0);
                    let imported_at = meta.as_ref().map(format_mtime).unwrap_or_default();
                    let name = p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("archive.mbox")
                        .to_string();
                    let full_path = p.to_string_lossy().to_string();
                    let display_name = aliases
                        .get(&full_path)
                        .cloned()
                        .unwrap_or_else(|| name.clone());
                    let msg_count = msg_counts.get(&full_path).copied().unwrap_or(0);
                    all_files.push(ArchiveEntry {
                        source,
                        name,
                        display_name,
                        size,
                        imported_at,
                        msg_count,
                        full_path,
                    });
                }
            }
        }
        (counts, all_files, custom_domains, spam_exceptions, blocked_senders)
    })
    .await
    .unwrap_or_default();

    let notice_html = if params.removed == Some(1) {
        r##"<div class="alert-banner ok">Archive removed and mailbox index updated.</div>"##
            .to_string()
    } else if params.renamed == Some(1) {
        r##"<div class="alert-banner ok">Archive name updated.</div>"##.to_string()
    } else if params.logo_added == Some(1) {
        r##"<div class="alert-banner ok">Authorized logo domain added. Non-spam emails from this domain can now display its website icon.</div>"##
            .to_string()
    } else if params.logo_removed == Some(1) {
        r##"<div class="alert-banner ok">Authorized logo domain removed and cached icon cleared.</div>"##
            .to_string()
    } else if params.exc_added == Some(1) {
        r##"<div class="alert-banner ok">Trusted sender rule added. Future and matching messages bypass spam warnings (unless DMARC/DKIM fails).</div>"##
            .to_string()
    } else if params.exc_removed == Some(1) {
        r##"<div class="alert-banner ok">Trusted sender rule removed and matching spam-flagged messages restored to Spam.</div>"##
            .to_string()
    } else if params.blk_added == Some(1) {
        r##"<div class="alert-banner ok">Blocked sender rule added. Matching messages have been moved to Spam.</div>"##
            .to_string()
    } else if params.blk_removed == Some(1) {
        r##"<div class="alert-banner ok">Blocked sender rule removed and messages blocked only by this rule restored to Inbox.</div>"##
            .to_string()
    } else if let Some(err) = params.err.as_deref() {
        let msg = match err {
            "readonly" => "Cannot remove this archive because its storage directory is mounted read-only.",
            "notfound" => "Archive could not be found.",
            "exists" => "An archive with that name already exists.",
            "rename_failed" => "Failed renaming the archive.",
            "bad_logo_domain" => "Enter a valid company domain (e.g. mybank.example). IP addresses, Punycode, and personal/ISP webmail providers are not allowed.",
            "logo_failed" => "Failed updating authorized logo domains.",
            "bad_exception" => "Enter a valid email address (e.g. friend@gmail.com) or company domain (e.g. company.example). Bare personal/ISP domains, wildcards, IPs, and Punycode are not allowed.",
            "exc_failed" => "Failed updating trusted sender exceptions.",
            "bad_blocked" => "Enter a valid email address (e.g. spammer@gmail.com) or company domain (e.g. spam-shop.example). Bare personal/ISP domains, wildcards, IPs, and Punycode are not allowed.",
            "blk_failed" => "Failed updating blocked sender rules.",
            _ => "Failed removing the archive from disk.",
        };
        format!(r##"<div class="alert-banner warn">{}</div>"##, esc(msg))
    } else {
        String::new()
    };

    let mut files_html = String::new();
    if !files.is_empty() {
        files_html.push_str(
            r##"<section class="surface files-card"><div class="files-head">Detected Archives</div>"##,
        );
        for entry in &files {
            let verb = if entry.source == "upload" {
                "Uploaded"
            } else {
                "Imported"
            };
            let date_part = if entry.imported_at.is_empty() {
                verb.to_string()
            } else {
                format!("{} {}", verb, entry.imported_at)
            };
            let meta_line = if entry.msg_count > 0 {
                format!(
                    "{} email{} &middot; {}",
                    entry.msg_count,
                    if entry.msg_count == 1 { "" } else { "s" },
                    esc(&date_part)
                )
            } else {
                esc(&date_part)
            };
            files_html.push_str(&format!(
                r##"<div class="file-row">
  <div class="file-left" title="{full_path}">
    {ic}
    <div class="file-info">
      <span class="file-name">{display_name}</span>
      <span class="file-meta">{meta_line}</span>
    </div>
  </div>
  <div class="file-actions">
    <span class="nav-count">{size}</span>
    <div class="file-btn-group">
      <button type="button" class="btn sm js-rename-btn" data-rename-source="{source}" data-rename-file="{name}" data-rename-current="{display_name}" data-rename-meta="{size} · {meta_line}" title="Rename {display_name}">{icon_edit}<span>Rename</span></button>
      <form method="post" action="/manage/delete" class="inline-form" data-confirm-remove="{display_name}" data-confirm-meta="{size} · {meta_line}">
        <input type="hidden" name="_csrf" value="{csrf}">
        <input type="hidden" name="source" value="{source}">
        <input type="hidden" name="name" value="{name}">
        <button type="submit" class="btn sm danger" title="Remove {display_name}">{icon_trash}<span>Remove</span></button>
      </form>
    </div>
  </div>
</div>"##,
                csrf = esc(&state.csrf_token),
                full_path = esc(&entry.full_path),
                ic = ICON_ALL,
                display_name = esc(&entry.display_name),
                name = esc(&entry.name),
                meta_line = meta_line,
                size = format_size(entry.size),
                source = entry.source,
                icon_edit = ICON_EDIT,
                icon_trash = ICON_TRASH,
            ));
        }
        files_html.push_str("</section>");
    }

    let has_archives = !files.is_empty();
    let page_heading = if has_archives {
        "Manage .mbox"
    } else {
        "Upload Archive"
    };
    let page_sub = if has_archives {
        format!(
            "{} archive{} detected",
            files.len(),
            if files.len() == 1 { "" } else { "s" }
        )
    } else {
        "Streamed directly to server storage".to_string()
    };

    let reindex_btn = if has_archives {
        format!(
            r##"<form method="post" action="/reindex" class="inline-form"><input type="hidden" name="_csrf" value="{csrf}"><button class="btn" type="submit" title="Rescan .mbox files">{icon_refresh}<span>Reindex</span></button></form>"##,
            csrf = esc(&state.csrf_token),
            icon_refresh = ICON_REFRESH,
        )
    } else {
        String::new()
    };

    let indexing_banner = if indexing {
        r##"<section class="surface" style="margin-bottom:14px"><div class="banner" style="border-bottom:0"><span class="pulse"></span><span>Indexing <code>.mbox</code> archive in the background — page will refresh automatically…</span></div></section><script>setTimeout(function(){location.reload();},2000);</script>"##
    } else {
        ""
    };

    let mut logos_html = format!(
        r##"<section class="surface files-card">
  <div class="files-head">Authorized Logo Domains ({count} custom)</div>
  <form method="post" action="/manage/logo-domains/add" class="domain-form">
    <input type="hidden" name="_csrf" value="{csrf}">
    <input type="text" name="domain" class="domain-input" placeholder="Add company domain (e.g. mybank.example)" required autocomplete="off" spellcheck="false">
    <button type="submit" class="btn primary">Add domain</button>
  </form>
  <p class="domain-note">In addition to built-in global companies (which require DMARC/DKIM verification), custom authorized domains display their icon on all non-spam mail from that domain.</p>"##,
        count = custom_domains.len(),
        csrf = esc(&state.csrf_token),
    );
    for dom in &custom_domains {
        let logo_av = format!(
            r##"<span class="avatar av-service" aria-hidden="true">{svg}{img}</span>"##,
            svg = ICON_GLOBE,
            img = render_logo_img(dom, state.fetch_logos),
        );
        logos_html.push_str(&format!(
            r##"<div class="file-row">
  <div class="file-left">
    {ic}
    <div class="file-info">
      <span class="file-name mono">{dom}</span>
      <span class="file-meta">Custom authorized domain</span>
    </div>
  </div>
  <div class="file-actions" style="width:auto">
    <form method="post" action="/manage/logo-domains/delete" class="inline-form" data-confirm-remove="{dom}" data-confirm-meta="Custom authorized domain" data-confirm-title="Remove authorized domain?" data-confirm-desc="from Authorized Logo Domains and purge its cached icon." data-confirm-btn="Remove domain">
      <input type="hidden" name="_csrf" value="{csrf}">
      <input type="hidden" name="domain" value="{dom}">
      <button type="submit" class="btn sm danger" title="Remove {dom}">{icon_trash}<span>Remove</span></button>
    </form>
  </div>
</div>"##,
            ic = logo_av,
            dom = esc(dom),
            csrf = esc(&state.csrf_token),
            icon_trash = ICON_TRASH,
        ));
    }
    logos_html.push_str("</section>");

    let mut exceptions_html = format!(
        r##"<section class="surface files-card">
  <div class="files-head">Trusted Senders — Global Exceptions ({count})</div>
  <form method="post" action="/manage/exceptions/add" class="domain-form">
    <input type="hidden" name="_csrf" value="{csrf}">
    <input type="text" name="pattern" class="domain-input" placeholder="Email (friend@gmail.com) or company domain (company.example)" required autocomplete="off" spellcheck="false">
    <button type="submit" class="btn primary">Trust sender</button>
  </form>
  <p class="domain-note">Exempts matching messages from &ldquo;Be careful with this message&rdquo; warnings and keeps them out of Spam &mdash; except when DMARC or DKIM explicitly fails.</p>"##,
        count = spam_exceptions.len(),
        csrf = esc(&state.csrf_token),
    );
    for pat in &spam_exceptions {
        let kind = if pat.contains('@') {
            "Exact email exception"
        } else {
            "Company domain exception"
        };
        let logo_img = if !pat.contains('@')
            && (brands::is_trusted_company_domain(pat) || custom_domains.contains(pat))
        {
            render_logo_img(pat, state.fetch_logos)
        } else {
            String::new()
        };
        let exc_av = format!(
            r##"<span class="avatar av-service" aria-hidden="true">{svg}{img}</span>"##,
            svg = ICON_SHIELD_CHECK,
            img = logo_img,
        );
        exceptions_html.push_str(&format!(
            r##"<div class="file-row">
  <div class="file-left">
    {ic}
    <div class="file-info">
      <span class="file-name mono">{pat}</span>
      <span class="file-meta">{kind}</span>
    </div>
  </div>
  <div class="file-actions" style="width:auto">
    <form method="post" action="/manage/exceptions/delete" class="inline-form" data-confirm-remove="{pat}" data-confirm-meta="{kind}" data-confirm-title="Remove trusted exception?" data-confirm-desc="from Trusted Senders. Previously flagged messages from this sender will return to Spam." data-confirm-btn="Remove exception">
      <input type="hidden" name="_csrf" value="{csrf}">
      <input type="hidden" name="pattern" value="{pat}">
      <button type="submit" class="btn sm danger" title="Remove {pat}">{icon_trash}<span>Remove</span></button>
    </form>
  </div>
</div>"##,
            ic = exc_av,
            pat = esc(pat),
            kind = kind,
            csrf = esc(&state.csrf_token),
            icon_trash = ICON_TRASH,
        ));
    }
    exceptions_html.push_str("</section>");

    let mut blocked_html = format!(
        r##"<section class="surface files-card">
  <div class="files-head">Blocked Senders — Global Rules ({count})</div>
  <form method="post" action="/manage/blocked/add" class="domain-form">
    <input type="hidden" name="_csrf" value="{csrf}">
    <input type="text" name="pattern" class="domain-input" placeholder="Email (spammer@gmail.com) or company domain (spam-shop.example)" required autocomplete="off" spellcheck="false">
    <button type="submit" class="btn danger-solid">Block sender</button>
  </form>
  <p class="domain-note">Always routes matching messages to Spam, blocks external media/attachments, and hides brand icons &mdash; regardless of DMARC/DKIM verification.</p>"##,
        count = blocked_senders.len(),
        csrf = esc(&state.csrf_token),
    );
    for pat in &blocked_senders {
        let kind = if pat.contains('@') {
            "Exact email block"
        } else {
            "Company domain block"
        };
        let blk_av = format!(
            r##"<span class="avatar av-spam" aria-hidden="true">{svg}</span>"##,
            svg = ICON_BAN,
        );
        blocked_html.push_str(&format!(
            r##"<div class="file-row">
  <div class="file-left">
    {ic}
    <div class="file-info">
      <span class="file-name mono">{pat}</span>
      <span class="file-meta">{kind}</span>
    </div>
  </div>
  <div class="file-actions" style="width:auto">
    <form method="post" action="/manage/blocked/delete" class="inline-form" data-confirm-remove="{pat}" data-confirm-meta="{kind}" data-confirm-title="Remove blocked sender?" data-confirm-desc="from Blocked Senders. Messages blocked only by this rule will return to Inbox." data-confirm-btn="Unblock sender">
      <input type="hidden" name="_csrf" value="{csrf}">
      <input type="hidden" name="pattern" value="{pat}">
      <button type="submit" class="btn sm danger" title="Remove {pat}">{icon_trash}<span>Remove</span></button>
    </form>
  </div>
</div>"##,
            ic = blk_av,
            pat = esc(pat),
            kind = kind,
            csrf = esc(&state.csrf_token),
            icon_trash = ICON_TRASH,
        ));
    }
    blocked_html.push_str("</section>");

    let content = format!(
        r##"<header class="topbar">
  <div class="topbar-title">
    <h1>{page_heading}</h1>
    <span class="count-sub">{page_sub}</span>
  </div>
  <div class="topbar-actions">
    {reindex_btn}
    <a class="btn ghost" href="/">{icon_left}<span>Back to Inbox</span></a>
  </div>
</header>
{indexing_banner}
{notice_html}
<section class="surface">{widget}</section>
{files_html}
{logos_html}
{exceptions_html}
{blocked_html}"##,
        page_heading = page_heading,
        page_sub = page_sub,
        reindex_btn = reindex_btn,
        icon_left = ICON_LEFT,
        indexing_banner = indexing_banner,
        notice_html = notice_html,
        widget = render_upload_widget(true, &state.csrf_token),
        files_html = files_html,
        logos_html = logos_html,
    );

    Html(page_shell(
        &format!("{} — MailVault", page_heading),
        "manage",
        None,
        &counts,
        indexing,
        &state.csrf_token,
        &content,
    ))
    .into_response()
}

fn sanitize_display_name(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(120)
        .collect()
}

async fn handle_rename_archive(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<RenameArchiveForm>,
) -> Response {
    if !verify_csrf_token(&state, &headers, Some(&form._csrf)) {
        return (StatusCode::FORBIDDEN, "Invalid or missing CSRF token").into_response();
    }
    let root = match form.source.as_str() {
        "upload" => state.upload_dir.clone(),
        "mbox" => state.mbox_path.clone(),
        _ => return Redirect::to("/manage?err=notfound").into_response(),
    };

    let req_name = form.name;
    let display_name = sanitize_display_name(&form.new_name);
    if display_name.is_empty() {
        return Redirect::to("/manage?err=rename_failed").into_response();
    }
    let db_path = state.db_path.clone();

    let result = tokio::task::spawn_blocking(move || {
        let candidates = discover_mbox_files(&root).unwrap_or_default();
        let Some(target) = candidates
            .into_iter()
            .find(|p| p.file_name().and_then(|n| n.to_str()) == Some(req_name.as_str()))
        else {
            return Err("notfound");
        };

        let target_str = target.to_string_lossy().to_string();
        if let Err(e) = db::set_archive_alias(&db_path, &target_str, &display_name) {
            error!("Failed saving archive name for {:?}: {}", target, e);
            return Err("rename_failed");
        }
        info!("Updated archive display name {:?} -> {:?}", target, display_name);
        Ok(())
    })
    .await;

    match result {
        Ok(Ok(())) => Redirect::to("/manage?renamed=1").into_response(),
        Ok(Err(code)) => Redirect::to(&format!("/manage?err={}", code)).into_response(),
        Err(_) => Redirect::to("/manage?err=rename_failed").into_response(),
    }
}

async fn handle_delete_archive(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<DeleteArchiveForm>,
) -> Response {
    if !verify_csrf_token(&state, &headers, Some(&form._csrf)) {
        return (StatusCode::FORBIDDEN, "Invalid or missing CSRF token").into_response();
    }
    let root = match form.source.as_str() {
        "upload" => state.upload_dir.clone(),
        "mbox" => state.mbox_path.clone(),
        _ => return Redirect::to("/manage?err=notfound").into_response(),
    };

    let req_name = form.name;
    let db_path = state.db_path.clone();

    let result = tokio::task::spawn_blocking(move || {
        let candidates = discover_mbox_files(&root).unwrap_or_default();
        let Some(target) = candidates
            .into_iter()
            .find(|p| p.file_name().and_then(|n| n.to_str()) == Some(req_name.as_str()))
        else {
            return Err("notfound");
        };

        if let Err(e) = std::fs::remove_file(&target) {
            error!("Failed removing {:?}: {}", target, e);
            return Err(if e.kind() == std::io::ErrorKind::PermissionDenied
                || e.raw_os_error() == Some(30) // EROFS on Unix
            {
                "readonly"
            } else {
                "failed"
            });
        }

        let target_str = target.to_string_lossy().to_string();
        if let Err(e) = db::remove_indexed_file(&db_path, &target_str) {
            error!("Failed removing indexed rows for {:?}: {}", target, e);
        }
        info!("Removed MBOX archive {:?}", target);
        Ok(())
    })
    .await;

    match result {
        Ok(Ok(())) => Redirect::to("/manage?removed=1").into_response(),
        Ok(Err(code)) => Redirect::to(&format!("/manage?err={}", code)).into_response(),
        Err(_) => Redirect::to("/manage?err=failed").into_response(),
    }
}

async fn handle_add_logo_domain(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<LogoDomainForm>,
) -> Response {
    if !verify_csrf_token(&state, &headers, Some(&form._csrf)) {
        return (StatusCode::FORBIDDEN, "Invalid or missing CSRF token").into_response();
    }
    let Some(domain) = brands::normalize_custom_logo_domain(&form.domain) else {
        return Redirect::to("/manage?err=bad_logo_domain").into_response();
    };
    let db_path = state.db_path.clone();
    match tokio::task::spawn_blocking(move || db::add_custom_logo_domain(&db_path, &domain)).await {
        Ok(Ok(())) => Redirect::to("/manage?logo_added=1").into_response(),
        _ => Redirect::to("/manage?err=logo_failed").into_response(),
    }
}

async fn handle_delete_logo_domain(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<LogoDomainForm>,
) -> Response {
    if !verify_csrf_token(&state, &headers, Some(&form._csrf)) {
        return (StatusCode::FORBIDDEN, "Invalid or missing CSRF token").into_response();
    }
    let domain = form.domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return Redirect::to("/manage?err=bad_logo_domain").into_response();
    }
    let db_path = state.db_path.clone();
    match tokio::task::spawn_blocking(move || db::remove_custom_logo_domain(&db_path, &domain)).await
    {
        Ok(Ok(())) => Redirect::to("/manage?logo_removed=1").into_response(),
        _ => Redirect::to("/manage?err=logo_failed").into_response(),
    }
}

async fn handle_add_spam_exception(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<SpamExceptionForm>,
) -> Response {
    if !verify_csrf_token(&state, &headers, Some(&form._csrf)) {
        return (StatusCode::FORBIDDEN, "Invalid or missing CSRF token").into_response();
    }
    let Some(pattern) = brands::normalize_spam_exception(&form.pattern) else {
        return Redirect::to("/manage?err=bad_exception").into_response();
    };
    let db_path = state.db_path.clone();
    match tokio::task::spawn_blocking(move || db::add_spam_exception(&db_path, &pattern)).await {
        Ok(Ok(_)) => Redirect::to("/manage?exc_added=1").into_response(),
        _ => Redirect::to("/manage?err=exc_failed").into_response(),
    }
}

async fn handle_delete_spam_exception(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<SpamExceptionForm>,
) -> Response {
    if !verify_csrf_token(&state, &headers, Some(&form._csrf)) {
        return (StatusCode::FORBIDDEN, "Invalid or missing CSRF token").into_response();
    }
    let pattern = form.pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if pattern.is_empty() {
        return Redirect::to("/manage?err=bad_exception").into_response();
    }
    let db_path = state.db_path.clone();
    match tokio::task::spawn_blocking(move || db::remove_spam_exception(&db_path, &pattern)).await {
        Ok(Ok(())) => Redirect::to("/manage?exc_removed=1").into_response(),
        _ => Redirect::to("/manage?err=exc_failed").into_response(),
    }
}

async fn handle_add_blocked_sender(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<SpamExceptionForm>,
) -> Response {
    if !verify_csrf_token(&state, &headers, Some(&form._csrf)) {
        return (StatusCode::FORBIDDEN, "Invalid or missing CSRF token").into_response();
    }
    let Some(pattern) = brands::normalize_spam_exception(&form.pattern) else {
        return Redirect::to("/manage?err=bad_blocked").into_response();
    };
    let db_path = state.db_path.clone();
    match tokio::task::spawn_blocking(move || db::add_blocked_sender(&db_path, &pattern)).await {
        Ok(Ok(_)) => Redirect::to("/manage?blk_added=1").into_response(),
        _ => Redirect::to("/manage?err=blk_failed").into_response(),
    }
}

async fn handle_delete_blocked_sender(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<SpamExceptionForm>,
) -> Response {
    if !verify_csrf_token(&state, &headers, Some(&form._csrf)) {
        return (StatusCode::FORBIDDEN, "Invalid or missing CSRF token").into_response();
    }
    let pattern = form.pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if pattern.is_empty() {
        return Redirect::to("/manage?err=bad_blocked").into_response();
    }
    let db_path = state.db_path.clone();
    match tokio::task::spawn_blocking(move || db::remove_blocked_sender(&db_path, &pattern)).await {
        Ok(Ok(())) => Redirect::to("/manage?blk_removed=1").into_response(),
        _ => Redirect::to("/manage?err=blk_failed").into_response(),
    }
}

fn sanitize_mbox_filename(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("upload.mbox");
    let mut clean: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    clean = clean.trim_matches('.').to_string();
    if clean.is_empty() {
        clean = "upload.mbox".to_string();
    }
    if !clean.to_ascii_lowercase().ends_with(".mbox") {
        clean.push_str(".mbox");
    }
    clean
}

async fn handle_upload(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    let header_csrf_ok = verify_csrf_token(&state, &headers, None);
    let mut form_csrf_ok = false;

    let wants_json = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.contains("application/json"))
        .unwrap_or(false);

    if let Err(e) = tokio::fs::create_dir_all(&state.upload_dir).await {
        error!("Failed creating upload dir {:?}: {}", state.upload_dir, e);
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Upload directory is not writable",
        )
            .into_response();
    }

    let mut saved_name: Option<String> = None;
    let mut total_bytes: u64 = 0;

    while let Ok(Some(mut field)) = multipart.next_field().await {
        if field.name() == Some("_csrf") && field.file_name().is_none() {
            if let Ok(tok) = field.text().await {
                if verify_csrf_token(&state, &headers, Some(&tok)) {
                    form_csrf_ok = true;
                }
            }
            continue;
        }
        if field.file_name().is_none() && field.name() != Some("file") {
            continue;
        }
        if !header_csrf_ok && !form_csrf_ok {
            return (StatusCode::FORBIDDEN, "Invalid or missing CSRF token").into_response();
        }
        let filename = sanitize_mbox_filename(field.file_name().unwrap_or("export.mbox"));
        let tmp_path = state.upload_dir.join(format!(".{}.part", filename));
        let dest_path = state.upload_dir.join(&filename);

        let mut out = match tokio::fs::File::create(&tmp_path).await {
            Ok(f) => f,
            Err(e) => {
                error!("Failed creating upload file {:?}: {}", tmp_path, e);
                return (StatusCode::INTERNAL_SERVER_ERROR, "Failed creating file").into_response();
            }
        };

        let mut bytes: u64 = 0;
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    if let Err(e) = out.write_all(&chunk).await {
                        error!("Upload write error: {}", e);
                        let _ = tokio::fs::remove_file(&tmp_path).await;
                        return (StatusCode::INTERNAL_SERVER_ERROR, "Write failed").into_response();
                    }
                    bytes += chunk.len() as u64;
                }
                Ok(None) => break,
                Err(e) => {
                    error!("Multipart read error: {}", e);
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    return (StatusCode::BAD_REQUEST, "Upload stream interrupted").into_response();
                }
            }
        }

        if bytes == 0 {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            continue;
        }

        if let Err(e) = out.flush().await {
            error!("Flush failed: {}", e);
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return (StatusCode::INTERNAL_SERVER_ERROR, "Flush failed").into_response();
        }
        drop(out);

        if let Err(e) = tokio::fs::rename(&tmp_path, &dest_path).await {
            error!("Rename failed: {}", e);
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return (StatusCode::INTERNAL_SERVER_ERROR, "Save failed").into_response();
        }

        info!("Saved uploaded MBOX {:?} ({} bytes)", dest_path, bytes);
        saved_name = Some(filename);
        total_bytes = bytes;
        break;
    }

    let Some(file) = saved_name else {
        return (StatusCode::BAD_REQUEST, "No .mbox file received").into_response();
    };

    trigger_background_reindex(state);

    if wants_json {
        (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "file": file,
                "bytes": total_bytes,
            })),
        )
            .into_response()
    } else {
        Redirect::to("/").into_response()
    }
}

fn render_search_bar(folder: &str, query: &str) -> String {
    let search_folder = if folder == "manage" { "all" } else { folder };
    let clear_btn = if !query.is_empty() {
        format!(
            r##"<a class="pill-clear" href="/?folder={}" title="Clear search">{}</a>"##,
            search_folder, ICON_CLOSE
        )
    } else {
        String::new()
    };

    format!(
        r##"<div class="search-shell">
  <form id="search-form" class="g-search" method="get" action="/">
    <input type="hidden" id="search-folder" name="folder" value="{search_folder}">
    <button type="submit" class="g-search-ic" aria-label="Search">{icon_search}</button>
    <input id="search-input" type="search" name="q" value="{q_val}" placeholder="Search in emails" autocomplete="off" spellcheck="false">
    {clear_btn}
    <button id="adv-toggle" type="button" class="g-filter-btn" title="Show search options" aria-label="Advanced search">{icon_sliders}</button>
  </form>

  <!-- Live Autocomplete Suggestions Dropdown -->
  <div id="suggest-box" class="popover suggest-box" hidden></div>

  <!-- Advanced Search Panel -->
  <div id="adv-panel" class="popover adv-panel" hidden>
    <div class="adv-head">
      <span>Advanced Search</span>
      <button type="button" id="adv-close" class="adv-x" aria-label="Close">{icon_close}</button>
    </div>
    <div class="adv-grid">
      <label class="adv-row"><span>From</span><input id="adv-from" type="text" placeholder="name or email"></label>
      <label class="adv-row"><span>To</span><input id="adv-to" type="text" placeholder="recipient"></label>
      <label class="adv-row"><span>Subject</span><input id="adv-subject" type="text" placeholder="subject keywords"></label>
      <label class="adv-row"><span>Has the words</span><input id="adv-words" type="text" placeholder="keywords in message"></label>
      <label class="adv-row"><span>Doesn&rsquo;t have</span><input id="adv-exclude" type="text" placeholder="words to exclude"></label>
      <label class="adv-row"><span>Filename</span><input id="adv-filename" type="text" placeholder="e.g. invoice.pdf"></label>
      <div class="adv-row">
        <span>Size</span>
        <div class="adv-inline">
          <select id="adv-size-op"><option value="larger">greater than</option><option value="smaller">less than</option></select>
          <input id="adv-size-val" type="number" min="0" step="any" placeholder="e.g. 500">
          <select id="adv-size-unit"><option value="M">MB</option><option value="K">KB</option><option value="B">Bytes</option></select>
        </div>
      </div>
      <div class="adv-row">
        <span>Date range</span>
        <div class="adv-inline">
          <input id="adv-after" type="date" aria-label="After date">
          <span class="adv-sep">to</span>
          <input id="adv-before" type="date" aria-label="Before date">
        </div>
      </div>
      <div class="adv-row">
        <span>Search in</span>
        <select id="adv-in">
          <option value="all">All Mail</option>
          <option value="inbox">Inbox</option>
          <option value="sent">Sent</option>
          <option value="archive">Archive</option>
          <option value="starred">Starred</option>
          <option value="spam">Spam</option>
          <option value="trash">Trash</option>
        </select>
      </div>
      <div class="adv-row">
        <span></span>
        <label class="adv-check"><input id="adv-has-att" type="checkbox"><span>Has attachment</span></label>
      </div>
    </div>
    <div class="adv-foot">
      <button type="button" id="adv-clear" class="btn ghost">Clear</button>
      <button type="button" id="adv-submit" class="btn primary">Search</button>
    </div>
  </div>
</div>"##,
        search_folder = search_folder,
        icon_search = ICON_SEARCH,
        q_val = esc(query),
        clear_btn = clear_btn,
        icon_sliders = ICON_SLIDERS,
        icon_close = ICON_CLOSE,
    )
}

fn render_search_chips(folder: &str, query: &str) -> String {
    let q_lc = query.to_ascii_lowercase();
    let has_att = q_lc.contains("has:attachment");
    let has_from = q_lc.contains("from:");
    let has_to = q_lc.contains("to:");
    let has_subject = q_lc.contains("subject:");
    let has_date = q_lc.contains("after:") || q_lc.contains("before:");
    let chip_cls = |active: bool| if active { "chip active" } else { "chip" };

    let show_from = matches!(folder, "inbox" | "archive" | "starred" | "spam" | "trash" | "all") || has_from;
    let show_to = matches!(folder, "sent" | "archive" | "starred" | "trash" | "all") || has_to;

    let mut chips = String::new();
    let mut pops = String::new();
    let mut push_field_chip = |key: &str, label: &str, icon: &str, placeholder: &str, active: bool| {
        chips.push_str(&format!(
            r##"<button type="button" class="{}" id="chip-{key}">{icon}<span>{label}</span>{icon_chev}</button>"##,
            chip_cls(active),
            icon_chev = ICON_CHEV,
        ));
        pops.push_str(&format!(
            r##"<div id="pop-{key}" class="mini-pop" hidden><input id="pop-{key}-input" type="text" placeholder="{placeholder}"></div>"##,
        ));
    };

    if show_from {
        push_field_chip("from", "From", ICON_USER, "Type sender &amp; press Enter…", has_from);
    }
    if show_to {
        push_field_chip("to", "To", ICON_SENT, "Type recipient &amp; press Enter…", has_to);
    }
    push_field_chip("subject", "Subject", ICON_EDIT, "Type subject &amp; press Enter…", has_subject);
    chips.push_str(&format!(
        r##"<button type="button" class="{}" data-toggle-op="has:attachment">{icon_clip}<span>Has attachment</span></button>"##,
        chip_cls(has_att),
        icon_clip = ICON_CLIP,
    ));
    chips.push_str(&format!(
        r##"<button type="button" class="{}" id="chip-date">{icon_cal}<span>Date</span>{icon_chev}</button>"##,
        chip_cls(has_date),
        icon_cal = ICON_CAL,
        icon_chev = ICON_CHEV,
    ));
    if !query.trim().is_empty() {
        chips.push_str(&format!(
            r##"<a class="chip" href="/?folder={folder_enc}" title="Clear filters">{icon_close}<span>Clear</span></a>"##,
            folder_enc = url_encode(folder),
            icon_close = ICON_CLOSE,
        ));
    }

    format!(
        r##"<div class="chips-wrap">
  <div class="chips-bar">
    {chips}
  </div>
  {pops}
  <div id="pop-date" class="mini-pop menu" hidden>
    <button type="button" data-days="0">Any time</button>
    <button type="button" data-days="7">Past 7 days</button>
    <button type="button" data-days="30">Past 30 days</button>
    <button type="button" data-days="180">Past 6 months</button>
    <button type="button" data-days="365">Past year</button>
  </div>
</div>"##
    )
}

async fn handle_list(
    State(state): State<Arc<AppState>>,
    Query(params): Query<ListParams>,
) -> Response {
    let folder = match params.folder.as_deref() {
        Some("sent") => "sent",
        Some("archive") => "archive",
        Some("starred") => "starred",
        Some("spam") => "spam",
        Some("trash") => "trash",
        Some("all") => "all",
        _ => "inbox",
    }
    .to_string();
    let query = params.q.unwrap_or_default();
    let page = params.page.unwrap_or(1).max(1);
    let indexing = state.indexing.load(Ordering::Relaxed);

    let db_path = state.db_path.clone();
    let folder_q = folder.clone();
    let query_q = query.clone();

    let res = tokio::task::spawn_blocking(move || {
        let counts = db::get_counts(&db_path)?;
        let (rows, total) = db::list_messages(&db_path, &folder_q, &query_q, page, PAGE_SIZE)?;
        let custom_domains = db::list_custom_logo_domain_set(&db_path).unwrap_or_default();
        Ok::<_, rusqlite::Error>((counts, rows, total, custom_domains))
    })
    .await;

    let (counts, rows, total, custom_domains) = match res {
        Ok(Ok(data)) => data,
        Ok(Err(e)) => {
            error!("DB error: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Database error").into_response();
        }
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Worker error").into_response();
        }
    };

    let q_enc = url_encode(&query);
    let mut list_html = String::new();

    if indexing {
        list_html.push_str(
            r##"<div class="banner"><span class="pulse"></span><span>Indexing <code>.mbox</code> archive in the background — page will refresh automatically…</span></div><script>setTimeout(function(){location.reload();},2000);</script>"##,
        );
    }

    if rows.is_empty() {
        if counts.all == 0 && counts.spam == 0 && counts.archives == 0 && !indexing {
            list_html.push_str(&render_upload_widget(false, &state.csrf_token));
        } else if !query.trim().is_empty() {
            list_html.push_str(&format!(
                r##"<div class="empty"><div class="empty-icon">{}</div><h3>No results for &ldquo;{}&rdquo;</h3><p>Try fewer operators, check dates, or switch to <strong>All Mail</strong>.</p></div>"##,
                ICON_SEARCH,
                esc(&query)
            ));
        } else if !indexing {
            list_html.push_str(&format!(
                r##"<div class="empty"><div class="empty-icon">{}</div><h3>This folder is empty</h3><p>Switch mailboxes on the left or upload another <code>.mbox</code> archive.</p></div>"##,
                folder_nav_icon(&folder)
            ));
        }
    } else {
        for r in &rows {
            let is_sent_row = folder == "sent" || r.folder == "sent";
            let raw_who = if is_sent_row {
                if r.recipients.is_empty() {
                    "(No recipient)".to_string()
                } else {
                    r.recipients.clone()
                }
            } else if r.sender.is_empty() {
                "(Unknown sender)".to_string()
            } else {
                r.sender.clone()
            };

            let display_who = clean_display_name(&raw_who);
            let avatar_html = render_avatar(
                &raw_who,
                &display_who,
                r.is_spam,
                !is_sent_row && r.auth_verified,
                false,
                state.fetch_logos,
                &custom_domains,
            );

            let to_prefix = if is_sent_row {
                r##"<span class="to-tag">To</span>"##
            } else {
                ""
            };
            let folder_pill = if matches!(folder.as_str(), "all" | "starred" | "trash") {
                render_folder_pill(&r.folder)
            } else {
                String::new()
            };
            let spam_pill = if r.is_spam && folder != "spam" {
                format!(
                    r##"<span class="pill pill-spam" title="{}">{}<span>Suspicious</span></span>"##,
                    esc(&r.spam_reason),
                    ICON_WARN
                )
            } else {
                String::new()
            };
            let clip = if r.has_attachments {
                format!(
                    r##"<span class="clip" title="Has attachments">{}</span>"##,
                    ICON_CLIP
                )
            } else {
                String::new()
            };
            let snip = if r.snippet.is_empty() {
                String::new()
            } else {
                format!(r##"<span class="snip">{}</span>"##, esc(&r.snippet))
            };
            let star_cls = if r.is_starred { "star-btn on" } else { "star-btn" };
            let starred_flag = if r.is_starred { 1 } else { 0 };

            list_html.push_str(&format!(
                r##"<div class="row" data-msg-id="{id}" data-starred="{starred_flag}" data-msg-folder="{msg_folder}" data-href="/msg/{id}?folder={folder}&q={q}&page={page}">
  <button type="button" class="row-chk" data-select-id="{id}" aria-label="Select message" aria-pressed="false" title="Select"><span class="chk-box">{icon_check}</span></button>
  <button type="button" class="{star_cls}" data-star-id="{id}" aria-label="Star message" title="Star (s)">{icon_star}</button>
  <a class="row-link" href="/msg/{id}?folder={folder}&q={q}&page={page}">
    <div class="who">
      {avatar_html}
      {to_prefix}<span class="who-name">{who}</span>
    </div>
    <div class="content-col">
      {spam_pill}{folder_pill}<span class="subj">{subj}</span>{snip}
    </div>
    <div class="meta-col">{clip}<span class="date" title="{size}">{date}</span></div>
  </a>
</div>"##,
                id = r.id,
                starred_flag = starred_flag,
                msg_folder = esc(&r.folder),
                folder = folder,
                q = q_enc,
                page = page,
                icon_check = ICON_CHECK,
                star_cls = star_cls,
                icon_star = ICON_STAR,
                avatar_html = avatar_html,
                to_prefix = to_prefix,
                who = esc(&display_who),
                spam_pill = spam_pill,
                folder_pill = folder_pill,
                subj = esc(&r.subject),
                snip = snip,
                clip = clip,
                size = format_size(r.mbox_length as usize),
                date = esc(&r.date_str),
            ));
        }
    }

    let pages = (((total as usize) + PAGE_SIZE - 1) / PAGE_SIZE).max(1);

    let prev_btn = if page > 1 {
        format!(
            r##"<a class="btn ghost" href="/?folder={}&q={}&page={}">{}<span>Previous</span></a>"##,
            folder,
            q_enc,
            page - 1,
            ICON_LEFT
        )
    } else {
        r##"<span class="btn ghost disabled">Previous</span>"##.to_string()
    };

    let next_btn = if page < pages {
        format!(
            r##"<a class="btn ghost" href="/?folder={}&q={}&page={}"><span>Next</span>{}</a>"##,
            folder,
            q_enc,
            page + 1,
            ICON_RIGHT
        )
    } else {
        r##"<span class="btn ghost disabled">Next</span>"##.to_string()
    };

    let heading = match folder.as_str() {
        "sent" => "Sent",
        "archive" => "Archive",
        "starred" => "Starred",
        "spam" => "Spam",
        "trash" => "Trash",
        "all" => "All Mail",
        _ => "Inbox",
    };

    let pager_html = if total > 0 {
        format!(
            r##"<footer class="pager"><div class="pager-info">Page <strong>{page}</strong> of <strong>{pages}</strong> &middot; <strong>{total}</strong> emails</div><div class="pager-btns">{prev_btn}{next_btn}</div></footer>"##,
            page = page,
            pages = pages,
            total = total,
            prev_btn = prev_btn,
            next_btn = next_btn,
        )
    } else {
        String::new()
    };

    let select_all_btn = if !rows.is_empty() {
        format!(
            r##"<button type="button" id="select-all-btn" class="row-chk" aria-label="Select all messages on page" aria-pressed="false" title="Select all"><span class="chk-box">{icon_check}</span></button>"##,
            icon_check = ICON_CHECK,
        )
    } else {
        String::new()
    };
    let bulk_bar_html = if !rows.is_empty() {
        format!(
            r##"<div id="bulk-bar" class="bulk-bar" hidden>
  <div class="bulk-left">
    <button type="button" id="bulk-sel-all" class="row-chk checked" aria-label="Toggle select all" title="Select / deselect all"><span class="chk-box">{icon_check}</span></button>
    <span id="bulk-count" class="bulk-count">0 selected</span>
  </div>
  <div id="bulk-actions" class="bulk-actions"></div>
  <button type="button" id="bulk-clear" class="btn ghost sm bulk-clear" aria-label="Clear selection" title="Clear selection (Esc)">{icon_close}</button>
</div>"##,
            icon_check = ICON_CHECK,
            icon_close = ICON_CLOSE,
        )
    } else {
        String::new()
    };

    let empty_trash_btn = if folder == "trash" && counts.trash > 0 {
        format!(
            r##"<button type="button" id="empty-trash-btn" class="btn sm danger" data-trash-count="{n}" title="Permanently delete all messages in Trash">{ic}<span>Empty Trash</span></button>"##,
            n = counts.trash,
            ic = ICON_TRASH,
        )
    } else {
        String::new()
    };

    let content = format!(
        r##"{chips_section}
<div id="list-head" class="list-head" data-active-folder="{active_folder}">
  <div class="list-head-l">{select_all_btn}<h1>{heading}</h1></div>
  <div class="list-head-r">{empty_trash_btn}<span class="count-sub">{total} messages</span></div>
</div>
{bulk_bar_html}
<section class="surface list">{list_html}</section>
{pager_html}"##,
        chips_section = render_search_chips(&folder, &query),
        active_folder = esc(&folder),
        select_all_btn = select_all_btn,
        heading = heading,
        empty_trash_btn = empty_trash_btn,
        total = total,
        bulk_bar_html = bulk_bar_html,
        list_html = list_html,
        pager_html = pager_html,
    );

    let title = format!("{} — MailVault", heading);
    Html(page_shell(&title, &folder, Some(&query), &counts, indexing, &state.csrf_token, &content)).into_response()
}

fn folder_nav_icon(folder: &str) -> &'static str {
    match folder {
        "sent" => ICON_SENT,
        "archive" => ICON_ARCHIVE,
        "spam" => ICON_WARN,
        "trash" => ICON_TRASH,
        "starred" => ICON_STAR,
        "all" => ICON_ALL,
        _ => ICON_INBOX,
    }
}

fn render_folder_pill(folder: &str) -> String {
    format!(
        r##"<span class="pill pill-{f}">{icon}<span>{f}</span></span>"##,
        f = esc(folder),
        icon = folder_nav_icon(folder),
    )
}

fn render_thread_card(
    thread: &[db::ThreadItem],
    current_id: i64,
    back_folder: &str,
    back_q: &str,
    back_page: usize,
) -> String {
    if thread.len() <= 1 {
        return String::new();
    }
    let mut html = format!(
        r##"<section class="surface thread-card"><div class="files-head">Conversation ({} messages)</div>"##,
        thread.len()
    );
    for t in thread {
        let cur_cls = if t.id == current_id {
            "thread-row current"
        } else {
            "thread-row"
        };
        html.push_str(&format!(
            r##"<a class="{cur_cls}" href="/msg/{tid}?folder={f}&q={q}&page={p}">{pill}<span class="thread-who">{who}</span><span class="thread-subj">{subj}</span><span class="date">{date}</span></a>"##,
            cur_cls = cur_cls,
            tid = t.id,
            f = back_folder,
            q = back_q,
            p = back_page,
            pill = render_folder_pill(&t.folder),
            who = esc(&clean_display_name(&t.sender)),
            subj = esc(&t.subject),
            date = esc(&t.date_str),
        ));
    }
    html.push_str("</section>");
    html
}

async fn handle_msg(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<i64>,
    Query(params): Query<MsgParams>,
) -> Response {
    let indexing = state.indexing.load(Ordering::Relaxed);
    let db_path = state.db_path.clone();
    let res = tokio::task::spawn_blocking(move || {
        let loc = db::get_message_location(&db_path, id)?;
        let counts = db::get_counts(&db_path)?;
        let thread = match &loc {
            Some(l) => db::get_thread_messages(&db_path, &l.thread_key)?,
            None => Vec::new(),
        };
        let custom_domains = db::list_custom_logo_domain_set(&db_path).unwrap_or_default();
        Ok::<_, rusqlite::Error>((counts, loc, thread, custom_domains))
    })
    .await;

    let (counts, Some(loc), thread, custom_domains) = (match res {
        Ok(Ok(v)) => v,
        _ => return (StatusCode::INTERNAL_SERVER_ERROR, "Database error").into_response(),
    }) else {
        return (StatusCode::NOT_FOUND, "Message not found").into_response();
    };

    let src_path = PathBuf::from(&loc.source_file);
    let m_off = loc.mbox_offset;
    let m_len = loc.mbox_length;

    let rendered = match tokio::task::spawn_blocking(move || {
        let raw = read_raw_slice(&src_path, m_off, m_len)?;
        Ok::<_, std::io::Error>(parse_for_view(&raw))
    })
    .await
    {
        Ok(Ok(r)) => r,
        _ => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Failed reading mbox slice").into_response()
        }
    };

    let back_folder = params.folder.unwrap_or_else(|| loc.folder.clone());
    let back_q = url_encode(&params.q.unwrap_or_default());
    let back_page = params.page.unwrap_or(1);
    let prefer_text = params.view.as_deref() == Some("text");
    let allow_external = params.allow_external == Some(1);
    let allow_qs = if allow_external { "&allow_external=1" } else { "" };
    let back_href = format!("/?folder={}&q={}&page={}", back_folder, back_q, back_page);
    let is_flagged_spam = loc.is_spam || loc.folder == "spam";
    let block_external = is_flagged_spam && !allow_external;

    let mut att_html = String::new();
    if !rendered.attachments.is_empty() {
        att_html.push_str(r##"<div class="atts">"##);
        for a in &rendered.attachments {
            if block_external {
                att_html.push_str(&format!(
                    r##"<span class="att-chip att-blocked" aria-disabled="true" title="Download disabled while external content is blocked ({ct})">{icon}<span class="att-name">{name}</span><span class="att-size">{size}</span><span class="att-blocked-tag">Blocked</span></span>"##,
                    ct = esc(&a.content_type),
                    name = esc(&a.filename),
                    size = format_size(a.size),
                    icon = ICON_CLIP,
                ));
            } else {
                att_html.push_str(&format!(
                    r##"<a class="att-chip" href="/att/{id}/{idx}{qs}" title="{ct}">{icon}<span class="att-name">{name}</span><span class="att-size">{size}</span></a>"##,
                    id = loc.id,
                    idx = a.index,
                    qs = if is_flagged_spam { "?allow_external=1" } else { "" },
                    ct = esc(&a.content_type),
                    name = esc(&a.filename),
                    size = format_size(a.size),
                    icon = ICON_CLIP,
                ));
            }
        }
        att_html.push_str("</div>");
    }

    let thread_html = render_thread_card(&thread, loc.id, &back_folder, &back_q, back_page);

    let (view_switch_item, view_mode_badge) = if rendered.html_body.is_some() {
        let (next_view, next_label, cur_label) = if prefer_text {
            ("html", "Switch to HTML", "Plain text")
        } else {
            ("text", "Switch to Plain", "HTML view")
        };
        let item = format!(
            r##"<a class="more-item" href="/msg/{id}?folder={f}&q={q}&page={p}&view={nv}{al}"><span class="more-left">{icon_switch}<span>{nl}</span></span></a>"##,
            id = loc.id,
            f = back_folder,
            q = back_q,
            p = back_page,
            nv = next_view,
            al = allow_qs,
            icon_switch = ICON_SWITCH,
            nl = next_label,
        );
        let badge = format!(
            r##"<a class="mode-link" href="/msg/{id}?folder={f}&q={q}&page={p}&view={nv}{al}" title="{nl}">{cl}</a>"##,
            id = loc.id,
            f = back_folder,
            q = back_q,
            p = back_page,
            nv = next_view,
            al = allow_qs,
            nl = next_label,
            cl = cur_label,
        );
        (item, badge)
    } else {
        (String::new(), String::new())
    };

    let body_view = if let (Some(html_body), false) = (&rendered.html_body, prefer_text) {
        let safe_html = if block_external {
            filter_remote_urls_html(html_body, true, true)
        } else {
            html_body.clone()
        };
        let blocked_css = if block_external {
            "a[data-blocked-href]{pointer-events:none!important;color:#6b7280!important;text-decoration:line-through!important;cursor:not-allowed!important}a[data-blocked-href]::after{content:\" [link blocked]\";font-size:11px;color:#b45309;font-weight:500}"
        } else {
            ""
        };
        let img_src = if allow_external {
            "data: https: http:"
        } else {
            "data:"
        };
        let csp = format!(
            r##"<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src {img_src};"><style>body{{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;margin:16px;color:#111;line-height:1.55;word-wrap:break-word;overflow-wrap:anywhere}}@media(min-width:640px){{body{{margin:22px 26px}}}}img{{max-width:100%;height:auto}}table{{max-width:100%!important;height:auto!important}}pre,code{{white-space:pre-wrap;word-break:break-word}}{blocked_css}</style>"##,
            img_src = img_src,
            blocked_css = blocked_css
        );
        let combined = format!("{}{}", csp, safe_html);
        format!(
            r##"<div class="frame-wrap"><iframe sandbox="" srcdoc="{}"></iframe></div>"##,
            esc(&combined)
        )
    } else {
        let text = if rendered.plain_text.trim().is_empty() {
            "(Empty message)".to_string()
        } else if block_external {
            defang_plain_urls(&rendered.plain_text)
        } else {
            rendered.plain_text.clone()
        };
        format!(r##"<pre class="plain-body">{}</pre>"##, esc(&text))
    };

    let avatar_html = render_avatar(
        &rendered.sender,
        &clean_display_name(&rendered.sender),
        is_flagged_spam,
        loc.folder != "sent" && loc.auth_verified,
        true,
        state.fetch_logos,
        &custom_domains,
    );
    let force_logo_domain = if is_flagged_spam || !state.fetch_logos {
        None
    } else {
        brands::resolve_logo_root_domain(&rendered.sender)
            .and_then(|d| brands::normalize_custom_logo_domain(&d))
    };
    let avatar_html = match force_logo_domain {
        Some(d) => format!(
            r##"<span class="av-wrap">{avatar}<span class="av-pop" role="tooltip"><span class="av-pop-t">{d}</span><span class="av-pop-s">{note}</span><button type="button" class="btn sm av-pop-btn" data-force-logo="{d}">Load icon</button></span></span>"##,
            avatar = avatar_html,
            d = esc(&d),
            note = if loc.folder != "sent" && loc.auth_verified {
                "Fetch this sender's site icon and remember it for all mail."
            } else {
                "Sender not verified: icon will be saved globally and shown on non-spam mail from this domain."
            },
        ),
        None => avatar_html,
    };
    let cc_row = if rendered.cc.is_empty() {
        String::new()
    } else {
        format!(
            r##"<div class="hdr-line"><span class="hdr-k">Cc</span><span class="hdr-v">{}</span></div>"##,
            esc(&rendered.cc)
        )
    };
    let star_cls = if loc.is_starred {
        "strip-btn star-toggle on"
    } else {
        "strip-btn star-toggle"
    };
    let spam_banner = if is_flagged_spam {
        let reason = if loc.spam_reason.is_empty() {
            "This message was routed to Spam.".to_string()
        } else {
            loc.spam_reason.clone()
        };
        let cur_view = if prefer_text { "text" } else { "html" };
        let external_btn = if allow_external {
            format!(
                r##"<a class="btn ghost spam-action" href="/msg/{id}?folder={f}&q={q}&page={p}&view={v}">{ic}<span>Block external content</span></a>"##,
                id = loc.id,
                f = back_folder,
                q = back_q,
                p = back_page,
                v = cur_view,
                ic = ICON_EYE_OFF,
            )
        } else {
            format!(
                r##"<a class="btn ghost spam-action" href="/msg/{id}?folder={f}&q={q}&page={p}&view={v}&allow_external=1">{ic}<span>Load external content</span></a>"##,
                id = loc.id,
                f = back_folder,
                q = back_q,
                p = back_page,
                v = cur_view,
                ic = ICON_EYE,
            )
        };
        let links_note = if allow_external {
            "External content, remote links, and attachments temporarily enabled for this view (message stays marked as spam)."
        } else {
            "Remote links, forms, attachments, and external media have been automatically disabled."
        };
        let action_btn = if loc.folder == "spam" {
            format!(
                r##"<button type="button" class="btn ghost spam-action" data-move-id="{}" data-move-to="inbox">{ic}<span>Not spam</span></button>"##,
                loc.id,
                ic = ICON_INBOX,
            )
        } else {
            format!(
                r##"<button type="button" class="btn ghost spam-action" data-move-id="{}" data-move-to="spam">{ic}<span>Move to Spam</span></button>"##,
                loc.id,
                ic = ICON_WARN,
            )
        };
        let trust_btn = if !brands::spam_reason_indicates_auth_failure(&loc.spam_reason) {
            brands::extract_sender_email(&rendered.sender)
                .map(|email| {
                    format!(
                        r##"<button type="button" class="btn ghost spam-action" data-trust-id="{id}" title="Always trust {email} across the mailbox">{ic}<span>Trust sender</span></button>"##,
                        id = loc.id,
                        email = esc(&email),
                        ic = ICON_SHIELD_CHECK,
                    )
                })
                .unwrap_or_default()
        } else {
            String::new()
        };
        format!(
            r##"<div class="spam-warn">
  <div class="spam-warn-ic">{icon}</div>
  <div class="spam-warn-body">
    <strong>Be careful with this message</strong>
    <p>{reason}. {links_note}</p>
  </div>
  <div class="spam-warn-actions">{external_btn}{trust_btn}{action_btn}</div>
</div>"##,
            icon = ICON_WARN,
            reason = esc(&reason),
            links_note = links_note,
            external_btn = external_btn,
            trust_btn = trust_btn,
            action_btn = action_btn,
        )
    } else {
        String::new()
    };

    let primary_folder_btn = match loc.folder.as_str() {
        "spam" => format!(
            r##"<button type="button" class="strip-btn" data-move-id="{}" data-move-to="inbox" title="Not spam (Move to Inbox)">{icon_inbox}<span>Not spam</span></button>"##,
            loc.id,
            icon_inbox = ICON_INBOX,
        ),
        "archive" => format!(
            r##"<button type="button" class="strip-btn" data-move-id="{}" data-move-to="inbox" title="Move to Inbox">{icon_inbox}<span>Inbox</span></button>"##,
            loc.id,
            icon_inbox = ICON_INBOX,
        ),
        "trash" => format!(
            r##"<button type="button" class="strip-btn" data-move-id="{}" data-move-to="restore" title="Restore from Trash">{icon_inbox}<span>Restore</span></button>"##,
            loc.id,
            icon_inbox = ICON_INBOX,
        ),
        _ => format!(
            r##"<button type="button" class="strip-btn" data-move-id="{}" data-move-to="archive" title="Archive message">{icon_archive}<span>Archive</span></button>"##,
            loc.id,
            icon_archive = ICON_ARCHIVE,
        ),
    };
    let trash_strip_btn = if loc.folder != "trash" {
        format!(
            r##"<button type="button" class="strip-btn" data-move-id="{}" data-move-to="trash" title="Move to Trash">{icon_trash}<span>Delete</span></button>"##,
            loc.id,
            icon_trash = ICON_TRASH,
        )
    } else {
        format!(
            r##"<button type="button" class="strip-btn danger" data-delete-id="{}" title="Delete permanently">{icon_trash}<span>Delete forever</span></button>"##,
            loc.id,
            icon_trash = ICON_TRASH,
        )
    };
    let spam_more_item = if loc.folder != "spam" {
        format!(
            r##"<button type="button" class="more-item" data-move-id="{}" data-move-to="spam"><span class="more-left">{icon_warn}<span>Move to Spam</span></span></button>"##,
            loc.id,
            icon_warn = ICON_WARN,
        )
    } else {
        String::new()
    };
    let block_more_item = if loc.folder != "sent" {
        brands::extract_sender_email(&rendered.sender)
            .map(|email| {
                format!(
                    r##"<button type="button" class="more-item" data-block-id="{id}" title="Always send {email} to Spam across the mailbox"><span class="more-left">{icon_ban}<span>Block sender</span></span></button>"##,
                    id = loc.id,
                    email = esc(&email),
                    icon_ban = ICON_BAN,
                )
            })
            .unwrap_or_default()
    } else {
        String::new()
    };

    let content = format!(
        r##"<div class="msg-bar" data-open-id="{id}">
  <a id="back-link" class="btn ghost msg-back" href="{back_href}">{icon_left}<span>Back</span><kbd class="kbd">Esc</kbd></a>
  <div class="strip" role="toolbar" aria-label="Message actions">
    <button type="button" class="{star_cls}" data-star-id="{id}" title="Star / Unstar (s)">{icon_star}<span>Star</span></button>
    {primary_folder_btn}
    {trash_strip_btn}
    <button type="button" class="strip-btn" id="more-actions-btn" aria-expanded="false" aria-controls="more-actions-pop" title="More actions">{icon_more}<span>More</span></button>
  </div>
  <div id="more-actions-pop" class="more-pop" hidden>
    {spam_more_item}
    {block_more_item}
    <button type="button" class="more-item" id="view-headers-btn" data-headers-id="{id}" aria-expanded="false" aria-controls="headers-panel">
      <span class="more-left">{icon_headers}<span>View headers</span></span><kbd class="kbd">h</kbd>
    </button>
    {view_switch_item}
    <a class="more-item" href="/raw/{id}">
      <span class="more-left">{icon_dl}<span>Download .eml</span></span>
    </a>
  </div>
</div>

{spam_banner}
{thread_html}

<article class="surface msg-card">
  <div class="msg-head">
    <div class="msg-title-row">
      <div class="msg-title-top">
        {folder_pill}
        {view_mode_badge}
      </div>
      <h1 class="msg-subject">{subject}</h1>
    </div>
    <div class="msg-sender-row">
      {avatar_html}
      <div class="msg-hdrs">
        <div class="hdr-line"><span class="hdr-k">From</span><span class="hdr-v strong">{sender}</span></div>
        <div class="hdr-line"><span class="hdr-k">To</span><span class="hdr-v">{recipients}</span></div>
        {cc_row}
      </div>
      <div class="msg-date">{date}<span class="msg-size">{size}</span></div>
    </div>
  </div>
  {att_html}
</article>

<section id="headers-panel" class="surface headers-card" hidden>
  <div class="headers-head">
    <div class="headers-title">{icon_headers}<span>Message Headers</span></div>
    <div class="headers-tools">
      <button type="button" class="btn ghost sm" id="copy-headers-btn">Copy</button>
      <a class="btn ghost sm" href="/headers/{id}" target="_blank" rel="noopener">Raw</a>
      <button type="button" class="btn ghost sm icon-only" id="close-headers-btn" aria-label="Close headers">{icon_close}</button>
    </div>
  </div>
  <div id="headers-summary" class="headers-summary"></div>
  <pre id="headers-raw" class="headers-raw">Loading headers…</pre>
</section>

{body_view}"##,
        id = loc.id,
        back_href = back_href,
        icon_left = ICON_LEFT,
        star_cls = star_cls,
        icon_star = ICON_STAR,
        primary_folder_btn = primary_folder_btn,
        trash_strip_btn = trash_strip_btn,
        spam_more_item = spam_more_item,
        icon_more = ICON_MORE,
        icon_headers = ICON_HEADERS,
        icon_close = ICON_CLOSE,
        view_switch_item = view_switch_item,
        view_mode_badge = view_mode_badge,
        icon_dl = ICON_DOWNLOAD,
        spam_banner = spam_banner,
        thread_html = thread_html,
        folder_pill = render_folder_pill(&loc.folder),
        subject = esc(&rendered.subject),
        avatar_html = avatar_html,
        sender = esc(&rendered.sender),
        recipients = esc(&rendered.recipients),
        cc_row = cc_row,
        date = esc(&rendered.date_str),
        size = format_size(loc.mbox_length as usize),
        att_html = att_html,
        body_view = body_view,
    );

    Html(page_shell(
        &rendered.subject,
        &back_folder,
        None,
        &counts,
        indexing,
        &state.csrf_token,
        &content,
    ))
    .into_response()
}

async fn handle_headers(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<i64>,
    Query(params): Query<HeadersParams>,
) -> Response {
    let db_path = state.db_path.clone();
    let loc = match tokio::task::spawn_blocking(move || db::get_message_location(&db_path, id))
        .await
    {
        Ok(Ok(Some(l))) => l,
        _ => return (StatusCode::NOT_FOUND, "Message not found").into_response(),
    };

    let src_path = PathBuf::from(&loc.source_file);
    let m_off = loc.mbox_offset;
    let m_len = loc.mbox_length;
    let want_json = params.format.as_deref() == Some("json");

    let res = tokio::task::spawn_blocking(move || {
        let raw = read_raw_slice(&src_path, m_off, m_len)?;
        let raw_headers = extract_raw_headers(&raw);
        let summary = if want_json {
            summarize_headers(&raw)
        } else {
            Vec::new()
        };
        Ok::<_, std::io::Error>((raw_headers, summary))
    })
    .await;

    let (raw_headers, mut summary) = match res {
        Ok(Ok(v)) => v,
        _ => return (StatusCode::INTERNAL_SERVER_ERROR, "Failed reading headers").into_response(),
    };

    if want_json {
        if loc.is_spam || !loc.spam_reason.is_empty() {
            summary.insert(
                0,
                HeaderHighlight {
                    label: "Spam Analysis".to_string(),
                    value: if loc.spam_reason.is_empty() {
                        "Flagged as Spam".to_string()
                    } else {
                        loc.spam_reason
                    },
                    tone: "bad".to_string(),
                },
            );
        }
        return (
            StatusCode::OK,
            Json(json!({
                "raw": raw_headers,
                "summary": summary,
            })),
        )
            .into_response();
    }

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    (StatusCode::OK, headers, raw_headers).into_response()
}

async fn handle_att(
    State(state): State<Arc<AppState>>,
    AxumPath((id, idx)): AxumPath<(i64, usize)>,
    Query(params): Query<MsgParams>,
) -> Response {
    let db_path = state.db_path.clone();
    let loc = match tokio::task::spawn_blocking(move || db::get_message_location(&db_path, id))
        .await
    {
        Ok(Ok(Some(l))) => l,
        _ => return (StatusCode::NOT_FOUND, "Message not found").into_response(),
    };

    let is_flagged_spam = loc.is_spam || loc.folder == "spam";
    if is_flagged_spam && params.allow_external != Some(1) {
        return (
            StatusCode::FORBIDDEN,
            "Attachments are blocked on flagged messages unless external content is allowed",
        )
            .into_response();
    }

    let src_path = PathBuf::from(&loc.source_file);
    let m_off = loc.mbox_offset;
    let m_len = loc.mbox_length;

    let att = match tokio::task::spawn_blocking(move || {
        let raw = read_raw_slice(&src_path, m_off, m_len).ok()?;
        extract_attachment(&raw, idx)
    })
    .await
    {
        Ok(Some(a)) => a,
        _ => return (StatusCode::NOT_FOUND, "Attachment not found").into_response(),
    };

    let safe_name = sanitize_filename(&att.filename);
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&att.content_type)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    if let Ok(cd) = HeaderValue::from_str(&format!(r#"attachment; filename="{}""#, safe_name)) {
        headers.insert(header::CONTENT_DISPOSITION, cd);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );

    (StatusCode::OK, headers, att.data).into_response()
}

async fn handle_raw(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let db_path = state.db_path.clone();
    let loc = match tokio::task::spawn_blocking(move || db::get_message_location(&db_path, id))
        .await
    {
        Ok(Ok(Some(l))) => l,
        _ => return (StatusCode::NOT_FOUND, "Message not found").into_response(),
    };

    let src_path = PathBuf::from(&loc.source_file);
    let m_off = loc.mbox_offset;
    let m_len = loc.mbox_length;

    let raw = match tokio::task::spawn_blocking(move || read_raw_slice(&src_path, m_off, m_len))
        .await
    {
        Ok(Ok(bytes)) => bytes,
        _ => return (StatusCode::INTERNAL_SERVER_ERROR, "Failed reading raw email").into_response(),
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("message/rfc822"),
    );
    if let Ok(cd) = HeaderValue::from_str(&format!(r#"attachment; filename="message_{}.eml""#, id))
    {
        headers.insert(header::CONTENT_DISPOSITION, cd);
    }

    (StatusCode::OK, headers, raw).into_response()
}

fn clean_display_name(raw: &str) -> String {
    let first = raw.split(',').next().unwrap_or(raw).trim();
    if let Some((name, addr)) = first.split_once('<') {
        let name = name.trim().trim_matches('"');
        if !name.is_empty() {
            return name.to_string();
        }
        return addr.trim_end_matches('>').trim().to_string();
    }
    first.to_string()
}

fn render_logo_img(domain: &str, fetch_logos: bool) -> String {
    if !fetch_logos {
        return String::new();
    }
    format!(
        r##"<img class="avatar-logo" src="/api/logo/{d}" alt="" loading="lazy" decoding="async" onload="this.parentNode.classList.add('has-logo')" onerror="this.remove()">"##,
        d = esc(domain),
    )
}

fn render_avatar(
    raw_addr: &str,
    display_name: &str,
    is_spam: bool,
    auth_verified: bool,
    large: bool,
    fetch_logos: bool,
    custom_domains: &HashSet<String>,
) -> String {
    let lg_cls = if large { " lg" } else { "" };
    if is_spam {
        return format!(
            r##"<span class="avatar av-spam{lg}" title="Suspicious / Spam" aria-hidden="true">{svg}</span>"##,
            lg = lg_cls,
            svg = ICON_AV_SPAM,
        );
    }

    let logo_img = brands::logo_lookup_domain_with_custom(
        raw_addr,
        false,
        auth_verified,
        custom_domains,
    )
    .map(|d| render_logo_img(&d, fetch_logos))
    .unwrap_or_default();

    if brands::is_automated_sender(raw_addr) {
        let domain = brands::extract_sender_domain(raw_addr).unwrap_or_default();
        let tip = if domain.is_empty() {
            "Automated sender".to_string()
        } else {
            domain
        };
        return format!(
            r##"<span class="avatar av-service{lg}" title="{tip}" aria-hidden="true">{svg}{img}</span>"##,
            lg = lg_cls,
            tip = esc(&tip),
            svg = ICON_AV_SERVICE,
            img = logo_img,
        );
    }
    let (initials, tone) = avatar_info(display_name);
    format!(
        r##"<span class="avatar av-{tone}{lg}">{initials}{img}</span>"##,
        tone = tone,
        lg = lg_cls,
        initials = esc(&initials),
        img = logo_img,
    )
}

async fn handle_logo(
    State(state): State<Arc<AppState>>,
    AxumPath(domain_raw): AxumPath<String>,
) -> Response {
    let domain = domain_raw.trim().to_ascii_lowercase();
    if !brands::is_valid_public_hostname(&domain) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if brands::is_personal_or_relay_domain(&domain) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let built_in_trusted = brands::is_trusted_company_domain(&domain);
    let custom_trusted = if built_in_trusted {
        false
    } else {
        let db_path = state.db_path.clone();
        let d_custom = domain.clone();
        tokio::task::spawn_blocking(move || db::is_custom_logo_domain(&db_path, &d_custom))
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(false)
    };
    if !built_in_trusted && !custom_trusted {
        return StatusCode::FORBIDDEN.into_response();
    }

    const HIT_TTL_SECS: i64 = 30 * 86_400;
    const MISS_TTL_SECS: i64 = 7 * 86_400;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let db_path = state.db_path.clone();
    let d_check = domain.clone();
    if let Ok(Ok(Some(cached))) =
        tokio::task::spawn_blocking(move || db::get_cached_logo(&db_path, &d_check)).await
    {
        if !cached.data.is_empty() && now.saturating_sub(cached.fetched_at) < HIT_TTL_SECS {
            return logo_image_response(&cached.content_type, cached.data);
        }
        if cached.data.is_empty() && now.saturating_sub(cached.fetched_at) < MISS_TTL_SECS {
            return StatusCode::NOT_FOUND.into_response();
        }
    }

    if !state.fetch_logos {
        return StatusCode::NOT_FOUND.into_response();
    }

    let domain_lock = {
        let mut map = state.logo_locks.lock().await;
        if map.len() > 2048 {
            map.clear();
        }
        map.entry(domain.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    };
    let _guard = domain_lock.lock().await;

    // Re-check SQLite cache after acquiring per-domain lock.
    let db_path = state.db_path.clone();
    let d_recheck = domain.clone();
    if let Ok(Ok(Some(cached))) =
        tokio::task::spawn_blocking(move || db::get_cached_logo(&db_path, &d_recheck)).await
    {
        if !cached.data.is_empty() && now.saturating_sub(cached.fetched_at) < HIT_TTL_SECS {
            return logo_image_response(&cached.content_type, cached.data);
        }
        if cached.data.is_empty() && now.saturating_sub(cached.fetched_at) < MISS_TTL_SECS {
            return StatusCode::NOT_FOUND.into_response();
        }
    }

    let fetched = brands::fetch_site_logo(&domain, custom_trusted).await;
    let db_path = state.db_path.clone();
    let d_store = domain.clone();
    match fetched {
        Some((mime, bytes)) => {
            let bytes_clone = bytes.clone();
            let mime_clone = mime.clone();
            let _ = tokio::task::spawn_blocking(move || {
                db::put_cached_logo(&db_path, &d_store, &mime_clone, &bytes_clone)
            })
            .await;
            logo_image_response(&mime, bytes)
        }
        None => {
            let _ = tokio::task::spawn_blocking(move || {
                db::put_cached_logo(&db_path, &d_store, "", &[])
            })
            .await;
            StatusCode::NOT_FOUND.into_response()
        }
    }
}

/// Desktop hover action: fetch a sender-domain icon on demand, ignoring the trust allowlist and
/// cached misses. On success the domain is authorized globally (`custom_logo_domains`) and the icon
/// cached, so non-spam mail from it shows the logo everywhere. SSRF/raster checks apply in `fetch_site_logo`.
async fn handle_logo_force(
    State(state): State<Arc<AppState>>,
    AxumPath(domain_raw): AxumPath<String>,
) -> Response {
    let Some(domain) = brands::normalize_custom_logo_domain(&domain_raw) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !state.fetch_logos {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some((mime, bytes)) = brands::fetch_site_logo(&domain, true).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let db_path = state.db_path.clone();
    let d = domain.clone();
    let saved = tokio::task::spawn_blocking(move || {
        db::add_custom_logo_domain(&db_path, &d)?;
        db::put_cached_logo(&db_path, &d, &mime, &bytes)
    })
    .await;
    match saved {
        Ok(Ok(_)) => StatusCode::NO_CONTENT.into_response(),
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn logo_image_response(content_type: &str, bytes: Vec<u8>) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(content_type)
            .unwrap_or_else(|_| HeaderValue::from_static("image/png")),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=604800"),
    );
    (StatusCode::OK, headers, bytes).into_response()
}

fn avatar_info(name: &str) -> (String, u8) {
    let mut hash: u32 = 2166136261;
    for b in name.bytes() {
        hash ^= b as u32;
        hash = hash.wrapping_mul(16777619);
    }
    let tone = (hash % 6) as u8;

    let words: Vec<&str> = name
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    let initials = match words.as_slice() {
        [] => "?".to_string(),
        [a] => a.chars().take(2).collect::<String>().to_uppercase(),
        [a, b, ..] => format!(
            "{}{}",
            a.chars().next().unwrap_or('?'),
            b.chars().next().unwrap_or(' ')
        )
        .trim()
        .to_uppercase(),
    };
    (initials, tone)
}

fn format_size(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn sanitize_filename(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '\r' | '\n' | '"' | '/' | '\\' => '_',
            _ => c,
        })
        .collect()
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

// Inline SVGs (zero external assets)
const ICON_LOGO: &str = r##"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 8v13H3V8"/><path d="M1 3h22v5H1z"/><path d="M10 12h4"/></svg>"##;
const ICON_INBOX: &str = r##"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/></svg>"##;
const ICON_SENT: &str = r##"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>"##;
const ICON_ALL: &str = r##"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>"##;
const ICON_STAR: &str = r##"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>"##;
const ICON_SEARCH: &str = r##"<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>"##;
const ICON_SLIDERS: &str = r##"<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/></svg>"##;
const ICON_REFRESH: &str = r##"<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>"##;
const ICON_UPLOAD: &str = r##"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>"##;
const ICON_CLIP: &str = r##"<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m21.44 11.05-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66l-9.2 9.19a2 2 0 0 1-2.83-2.83l8.49-8.48"/></svg>"##;
const ICON_LEFT: &str = r##"<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="15 18 9 12 15 6"/></svg>"##;
const ICON_RIGHT: &str = r##"<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"/></svg>"##;
const ICON_DOWNLOAD: &str = r##"<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>"##;
const ICON_CLOSE: &str = r##"<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>"##;
const ICON_THEME: &str = r##"<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>"##;
const ICON_USER: &str = r##"<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>"##;
const ICON_CAL: &str = r##"<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="18" rx="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/></svg>"##;
const ICON_CHEV: &str = r##"<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>"##;
const ICON_WARN: &str = r##"<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>"##;
const ICON_MENU: &str = r##"<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>"##;
const ICON_HEADERS: &str = r##"<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>"##;
const ICON_TRASH: &str = r##"<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>"##;
const ICON_EDIT: &str = r##"<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>"##;
const ICON_GITHUB: &str = r##"<svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 1.27a11 11 0 0 0-3.48 21.46c.55.09.73-.24.73-.53v-1.85c-3.03.66-3.67-1.45-3.67-1.45-.5-1.29-1.21-1.64-1.21-1.64-.99-.68.07-.67.07-.67 1.09.08 1.67 1.13 1.67 1.13.97 1.66 2.54 1.18 3.16.9.1-.7.38-1.18.69-1.45-2.42-.27-4.96-1.21-4.96-5.38 0-1.19.42-2.16 1.12-2.92-.11-.28-.49-1.39.11-2.89 0 0 .92-.29 3 1.12a10.4 10.4 0 0 1 5.46 0c2.08-1.41 3-1.12 3-1.12.6 1.5.22 2.61.11 2.89.7.76 1.12 1.73 1.12 2.92 0 4.18-2.54 5.1-4.97 5.37.39.34.74 1.01.74 2.04v3.02c0 .29.18.63.74.52A11 11 0 0 0 12 1.27Z"/></svg>"##;
const ICON_EXT: &str = r##"<svg class="gh-ext" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="7" y1="17" x2="17" y2="7"/><polyline points="7 7 17 7 17 17"/></svg>"##;
const ICON_MORE: &str = r##"<svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><circle cx="5" cy="12" r="2"/><circle cx="12" cy="12" r="2"/><circle cx="19" cy="12" r="2"/></svg>"##;
const ICON_SWITCH: &str = r##"<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="17 1 21 5 17 9"/><path d="M3 11V9a4 4 0 0 1 4-4h14"/><polyline points="7 23 3 19 7 15"/><path d="M21 13v2a4 4 0 0 1-4 4H3"/></svg>"##;
const ICON_CHEVS_LEFT: &str = r##"<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="11 17 6 12 11 7"/><polyline points="18 17 13 12 18 7"/></svg>"##;
const ICON_AV_SERVICE: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="3"/><path d="m4 8 8 5 8-5"/></svg>"##;
const ICON_ARCHIVE: &str = r##"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="21 8 21 21 3 21 3 8"/><rect x="1" y="3" width="22" height="5"/><line x1="10" y1="12" x2="14" y2="12"/></svg>"##;
const ICON_CHECK: &str = r##"<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>"##;
const ICON_GLOBE: &str = r##"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>"##;
const ICON_SHIELD_CHECK: &str = r##"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.2 7.5 9.5 4.3-1.3 7.5-4.9 7.5-9.5V6L12 3Z"/><polyline points="9 12 11 14 15 10"/></svg>"##;
const ICON_BAN: &str = r##"<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="5.6" y1="5.6" x2="18.4" y2="18.4"/></svg>"##;
const ICON_EYE: &str = r##"<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>"##;
const ICON_EYE_OFF: &str = r##"<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>"##;
const ICON_AV_SPAM: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.2 7.5 9.5 4.3-1.3 7.5-4.9 7.5-9.5V6L12 3Z"/><line x1="12" y1="8.5" x2="12" y2="12.5"/><line x1="12" y1="15.8" x2="12.01" y2="15.8"/></svg>"##;

const CSS: &str = r##"
:root{
  color-scheme:dark;
  --bg:#000000;
  --bg-glow:radial-gradient(ellipse 85% 40% at 50% -10%, rgba(99,102,241,.18), transparent 72%);
  --side:rgba(10,10,13,.92);
  --surface:rgba(16,16,20,.84);
  --surface-solid:#121216;
  --surface-hover:rgba(255,255,255,.045);
  --border:rgba(255,255,255,.085);
  --border-strong:rgba(255,255,255,.17);
  --text:#ededed;
  --text-2:#a1a1aa;
  --text-3:#71717a;
  --accent:#6366f1;
  --accent-light:#a5b4fc;
  --accent-soft:rgba(99,102,241,.15);
  --pill-bg:rgba(255,255,255,.06);
  --search-bg:rgba(22,22,27,.92);
  --search-text:#ededed;
  --search-muted:#8e8e9a;
  --search-border:rgba(255,255,255,.14);
  --search-hover:rgba(255,255,255,.08);
  --search-shadow:0 1px 0 rgba(255,255,255,.05) inset, 0 8px 24px -10px rgba(0,0,0,.78);
  --shadow:0 1px 0 rgba(255,255,255,.04) inset, 0 18px 40px -24px rgba(0,0,0,.92);
  --pop-shadow:0 20px 50px -12px rgba(0,0,0,.82), 0 0 0 1px rgba(255,255,255,.1);
  --mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
  --sans:-apple-system,BlinkMacSystemFont,"Inter","SF Pro Text","Segoe UI",Roboto,sans-serif;
}
html[data-theme="light"]{
  color-scheme:light;
  --bg:#f5f6f8;
  --bg-glow:radial-gradient(ellipse 85% 40% at 50% -10%, rgba(99,102,241,.10), transparent 72%);
  --side:rgba(255,255,255,.94);
  --surface:rgba(255,255,255,.96);
  --surface-solid:#ffffff;
  --surface-hover:rgba(0,0,0,.03);
  --border:rgba(0,0,0,.085);
  --border-strong:rgba(0,0,0,.17);
  --text:#09090b;
  --text-2:#52525b;
  --text-3:#71717a;
  --accent:#4f46e5;
  --accent-light:#4f46e5;
  --accent-soft:rgba(79,70,229,.10);
  --pill-bg:rgba(0,0,0,.05);
  --search-bg:#ffffff;
  --search-text:#111827;
  --search-muted:#5f6368;
  --search-border:rgba(0,0,0,.09);
  --search-hover:rgba(0,0,0,.06);
  --search-shadow:0 2px 10px rgba(0,0,0,.07), 0 1px 2px rgba(0,0,0,.05);
  --shadow:0 1px 2px rgba(0,0,0,.04), 0 14px 32px -20px rgba(0,0,0,.12);
  --pop-shadow:0 16px 40px -10px rgba(0,0,0,.18), 0 0 0 1px rgba(0,0,0,.08);
}

*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
[hidden]{display:none !important}
html{min-height:100%}
body{
  margin:0;
  min-height:100dvh;
  font-family:var(--sans);
  background:var(--bg);
  background-image:var(--bg-glow);
  background-attachment:fixed;
  color:var(--text);
  display:flex;
  flex-direction:column;
  -webkit-font-smoothing:antialiased;
  -moz-osx-font-smoothing:grayscale;
}
body.drawer-open{overflow:hidden}
a{color:inherit;text-decoration:none}
button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible{
  outline:2px solid var(--accent);outline-offset:2px;
}
.mono{font-family:var(--mono);font-variant-numeric:tabular-nums}

/* Sticky Top Navbar (Proton Mail Pattern: Search in Top Navbar on Desktop + Compact Header/Tabs on Mobile) */
.m-header{
  position:sticky;top:0;z-index:45;width:100%;
  display:flex;flex-direction:column;
  background:var(--side);
  backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);
  border-bottom:1px solid var(--border);
}
.m-header-top{
  display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;
  padding:calc(8px + env(safe-area-inset-top)) 10px 8px;
}
.m-header-left{order:1;display:flex;align-items:center;gap:6px;min-width:0;flex:1;overflow:hidden}
.nav-search-slot{order:3;flex-basis:100%;width:100%;padding:2px 2px 0}
.nav-search-slot.mob-hide{display:none}
.d-only{display:none}
.m-only{display:inline}
.app-shell{display:flex;flex-direction:column;width:100%;flex:1;min-width:0}
.icon-btn{
  width:34px;height:34px;border-radius:9px;border:1px solid transparent;
  background:transparent;color:var(--text-2);display:grid;place-items:center;cursor:pointer;flex-shrink:0;
  transition:background .14s ease,color .14s ease,border-color .14s ease;
}
.icon-btn:hover,.icon-btn:active{background:var(--surface-hover);color:var(--text);border-color:var(--border)}
.m-brand{display:flex;align-items:center;gap:7px;min-width:0;overflow:hidden}
.brand-emblem{
  width:28px;height:28px;border-radius:8px;display:grid;place-items:center;flex-shrink:0;
  background:linear-gradient(145deg,#818cf8 0%,#4f46e5 55%,#312e81 100%);color:#fff;
  border:1px solid rgba(255,255,255,.28);
  box-shadow:inset 0 1px 1px rgba(255,255,255,.45),0 6px 16px -4px rgba(99,102,241,.58);
}
.brand-emblem svg{width:13px;height:13px}
.brand-name-grad{
  font-size:15px;font-weight:700;letter-spacing:-.03em;line-height:1.1;
  background:linear-gradient(180deg,#ffffff 30%,#c7d2fe 100%);
  -webkit-background-clip:text;-webkit-text-fill-color:transparent;
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
}
html[data-theme="light"] .brand-name-grad{
  background:linear-gradient(180deg,#09090b 30%,#3730a3 100%);
  -webkit-background-clip:text;-webkit-text-fill-color:transparent;
}
.m-brand .brand-name-grad{font-size:14px}
.mob-stat-chip{
  display:none;align-items:center;gap:4px;flex-shrink:0;
  padding:2px 6px;border-radius:999px;
  background:var(--pill-bg);border:1px solid var(--border);
  font-family:var(--mono);font-size:9.5px;font-weight:600;line-height:1;color:var(--text-2);
  font-variant-numeric:tabular-nums;
}
.mob-stat-chip svg{width:10px;height:10px;flex-shrink:0;stroke-width:2.1;opacity:.85}
.mob-stat-chip.busy{
  background:var(--accent-soft);border-color:rgba(99,102,241,.4);color:var(--accent-light);
}
@media(min-width:340px){
  .m-header-top{padding:calc(8px + env(safe-area-inset-top)) 12px 8px;gap:8px}
  .m-header-left{gap:8px}
  .icon-btn{width:38px;height:38px;border-radius:10px}
  .m-brand{gap:8px}
  .m-brand .brand-name-grad{font-size:15px}
  .mob-stat-chip{display:inline-flex}
}

/* Drawer Backdrop & Sidebar (Mobile/Tablet Slide-Over Drawer -> Desktop Collapsible Rail, Same Shared Layout) */
.drawer-backdrop{
  position:fixed;inset:0;z-index:65;
  background:rgba(0,0,0,.58);backdrop-filter:blur(4px);-webkit-backdrop-filter:blur(4px);
}
aside{
  position:fixed;top:0;bottom:0;left:0;z-index:70;
  width:228px;max-width:84vw;
  background:var(--surface-solid);
  border-right:1px solid var(--border);
  padding:calc(16px + env(safe-area-inset-top)) 12px calc(16px + env(safe-area-inset-bottom));
  display:flex;flex-direction:column;justify-content:space-between;gap:12px;
  overflow-y:auto;overscroll-behavior:contain;
  transform:translateX(-105%);
  transition:transform .26s cubic-bezier(.16,1,.3,1);
}
aside.open{transform:translateX(0);box-shadow:16px 0 48px rgba(0,0,0,.55)}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}

.rail-head{
  display:flex;align-items:center;justify-content:space-between;gap:6px;
  padding:0 6px 8px 10px;
}
.rail-head-lbl{
  font-size:11px;font-weight:600;letter-spacing:.05em;text-transform:uppercase;
  color:var(--text-3);white-space:nowrap;
}
.rail-toggle,.drawer-close{
  width:28px;height:28px;border-radius:8px;border:1px solid transparent;
  background:transparent;color:var(--text-3);display:grid;place-items:center;cursor:pointer;flex-shrink:0;
  transition:background .14s ease,color .14s ease,border-color .14s ease,transform .2s ease;
}
.rail-toggle{display:none}
.rail-toggle:hover,.drawer-close:hover{background:var(--surface-hover);color:var(--text);border-color:var(--border)}
html.rail-collapsed .rail-toggle svg{transform:rotate(180deg)}
.nav{display:flex;flex-direction:column;gap:3px}
.nav a{
  position:relative;
  display:flex;align-items:center;justify-content:space-between;
  min-height:38px;padding:8px 10px;border-radius:9px;font-size:13.5px;font-weight:500;
  color:var(--text-2);border:1px solid transparent;
  transition:background .15s ease,color .15s ease,border-color .15s ease;
}
.nav-left{display:flex;align-items:center;gap:10px;min-width:0}
.nav-lbl{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.rail-mini-cnt{
  display:none;position:absolute;top:3px;right:3px;
  min-width:16px;height:15px;padding:0 4px;border-radius:999px;
  background:var(--pill-bg);border:1px solid var(--border-strong);color:var(--text-2);
  font-family:var(--mono);font-size:9px;font-weight:700;line-height:13px;text-align:center;
}
.nav a.active .rail-mini-cnt{background:var(--accent);border-color:var(--accent);color:#fff}
.nav a:hover{background:var(--surface-hover);color:var(--text)}
.nav a.active{
  background:var(--surface);color:var(--text);border-color:var(--border-strong);
  box-shadow:0 1px 0 rgba(255,255,255,.04) inset;
}
.nav-count{
  font-family:var(--mono);font-size:11px;font-variant-numeric:tabular-nums;
  color:var(--text-3);background:var(--pill-bg);padding:2px 7px;border-radius:999px;
}
.nav a.active .nav-count{color:var(--text)}

.side-foot{
  display:flex;flex-direction:column;gap:8px;
  padding-top:12px;border-top:1px solid var(--border);
}
.side-actions{display:flex;gap:6px}
.side-actions form{flex:1}
.side-actions button{width:100%}
.btn.full{width:100%}
.gh-pill{
  display:flex;align-items:center;justify-content:space-between;gap:8px;
  width:100%;min-height:38px;padding:6px 10px 6px 11px;border-radius:10px;
  font-size:13px;font-weight:500;color:var(--text-2);
  border:1px solid var(--border);
  background:linear-gradient(180deg, rgba(255,255,255,.04), rgba(255,255,255,.012));
  transition:border-color .16s ease,background .16s ease,color .16s ease,box-shadow .16s ease,transform .12s ease;
}
html[data-theme="light"] .gh-pill{
  background:linear-gradient(180deg, rgba(0,0,0,.025), rgba(0,0,0,.008));
}
.gh-pill:hover{
  color:var(--text);border-color:rgba(99,102,241,.48);
  background:linear-gradient(180deg, rgba(99,102,241,.13), rgba(99,102,241,.04));
  box-shadow:0 6px 18px -8px rgba(99,102,241,.5);
}
.gh-pill:active{transform:scale(.98)}
.gh-left{display:flex;align-items:center;gap:8px;min-width:0}
.gh-right{display:flex;align-items:center;gap:5px;flex-shrink:0}
.gh-ver{
  font-family:var(--mono);font-size:10.5px;font-weight:600;line-height:1;
  color:#a5b4fc;background:var(--accent-soft);
  border:1px solid rgba(99,102,241,.32);
  padding:3px 7px;border-radius:999px;
}
html[data-theme="light"] .gh-ver{color:#4338ca;border-color:rgba(79,70,229,.28)}
.gh-ext{color:var(--text-3);transition:transform .16s ease,color .16s ease}
.gh-pill:hover .gh-ext{color:var(--text);transform:translate(1px,-1px)}
.theme-badge{
  font-family:var(--mono);font-size:10px;font-weight:600;line-height:1;
  color:var(--text-3);background:var(--pill-bg);border:1px solid var(--border);
  padding:2.5px 6px;border-radius:999px;
}

/* Main */
main{
  position:relative;z-index:1;
  width:100%;flex:1;min-width:0;
  padding:12px 12px calc(28px + env(safe-area-inset-bottom));
  max-width:1240px;margin:0 auto;
}

/* Gmail-style Pill Search Bar (in Top Navbar on desktop, compact under header on mobile list) */
.search-shell{position:relative;width:100%;max-width:760px;margin:0}
.chips-wrap{position:relative;margin-bottom:14px}
.g-search{
  display:flex;align-items:center;
  height:42px;
  background:var(--search-bg);
  color:var(--search-text);
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  border-radius:9999px;
  padding:0 6px 0 8px;
  border:1px solid var(--search-border);
  box-shadow:var(--search-shadow);
  transition:box-shadow .18s ease, border-color .18s ease, background .18s ease;
}
.g-search:focus-within{
  border-color:rgba(99,102,241,.6);
  box-shadow:0 6px 24px rgba(0,0,0,.22), 0 0 0 3px var(--accent-soft);
}
.g-search-ic,.g-filter-btn,.pill-clear{
  width:38px;height:38px;border-radius:50%;border:0;background:transparent;
  color:var(--search-muted);display:grid;place-items:center;cursor:pointer;flex-shrink:0;
  transition:background .14s ease, color .14s ease;
}
.g-search-ic:hover,.g-filter-btn:hover,.pill-clear:hover{
  background:var(--search-hover);color:var(--search-text);
}
.g-filter-btn.open{background:var(--accent-soft);color:var(--accent)}
#search-input{
  flex:1;min-width:0;height:100%;border:0;outline:none;background:transparent;
  color:var(--search-text);font-size:16px;font-family:var(--sans);padding:0 6px;
}
#search-input:focus-visible{outline:none}
#search-input::placeholder{color:var(--search-muted)}
#search-input::-webkit-search-cancel-button{display:none}

/* Popovers (Suggestions + Advanced Search) */
.popover{
  position:absolute;top:54px;left:0;right:0;z-index:40;
  background:var(--surface-solid);
  border:1px solid var(--border-strong);
  border-radius:16px;
  box-shadow:var(--pop-shadow);
  overflow:hidden;
  max-height:76dvh;overflow-y:auto;
}
.sug-sec{padding:6px 0;border-bottom:1px solid var(--border)}
.sug-sec:last-child{border-bottom:0}
.sug-lbl{
  font-size:10.5px;font-weight:600;text-transform:uppercase;letter-spacing:.05em;
  color:var(--text-3);padding:6px 16px 4px;
}
.sug-item{
  display:flex;align-items:center;justify-content:space-between;gap:10px;
  width:100%;min-height:42px;border:0;background:transparent;color:var(--text);
  padding:9px 16px;text-align:left;cursor:pointer;font-size:14px;font-family:var(--sans);
  transition:background .1s ease;
}
.sug-item:hover,.sug-item.sel{background:var(--surface-hover)}
.sug-main{display:flex;align-items:center;gap:10px;min-width:0;overflow:hidden}
.sug-ic{color:var(--text-3);display:flex;flex-shrink:0}
.sug-txt{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sug-sub{font-size:12px;color:var(--text-3);font-family:var(--mono);flex-shrink:0}

/* Advanced Search Panel */
.adv-panel{padding:16px}
.adv-head{
  display:flex;align-items:center;justify-content:space-between;
  font-size:14px;font-weight:600;letter-spacing:-.01em;margin-bottom:12px;
}
.adv-x{
  width:34px;height:34px;border-radius:9px;border:0;background:transparent;
  color:var(--text-2);display:grid;place-items:center;cursor:pointer;
}
.adv-x:hover{background:var(--pill-bg);color:var(--text)}
.adv-grid{display:flex;flex-direction:column;gap:10px}
.adv-row{display:grid;grid-template-columns:1fr;gap:4px;font-size:13px}
.adv-row > span{color:var(--text-2);font-weight:500}
.adv-row input[type="text"],.adv-row input[type="number"],.adv-row input[type="date"],.adv-row select{
  width:100%;padding:9px 10px;border-radius:9px;
  border:1px solid var(--border);background:var(--bg);color:var(--text);
  font-size:16px;font-family:var(--sans);outline:none;
}
.adv-row input:focus,.adv-row select:focus{border-color:var(--accent);box-shadow:0 0 0 2px var(--accent-soft)}
.adv-inline{display:flex;align-items:center;gap:8px}
.adv-inline input,.adv-inline select{flex:1;min-width:0}
.adv-sep{color:var(--text-3);font-size:12px}
.adv-check{display:inline-flex;align-items:center;gap:8px;cursor:pointer;color:var(--text);min-height:36px}
.adv-foot{display:flex;justify-content:flex-end;gap:8px;margin-top:16px;padding-top:12px;border-top:1px solid var(--border)}

/* Quick-Filter Search Chips (horizontally scrollable on mobile without clipping popovers) */
.chips-bar{
  display:flex;align-items:center;gap:7px;
  flex-wrap:nowrap;overflow-x:auto;scrollbar-width:none;-webkit-overflow-scrolling:touch;
  margin-top:0;padding:2px 2px;
}
.chips-bar::-webkit-scrollbar{display:none}
.chip{
  display:inline-flex;align-items:center;gap:6px;flex-shrink:0;white-space:nowrap;
  min-height:34px;padding:6px 12px;border-radius:999px;font-size:12.5px;font-weight:500;
  font-family:var(--sans);cursor:pointer;
  background:var(--surface);color:var(--text-2);border:1px solid var(--border);
  transition:background .14s ease,border-color .14s ease,color .14s ease;
}
.chip:hover{background:var(--surface-hover);color:var(--text);border-color:var(--border-strong)}
.chip.active{
  background:var(--accent-soft);color:#a5b4fc;border-color:rgba(99,102,241,.45);
}
html[data-theme="light"] .chip.active{color:#4338ca;border-color:rgba(79,70,229,.4)}

.mini-pop{
  position:absolute;top:42px;left:0;right:0;z-index:38;
  background:var(--surface-solid);border:1px solid var(--border-strong);
  border-radius:12px;box-shadow:var(--pop-shadow);padding:10px;
}
.mini-pop input{
  width:100%;padding:9px 12px;border-radius:8px;
  border:1px solid var(--border);background:var(--bg);color:var(--text);
  font-size:16px;outline:none;
}
.mini-pop input:focus{border-color:var(--accent)}
.mini-pop.menu{padding:4px;display:flex;flex-direction:column}
.mini-pop.menu button{
  border:0;background:transparent;color:var(--text);text-align:left;
  min-height:40px;padding:8px 12px;border-radius:8px;font-size:14px;cursor:pointer;font-family:var(--sans);
}
.mini-pop.menu button:hover{background:var(--surface-hover)}

.list-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px;padding:0 2px;min-height:34px}
.list-head[hidden],.bulk-bar[hidden]{display:none !important}
.list-head-l{display:flex;align-items:center;gap:6px;min-width:0}
.list-head-r{display:flex;align-items:center;gap:10px;flex-shrink:0}
.list-head h1{margin:0;font-size:18px;font-weight:600;letter-spacing:-.025em}
.bulk-bar{
  display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;
  padding:8px 10px;margin-bottom:10px;border-radius:12px;
  background:var(--surface);border:1px solid rgba(99,102,241,.42);
  box-shadow:var(--shadow);
}
.bulk-left{order:1;display:flex;align-items:center;gap:6px;min-width:0}
.bulk-clear{order:2;margin-left:auto;width:32px;min-height:32px;padding:0;flex-shrink:0}
.bulk-count{font-family:var(--mono);font-size:12px;font-weight:600;color:var(--text);white-space:nowrap}
.bulk-actions{
  order:3;flex:1 0 100%;width:100%;min-width:0;
  display:grid;grid-template-columns:repeat(auto-fit,minmax(124px,1fr));gap:6px;
}
.bulk-btn{
  display:inline-flex;align-items:center;justify-content:center;gap:6px;
  width:100%;min-width:0;max-width:100%;overflow:hidden;min-height:36px;padding:6px 10px;border-radius:8px;
  font-size:12.5px;font-weight:500;font-family:var(--sans);cursor:pointer;white-space:nowrap;
  background:var(--pill-bg);color:var(--text);border:1px solid var(--border);
  transition:background .12s ease,border-color .12s ease,color .12s ease;
}
.bulk-btn span{overflow:hidden;text-overflow:ellipsis}
.bulk-btn svg{width:13px;height:13px;flex-shrink:0}
.bulk-btn[data-batch-action="unstar"] svg{fill:#f59e0b;stroke:#f59e0b}
.bulk-btn:hover{background:var(--surface-hover);border-color:var(--border-strong)}
.bulk-btn.danger{color:#fca5a5;border-color:rgba(248,113,113,.3)}
.bulk-btn.danger:hover{background:rgba(239,68,68,.14);border-color:rgba(248,113,113,.5)}
html[data-theme="light"] .bulk-btn.danger{color:#dc2626;border-color:rgba(220,38,38,.25)}
.row-chk{
  width:28px;height:32px;border:0;background:transparent;padding:0;
  display:grid;place-items:center;cursor:pointer;flex-shrink:0;margin-top:-2px;border-radius:8px;
}
.list-head .row-chk,.bulk-left .row-chk{margin-top:0;height:28px}
.chk-box{
  width:16px;height:16px;border-radius:5px;border:1.5px solid var(--border-strong);
  display:grid;place-items:center;color:transparent;background:transparent;
  transition:background .12s ease,border-color .12s ease,color .12s ease;
}
.row-chk:hover .chk-box{border-color:var(--accent)}
.row.selected{background:var(--accent-soft);box-shadow:inset 2px 0 0 var(--accent)}
.row.selected .chk-box,.row-chk.checked .chk-box{background:var(--accent);border-color:var(--accent);color:#fff}
.row.ctx-target{background:var(--surface-hover);box-shadow:inset 2px 0 0 var(--accent)}
.ctx-menu[hidden],.ctx-head[hidden]{display:none !important}
.ctx-menu{
  position:fixed;top:0;left:0;z-index:90;min-width:196px;max-width:calc(100vw - 16px);
  background:var(--surface-solid);border:1px solid var(--border-strong);border-radius:12px;
  box-shadow:var(--pop-shadow);padding:5px;display:flex;flex-direction:column;gap:2px;
}
.ctx-head{
  padding:5px 10px 6px;margin-bottom:2px;border-bottom:1px solid var(--border);
  font-family:var(--mono);font-size:11px;font-weight:600;color:var(--text-3);white-space:nowrap;
}
.ctx-items{display:flex;flex-direction:column;gap:2px}
.ctx-item{
  display:flex;align-items:center;gap:9px;width:100%;min-height:36px;
  border:0;background:transparent;color:var(--text);font-family:var(--sans);font-size:13px;font-weight:500;
  padding:6px 10px;border-radius:8px;cursor:pointer;text-align:left;white-space:nowrap;
  transition:background .12s ease,color .12s ease;
}
.ctx-item svg{width:14px;height:14px;flex-shrink:0}
.ctx-item[data-batch-action="unstar"] svg{fill:#f59e0b;stroke:#f59e0b}
.ctx-item:hover{background:var(--surface-hover)}
.ctx-item:focus-visible{background:var(--accent-soft);outline:2px solid var(--accent);outline-offset:-2px}
.ctx-item:disabled{opacity:.55;cursor:default}
.ctx-item.danger{color:#fca5a5}
.ctx-item.danger:hover,.ctx-item.danger:focus-visible{background:rgba(239,68,68,.14)}
html[data-theme="light"] .ctx-item.danger{color:#dc2626}
html[data-theme="light"] .ctx-item.danger:hover,html[data-theme="light"] .ctx-item.danger:focus-visible{background:rgba(220,38,38,.08)}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:16px;flex-wrap:wrap}
.topbar-title{display:flex;align-items:baseline;gap:10px}
.topbar-actions{display:grid;grid-template-columns:repeat(auto-fit,minmax(0,1fr));gap:8px;width:100%}
.topbar-actions .btn,.topbar-actions form{width:100%}
.topbar h1{margin:0;font-size:20px;font-weight:600;letter-spacing:-.03em}
.count-sub{font-family:var(--mono);font-size:12px;color:var(--text-3);font-variant-numeric:tabular-nums}

/* Surface & List */
.surface{
  position:relative;z-index:1;
  background:var(--surface);
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  border:1px solid var(--border);border-radius:14px;box-shadow:var(--shadow);overflow:hidden;
}

.banner{
  display:flex;align-items:center;gap:10px;
  padding:12px 16px;font-size:13px;color:var(--text);
  background:var(--accent-soft);border-bottom:1px solid var(--border);
}
.pulse{width:8px;height:8px;border-radius:50%;background:var(--accent);animation:pulse 1.2s infinite;flex-shrink:0}

/* Mobile-first Email Rows */
.row{
  display:flex;align-items:flex-start;gap:4px;
  padding:10px 10px 10px 6px;
  border-bottom:1px solid var(--border);
  transition:background .12s ease;
}
.row:last-child{border-bottom:0}
.row:hover,.row:active,.row.kbd-sel{background:var(--surface-hover)}
.row.kbd-sel{box-shadow:inset 2px 0 0 var(--accent)}

.star-btn{
  width:36px;height:36px;border-radius:9px;border:0;background:transparent;
  color:var(--text-3);display:none;place-items:center;cursor:pointer;flex-shrink:0;
  margin-top:-4px;
  transition:color .14s ease, background .14s ease;
}
@media(min-width:360px){
  .row{padding:11px 12px 11px 6px}
  .star-btn{display:grid}
}
.star-btn:hover{background:var(--pill-bg);color:#f59e0b}
.star-btn.on,.star-toggle.on{color:#f59e0b}
.star-btn.on svg,.star-toggle.on svg{fill:#f59e0b;stroke:#f59e0b}

.row-link{
  flex:1;min-width:0;
  display:grid;grid-template-columns:minmax(0,1fr);
  gap:4px 10px;align-items:center;
}
.who{grid-column:1 / -1;grid-row:1;display:flex;align-items:center;gap:7px;min-width:0}
.who-name{font-size:14px;font-weight:600;color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
.to-tag{
  font-family:var(--mono);font-size:10px;text-transform:uppercase;
  color:var(--text-3);border:1px solid var(--border);padding:1px 5px;border-radius:4px;flex-shrink:0;
}

.avatar{
  position:relative;
  width:24px;height:24px;border-radius:7px;flex-shrink:0;display:grid;place-items:center;
  font-size:10px;font-weight:600;letter-spacing:-.02em;
  border:1px solid rgba(255,255,255,.11);overflow:hidden;
}
@media(min-width:360px){
  .who{gap:8px}
  .avatar{width:28px;height:28px;border-radius:8px;font-size:10.5px}
}
.avatar.lg{width:38px;height:38px;border-radius:10px;font-size:13px}
.avatar svg{width:15px;height:15px;display:block;transition:opacity .16s ease}
.avatar.lg svg{width:20px;height:20px}
.avatar-logo{
  position:absolute;inset:0;width:100%;height:100%;object-fit:contain;padding:0;
  opacity:0;transition:opacity .16s ease;pointer-events:none;
}
.avatar.has-logo{
  background:transparent !important;color:transparent !important;
  border-color:transparent !important;
  box-shadow:none !important;
}
.av-wrap{position:relative;display:inline-flex;flex-shrink:0}
.av-pop{display:none}
@media(hover:hover) and (min-width:900px){
  .av-wrap:hover .av-pop,.av-wrap:focus-within .av-pop{
    display:flex;flex-direction:column;gap:6px;position:absolute;top:calc(100% + 6px);left:0;z-index:50;
    min-width:220px;padding:10px;border-radius:12px;background:var(--surface-solid);
    border:1px solid var(--border-strong);box-shadow:var(--pop-shadow);
  }
  .av-wrap::after{content:"";position:absolute;left:0;right:0;top:100%;height:8px}
  .avatar.has-logo + .av-pop{display:none !important}
}
.av-pop-t{font-family:var(--mono);font-size:12px;font-weight:600;color:var(--text)}
.av-pop-s{font-size:12px;color:var(--text-3);line-height:1.4}
.av-pop-btn[disabled]{opacity:.6}
.avatar.has-logo svg{opacity:0}
.avatar.has-logo .avatar-logo{opacity:1}
.av-0,.av-1,.av-2,.av-3,.av-4,.av-5{
  background:#27272c;color:#d4d4d8;border-color:rgba(255,255,255,.10);
}
.avatar.av-service{
  background:#27272c;color:#a1a1aa;border-color:rgba(255,255,255,.10);
}
.avatar.av-spam{
  background:rgba(239,68,68,.18);color:#fca5a5;border-color:rgba(248,113,113,.32);
}
html[data-theme="light"] .avatar{
  border-color:rgba(0,0,0,.09);
}
html[data-theme="light"] .av-0,
html[data-theme="light"] .av-1,
html[data-theme="light"] .av-2,
html[data-theme="light"] .av-3,
html[data-theme="light"] .av-4,
html[data-theme="light"] .av-5{
  background:#e4e4e7;color:#3f3f46;border-color:rgba(0,0,0,.08);
}
html[data-theme="light"] .avatar.av-service{
  background:#e4e4e7;color:#52525b;border-color:rgba(0,0,0,.08);
}
html[data-theme="light"] .avatar.av-spam{
  background:#fee2e2;color:#dc2626;border-color:rgba(220,38,38,.25);
}

.meta-col{grid-column:1 / -1;grid-row:3;display:flex;align-items:center;justify-content:flex-start;gap:6px;padding-top:2px}
.clip{color:var(--text-3);display:flex}
.date{font-family:var(--mono);font-size:11px;color:var(--text-3);font-variant-numeric:tabular-nums;white-space:nowrap}

.content-col{
  grid-column:1 / -1;grid-row:2;
  display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 7px;min-width:0;
}
@media(min-width:440px){
  .row-link{grid-template-columns:minmax(0,1fr) auto}
  .who{grid-column:1}
  .meta-col{grid-column:2;grid-row:1;justify-content:flex-end;padding-top:0}
}
.subj{
  font-size:13.5px;font-weight:500;color:var(--text);
  max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;
}
.snip{
  flex-basis:100%;font-size:12.5px;color:var(--text-3);
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap;
}

.pill{
  display:inline-flex;align-items:center;gap:4px;white-space:nowrap;
  font-family:var(--mono);font-size:10.5px;text-transform:capitalize;
  padding:2px 8px;border-radius:999px;border:1px solid var(--border);
  background:var(--pill-bg);color:var(--text-2);flex-shrink:0;
}
.pill svg{width:11px;height:11px;flex-shrink:0}
.pill-inbox{border-color:rgba(99,102,241,.35);color:#a5b4fc;background:rgba(99,102,241,.1)}
.pill-sent{border-color:rgba(16,185,129,.35);color:#6ee7b7;background:rgba(16,185,129,.1)}
.pill-archive{border-color:rgba(56,189,248,.35);color:#7dd3fc;background:rgba(56,189,248,.1)}
.pill-spam{border-color:rgba(245,158,11,.45);color:#fcd34d;background:rgba(245,158,11,.12)}
.pill-trash{border-color:rgba(248,113,113,.38);color:#fca5a5;background:rgba(239,68,68,.12)}
html[data-theme="light"] .pill-inbox{color:#4338ca}
html[data-theme="light"] .pill-sent{color:#047857}
html[data-theme="light"] .pill-archive{color:#0369a1}
html[data-theme="light"] .pill-spam{color:#b45309;border-color:rgba(217,119,6,.35);background:rgba(245,158,11,.12)}
html[data-theme="light"] .pill-trash{color:#b91c1c;border-color:rgba(220,38,38,.3);background:rgba(220,38,38,.1)}

.spam-warn{
  display:flex;align-items:flex-start;gap:12px;flex-wrap:wrap;
  padding:14px 16px;margin-bottom:14px;border-radius:14px;
  border:1px solid rgba(245,158,11,.42);
  background:rgba(245,158,11,.1);
  color:var(--text);
}
.spam-warn-body{flex:1;min-width:200px}
.spam-warn-actions{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px;width:100%}
.spam-action{width:100%}
.spam-warn-ic{
  width:32px;height:32px;border-radius:9px;flex-shrink:0;
  display:grid;place-items:center;
  background:rgba(245,158,11,.18);color:#f59e0b;
}
.spam-warn-body strong{display:block;font-size:14px;font-weight:600;margin-bottom:3px;color:#fcd34d}
html[data-theme="light"] .spam-warn-body strong{color:#92400e}
.spam-warn-body p{margin:0;font-size:13px;color:var(--text-2);line-height:1.45}

/* Buttons */
.btn{
  display:inline-flex;align-items:center;justify-content:center;gap:6px;
  white-space:nowrap;flex-shrink:0;
  min-height:38px;padding:7px 12px;border-radius:10px;font-size:13px;font-weight:500;
  font-family:var(--sans);cursor:pointer;
  border:1px solid var(--border);background:var(--surface);color:var(--text);
  transition:background .15s ease,border-color .15s ease,transform .1s ease,opacity .15s ease;
}
.btn.sm{min-height:36px;padding:5px 11px;font-size:12.5px;border-radius:9px}
.btn:hover{background:var(--surface-hover);border-color:var(--border-strong)}
.btn:active{transform:scale(.98)}
.btn.active-btn{background:var(--accent-soft);border-color:rgba(99,102,241,.45);color:var(--text)}
.btn.danger{color:#fca5a5;border-color:rgba(248,113,113,.28)}
.btn.danger:hover{background:rgba(239,68,68,.14);border-color:rgba(248,113,113,.5)}
.btn.danger-solid{background:#ef4444;color:#ffffff;border-color:transparent;box-shadow:0 4px 14px rgba(239,68,68,.3)}
.btn.danger-solid:hover{background:#dc2626;border-color:transparent}
html[data-theme="light"] .btn.danger{color:#dc2626;border-color:rgba(220,38,38,.25)}
html[data-theme="light"] .btn.danger:hover{background:rgba(220,38,38,.08);border-color:rgba(220,38,38,.45)}
html[data-theme="light"] .btn.danger-solid{background:#dc2626;color:#ffffff;box-shadow:0 4px 14px rgba(220,38,38,.24)}
html[data-theme="light"] .btn.danger-solid:hover{background:#b91c1c}
.inline-form{display:inline-flex;margin:0}
.alert-banner{
  padding:11px 14px;border-radius:12px;margin-bottom:14px;font-size:13px;
  border:1px solid var(--border);background:var(--surface);
}
.alert-banner.ok{border-color:rgba(34,197,94,.4);background:rgba(34,197,94,.12);color:#86efac}
.alert-banner.warn{border-color:rgba(245,158,11,.45);background:rgba(245,158,11,.12);color:#fcd34d}
html[data-theme="light"] .alert-banner.ok{color:#15803d}
html[data-theme="light"] .alert-banner.warn{color:#92400e}
.btn.primary{background:var(--text);color:var(--bg);border-color:transparent;padding:8px 16px}
.btn.primary:hover{opacity:.9;background:var(--text);border-color:transparent}
.btn.icon-only{padding:7px 9px;min-width:36px}
.btn.disabled{opacity:.38;pointer-events:none}
.kbd{
  display:none;
  font-family:var(--mono);font-size:10.5px;color:var(--text-3);
  border:1px solid var(--border);background:var(--pill-bg);padding:1px 5px;border-radius:5px;line-height:1.4;
}

/* Upload Dropzone */
.upload-wrap{padding:20px 14px}
.dropzone{
  max-width:520px;margin:0 auto;padding:32px 20px;text-align:center;
  border:1px dashed var(--border-strong);border-radius:16px;background:rgba(255,255,255,.015);
  transition:border-color .15s ease,background .15s ease,box-shadow .15s ease;cursor:pointer;
}
.dropzone.dragover{border-color:var(--accent);background:var(--accent-soft);box-shadow:0 0 0 4px var(--accent-soft)}
.dz-icon{width:46px;height:46px;margin:0 auto 14px;border-radius:12px;display:grid;place-items:center;background:var(--pill-bg);border:1px solid var(--border);color:var(--text)}
.dropzone h3{margin:0 0 6px;font-size:16px;font-weight:600;letter-spacing:-.02em}
.dropzone p{margin:0 0 18px;font-size:13px;color:var(--text-3);line-height:1.5}
.dropzone code{font-family:var(--mono);font-size:12px;background:var(--pill-bg);padding:2px 6px;border-radius:5px;color:var(--text-2)}
.up-progress{margin-top:20px;text-align:left}
.up-meta{display:flex;justify-content:space-between;font-size:12px;color:var(--text-2);margin-bottom:6px}
.up-track{height:6px;border-radius:999px;background:var(--pill-bg);overflow:hidden}
.up-bar{height:100%;width:0%;background:linear-gradient(90deg,#6366f1,#a855f7);border-radius:999px;transition:width .12s linear}
.up-err{margin-top:14px;font-size:12.5px;color:#f87171}

.files-card,.thread-card,.headers-card{margin-bottom:14px}
.files-card{margin-top:16px}
.files-head{padding:11px 16px;font-size:11.5px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;color:var(--text-3);border-bottom:1px solid var(--border)}
.file-row{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;padding:12px 14px;border-bottom:1px solid var(--border);font-size:13px}
.thread-row{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px 8px;padding:11px 14px;border-bottom:1px solid var(--border);font-size:13px}
.thread-row .pill{justify-content:center;width:calc(5ch + 34px);text-align:center}
.file-row:last-child,.thread-row:last-child{border-bottom:0}
.thread-row:hover{background:var(--surface-hover)}
.thread-row.current{background:var(--accent-soft)}
.thread-who{font-weight:500;color:var(--text);white-space:nowrap;flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis}
.thread-subj{flex:1 0 100%;order:3;min-width:0;color:var(--text-2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.thread-row .date{margin-left:auto;flex-shrink:0}
.file-left{display:flex;align-items:center;gap:10px;min-width:0;flex:1 1 200px}
.file-left > svg{width:15px;height:15px;flex-shrink:0;color:var(--text-2)}
.file-info{display:flex;flex-direction:column;gap:2px;min-width:0}
.file-name{font-weight:500;color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.file-meta{font-family:var(--mono);font-size:11.5px;color:var(--text-3);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.file-actions{display:flex;align-items:center;justify-content:space-between;gap:8px;width:100%;flex-shrink:0;flex-wrap:wrap}
.file-btn-group{display:flex;align-items:center;gap:6px;flex-wrap:nowrap}
.domain-form{display:flex;flex-wrap:wrap;gap:8px;padding:12px 14px}
.domain-input{
  flex:1 1 200px;min-width:0;min-height:36px;padding:7px 12px;border-radius:9px;
  border:1px solid var(--border);background:var(--bg);color:var(--text);
  font-size:14px;font-family:var(--mono);outline:none;
}
.domain-input:focus{border-color:var(--accent);box-shadow:0 0 0 2px var(--accent-soft)}
.domain-note{
  margin:0;padding:0 14px 12px;font-size:12px;line-height:1.45;color:var(--text-3);
  border-bottom:1px solid var(--border);
}

/* Pager */
.pager{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-top:16px;font-size:13px;color:var(--text-2)}
.pager-info strong{color:var(--text);font-family:var(--mono);font-weight:500}
.pager-btns{display:grid;grid-template-columns:1fr 1fr;gap:8px;width:100%}
.pager-btns .btn{width:100%}

/* Empty state */
.empty{padding:48px 20px;text-align:center}
.empty-icon{width:42px;height:42px;margin:0 auto 14px;border-radius:12px;display:grid;place-items:center;background:var(--pill-bg);border:1px solid var(--border);color:var(--text-2)}
.empty h3{margin:0 0 6px;font-size:15px;font-weight:600;letter-spacing:-.02em}
.empty p{margin:0;font-size:13px;color:var(--text-3)}
.empty code{font-family:var(--mono);font-size:12px;background:var(--pill-bg);padding:2px 6px;border-radius:5px;color:var(--text-2)}

/* Message View (single-row bar + connected icon strip + overflow popover) */
.msg-bar{
  position:relative;z-index:30;display:flex;align-items:center;justify-content:space-between;gap:6px;
  margin-bottom:14px;
}
.msg-back{width:auto;min-height:38px;padding:6px 9px;font-size:12.5px}
.strip{
  display:inline-flex;align-items:stretch;border-radius:11px;overflow:hidden;
  border:1px solid var(--border);background:var(--surface);flex-shrink:0;
}
.strip-btn{
  display:flex;flex-direction:column;align-items:center;justify-content:center;gap:3px;
  min-width:42px;min-height:38px;padding:5px 7px;border:0;border-right:1px solid var(--border);
  background:transparent;color:var(--text-2);cursor:pointer;font-family:var(--sans);white-space:nowrap;
  transition:background .13s ease,color .13s ease;
}
@media(min-width:340px){
  .msg-bar{gap:8px}
  .msg-back{min-height:40px;padding:7px 12px;font-size:13px}
  .strip-btn{min-width:50px;min-height:40px;padding:5px 10px}
}
.strip-btn:last-child{border-right:0}
.strip-btn:hover{background:var(--surface-hover);color:var(--text)}
.strip-btn.on{color:#f59e0b;background:rgba(245,158,11,.1)}
.strip-btn.on svg{fill:#f59e0b;stroke:#f59e0b}
.strip-btn.open{background:var(--accent-soft);color:var(--text)}
.strip-btn.danger{color:#fca5a5}
.strip-btn.danger:hover{background:rgba(239,68,68,.14);color:#fecaca}
html[data-theme="light"] .strip-btn.danger{color:#dc2626}
html[data-theme="light"] .strip-btn.danger:hover{background:rgba(220,38,38,.08);color:#b91c1c}
.strip-btn span{font-size:10px;font-weight:500;line-height:1;letter-spacing:.01em}
.more-pop{
  position:absolute;top:48px;right:0;z-index:45;min-width:210px;max-width:calc(100vw - 24px);
  background:var(--surface-solid);border:1px solid var(--border-strong);border-radius:12px;
  box-shadow:var(--pop-shadow);padding:5px;display:flex;flex-direction:column;gap:2px;
}
.more-item{
  display:flex;align-items:center;justify-content:space-between;gap:10px;width:100%;min-height:38px;
  border:0;background:transparent;color:var(--text);font-family:var(--sans);font-size:13px;font-weight:500;
  padding:7px 10px;border-radius:8px;cursor:pointer;text-align:left;
  transition:background .12s ease;
}
.more-item:hover{background:var(--surface-hover)}
.more-item.active-btn{background:var(--accent-soft)}
.more-left{display:flex;align-items:center;gap:8px}

.msg-card{margin-bottom:14px;overflow:visible;z-index:20}
.msg-head{padding:16px}
.msg-title-row{display:flex;flex-direction:column;align-items:flex-start;gap:8px;margin-bottom:14px}
.msg-title-top{display:flex;align-items:center;justify-content:space-between;gap:8px;width:100%}
.mode-link{
  font-family:var(--mono);font-size:11px;color:var(--text-3);
  padding:2px 8px;border-radius:999px;border:1px solid var(--border);background:var(--pill-bg);
  white-space:nowrap;transition:color .14s ease,border-color .14s ease;
}
.mode-link:hover{color:var(--text);border-color:var(--border-strong)}
.msg-subject{width:100%;margin:0;font-size:18px;font-weight:600;letter-spacing:-.025em;line-height:1.3;word-break:break-word}
.msg-sender-row{display:flex;align-items:flex-start;gap:12px;flex-wrap:wrap}
.msg-hdrs{flex:1 1 100%;min-width:0;display:flex;flex-direction:column;gap:8px}
.hdr-line{display:flex;flex-direction:column;gap:2px;font-size:13px;line-height:1.45}
.hdr-k{color:var(--text-3);width:auto;flex-shrink:0;font-family:var(--mono);font-size:11px;text-transform:uppercase;letter-spacing:.03em}
@media(min-width:300px){
  .msg-hdrs{flex:1;min-width:200px;gap:4px}
  .hdr-line{flex-direction:row;gap:8px}
  .hdr-k{width:36px;font-size:11.5px;padding-top:1px;text-transform:none;letter-spacing:0}
}
.hdr-v{color:var(--text-2);word-break:break-word;overflow-wrap:anywhere}
.hdr-v.strong{color:var(--text);font-weight:500}
.msg-date{
  width:100%;display:flex;flex-direction:row;align-items:center;justify-content:space-between;
  gap:8px;padding-top:8px;margin-top:4px;border-top:1px solid var(--border);
  font-family:var(--mono);font-size:11.5px;color:var(--text-3);white-space:nowrap;font-variant-numeric:tabular-nums;
}
.msg-size{font-size:11px;color:var(--text-3);opacity:.8}

.atts{display:flex;flex-wrap:wrap;gap:8px;padding:12px 16px 14px;border-top:1px solid var(--border);background:rgba(255,255,255,.015)}
.att-chip{display:inline-flex;align-items:center;gap:7px;min-height:36px;padding:6px 11px;border-radius:9px;font-size:12.5px;background:var(--surface);border:1px solid var(--border);color:var(--text);transition:border-color .15s ease,background .15s ease}
.att-chip:hover{border-color:var(--border-strong);background:var(--surface-hover)}
.att-chip.att-blocked{opacity:.72;cursor:not-allowed;border-style:dashed;border-color:rgba(245,158,11,.42);color:var(--text-2)}
.att-chip.att-blocked:hover{border-color:rgba(245,158,11,.42);background:var(--surface)}
.att-blocked-tag{
  font-family:var(--mono);font-size:10px;text-transform:uppercase;letter-spacing:.03em;
  padding:1px 6px;border-radius:999px;border:1px solid rgba(245,158,11,.4);
  background:rgba(245,158,11,.12);color:#fcd34d;flex-shrink:0;
}
html[data-theme="light"] .att-blocked-tag{color:#b45309}
.att-name{max-width:190px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.att-size{font-family:var(--mono);font-size:11px;color:var(--text-3)}

/* View Headers Inspector */
.headers-head{
  display:flex;align-items:center;justify-content:space-between;gap:10px;
  padding:11px 16px;border-bottom:1px solid var(--border);
  background:rgba(255,255,255,.02);
}
.headers-title{display:flex;align-items:center;gap:8px;font-size:12.5px;font-weight:600;letter-spacing:-.01em;color:var(--text)}
.headers-tools{display:flex;align-items:center;gap:6px}
.headers-summary{
  display:flex;flex-direction:column;gap:6px;
  padding:12px 16px;border-bottom:1px solid var(--border);
  background:rgba(99,102,241,.04);
}
.headers-summary:empty{display:none}
.hdr-sum-row{display:flex;align-items:flex-start;gap:8px;font-size:12px;line-height:1.45;flex-wrap:wrap}
.hdr-badge{
  font-family:var(--mono);font-size:10.5px;font-weight:600;
  padding:2px 7px;border-radius:6px;border:1px solid var(--border);
  background:var(--pill-bg);color:var(--text-2);flex-shrink:0;
}
.hdr-badge.ok{border-color:rgba(34,197,94,.4);color:#86efac;background:rgba(34,197,94,.12)}
.hdr-badge.bad{border-color:rgba(245,158,11,.45);color:#fcd34d;background:rgba(245,158,11,.14)}
html[data-theme="light"] .hdr-badge.ok{color:#15803d}
html[data-theme="light"] .hdr-badge.bad{color:#b45309}
.hdr-sum-val{font-family:var(--mono);font-size:11.5px;color:var(--text-2);overflow-wrap:anywhere;word-break:break-word;flex:1;min-width:180px}
.headers-raw{
  margin:0;padding:14px 16px;max-height:380px;overflow:auto;
  font-family:var(--mono);font-size:12px;line-height:1.6;color:var(--text-2);
  white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;
}
.headers-raw .hk{color:var(--text);font-weight:600}

.frame-wrap{border-radius:14px;overflow:hidden;border:1px solid var(--border);box-shadow:var(--shadow);background:#fff}
iframe{display:block;width:100%;height:65dvh;min-height:420px;border:0;background:#fff}
.plain-body{margin:0;padding:16px;white-space:pre-wrap;overflow-wrap:anywhere;word-wrap:break-word;font-family:var(--mono);font-size:13px;line-height:1.65;color:var(--text);background:var(--surface);border:1px solid var(--border);border-radius:14px;box-shadow:var(--shadow)}

/* Keyboard & Confirmation Modals */
.modal-bg{
  position:fixed;inset:0;z-index:100;background:rgba(0,0,0,.68);backdrop-filter:blur(6px);
  display:grid;place-items:center;padding:16px;
}
.modal-bg[hidden]{display:none}
.modal{
  position:relative;z-index:1;
  width:100%;max-width:min(440px, calc(100vw - 32px));background:var(--surface-solid);
  border:1px solid var(--border-strong);border-radius:16px;padding:18px 20px;box-shadow:var(--pop-shadow);
  overflow:hidden;
}
.modal h3{margin:0 0 12px;font-size:15px;font-weight:600}
.sc-grid{display:grid;grid-template-columns:1fr auto;gap:8px 14px;font-size:13px;color:var(--text-2);align-items:center}
.modal-confirm{max-width:min(420px, calc(100vw - 32px));padding:20px}
.modal-head{display:flex;align-items:flex-start;gap:12px;margin-bottom:12px}
.modal-head-txt{flex:1;min-width:0}
.modal-head h3{margin:0;font-size:16px;font-weight:600;letter-spacing:-.02em}
.modal-sub{margin:3px 0 0;font-family:var(--mono);font-size:11.5px;color:var(--text-3);line-height:1.4;overflow-wrap:anywhere}
.modal-ic{
  width:40px;height:40px;border-radius:11px;display:grid;place-items:center;flex-shrink:0;
  border:1px solid var(--border);background:var(--pill-bg);color:var(--text);
}
.modal-ic.danger{background:rgba(239,68,68,.14);border-color:rgba(248,113,113,.35);color:#f87171}
.modal-ic.accent{background:var(--accent-soft);border-color:rgba(99,102,241,.38);color:#a5b4fc}
html[data-theme="light"] .modal-ic.danger{background:rgba(220,38,38,.09);border-color:rgba(220,38,38,.28);color:#dc2626}
html[data-theme="light"] .modal-ic.accent{color:#4338ca;border-color:rgba(79,70,229,.35)}
.modal-input{
  width:100%;padding:10px 12px;margin:0 0 16px;border-radius:10px;
  border:1px solid var(--border-strong);background:var(--bg);color:var(--text);
  font-size:16px;font-family:var(--sans);outline:none;
}
.modal-input:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
.modal-desc{margin:0 0 18px;font-size:13.5px;line-height:1.5;color:var(--text-2)}
.modal-desc code{
  font-family:var(--mono);font-size:12.5px;color:var(--text);
  background:var(--pill-bg);border:1px solid var(--border);padding:2px 6px;border-radius:6px;
  word-break:break-all;
}
.modal-actions{display:grid;grid-template-columns:1fr 1fr;gap:8px}
.modal-actions .btn{width:100%;min-height:40px}

/* Tablet & Large Phones (>= 640px) */
@media(min-width:640px){
  .m-header-top{
    display:grid;grid-template-columns:auto minmax(200px,1fr);align-items:center;
    gap:14px;padding:10px 16px;
  }
  .m-header-left{flex:0 0 auto;overflow:visible}
  .nav-search-slot{grid-column:2;grid-row:1;order:2;flex-basis:auto;padding:0;width:100%}
  main{padding:18px 22px 32px}
  #search-input{font-size:15px}
  .adv-panel{padding:18px 20px}
  .adv-row{grid-template-columns:120px 1fr;gap:12px;align-items:center}
  .adv-row input[type="text"],.adv-row input[type="number"],.adv-row input[type="date"],.adv-row select{
    padding:7px 10px;font-size:13px;border-radius:8px;
  }
  .chips-bar{flex-wrap:wrap;overflow-x:visible;padding:0 0 0 4px}
  .chip{min-height:30px;padding:5px 11px;border-radius:8px}
  .mini-pop{right:auto;min-width:220px;top:38px}
  .mini-pop input{font-size:13px;padding:7px 10px}
  .mini-pop.menu button{min-height:34px;font-size:13px;padding:7px 10px}
  .spam-warn{align-items:center;padding:14px 18px}
  .spam-warn-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap;width:auto}
  .spam-action{width:auto}
  .bulk-bar{padding:6px 10px}
  .bulk-left{order:0}
  .bulk-clear{order:0;margin-left:0;width:30px;min-height:30px}
  .bulk-actions{order:0;flex:1 1 auto;width:auto;display:flex;align-items:center;flex-wrap:wrap;gap:6px}
  .bulk-btn{width:auto;min-height:30px;padding:4px 10px;font-size:12px;justify-content:flex-start}
  .topbar-actions{display:flex;align-items:center;gap:8px;width:auto}
  .topbar-actions .btn,.topbar-actions form{width:auto}
  .file-actions{width:auto;justify-content:flex-end}
  .pager-btns{display:flex;width:auto}
  .pager-btns .btn{width:auto}
  .modal-actions{display:flex;justify-content:flex-end;gap:8px}
  .modal-actions .btn{width:auto;min-height:36px}
  .msg-head{padding:20px 22px}
  .msg-subject{font-size:20px}
  .msg-sender-row{flex-wrap:nowrap}
  .msg-date{
    width:auto;flex-direction:column;align-items:flex-end;justify-content:flex-start;
    gap:3px;padding-top:0;margin-top:0;border-top:0;font-size:12px;
  }
  .atts{padding:12px 22px 16px}
  .att-name{max-width:240px}
  .plain-body{padding:22px 24px}
  .upload-wrap{padding:36px 24px}
  .dropzone{padding:42px 28px}
  .topbar h1{font-size:22px}
  .thread-row{flex-wrap:nowrap;gap:10px}
  .thread-who{flex:0 1 auto;max-width:200px}
  .thread-subj{flex:1;order:0}
  .thread-row .date{margin-left:0}
  .btn.sm{min-height:30px;padding:4px 10px;font-size:12px;border-radius:8px}
}

/* Wide Tablet & Desktop Message Toolbar (>= 760px) */
@media(min-width:760px){
  .msg-back{min-height:36px}
  .strip-btn{min-width:56px;min-height:38px;padding:5px 12px}
}

/* Authentic Proton Mail Desktop Layout (Search in Top Navbar + Collapsible Left Sidebar with Bottom Actions >= 900px) */
@media(min-width:900px){
  .drawer-backdrop,.drawer-close,#drawer-open,.m-only{display:none !important}
  .d-only{display:inline}
  .rail-toggle{display:grid}
  .m-header-top{
    max-width:none;margin:0;width:100%;
    display:grid;grid-template-columns:auto minmax(260px, 640px);justify-content:start;align-items:center;
    gap:24px;padding:10px 20px;
  }
  .m-header-left{flex:0 0 auto;overflow:visible}
  .nav-search-slot,.nav-search-slot.mob-hide{
    display:block !important;grid-column:2;grid-row:1;order:2;flex-basis:auto;padding:0;width:100%;
  }
  .search-shell{max-width:none}
  .g-search{height:40px}
  .popover{top:46px;z-index:60}
  .app-shell{flex-direction:row;align-items:flex-start}
  aside{
    position:sticky;top:61px;align-self:flex-start;z-index:10;
    display:flex !important;
    max-width:none;flex-shrink:0;
    background:var(--side);
    backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);
    height:calc(100vh - 61px);height:calc(100dvh - 61px);
    padding:16px 12px;
    transform:none !important;
    box-shadow:none !important;
    transition:width .2s cubic-bezier(.16,1,.3,1),padding .2s cubic-bezier(.16,1,.3,1);
  }
  html.rail-collapsed aside{
    width:66px;padding:16px 10px;align-items:center;
  }
  html.rail-collapsed aside > div{width:100%;display:flex;flex-direction:column;align-items:center}
  html.rail-collapsed .rail-head{justify-content:center;padding:0 0 8px}
  html.rail-collapsed .rail-head-lbl{display:none}
  html.rail-collapsed .nav{width:100%;align-items:center}
  html.rail-collapsed .nav a{width:42px;height:40px;padding:0;justify-content:center}
  html.rail-collapsed .nav-lbl,
  html.rail-collapsed .nav-count,
  html.rail-collapsed .rail-mini-cnt{display:none !important}
  html.rail-collapsed .side-foot{gap:6px}
  html.rail-collapsed .side-foot .btn,
  html.rail-collapsed .side-foot .gh-pill{
    width:42px;min-height:38px;padding:0;justify-content:center;
  }
  html.rail-collapsed .side-foot .btn span,
  html.rail-collapsed .side-foot .gh-left span,
  html.rail-collapsed .side-foot .gh-right{display:none}
  main{max-width:none;margin:0;padding:18px 28px 36px}
  .chips-wrap{margin-bottom:16px}
  .btn{min-height:34px;border-radius:9px}
  .segmented{min-height:34px;border-radius:9px}
  .kbd{display:inline-block}
  .row{
    align-items:center;padding:0 12px 0 8px;
  }
  .row-chk{height:30px;margin-top:0}
  .star-btn{width:30px;height:30px;border-radius:8px;margin-top:0}
  .row-link{
    grid-template-columns:225px minmax(0,1fr) 136px;
    gap:14px;padding:11px 4px;
  }
  .who{grid-column:auto}
  .who-name{font-size:13.5px;font-weight:500}
  .meta-col{grid-column:auto;grid-row:auto;gap:8px}
  .date{font-size:11.5px}
  .content-col{
    grid-column:auto;grid-row:auto;flex-wrap:nowrap;align-items:baseline;gap:8px;
    white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
  }
  .subj{flex-shrink:0;max-width:55%}
  .snip{flex-basis:auto;font-size:13px}
  iframe{height:70vh}
}

@media(prefers-reduced-motion:reduce){
  *,*::before,*::after{transition-duration:.01ms !important;animation-duration:.01ms !important}
}
"##;

const JS: &str = r##"
(function(){
  const csrfToken = (document.querySelector('meta[name="csrf-token"]') || {}).content || '';
  const themeOrder = ['auto', 'light', 'dark'];
  const sysMedia = window.matchMedia ? window.matchMedia('(prefers-color-scheme: light)') : null;
  function getThemePref(){
    try {
      const p = localStorage.getItem('mbox-theme');
      if (p === 'light' || p === 'dark' || p === 'auto') return p;
    } catch(e){}
    return 'auto';
  }
  function resolveTheme(pref){
    if (pref === 'light' || pref === 'dark') return pref;
    return (sysMedia && sysMedia.matches) ? 'light' : 'dark';
  }
  function applyTheme(pref){
    const effective = resolveTheme(pref);
    document.documentElement.setAttribute('data-theme', effective);
    document.documentElement.setAttribute('data-theme-pref', pref);
    const labelText = pref.charAt(0).toUpperCase() + pref.slice(1);
    const tipText = pref === 'auto'
      ? 'Theme: Auto (' + effective + ') — click to switch'
      : 'Theme: ' + labelText + ' — click to switch';
    document.querySelectorAll('.js-theme-label').forEach(el => { el.textContent = labelText; });
    document.querySelectorAll('.js-theme-toggle').forEach(btn => {
      btn.title = tipText;
      btn.setAttribute('aria-label', tipText);
    });
  }
  applyTheme(getThemePref());
  if (sysMedia && sysMedia.addEventListener) {
    sysMedia.addEventListener('change', function(){
      if (getThemePref() === 'auto') applyTheme('auto');
    });
  }
  document.querySelectorAll('.js-theme-toggle').forEach(btn => {
    btn.addEventListener('click', function(){
      const cur = getThemePref();
      const next = themeOrder[(themeOrder.indexOf(cur) + 1) % themeOrder.length];
      try { localStorage.setItem('mbox-theme', next); } catch(e){}
      applyTheme(next);
    });
  });

  // Collapsible Proton left rail (desktop)
  const railToggle = document.getElementById('rail-toggle');
  if (railToggle) {
    const syncRailBtn = () => {
      const collapsed = document.documentElement.classList.contains('rail-collapsed');
      railToggle.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
      railToggle.title = collapsed ? 'Expand box labels' : 'Collapse box labels';
    };
    syncRailBtn();
    railToggle.addEventListener('click', function(){
      const collapsed = document.documentElement.classList.toggle('rail-collapsed');
      try { localStorage.setItem('mbox-rail-collapsed', collapsed ? '1' : '0'); } catch(e){}
      syncRailBtn();
    });
  }

  // Mobile navigation drawer
  const aside = document.getElementById('sidebar');
  const drawerOpenBtn = document.getElementById('drawer-open');
  const drawerCloseBtn = document.getElementById('drawer-close');
  const drawerBackdrop = document.getElementById('drawer-backdrop');
  function setDrawer(open){
    if (!aside || !drawerBackdrop) return;
    aside.classList.toggle('open', open);
    drawerBackdrop.hidden = !open;
    document.body.classList.toggle('drawer-open', open);
    if (drawerOpenBtn) drawerOpenBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
  }
  if (drawerOpenBtn) drawerOpenBtn.addEventListener('click', () => setDrawer(true));
  if (drawerCloseBtn) drawerCloseBtn.addEventListener('click', () => setDrawer(false));
  if (drawerBackdrop) drawerBackdrop.addEventListener('click', () => setDrawer(false));
  if (aside) {
    aside.querySelectorAll('.nav a, .side-foot a').forEach(a => {
      a.addEventListener('click', () => setDrawer(false));
    });
  }

  // Recent searches helper
  function getRecent(){
    try { return JSON.parse(localStorage.getItem('mbox-recent-search') || '[]').slice(0, 6); }
    catch(e){ return []; }
  }
  function saveRecent(q){
    q = (q || '').trim();
    if (!q) return;
    let list = getRecent().filter(x => x !== q);
    list.unshift(q);
    try { localStorage.setItem('mbox-recent-search', JSON.stringify(list.slice(0, 6))); } catch(e){}
  }

  // Search bar, suggestions, chips & advanced panel
  const form = document.getElementById('search-form');
  const input = document.getElementById('search-input');
  const folderInput = document.getElementById('search-folder');
  const sugBox = document.getElementById('suggest-box');
  const advPanel = document.getElementById('adv-panel');
  const advToggle = document.getElementById('adv-toggle');
  const advClose = document.getElementById('adv-close');

  function escHtml(s){
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }
  function quoteVal(v){
    v = v.trim();
    return /\s/.test(v) ? '"' + v.replace(/"/g, '') + '"' : v;
  }
  function submitQuery(q, overrideFolder){
    if (!form || !input) return;
    input.value = q.trim();
    if (overrideFolder && folderInput) folderInput.value = overrideFolder;
    saveRecent(input.value);
    form.submit();
  }
  if (form && input) {
    form.addEventListener('submit', function(){ saveRecent(input.value); });
  }

  // Close all search popovers
  function closePopovers(){
    if (sugBox) sugBox.hidden = true;
    if (advPanel) { advPanel.hidden = true; if (advToggle) advToggle.classList.remove('open'); }
    document.querySelectorAll('.mini-pop').forEach(p => p.hidden = true);
  }

  // Autocomplete Suggestions
  let sugTimer = null;
  let sugIndex = -1;
  const OP_HINTS = [
    { op: 'has:attachment', desc: 'Emails with attachments' },
    { op: 'ext:pdf', desc: 'Attachments with extension (e.g. pdf, zip)' },
    { op: 'is:starred', desc: 'Starred messages' },
    { op: 'is:verified', desc: 'DMARC/DKIM-authenticated senders' },
    { op: 'is:unverified', desc: 'Unverified / unsigned senders' },
    { op: 'is:archived', desc: 'Archived messages' },
    { op: 'is:trash', desc: 'Messages in Trash' },
    { op: 'is:spam', desc: 'Flagged spam & suspicious emails' },
    { op: 'is:suspicious', desc: 'Messages with phishing/security warnings' },
    { op: 'from:', desc: 'Filter by sender (or -from: to exclude)' },
    { op: 'to:', desc: 'Filter by recipient' },
    { op: 'subject:', desc: 'Filter by subject (or -subject: to exclude)' },
    { op: 'filename:', desc: 'Filter by attachment name' },
    { op: 'after:2025-01-01', desc: 'Messages after date' },
    { op: 'before:2025-12-31', desc: 'Messages before date' },
    { op: 'larger:1M', desc: 'Messages larger than 1 MB' },
  ];

  function renderSuggestions(q, data){
    if (!sugBox) return;
    sugIndex = -1;
    let html = '';
    const trimmed = q.trim();

    if (!trimmed) {
      const recent = getRecent();
      if (recent.length) {
        html += '<div class="sug-sec"><div class="sug-lbl">Recent Searches</div>';
        recent.forEach(r => {
          html += '<button type="button" class="sug-item" data-run="' + escHtml(r) + '"><span class="sug-main"><span class="sug-ic">↺</span><span class="sug-txt">' + escHtml(r) + '</span></span><span class="sug-sub">Enter</span></button>';
        });
        html += '</div>';
      }
    }

    if (data && data.contacts && data.contacts.length) {
      html += '<div class="sug-sec"><div class="sug-lbl">Contacts</div>';
      data.contacts.forEach(c => {
        const m = c.match(/<([^>]+)>/);
        const addr = m ? m[1] : c;
        html += '<button type="button" class="sug-item" data-run="from:' + escHtml(quoteVal(addr)) + '"><span class="sug-main"><span class="sug-ic">@</span><span class="sug-txt">' + escHtml(c) + '</span></span><span class="sug-sub">from:</span></button>';
      });
      html += '</div>';
    }

    if (data && data.messages && data.messages.length) {
      html += '<div class="sug-sec"><div class="sug-lbl">Matching Messages</div>';
      data.messages.forEach(m => {
        html += '<a class="sug-item" href="/msg/' + m.id + '"><span class="sug-main"><span class="sug-ic">✉</span><span class="sug-txt">' + escHtml(m.subject) + '</span></span><span class="sug-sub">' + escHtml(m.date_str) + '</span></a>';
      });
      html += '</div>';
    }

    const lastTok = trimmed.split(/\s+/).pop().toLowerCase();
    const matchedOps = OP_HINTS.filter(h => !trimmed || h.op.startsWith(lastTok)).slice(0, 4);
    if (matchedOps.length) {
      html += '<div class="sug-sec"><div class="sug-lbl">Search Operators</div>';
      matchedOps.forEach(h => {
        html += '<button type="button" class="sug-item" data-insert="' + escHtml(h.op) + '"><span class="sug-main"><span class="sug-ic mono">' + escHtml(h.op) + '</span><span class="sug-txt" style="color:var(--text-3)">' + escHtml(h.desc) + '</span></span></button>';
      });
      html += '</div>';
    }

    if (!html) { sugBox.hidden = true; return; }
    sugBox.innerHTML = html;
    sugBox.hidden = false;

    sugBox.querySelectorAll('[data-run]').forEach(el => {
      el.addEventListener('mousedown', function(e){
        e.preventDefault();
        submitQuery(el.getAttribute('data-run'));
      });
    });
    sugBox.querySelectorAll('[data-insert]').forEach(el => {
      el.addEventListener('mousedown', function(e){
        e.preventDefault();
        const op = el.getAttribute('data-insert');
        const cur = input.value.trim();
        const parts = cur ? cur.split(/\s+/) : [];
        if (parts.length && op.startsWith(parts[parts.length - 1].toLowerCase())) parts.pop();
        parts.push(op);
        input.value = parts.join(' ') + (op.endsWith(':') ? '' : ' ');
        input.focus();
        if (!op.endsWith(':')) submitQuery(input.value);
      });
    });
  }

  function fetchSuggestions(){
    if (!input || !sugBox || (advPanel && !advPanel.hidden)) return;
    const q = input.value;
    fetch('/api/suggest?q=' + encodeURIComponent(q))
      .then(r => r.ok ? r.json() : null)
      .then(data => renderSuggestions(q, data))
      .catch(() => {});
  }

  if (input) {
    input.addEventListener('focus', function(){
      if (advPanel) { advPanel.hidden = true; if (advToggle) advToggle.classList.remove('open'); }
      fetchSuggestions();
    });
    input.addEventListener('input', function(){
      clearTimeout(sugTimer);
      sugTimer = setTimeout(fetchSuggestions, 120);
    });
    input.addEventListener('keydown', function(e){
      if (!sugBox || sugBox.hidden) return;
      const items = Array.from(sugBox.querySelectorAll('.sug-item'));
      if (!items.length) return;
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        sugIndex = (sugIndex + 1) % items.length;
        items.forEach((it, idx) => it.classList.toggle('sel', idx === sugIndex));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        sugIndex = (sugIndex - 1 + items.length) % items.length;
        items.forEach((it, idx) => it.classList.toggle('sel', idx === sugIndex));
      } else if (e.key === 'Enter' && sugIndex >= 0) {
        e.preventDefault();
        const it = items[sugIndex];
        if (it.tagName === 'A') window.location.href = it.getAttribute('href');
        else if (it.hasAttribute('data-run')) submitQuery(it.getAttribute('data-run'));
        else it.dispatchEvent(new MouseEvent('mousedown'));
      } else if (e.key === 'Escape') {
        sugBox.hidden = true;
        input.blur();
      }
    });
  }

  // Advanced Search Panel parse & build
  function parseQueryToAdv(q){
    const setVal = (id, v) => { const el = document.getElementById(id); if (el) el.value = v || ''; };
    ['adv-from','adv-to','adv-subject','adv-words','adv-exclude','adv-filename','adv-size-val','adv-after','adv-before'].forEach(id => setVal(id, ''));
    const attCb = document.getElementById('adv-has-att');
    if (attCb) attCb.checked = false;
    const inSel = document.getElementById('adv-in');
    if (inSel && folderInput) inSel.value = folderInput.value || 'all';

    const tokens = (q || '').match(/(?:[^\s"]+|"[^"]*")+/g) || [];
    const words = [];
    const excludes = [];
    tokens.forEach(tok => {
      if (tok.startsWith('-') && tok.length > 1) {
        excludes.push(tok.slice(1).replace(/^"|"$/g, ''));
        return;
      }
      const idx = tok.indexOf(':');
      if (idx > 0) {
        const op = tok.slice(0, idx).toLowerCase();
        const val = tok.slice(idx + 1).replace(/^"|"$/g, '');
        if (op === 'from') setVal('adv-from', val);
        else if (op === 'to') setVal('adv-to', val);
        else if (op === 'subject') setVal('adv-subject', val);
        else if (op === 'filename') setVal('adv-filename', val);
        else if (op === 'after') setVal('adv-after', val);
        else if (op === 'before') setVal('adv-before', val);
        else if (op === 'has' && val.toLowerCase() === 'attachment' && attCb) attCb.checked = true;
        else if (op === 'in' && inSel) inSel.value = val.toLowerCase();
        else if (op === 'larger' || op === 'smaller') {
          const opEl = document.getElementById('adv-size-op');
          const uEl = document.getElementById('adv-size-unit');
          if (opEl) opEl.value = op;
          const m = val.match(/^([\d.]+)\s*([KMG]?)/i);
          if (m) {
            setVal('adv-size-val', m[1]);
            if (uEl) uEl.value = (m[2] || 'B').toUpperCase();
          }
        } else {
          words.push(tok);
        }
      } else {
        words.push(tok);
      }
    });
    setVal('adv-words', words.join(' '));
    setVal('adv-exclude', excludes.join(' '));
  }

  if (advToggle && advPanel) {
    advToggle.addEventListener('click', function(e){
      e.stopPropagation();
      const willOpen = advPanel.hidden;
      closePopovers();
      if (willOpen) {
        parseQueryToAdv(input ? input.value : '');
        advPanel.hidden = false;
        advToggle.classList.add('open');
        const f = document.getElementById('adv-from');
        if (f) f.focus();
      }
    });
  }
  if (advClose) advClose.addEventListener('click', closePopovers);

  const advClear = document.getElementById('adv-clear');
  if (advClear) advClear.addEventListener('click', function(){ parseQueryToAdv(''); });

  const advSubmit = document.getElementById('adv-submit');
  if (advSubmit) {
    advSubmit.addEventListener('click', function(){
      const getVal = id => (document.getElementById(id)?.value || '').trim();
      const parts = [];
      const fromV = getVal('adv-from'); if (fromV) parts.push('from:' + quoteVal(fromV));
      const toV = getVal('adv-to'); if (toV) parts.push('to:' + quoteVal(toV));
      const subjV = getVal('adv-subject'); if (subjV) parts.push('subject:' + quoteVal(subjV));
      const wordsV = getVal('adv-words'); if (wordsV) parts.push(wordsV);
      const exV = getVal('adv-exclude');
      if (exV) exV.split(/\s+/).forEach(w => parts.push('-' + quoteVal(w)));
      const fnV = getVal('adv-filename'); if (fnV) parts.push('filename:' + quoteVal(fnV));
      const szV = getVal('adv-size-val');
      if (szV) {
        const op = getVal('adv-size-op') || 'larger';
        const unit = getVal('adv-size-unit') || 'M';
        parts.push(op + ':' + szV + (unit === 'B' ? '' : unit));
      }
      const afterV = getVal('adv-after'); if (afterV) parts.push('after:' + afterV);
      const beforeV = getVal('adv-before'); if (beforeV) parts.push('before:' + beforeV);
      if (document.getElementById('adv-has-att')?.checked) parts.push('has:attachment');
      const inFolder = getVal('adv-in') || 'all';
      submitQuery(parts.join(' '), inFolder);
    });
  }

  // Quick-filter Search Chips
  document.querySelectorAll('[data-toggle-op]').forEach(btn => {
    btn.addEventListener('click', function(){
      if (!input) return;
      const op = btn.getAttribute('data-toggle-op');
      const re = new RegExp('(?:^|\\s)' + op.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '(?=\\s|$)', 'i');
      let q = input.value.trim();
      if (re.test(q)) {
        q = q.replace(re, ' ').replace(/\s+/g, ' ').trim();
      } else {
        q = (q ? q + ' ' : '') + op;
      }
      submitQuery(q);
    });
  });

  function positionMiniPop(chip, pop){
    if (!chip || !pop) return;
    if (window.innerWidth >= 640) {
      const shell = chip.closest('.chips-wrap, .search-shell');
      const maxLeft = shell ? Math.max(0, shell.clientWidth - 230) : 0;
      const left = Math.min(chip.offsetLeft, maxLeft);
      pop.style.left = left + 'px';
      pop.style.right = 'auto';
    } else {
      pop.style.left = '0';
      pop.style.right = '0';
    }
  }

  function setupFieldChip(chipId, popId, inputId, field){
    const chip = document.getElementById(chipId);
    const pop = document.getElementById(popId);
    const fldInput = document.getElementById(inputId);
    if (!chip || !pop || !fldInput) return;
    chip.addEventListener('click', function(e){
      e.stopPropagation();
      const open = pop.hidden;
      closePopovers();
      if (open) {
        positionMiniPop(chip, pop);
        pop.hidden = false;
        fldInput.focus();
      }
    });
    fldInput.addEventListener('keydown', function(e){
      if (e.key === 'Enter') {
        e.preventDefault();
        const v = fldInput.value.trim();
        const re = new RegExp('(?:^|\\s)' + field + ':(?:"[^"]*"|\\S+)', 'gi');
        let q = (input ? input.value : '').replace(re, ' ').trim();
        if (v) q = (q ? q + ' ' : '') + field + ':' + quoteVal(v);
        submitQuery(q);
      }
    });
  }
  setupFieldChip('chip-from', 'pop-from', 'pop-from-input', 'from');
  setupFieldChip('chip-to', 'pop-to', 'pop-to-input', 'to');
  setupFieldChip('chip-subject', 'pop-subject', 'pop-subject-input', 'subject');

  const chipDate = document.getElementById('chip-date');
  const popDate = document.getElementById('pop-date');
  if (chipDate && popDate) {
    chipDate.addEventListener('click', function(e){
      e.stopPropagation();
      const open = popDate.hidden;
      closePopovers();
      if (open) {
        positionMiniPop(chipDate, popDate);
        popDate.hidden = false;
      }
    });
    popDate.querySelectorAll('[data-days]').forEach(btn => {
      btn.addEventListener('click', function(){
        const days = parseInt(btn.getAttribute('data-days'), 10);
        let q = (input ? input.value : '')
          .replace(/(?:^|\s)after:\S+/gi, ' ')
          .replace(/(?:^|\s)before:\S+/gi, ' ')
          .replace(/\s+/g, ' ').trim();
        if (days > 0) {
          const d = new Date(Date.now() - days * 86400000);
          const iso = d.toISOString().slice(0, 10);
          q = (q ? q + ' ' : '') + 'after:' + iso;
        }
        submitQuery(q);
      });
    });
  }

  document.addEventListener('click', function(e){
    if (!e.target.closest('.search-shell, .chips-wrap')) closePopovers();
  });

  // Star toggle (AJAX, zero reload)
  function toggleStar(id, btn){
    fetch('/api/star/' + id, {
      method: 'POST',
      headers: { 'X-CSRF-Token': csrfToken }
    })
      .then(r => r.ok ? r.json() : null)
      .then(data => {
        if (!data) return;
        document.querySelectorAll('[data-star-id="' + id + '"]').forEach(el => {
          el.classList.toggle('on', !!data.starred);
        });
        document.querySelectorAll('.row[data-msg-id="' + id + '"]').forEach(el => {
          el.setAttribute('data-starred', data.starred ? '1' : '0');
        });
        if (typeof syncSelectionUI === 'function') syncSelectionUI();
        document.querySelectorAll('.js-starred-count').forEach(badge => {
          const cur = parseInt(badge.textContent || '0', 10);
          badge.textContent = Math.max(0, cur + (data.starred ? 1 : -1));
        });
      });
  }
  document.querySelectorAll('[data-star-id]').forEach(btn => {
    btn.addEventListener('click', function(e){
      e.preventDefault();
      e.stopPropagation();
      toggleStar(btn.getAttribute('data-star-id'), btn);
    });
  });

  // Multi-select message list & auto-adapting bulk action bar
  const listHeadEl = document.getElementById('list-head');
  const bulkBarEl = document.getElementById('bulk-bar');
  const bulkCountEl = document.getElementById('bulk-count');
  const bulkActionsEl = document.getElementById('bulk-actions');
  const selAllTopBtn = document.getElementById('select-all-btn');
  const bulkSelAllBtn = document.getElementById('bulk-sel-all');
  const bulkClearBtn = document.getElementById('bulk-clear');
  const msgRowEls = Array.from(document.querySelectorAll('.row[data-msg-id]'));
  const ctxMenuEl = document.getElementById('row-ctx-menu');
  const ctxHeadEl = document.getElementById('row-ctx-head');
  const ctxItemsEl = document.getElementById('row-ctx-items');
  const selectedIds = new Set();
  let lastSelIdx = null;
  let lastCtxFocusEl = null;

  const BATCH_ACTION_ICONS = {
    star: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>',
    archive: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polyline points="21 8 21 21 3 21 3 8"/><rect x="1" y="3" width="22" height="5"/><line x1="10" y1="12" x2="14" y2="12"/></svg>',
    inbox: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/></svg>',
    restore: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polyline points="1 4 1 10 7 10"/><path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10"/></svg>',
    spam: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
    trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>'
  };
  BATCH_ACTION_ICONS.unstar = BATCH_ACTION_ICONS.star;
  BATCH_ACTION_ICONS.delete_forever = BATCH_ACTION_ICONS.trash;

  function getBatchActionSpecs(activeFolder, targetRows){
    const allStarred = targetRows.every(r => r.getAttribute('data-starred') === '1');
    const folders = targetRows.map(r => r.getAttribute('data-msg-folder') || 'inbox');
    const allTrash = activeFolder === 'trash' || folders.every(f => f === 'trash');
    const allSpam = activeFolder === 'spam' || folders.every(f => f === 'spam');
    const allArchive = activeFolder === 'archive' || folders.every(f => f === 'archive');

    const specs = [];
    specs.push({ action: allStarred ? 'unstar' : 'star', label: allStarred ? 'Unstar' : 'Star', danger: false });

    if (allTrash) {
      specs.push({ action: 'restore', label: 'Restore', danger: false });
    } else if (allSpam) {
      specs.push({ action: 'inbox', label: 'Not spam', danger: false });
    } else if (allArchive) {
      specs.push({ action: 'inbox', label: 'Move to Inbox', danger: false });
    } else {
      specs.push({ action: 'archive', label: 'Archive', danger: false });
    }

    if (!allSpam) {
      specs.push({ action: 'spam', label: 'Spam', danger: false });
    }
    if (allTrash) {
      specs.push({ action: 'delete_forever', label: 'Delete forever', danger: true });
    } else {
      specs.push({ action: 'trash', label: 'Delete', danger: true });
    }
    return specs;
  }

  function execBatchAction(action, ids, btnWrap){
    if (btnWrap) {
      btnWrap.querySelectorAll('button').forEach(b => { b.disabled = true; });
    }
    fetch('/api/batch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
      body: JSON.stringify({ ids: ids, action: action })
    }).then(r => {
      if (r.ok) window.location.reload();
      else if (btnWrap) btnWrap.querySelectorAll('button').forEach(b => { b.disabled = false; });
    }).catch(() => {
      if (btnWrap) btnWrap.querySelectorAll('button').forEach(b => { b.disabled = false; });
    });
  }

  function runBatchAction(action, overrideIds, triggerContainer){
    const rawIds = overrideIds ? Array.from(overrideIds) : Array.from(selectedIds);
    const ids = rawIds.map(x => parseInt(x, 10)).filter(n => !isNaN(n));
    if (!ids.length) return;
    const btnWrap = triggerContainer || bulkActionsEl;
    if (action === 'delete_forever') {
      closeRowContextMenu(false);
      const label = ids.length === 1 ? '1 trashed message' : (ids.length + ' trashed messages');
      openConfirmModal({
        title: 'Delete forever?',
        name: label,
        meta: 'Permanent deletion (Trash only)',
        desc: 'permanently from Trash and search index (cannot be undone, even after reindex).',
        btn: 'Delete forever',
        onConfirm: () => execBatchAction(action, ids, btnWrap)
      });
      return;
    }
    execBatchAction(action, ids, btnWrap);
  }

  function renderBatchButtons(container, specs, baseCls, roleAttr, targetIds){
    container.innerHTML = '';
    specs.forEach(spec => {
      const b = document.createElement('button');
      b.type = 'button';
      if (roleAttr) b.setAttribute('role', roleAttr);
      b.className = spec.danger ? (baseCls + ' danger') : baseCls;
      b.innerHTML = (BATCH_ACTION_ICONS[spec.action] || '') + '<span>' + escHtml(spec.label) + '</span>';
      b.setAttribute('data-batch-action', spec.action);
      b.addEventListener('click', () => runBatchAction(spec.action, targetIds, container));
      container.appendChild(b);
    });
  }

  function closeRowContextMenu(restoreFocus){
    if (!ctxMenuEl) return;
    ctxMenuEl.hidden = true;
    if (ctxItemsEl) ctxItemsEl.innerHTML = '';
    if (ctxHeadEl) {
      ctxHeadEl.hidden = true;
      ctxHeadEl.textContent = '';
    }
    msgRowEls.forEach(r => r.classList.remove('ctx-target'));
    const prevFocus = lastCtxFocusEl;
    lastCtxFocusEl = null;
    if (restoreFocus && prevFocus && prevFocus.focus && prevFocus.isConnected !== false && !ctxMenuEl.contains(prevFocus)) {
      prevFocus.focus();
    }
  }

  function openRowContextMenu(row, clientX, clientY){
    if (!ctxMenuEl || !ctxItemsEl || !listHeadEl || !row) return;
    const rowId = row.getAttribute('data-msg-id');
    if (!rowId) return;
    const prevActive = (document.activeElement && !ctxMenuEl.contains(document.activeElement))
      ? document.activeElement
      : lastCtxFocusEl;
    closeRowContextMenu(false);
    lastCtxFocusEl = prevActive;

    const activeFolder = listHeadEl.getAttribute('data-active-folder') || 'inbox';
    const useSelected = selectedIds.has(rowId) && selectedIds.size > 0;
    const targetRows = useSelected
      ? msgRowEls.filter(r => selectedIds.has(r.getAttribute('data-msg-id')))
      : [row];
    if (!targetRows.length) return;

    if (!useSelected) row.classList.add('ctx-target');
    if (ctxHeadEl) {
      if (useSelected) {
        ctxHeadEl.textContent = targetRows.length + ' selected';
        ctxHeadEl.hidden = false;
      } else {
        ctxHeadEl.hidden = true;
        ctxHeadEl.textContent = '';
      }
    }

    const targetIds = targetRows.map(r => r.getAttribute('data-msg-id'));
    renderBatchButtons(ctxItemsEl, getBatchActionSpecs(activeFolder, targetRows), 'ctx-item', 'menuitem', targetIds);

    ctxMenuEl.style.left = '0px';
    ctxMenuEl.style.top = '0px';
    ctxMenuEl.hidden = false;

    const rect = ctxMenuEl.getBoundingClientRect();
    const pad = 8;
    const maxX = Math.max(pad, window.innerWidth - rect.width - pad);
    const maxY = Math.max(pad, window.innerHeight - rect.height - pad);
    const x = Math.max(pad, Math.min(clientX, maxX));
    const y = Math.max(pad, Math.min(clientY, maxY));
    ctxMenuEl.style.left = x + 'px';
    ctxMenuEl.style.top = y + 'px';

    const firstItem = ctxItemsEl.querySelector('.ctx-item:not(:disabled)');
    if (firstItem && firstItem.focus) firstItem.focus();
    else if (ctxMenuEl.focus) ctxMenuEl.focus();
  }

  if (ctxMenuEl) {
    document.addEventListener('contextmenu', function(e){
      const row = e.target && e.target.closest ? e.target.closest('.row[data-msg-id]') : null;
      if (!row) {
        closeRowContextMenu(false);
        return;
      }
      e.preventDefault();
      openRowContextMenu(row, e.clientX, e.clientY);
    });
    document.addEventListener('click', function(e){
      if (!e.target || !e.target.closest || !e.target.closest('#row-ctx-menu')) {
        closeRowContextMenu(false);
      }
    }, true);
    document.addEventListener('pointerdown', function(e){
      if (!e.target || !e.target.closest || !e.target.closest('#row-ctx-menu')) {
        if (e.button === 0) closeRowContextMenu(false);
      }
    }, true);
    window.addEventListener('scroll', () => closeRowContextMenu(false), true);
    window.addEventListener('resize', () => closeRowContextMenu(false));
    ctxMenuEl.addEventListener('keydown', function(e){
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
      const items = Array.from(ctxMenuEl.querySelectorAll('.ctx-item:not(:disabled)'));
      if (!items.length) return;
      e.preventDefault();
      const curIdx = items.indexOf(document.activeElement);
      const nextIdx = e.key === 'ArrowDown'
        ? (curIdx + 1) % items.length
        : (curIdx <= 0 ? items.length - 1 : curIdx - 1);
      items[nextIdx].focus();
    });
  }

  function syncSelectionUI(){
    closeRowContextMenu(false);
    if (!listHeadEl || !bulkBarEl) return;
    const activeFolder = listHeadEl.getAttribute('data-active-folder') || 'inbox';
    const selectedRows = [];
    msgRowEls.forEach(row => {
      const id = row.getAttribute('data-msg-id');
      const isSel = selectedIds.has(id);
      row.classList.toggle('selected', isSel);
      const chk = row.querySelector('.row-chk');
      if (chk) {
        chk.classList.toggle('checked', isSel);
        chk.setAttribute('aria-pressed', isSel ? 'true' : 'false');
      }
      if (isSel) selectedRows.push(row);
    });

    const cnt = selectedRows.length;
    listHeadEl.hidden = cnt > 0;
    bulkBarEl.hidden = cnt === 0;
    if (bulkCountEl) bulkCountEl.textContent = cnt + ' selected';

    const allSelected = msgRowEls.length > 0 && cnt === msgRowEls.length;
    [selAllTopBtn, bulkSelAllBtn].forEach(b => {
      if (!b) return;
      b.classList.toggle('checked', allSelected);
      b.setAttribute('aria-pressed', allSelected ? 'true' : 'false');
    });

    if (!bulkActionsEl || cnt === 0) return;

    renderBatchButtons(bulkActionsEl, getBatchActionSpecs(activeFolder, selectedRows), 'bulk-btn', null, null);
  }

  function clearSelection(){
    selectedIds.clear();
    lastSelIdx = null;
    syncSelectionUI();
  }

  msgRowEls.forEach((row, idx) => {
    const chk = row.querySelector('.row-chk[data-select-id]');
    if (!chk) return;
    chk.addEventListener('click', function(e){
      e.preventDefault();
      e.stopPropagation();
      const id = chk.getAttribute('data-select-id');
      const nextState = !selectedIds.has(id);
      if (e.shiftKey && lastSelIdx !== null && msgRowEls[lastSelIdx]) {
        const lo = Math.min(lastSelIdx, idx);
        const hi = Math.max(lastSelIdx, idx);
        for (let i = lo; i <= hi; i++) {
          const rid = msgRowEls[i].getAttribute('data-msg-id');
          if (nextState) selectedIds.add(rid);
          else selectedIds.delete(rid);
        }
      } else {
        if (nextState) selectedIds.add(id);
        else selectedIds.delete(id);
      }
      lastSelIdx = idx;
      syncSelectionUI();
    });
  });

  function toggleSelectAll(){
    if (!msgRowEls.length) return;
    if (selectedIds.size === msgRowEls.length) {
      clearSelection();
    } else {
      msgRowEls.forEach(r => selectedIds.add(r.getAttribute('data-msg-id')));
      syncSelectionUI();
    }
  }
  if (selAllTopBtn) selAllTopBtn.addEventListener('click', toggleSelectAll);
  if (bulkSelAllBtn) bulkSelAllBtn.addEventListener('click', toggleSelectAll);
  if (bulkClearBtn) bulkClearBtn.addEventListener('click', clearSelection);

  // Move between Inbox and Spam (persisted across reindexes)
  document.querySelectorAll('[data-move-id]').forEach(btn => {
    btn.addEventListener('click', function(){
      const id = btn.getAttribute('data-move-id');
      const target = btn.getAttribute('data-move-to');
      fetch('/api/move/' + id, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
        body: JSON.stringify({ folder: target })
      }).then(r => {
        if (r.ok) {
          const back = document.getElementById('back-link');
          window.location.href = back ? back.getAttribute('href') : ('/?folder=' + target);
        }
      });
    });
  });

  // One-click global trust exception for flagged senders (unless DMARC/DKIM explicitly failed)
  document.querySelectorAll('[data-trust-id]').forEach(btn => {
    btn.addEventListener('click', function(){
      const id = btn.getAttribute('data-trust-id');
      btn.disabled = true;
      fetch('/api/trust-sender/' + id, {
        method: 'POST',
        headers: { 'X-CSRF-Token': csrfToken }
      }).then(r => {
        if (r.ok) {
          window.location.href = '/msg/' + id + '?folder=inbox';
        } else {
          btn.disabled = false;
        }
      }).catch(() => { btn.disabled = false; });
    });
  });

  // One-click global block rule for senders (moves all non-trashed mail from sender to Spam)
  document.querySelectorAll('[data-block-id]').forEach(btn => {
    btn.addEventListener('click', function(){
      const id = btn.getAttribute('data-block-id');
      btn.disabled = true;
      fetch('/api/block-sender/' + id, {
        method: 'POST',
        headers: { 'X-CSRF-Token': csrfToken }
      }).then(r => {
        if (r.ok) {
          window.location.href = '/msg/' + id + '?folder=spam';
        } else {
          btn.disabled = false;
        }
      }).catch(() => { btn.disabled = false; });
    });
  });

  // Desktop hover popover: force-load and authorize the sender's site icon globally
  document.querySelectorAll('[data-force-logo]').forEach(btn => {
    btn.addEventListener('click', function(){
      const dom = btn.getAttribute('data-force-logo');
      const av = btn.closest('.av-wrap') && btn.closest('.av-wrap').querySelector('.avatar');
      if (!av || !dom) return;
      btn.disabled = true;
      btn.textContent = 'Loading…';
      const img = document.createElement('img');
      img.className = 'avatar-logo';
      img.alt = '';
      img.onload = function(){ av.classList.add('has-logo'); };
      img.onerror = function(){ img.remove(); btn.disabled = false; btn.textContent = 'No icon found — retry'; };
      fetch('/api/logo-force/' + encodeURIComponent(dom), {
        method: 'POST',
        headers: { 'X-CSRF-Token': csrfToken }
      }).then(r => {
        if (!r.ok) throw new Error('fail');
        img.src = '/api/logo/' + encodeURIComponent(dom) + '?t=' + Date.now();
        av.appendChild(img);
      }).catch(() => { btn.disabled = false; btn.textContent = 'No icon found — retry'; });
    });
  });

  // More actions popover & View Headers panel toggle
  const moreBtn = document.getElementById('more-actions-btn');
  const morePop = document.getElementById('more-actions-pop');
  function closeMorePop(){
    if (morePop) morePop.hidden = true;
    if (moreBtn) {
      moreBtn.setAttribute('aria-expanded', 'false');
      moreBtn.classList.remove('open');
    }
  }
  if (moreBtn && morePop) {
    moreBtn.addEventListener('click', function(e){
      e.stopPropagation();
      const willOpen = morePop.hidden;
      morePop.hidden = !willOpen;
      moreBtn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
      moreBtn.classList.toggle('open', willOpen);
    });
    document.addEventListener('click', function(e){
      if (!e.target.closest('.msg-bar')) closeMorePop();
    });
  }

  const viewHdrBtn = document.getElementById('view-headers-btn');
  const hdrPanel = document.getElementById('headers-panel');
  const hdrRawEl = document.getElementById('headers-raw');
  const hdrSumEl = document.getElementById('headers-summary');
  const closeHdrBtn = document.getElementById('close-headers-btn');
  const copyHdrBtn = document.getElementById('copy-headers-btn');
  let loadedRawHeaders = null;

  function formatHighlightedHeaders(raw){
    return raw.split(/\r?\n/).map(line => {
      const idx = line.indexOf(':');
      if (idx > 0 && !/^\s/.test(line)) {
        return '<span class="hk">' + escHtml(line.slice(0, idx + 1)) + '</span>' + escHtml(line.slice(idx + 1));
      }
      return escHtml(line);
    }).join('\n');
  }

  function toggleHeadersPanel(){
    if (!viewHdrBtn || !hdrPanel) return;
    const willOpen = hdrPanel.hidden;
    hdrPanel.hidden = !willOpen;
    viewHdrBtn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
    viewHdrBtn.classList.toggle('active-btn', willOpen);
    if (!willOpen) return;

    if (loadedRawHeaders !== null) return;
    const id = viewHdrBtn.getAttribute('data-headers-id');
    fetch('/headers/' + id + '?format=json')
      .then(r => r.ok ? r.json() : Promise.reject())
      .then(data => {
        loadedRawHeaders = data.raw || '';
        if (hdrSumEl) {
          let sumHtml = '';
          (data.summary || []).forEach(item => {
            const cls = item.tone === 'ok' ? 'ok' : (item.tone === 'bad' ? 'bad' : '');
            sumHtml += '<div class="hdr-sum-row"><span class="hdr-badge ' + cls + '">' + escHtml(item.label) + '</span><span class="hdr-sum-val">' + escHtml(item.value) + '</span></div>';
          });
          hdrSumEl.innerHTML = sumHtml;
        }
        if (hdrRawEl) {
          hdrRawEl.innerHTML = loadedRawHeaders ? formatHighlightedHeaders(loadedRawHeaders) : '(No headers)';
        }
      })
      .catch(() => {
        if (hdrRawEl) hdrRawEl.textContent = 'Failed loading headers.';
      });
  }

  if (viewHdrBtn) viewHdrBtn.addEventListener('click', function(){
    closeMorePop();
    toggleHeadersPanel();
  });
  if (closeHdrBtn && hdrPanel) {
    closeHdrBtn.addEventListener('click', function(){
      hdrPanel.hidden = true;
      if (viewHdrBtn) {
        viewHdrBtn.setAttribute('aria-expanded', 'false');
        viewHdrBtn.classList.remove('active-btn');
      }
    });
  }
  if (copyHdrBtn) {
    copyHdrBtn.addEventListener('click', function(){
      if (!loadedRawHeaders || !navigator.clipboard) return;
      navigator.clipboard.writeText(loadedRawHeaders).then(() => {
        const old = copyHdrBtn.textContent;
        copyHdrBtn.textContent = 'Copied';
        setTimeout(() => { copyHdrBtn.textContent = old; }, 1400);
      }).catch(() => {});
    });
  }

  // Gmail Keyboard Shortcuts (j/k, Enter, s, h, /, Esc, g+i/s/t/a, ?)
  let selRow = -1;
  let gChord = false;
  let gTimer = null;
  const rows = Array.from(document.querySelectorAll('.row[data-href]'));
  const scModal = document.getElementById('sc-modal');

  function highlightRow(idx){
    if (!rows.length) return;
    selRow = Math.max(0, Math.min(rows.length - 1, idx));
    rows.forEach((r, i) => r.classList.toggle('kbd-sel', i === selRow));
    rows[selRow].scrollIntoView({ block: 'nearest' });
  }

  document.addEventListener('keydown', function(e){
    const tag = (e.target && e.target.tagName) || '';
    const typing = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';

    if (e.key === 'Escape') {
      if (aside && aside.classList.contains('open')) { setDrawer(false); return; }
      if (morePop && !morePop.hidden) { closeMorePop(); return; }
      const rnModal = document.getElementById('rename-modal');
      if (rnModal && !rnModal.hidden) { rnModal.hidden = true; return; }
      const rmModal = document.getElementById('remove-modal');
      if (rmModal && !rmModal.hidden) { rmModal.hidden = true; return; }
      if (scModal && !scModal.hidden) { scModal.hidden = true; return; }
      if (advPanel && !advPanel.hidden) { closePopovers(); return; }
      if (ctxMenuEl && !ctxMenuEl.hidden) { closeRowContextMenu(true); return; }
      if (selectedIds.size > 0) { clearSelection(); return; }
      if (!typing) {
        const back = document.getElementById('back-link');
        if (back) window.location.href = back.getAttribute('href');
      }
      return;
    }
    if (typing) return;

    if (gChord) {
      gChord = false; clearTimeout(gTimer);
      if (e.key === 'i') window.location.href = '/?folder=inbox';
      else if (e.key === 's') window.location.href = '/?folder=sent';
      else if (e.key === 'e') window.location.href = '/?folder=archive';
      else if (e.key === 't') window.location.href = '/?folder=starred';
      else if (e.key === 'x') window.location.href = '/?folder=trash';
      else if (e.key === 'a') window.location.href = '/?folder=all';
      return;
    }

    if (e.key === 'g') {
      gChord = true;
      gTimer = setTimeout(() => { gChord = false; }, 800);
    } else if (e.key === '/') {
      if (input) { e.preventDefault(); input.focus(); input.select(); }
    } else if (e.key === '?') {
      if (scModal) scModal.hidden = !scModal.hidden;
    } else if (e.key === 'h' && viewHdrBtn) {
      e.preventDefault(); toggleHeadersPanel();
    } else if (e.key === 'j' && rows.length) {
      e.preventDefault(); highlightRow(selRow + 1);
    } else if (e.key === 'k' && rows.length) {
      e.preventDefault(); highlightRow(selRow <= 0 ? 0 : selRow - 1);
    } else if ((e.key === 'Enter' || e.key === 'o') && selRow >= 0 && rows[selRow]) {
      window.location.href = rows[selRow].getAttribute('data-href');
    } else if (e.key === 's') {
      const openBar = document.querySelector('[data-open-id]');
      if (openBar) {
        toggleStar(openBar.getAttribute('data-open-id'));
      } else if (selRow >= 0 && rows[selRow]) {
        toggleStar(rows[selRow].getAttribute('data-msg-id'));
      }
    } else if (e.key === 'u') {
      const back = document.getElementById('back-link');
      if (back) window.location.href = back.getAttribute('href');
    }
  });
  if (scModal) {
    scModal.addEventListener('click', function(e){ if (e.target === scModal) scModal.hidden = true; });
  }

  // Drag & drop + streaming progress upload
  const dz = document.getElementById('upload-form');
  const fileInput = document.getElementById('mbox-file');
  const pickBtn = document.getElementById('pick-btn');
  const prog = document.getElementById('up-progress');
  const upName = document.getElementById('up-name');
  const upPct = document.getElementById('up-pct');
  const upBar = document.getElementById('up-bar');
  const upErr = document.getElementById('up-err');

  function uploadFile(file) {
    if (!file) return;
    upErr.hidden = true;
    prog.hidden = false;
    upName.textContent = 'Uploading ' + file.name + '…';
    upPct.textContent = '0%';
    upBar.style.width = '0%';

    const fd = new FormData();
    fd.append('file', file);

    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/manage', true);
    xhr.setRequestHeader('Accept', 'application/json');
    if (csrfToken) xhr.setRequestHeader('X-CSRF-Token', csrfToken);
    xhr.upload.onprogress = function(ev) {
      if (ev.lengthComputable) {
        const pct = Math.round((ev.loaded / ev.total) * 100);
        upPct.textContent = pct + '%';
        upBar.style.width = pct + '%';
        if (pct === 100) upName.textContent = 'Indexing ' + file.name + '…';
      }
    };
    xhr.onload = function() {
      if (xhr.status >= 200 && xhr.status < 300) {
        window.location.href = '/';
      } else {
        upErr.textContent = xhr.responseText || ('Upload failed (' + xhr.status + ')');
        upErr.hidden = false;
      }
    };
    xhr.onerror = function() {
      upErr.textContent = 'Network error while uploading file.';
      upErr.hidden = false;
    };
    xhr.send(fd);
  }

  if (dz && fileInput) {
    if (pickBtn) pickBtn.addEventListener('click', function(e){ e.stopPropagation(); fileInput.click(); });
    dz.addEventListener('click', function(){ fileInput.click(); });
    fileInput.addEventListener('change', function(){ if (fileInput.files[0]) uploadFile(fileInput.files[0]); });
    ['dragenter','dragover'].forEach(function(ev){
      dz.addEventListener(ev, function(e){ e.preventDefault(); dz.classList.add('dragover'); });
    });
    ['dragleave','drop'].forEach(function(ev){
      dz.addEventListener(ev, function(e){ e.preventDefault(); dz.classList.remove('dragover'); });
    });
    dz.addEventListener('drop', function(e){
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
        uploadFile(e.dataTransfer.files[0]);
      }
    });
  }

  const rmModal = document.getElementById('remove-modal');
  const rmTitle = document.getElementById('rm-title');
  const rmName = document.getElementById('rm-name');
  const rmMeta = document.getElementById('rm-meta');
  const rmDescSuffix = document.getElementById('rm-desc-suffix');
  const rmCancel = document.getElementById('rm-cancel');
  const rmConfirm = document.getElementById('rm-confirm');
  const rmConfirmLabel = document.getElementById('rm-confirm-label');
  let pendingRemoveForm = null;
  let pendingRemoveAction = null;

  function closeRemoveModal(){
    if (rmModal) rmModal.hidden = true;
    pendingRemoveForm = null;
    pendingRemoveAction = null;
  }

  function openConfirmModal(opts){
    if (!rmModal) {
      if (opts && opts.onConfirm) opts.onConfirm();
      return;
    }
    pendingRemoveForm = opts.form || null;
    pendingRemoveAction = opts.onConfirm || null;
    if (rmTitle) rmTitle.textContent = opts.title || 'Remove archive?';
    if (rmName) rmName.textContent = opts.name || '';
    if (rmMeta) rmMeta.textContent = opts.meta || '';
    if (rmDescSuffix) rmDescSuffix.textContent = opts.desc || '';
    if (rmConfirmLabel) rmConfirmLabel.textContent = opts.btn || 'Remove';
    rmModal.hidden = false;
    if (rmCancel) rmCancel.focus();
  }

  document.querySelectorAll('[data-confirm-remove]').forEach(function(form){
    form.addEventListener('submit', function(e){
      if (!rmModal) return;
      e.preventDefault();
      openConfirmModal({
        form: form,
        title: form.getAttribute('data-confirm-title') || 'Remove archive?',
        name: form.getAttribute('data-confirm-remove') || 'archive.mbox',
        meta: form.getAttribute('data-confirm-meta') || '',
        desc: form.getAttribute('data-confirm-desc') || 'from storage and remove its messages from the index.',
        btn: form.getAttribute('data-confirm-btn') || 'Remove .mbox'
      });
    });
  });

  // Permanent deletion of a single trashed message (Trash view only)
  document.querySelectorAll('[data-delete-id]').forEach(function(btn){
    btn.addEventListener('click', function(){
      const id = btn.getAttribute('data-delete-id');
      if (!id) return;
      openConfirmModal({
        title: 'Delete message forever?',
        name: 'this trashed message',
        meta: 'Permanent deletion (Trash only)',
        desc: 'permanently from Trash and search index (cannot be undone, even after reindex).',
        btn: 'Delete forever',
        onConfirm: function(){
          btn.disabled = true;
          fetch('/api/delete/' + id, {
            method: 'POST',
            headers: { 'X-CSRF-Token': csrfToken }
          }).then(r => {
            if (r.ok) {
              const back = document.getElementById('back-link');
              window.location.href = back ? back.getAttribute('href') : '/?folder=trash';
            } else {
              btn.disabled = false;
            }
          }).catch(() => { btn.disabled = false; });
        }
      });
    });
  });

  // Empty Trash button in Trash folder header
  const emptyTrashBtn = document.getElementById('empty-trash-btn');
  if (emptyTrashBtn) {
    emptyTrashBtn.addEventListener('click', function(){
      const n = parseInt(emptyTrashBtn.getAttribute('data-trash-count') || '0', 10) || 0;
      const label = n === 1 ? '1 message in Trash' : ('all ' + n + ' messages in Trash');
      openConfirmModal({
        title: 'Empty Trash?',
        name: label,
        meta: 'Permanent deletion (Trash only)',
        desc: 'permanently from Trash and search index (cannot be undone, even after reindex).',
        btn: 'Empty Trash',
        onConfirm: function(){
          emptyTrashBtn.disabled = true;
          fetch('/api/empty-trash', {
            method: 'POST',
            headers: { 'X-CSRF-Token': csrfToken }
          }).then(r => {
            if (r.ok) window.location.reload();
            else emptyTrashBtn.disabled = false;
          }).catch(() => { emptyTrashBtn.disabled = false; });
        }
      });
    });
  }

  if (rmCancel) rmCancel.addEventListener('click', closeRemoveModal);
  if (rmModal) {
    rmModal.addEventListener('click', function(e){ if (e.target === rmModal) closeRemoveModal(); });
  }
  if (rmConfirm) {
    rmConfirm.addEventListener('click', function(){
      const target = pendingRemoveForm;
      const action = pendingRemoveAction;
      closeRemoveModal();
      if (target) target.submit();
      else if (action) action();
    });
  }

  const rnModal = document.getElementById('rename-modal');
  const rnSource = document.getElementById('rn-source');
  const rnName = document.getElementById('rn-name');
  const rnInput = document.getElementById('rn-input');
  const rnMeta = document.getElementById('rn-meta');
  const rnCancel = document.getElementById('rn-cancel');

  function closeRenameModal(){
    if (rnModal) rnModal.hidden = true;
  }

  document.querySelectorAll('.js-rename-btn').forEach(function(btn){
    btn.addEventListener('click', function(){
      if (!rnModal) return;
      if (rnSource) rnSource.value = btn.getAttribute('data-rename-source') || 'upload';
      if (rnName) rnName.value = btn.getAttribute('data-rename-file') || '';
      if (rnInput) rnInput.value = btn.getAttribute('data-rename-current') || '';
      if (rnMeta) rnMeta.textContent = btn.getAttribute('data-rename-meta') || '';
      rnModal.hidden = false;
      if (rnInput) { rnInput.focus(); rnInput.select(); }
    });
  });

  if (rnCancel) rnCancel.addEventListener('click', closeRenameModal);
  if (rnModal) {
    rnModal.addEventListener('click', function(e){ if (e.target === rnModal) closeRenameModal(); });
  }
})();
"##;

fn format_grouped_i64(n: i64) -> String {
    let neg = n < 0;
    let s = n.unsigned_abs().to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3 + 1);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    if neg {
        format!("-{out}")
    } else {
        out
    }
}

fn format_compact_i64(n: i64) -> String {
    let abs = n.unsigned_abs();
    if abs >= 1_000_000 {
        let m = abs as f64 / 1_000_000.0;
        if m >= 10.0 {
            format!("{:.0}M", m)
        } else {
            format!("{:.1}M", m)
        }
    } else if abs >= 1_000 {
        let k = abs as f64 / 1_000.0;
        if k >= 10.0 {
            format!("{:.0}k", k)
        } else {
            format!("{:.1}k", k)
        }
    } else {
        n.to_string()
    }
}

fn page_shell(
    title: &str,
    active_folder: &str,
    search_query: Option<&str>,
    counts: &db::FolderCounts,
    indexing: bool,
    csrf_token: &str,
    content: &str,
) -> String {
    let nav_item = |key: &str, label: &str, icon: &str, count: i64, id_attr: &str| {
        let cls = if active_folder == key { "active" } else { "" };
        format!(
            r##"<a class="{cls}" href="/?folder={key}" title="{label} ({count})"><span class="nav-left">{icon}<span class="nav-lbl">{label}</span></span><span class="nav-count {id_attr}">{count}</span></a>"##
        )
    };

    let total_mails = counts.all + counts.spam;
    let boxes_label = if counts.archives == 1 {
        "1 box".to_string()
    } else {
        format!("{} boxes", counts.archives)
    };
    let (mob_chip_cls, mob_chip_short, mob_chip_full) = if indexing {
        (
            "mob-stat-chip busy",
            "Sync…".to_string(),
            "Indexing…".to_string(),
        )
    } else {
        (
            "mob-stat-chip",
            format_compact_i64(total_mails),
            format!("{} indexed · {boxes_label}", format_grouped_i64(total_mails)),
        )
    };
    let has_archives = counts.archives > 0 || counts.all > 0 || counts.spam > 0;
    let archive_btn_label = if has_archives {
        "Manage .mbox"
    } else {
        "Upload .mbox"
    };
    let archive_btn_icon = if has_archives { ICON_ALL } else { ICON_UPLOAD };
    let archive_btn_cls = if active_folder == "manage" {
        "btn full active-btn"
    } else {
        "btn full"
    };
    let search_slot_cls = if search_query.is_some() {
        "nav-search-slot"
    } else {
        "nav-search-slot mob-hide"
    };
    let search_bar_html = render_search_bar(active_folder, search_query.unwrap_or(""));

    format!(
        r##"<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="csrf-token" content="{csrf}">
<title>{title}</title>
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<script>try{{var p=localStorage.getItem('mbox-theme');if(p!=='light'&&p!=='dark')p=(window.matchMedia&&window.matchMedia('(prefers-color-scheme:light)').matches)?'light':'dark';document.documentElement.setAttribute('data-theme',p);if(localStorage.getItem('mbox-rail-collapsed')==='1')document.documentElement.classList.add('rail-collapsed');}}catch(e){{}}</script>
<style>{css}</style>
</head>
<body>
<header class="m-header">
  <div class="m-header-top">
    <div class="m-header-left">
      <button id="drawer-open" class="icon-btn" type="button" aria-label="Open menu" aria-expanded="false" aria-controls="sidebar">{icon_menu}</button>
      <a class="m-brand" href="/">
        <span class="brand-emblem">{logo}</span>
        <span class="brand-name-grad">MailVault</span>
        <span class="{mob_chip_cls}">{icon_stack}<span class="m-only">{mob_chip_short}</span><span class="d-only">{mob_chip_full}</span></span>
      </a>
    </div>
    <div class="{search_slot_cls}">{search_bar_html}</div>
  </div>
</header>
<div id="drawer-backdrop" class="drawer-backdrop" hidden></div>
<div class="app-shell">
<aside id="sidebar">
  <div>
    <div class="rail-head">
      <span class="rail-head-lbl">Mailboxes</span>
      <button id="rail-toggle" class="rail-toggle" type="button" title="Collapse box labels" aria-label="Collapse box labels" aria-expanded="true">{icon_chevs_left}</button>
      <button id="drawer-close" class="drawer-close" type="button" aria-label="Close menu">{icon_close}</button>
    </div>
    <nav class="nav">
      {inbox}
      {sent}
      {archive}
      {starred}
      {spam}
      {trash}
      {all}
    </nav>
  </div>
  <div class="side-foot">
    <a class="{archive_btn_cls}" href="/manage" title="{archive_btn_label}" aria-label="{archive_btn_label}">{archive_btn_icon}<span>{archive_btn_label}</span></a>
    <button id="theme-toggle" class="btn full js-theme-toggle" type="button" title="Theme: Auto" aria-label="Theme: Auto">{icon_theme}<span>Theme</span><span class="theme-badge js-theme-label">Auto</span></button>
    <a class="gh-pill" href="{repo_url}" target="_blank" rel="noopener noreferrer" title="Open GitHub repository (v{app_version})" aria-label="GitHub repository (v{app_version})">
      <span class="gh-left">{icon_github}<span>GitHub</span></span>
      <span class="gh-right">
        <span class="gh-ver">v{app_version}</span>
        {icon_ext}
      </span>
    </a>
  </div>
</aside>
<main>
  {content}
</main>
</div>
<div id="row-ctx-menu" class="ctx-menu" role="menu" aria-label="Message actions" tabindex="-1" hidden>
  <div id="row-ctx-head" class="ctx-head" hidden></div>
  <div id="row-ctx-items" class="ctx-items"></div>
</div>
<div id="sc-modal" class="modal-bg" hidden>
  <div class="modal">
    <h3>Keyboard Shortcuts</h3>
    <div class="sc-grid">
      <span>Focus search</span><kbd class="kbd">/</kbd>
      <span>Next / previous email</span><span><kbd class="kbd">j</kbd> / <kbd class="kbd">k</kbd></span>
      <span>Open selected email</span><kbd class="kbd">Enter</kbd>
      <span>Star / unstar</span><kbd class="kbd">s</kbd>
      <span>View raw headers</span><kbd class="kbd">h</kbd>
      <span>Back to list</span><span><kbd class="kbd">u</kbd> / <kbd class="kbd">Esc</kbd></span>
      <span>Go to Inbox / Sent</span><span><kbd class="kbd">g i</kbd> / <kbd class="kbd">g s</kbd></span>
      <span>Go to Archive / Trash</span><span><kbd class="kbd">g e</kbd> / <kbd class="kbd">g x</kbd></span>
      <span>Go to Starred / All</span><span><kbd class="kbd">g t</kbd> / <kbd class="kbd">g a</kbd></span>
      <span>Toggle this help</span><kbd class="kbd">?</kbd>
    </div>
  </div>
</div>
<div id="remove-modal" class="modal-bg" hidden role="dialog" aria-modal="true" aria-labelledby="rm-title">
  <div class="modal modal-confirm">
    <div class="modal-head">
      <div class="modal-ic danger">{icon_trash}</div>
      <div class="modal-head-txt">
        <h3 id="rm-title">Remove archive?</h3>
        <p class="modal-sub" id="rm-meta"></p>
      </div>
    </div>
    <p class="modal-desc">This will remove <code id="rm-name"></code> <span id="rm-desc-suffix">from storage and remove its messages from the index.</span></p>
    <div class="modal-actions">
      <button type="button" class="btn" id="rm-cancel">Cancel</button>
      <button type="button" class="btn danger-solid" id="rm-confirm">{icon_trash}<span id="rm-confirm-label">Remove .mbox</span></button>
    </div>
  </div>
</div>
<div id="rename-modal" class="modal-bg" hidden role="dialog" aria-modal="true" aria-labelledby="rn-title">
  <div class="modal modal-confirm">
    <form method="post" action="/manage/rename">
      <input type="hidden" name="_csrf" value="{csrf}">
      <input type="hidden" name="source" id="rn-source">
      <input type="hidden" name="name" id="rn-name">
      <div class="modal-head">
        <div class="modal-ic accent">{icon_edit}</div>
        <div class="modal-head-txt">
          <h3 id="rn-title">Rename archive</h3>
          <p class="modal-sub" id="rn-meta"></p>
        </div>
      </div>
      <input type="text" name="new_name" id="rn-input" class="modal-input" required placeholder="e.g. My Box 2026" autocomplete="off">
      <div class="modal-actions">
        <button type="button" class="btn" id="rn-cancel">Cancel</button>
        <button type="submit" class="btn primary">{icon_edit}<span>Save name</span></button>
      </div>
    </form>
  </div>
</div>
<script>{js}</script>
</body>
</html>"##,
        title = esc(title),
        csrf = esc(csrf_token),
        css = CSS,
        icon_menu = ICON_MENU,
        logo = ICON_LOGO,
        icon_stack = ICON_ALL,
        mob_chip_cls = mob_chip_cls,
        mob_chip_short = mob_chip_short,
        mob_chip_full = mob_chip_full,
        icon_close = ICON_CLOSE,
        icon_chevs_left = ICON_CHEVS_LEFT,
        search_slot_cls = search_slot_cls,
        search_bar_html = search_bar_html,
        inbox = nav_item("inbox", "Inbox", ICON_INBOX, counts.inbox, ""),
        sent = nav_item("sent", "Sent", ICON_SENT, counts.sent, ""),
        archive = nav_item("archive", "Archive", ICON_ARCHIVE, counts.archive, ""),
        starred = nav_item(
            "starred",
            "Starred",
            ICON_STAR,
            counts.starred,
            "js-starred-count"
        ),
        spam = nav_item("spam", "Spam", ICON_WARN, counts.spam, ""),
        trash = nav_item("trash", "Trash", ICON_TRASH, counts.trash, ""),
        all = nav_item("all", "All Mail", ICON_ALL, counts.all, ""),
        archive_btn_label = archive_btn_label,
        archive_btn_icon = archive_btn_icon,
        archive_btn_cls = archive_btn_cls,
        repo_url = REPO_URL,
        app_version = APP_VERSION,
        icon_github = ICON_GITHUB,
        icon_ext = ICON_EXT,
        icon_theme = ICON_THEME,
        icon_trash = ICON_TRASH,
        icon_edit = ICON_EDIT,
        content = content,
        js = JS,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn end_to_end_handlers_mobile_headers_and_spam() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("mbox_webmail_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mbox_dir = dir.join("mbox");
        let upload_dir = dir.join("uploads");
        let db_path = dir.join("mail.db");
        std::fs::create_dir_all(&mbox_dir).unwrap();
        std::fs::create_dir_all(&upload_dir).unwrap();

        let mbox_content = concat!(
            "From MAILER-DAEMON Fri Dec 30 10:00:00 2026\r\n",
            "Delivered-To: user@example.com\r\n",
            "Authentication-Results: mx.example.com; dmarc=pass; spf=pass\r\n",
            "From: PRlME VlDEO <support@phishing-sender.example>\r\n",
            "To: user@example.com\r\n",
            "Subject: Alex Martin Confirm your refund on your annual subscription within 24 hours.\r\n",
            "Message-ID: <phish1@phishing-sender.example>\r\n",
            "Date: Wed, 30 Dec 2026 10:00:00 +0100\r\n",
            "\r\n",
            "Click here to claim your refund https://evil.example/refund\r\n",
            "\r\n",
            "From MAILER-DAEMON Fri Dec 30 11:00:00 2026\r\n",
            "Delivered-To: user@example.com\r\n",
            "From: Alice <alice@example.com>\r\n",
            "To: user@example.com\r\n",
            "Subject: Weekly update\r\n",
            "Message-ID: <ok1@example.com>\r\n",
            "Date: Wed, 30 Dec 2026 11:00:00 +0100\r\n",
            "\r\n",
            "Hello world!\r\n"
        );
        std::fs::write(mbox_dir.join("sample.mbox"), mbox_content).unwrap();

        db::rebuild_index(&db_path, &[mbox_dir.clone(), upload_dir.clone()]).unwrap();
        let state = Arc::new(AppState {
            mbox_path: mbox_dir,
            upload_dir,
            db_path: db_path.clone(),
            indexing: AtomicBool::new(false),
            basic_auth: None,
            fetch_logos: true,
            csrf_token: generate_csrf_token(),
            logo_locks: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        });

        let counts = db::get_counts(&db_path).unwrap();
        assert_eq!(counts.inbox, 1);
        assert_eq!(counts.spam, 1);

        // Verify spam list rendering + mobile header/tabs
        let list_resp = handle_list(
            State(state.clone()),
            Query(ListParams {
                folder: Some("spam".to_string()),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_body = String::from_utf8(
            to_bytes(list_resp.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(list_body.contains("PRlME VlDEO"));
        assert!(list_body.contains("class=\"m-header\""));
        assert!(list_body.contains("id=\"sidebar\""));
        assert!(!list_body.contains("class=\"m-tabs\""));
        assert!(!list_body.contains("brand-mbox"));

        // Find phishing message ID and verify View headers button + /headers/:id endpoint
        let (spam_rows, _) = db::list_messages(&db_path, "spam", "", 1, 10).unwrap();
        assert_eq!(spam_rows.len(), 1);
        let phish_id = spam_rows[0].id;

        let msg_resp = handle_msg(
            State(state.clone()),
            AxumPath(phish_id),
            Query(MsgParams::default()),
        )
        .await;
        assert_eq!(msg_resp.status(), StatusCode::OK);
        let msg_body = String::from_utf8(
            to_bytes(msg_resp.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(msg_body.contains("View headers"));
        assert!(msg_body.contains("id=\"headers-panel\""));
        assert!(msg_body.contains(&format!("class=\"pill pill-spam\">{ICON_WARN}<span>spam</span>")));

        let hdr_txt_resp = handle_headers(
            State(state.clone()),
            AxumPath(phish_id),
            Query(HeadersParams::default()),
        )
        .await;
        assert_eq!(hdr_txt_resp.status(), StatusCode::OK);
        let hdr_txt = String::from_utf8(
            to_bytes(hdr_txt_resp.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(hdr_txt.contains("From: PRlME VlDEO <support@phishing-sender.example>"));
        assert!(!hdr_txt.contains("Click here"));

        let hdr_json_resp = handle_headers(
            State(state.clone()),
            AxumPath(phish_id),
            Query(HeadersParams {
                format: Some("json".to_string()),
            }),
        )
        .await;
        assert_eq!(hdr_json_resp.status(), StatusCode::OK);
        let hdr_json_bytes = to_bytes(hdr_json_resp.into_body(), usize::MAX).await.unwrap();
        let hdr_json: serde_json::Value = serde_json::from_slice(&hdr_json_bytes).unwrap();
        let labels: Vec<&str> = hdr_json["summary"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v["label"].as_str())
            .collect();
        assert!(labels.contains(&"Spam Analysis"));
        assert!(labels.contains(&"Authentication-Results"));

        // Verify sidebar switches to "Manage .mbox" when archives exist, Reindex is not in sidebar, and repo/version appear
        assert!(list_body.contains("Manage .mbox"));
        assert!(!list_body.contains("action=\"/reindex\""));
        assert!(list_body.contains(REPO_URL));
        assert!(list_body.contains(&format!("v{}", APP_VERSION)));
        assert!(list_body.contains("prefers-color-scheme"));
        assert!(list_body.contains("js-theme-label"));
        assert!(list_body.contains("MailVault"));
        assert!(list_body.contains("2 indexed"));
        assert!(list_body.contains("1 box"));
        assert!(list_body.contains("class=\"mob-stat-chip\"><svg"));

        // Verify .chips-bar adapts proposed filter chips cleanly per folder (no Starred, Spam, Filename, or > 1 MB)
        let inbox_chips = render_search_chips("inbox", "");
        assert!(inbox_chips.contains("id=\"chip-from\""));
        assert!(!inbox_chips.contains("id=\"chip-to\""));
        assert!(inbox_chips.contains("id=\"chip-subject\""));
        assert!(inbox_chips.contains("data-toggle-op=\"has:attachment\""));
        assert!(!inbox_chips.contains("is:starred"));
        assert!(!inbox_chips.contains("is:spam"));
        assert!(!inbox_chips.contains("larger:1M"));
        assert!(!inbox_chips.contains("filename:"));
        assert!(!inbox_chips.contains(">Clear<"));

        let active_chips = render_search_chips("inbox", "subject:invoice");
        assert!(active_chips.contains(">Clear<"));

        let sent_chips = render_search_chips("sent", "");
        assert!(!sent_chips.contains("id=\"chip-from\""));
        assert!(sent_chips.contains("id=\"chip-to\""));
        assert!(sent_chips.contains("id=\"chip-subject\""));

        let starred_chips = render_search_chips("starred", "");
        assert!(starred_chips.contains("id=\"chip-from\""));
        assert!(starred_chips.contains("id=\"chip-to\""));
        assert!(starred_chips.contains("id=\"chip-subject\""));

        let spam_chips = render_search_chips("spam", "");
        assert!(spam_chips.contains("id=\"chip-from\""));
        assert!(!spam_chips.contains("id=\"chip-to\""));
        assert!(spam_chips.contains("id=\"chip-subject\""));

        let all_chips = render_search_chips("all", "");
        assert!(all_chips.contains("id=\"chip-from\""));
        assert!(all_chips.contains("id=\"chip-to\""));
        assert!(all_chips.contains("id=\"chip-subject\""));
        assert!(!all_chips.contains("is:starred"));
        assert!(!all_chips.contains("is:spam"));
        assert!(!all_chips.contains("larger:1M"));
        assert!(!list_body.contains("Local Archive"));

        assert_eq!(format_grouped_i64(6136), "6,136");
        assert_eq!(format_compact_i64(6136), "6.1k");
        assert_eq!(format_compact_i64(950), "950");

        let no_custom = HashSet::new();
        let stripe_av = render_avatar(
            "Stripe <notifications@mail.stripe.com>",
            "Stripe",
            false,
            true,
            false,
            true,
            &no_custom,
        );
        assert!(stripe_av.contains("src=\"/api/logo/stripe.com\""));
        assert!(stripe_av.contains("av-service"));

        // Unauthenticated trusted company stays on fallback (no logo fetch)
        let unauth_stripe = render_avatar(
            "Stripe <notifications@mail.stripe.com>",
            "Stripe",
            false,
            false,
            false,
            true,
            &no_custom,
        );
        assert!(!unauth_stripe.contains("/api/logo/"));

        let spam_li = render_avatar(
            "LinkedIn <messages@linkedin.com>",
            "LinkedIn",
            true,
            true,
            false,
            true,
            &no_custom,
        );
        assert!(!spam_li.contains("/api/logo/"));
        assert!(spam_li.contains("av-spam"));

        let auto_av = render_avatar(
            "Acme Shop <noreply@unknown-shop.example>",
            "Acme Shop",
            false,
            true,
            false,
            true,
            &no_custom,
        );
        assert!(auto_av.contains("av-service"));
        assert!(!auto_av.contains("/api/logo/"));

        let human_av = render_avatar(
            "Alice Martin <alice@gmail.com>",
            "Alice Martin",
            false,
            true,
            false,
            true,
            &no_custom,
        );
        assert!(human_av.contains(">AM<"));
        assert!(!human_av.contains("/api/logo/"));

        let custom_set: HashSet<String> = ["mybank.example".to_string()].into_iter().collect();
        let custom_av = render_avatar(
            "My Bank <noreply@mail.mybank.example>",
            "My Bank",
            false,
            true,
            false,
            true,
            &custom_set,
        );
        assert!(custom_av.contains("src=\"/api/logo/mybank.example\""));

        // Verify /api/logo rejects invalid hostnames (400) and untrusted domains (403)
        let bad_logo = handle_logo(State(state.clone()), AxumPath("127.0.0.1".to_string())).await;
        assert_eq!(bad_logo.status(), StatusCode::BAD_REQUEST);

        let untrusted_logo = handle_logo(
            State(state.clone()),
            AxumPath("random-tracker.example".to_string()),
        )
        .await;
        assert_eq!(untrusted_logo.status(), StatusCode::FORBIDDEN);

        // Verify custom logo domains added in Manage .mbox work end-to-end and reject invalid entries
        let add_bad = handle_add_logo_domain(
            State(state.clone()),
            HeaderMap::new(),
            Form(LogoDomainForm {
                domain: "gmail.com".to_string(),
                _csrf: state.csrf_token.clone(),
            }),
        )
        .await;
        assert_eq!(add_bad.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            add_bad.headers().get(header::LOCATION).unwrap(),
            "/manage?err=bad_logo_domain"
        );

        let add_ok = handle_add_logo_domain(
            State(state.clone()),
            HeaderMap::new(),
            Form(LogoDomainForm {
                domain: "https://www.mybank.example/login".to_string(),
                _csrf: state.csrf_token.clone(),
            }),
        )
        .await;
        assert_eq!(add_ok.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            add_ok.headers().get(header::LOCATION).unwrap(),
            "/manage?logo_added=1"
        );

        let fake_png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        db::put_cached_logo(&db_path, "mybank.example", "image/png", &fake_png).unwrap();
        let custom_cached = handle_logo(State(state.clone()), AxumPath("mybank.example".to_string())).await;
        assert_eq!(custom_cached.status(), StatusCode::OK);

        // Verify /manage page renders added custom domain row with live logo + 15px globe fallback
        let manage_with_custom = handle_upload_page(
            State(state.clone()),
            Query(UploadParams::default()),
        )
        .await;
        let manage_custom_body = String::from_utf8(
            to_bytes(manage_with_custom.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(manage_custom_body.contains("mybank.example"));
        assert!(manage_custom_body.contains("src=\"/api/logo/mybank.example\""));
        assert!(manage_custom_body.contains("data-confirm-remove=\"mybank.example\""));
        assert!(manage_custom_body.contains("Remove authorized domain?"));
        assert!(manage_custom_body.contains("width=\"15\" height=\"15\""));

        let del_custom = handle_delete_logo_domain(
            State(state.clone()),
            HeaderMap::new(),
            Form(LogoDomainForm {
                domain: "mybank.example".to_string(),
                _csrf: state.csrf_token.clone(),
            }),
        )
        .await;
        assert_eq!(del_custom.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            del_custom.headers().get(header::LOCATION).unwrap(),
            "/manage?logo_removed=1"
        );
        let revoked_logo = handle_logo(State(state.clone()), AxumPath("mybank.example".to_string())).await;
        assert_eq!(revoked_logo.status(), StatusCode::FORBIDDEN);

        db::put_cached_logo(&db_path, "stripe.com", "image/png", &fake_png).unwrap();
        let cached_logo = handle_logo(State(state.clone()), AxumPath("stripe.com".to_string())).await;
        assert_eq!(cached_logo.status(), StatusCode::OK);
        assert_eq!(
            cached_logo.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        let cached_bytes = to_bytes(cached_logo.into_body(), usize::MAX).await.unwrap().to_vec();
        assert_eq!(cached_bytes, fake_png);

        // Verify /manage page shows import date, Reindex, Rename, Remove, and Authorized Logo Domains
        let up_resp = handle_upload_page(
            State(state.clone()),
            Query(UploadParams::default()),
        )
        .await;
        assert_eq!(up_resp.status(), StatusCode::OK);
        let up_body = String::from_utf8(
            to_bytes(up_resp.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(up_body.contains("Detected Archives"));
        assert!(up_body.contains("Authorized Logo Domains"));
        assert!(up_body.contains("Imported "));
        assert!(up_body.contains("action=\"/reindex\""));
        assert!(up_body.contains("action=\"/manage/rename\""));
        assert!(up_body.contains("action=\"/manage/delete\""));
        assert!(up_body.contains("action=\"/manage/logo-domains/add\""));
        assert!(up_body.contains(&format!("name=\"csrf-token\" content=\"{}\"", state.csrf_token)));
        assert!(up_body.contains(&format!("name=\"_csrf\" value=\"{}\"", state.csrf_token)));
        assert!(!up_body.contains("class=\"file-path\""));

        // Verify CSRF protections block bad/missing tokens and cross-site origins
        let bad_rn = handle_rename_archive(
            State(state.clone()),
            HeaderMap::new(),
            Form(RenameArchiveForm {
                source: "mbox".to_string(),
                name: "sample.mbox".to_string(),
                new_name: "Evil Rename".to_string(),
                _csrf: "wrong-token".to_string(),
            }),
        )
        .await;
        assert_eq!(bad_rn.status(), StatusCode::FORBIDDEN);

        let bad_del = handle_delete_archive(
            State(state.clone()),
            HeaderMap::new(),
            Form(DeleteArchiveForm {
                source: "mbox".to_string(),
                name: "sample.mbox".to_string(),
                _csrf: String::new(),
            }),
        )
        .await;
        assert_eq!(bad_del.status(), StatusCode::FORBIDDEN);

        let bad_reindex = handle_reindex(
            State(state.clone()),
            HeaderMap::new(),
            Form(CsrfOnlyForm::default()),
        )
        .await;
        assert_eq!(bad_reindex.status(), StatusCode::FORBIDDEN);

        let mut cross_origin_hdrs = HeaderMap::new();
        cross_origin_hdrs.insert(header::HOST, HeaderValue::from_static("localhost:8080"));
        cross_origin_hdrs.insert(header::ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert!(check_same_origin(&cross_origin_hdrs).is_err());

        let mut cross_sfs_hdrs = HeaderMap::new();
        cross_sfs_hdrs.insert(header::HOST, HeaderValue::from_static("localhost:8080"));
        cross_sfs_hdrs.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(check_same_origin(&cross_sfs_hdrs).is_err());

        let mut same_origin_hdrs = HeaderMap::new();
        same_origin_hdrs.insert(header::HOST, HeaderValue::from_static("localhost:8080"));
        same_origin_hdrs.insert(header::ORIGIN, HeaderValue::from_static("http://localhost:8080"));
        same_origin_hdrs.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(check_same_origin(&same_origin_hdrs).is_ok());

        // Verify renaming the archive preserves the exact custom display name (not mangled with _ or .mbox)
        let rn_resp = handle_rename_archive(
            State(state.clone()),
            same_origin_hdrs.clone(),
            Form(RenameArchiveForm {
                source: "mbox".to_string(),
                name: "sample.mbox".to_string(),
                new_name: "My Box 2026".to_string(),
                _csrf: state.csrf_token.clone(),
            }),
        )
        .await;
        assert_eq!(rn_resp.status(), StatusCode::SEE_OTHER);
        assert!(state.mbox_path.join("sample.mbox").exists());

        let up_renamed = handle_upload_page(
            State(state.clone()),
            Query(UploadParams {
                renamed: Some(1),
                ..Default::default()
            }),
        )
        .await;
        let up_renamed_body = String::from_utf8(
            to_bytes(up_renamed.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(up_renamed_body.contains("My Box 2026"));
        assert!(!up_renamed_body.contains("My_Box_2026"));

        // Verify removing the archive deletes file, updates index, and reverts button to "Upload .mbox"
        let del_resp = handle_delete_archive(
            State(state.clone()),
            same_origin_hdrs,
            Form(DeleteArchiveForm {
                source: "mbox".to_string(),
                name: "sample.mbox".to_string(),
                _csrf: state.csrf_token.clone(),
            }),
        )
        .await;
        assert_eq!(del_resp.status(), StatusCode::SEE_OTHER);
        assert!(!state.mbox_path.join("sample.mbox").exists());

        let after_counts = db::get_counts(&db_path).unwrap();
        assert_eq!(after_counts.archives, 0);
        assert_eq!(after_counts.all, 0);
        assert_eq!(after_counts.spam, 0);

        let empty_list_resp = handle_list(
            State(state),
            Query(ListParams::default()),
        )
        .await;
        let empty_body = String::from_utf8(
            to_bytes(empty_list_resp.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(empty_body.contains("Upload .mbox"));
        assert!(!empty_body.contains("Manage .mbox"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn thread_folder_badges_include_navbar_icons() {
        let items = vec![
            db::ThreadItem {
                id: 1,
                folder: "inbox".to_string(),
                sender: "Alice <alice@example.com>".to_string(),
                subject: "Re: Hello".to_string(),
                date_str: "Dec 30".to_string(),
            },
            db::ThreadItem {
                id: 2,
                folder: "sent".to_string(),
                sender: "Me <me@example.com>".to_string(),
                subject: "Re: Hello".to_string(),
                date_str: "Dec 30".to_string(),
            },
            db::ThreadItem {
                id: 3,
                folder: "spam".to_string(),
                sender: "Spam <spam@example.com>".to_string(),
                subject: "Re: Hello".to_string(),
                date_str: "Dec 30".to_string(),
            },
        ];
        let html = render_thread_card(&items, 1, "all", "", 1);
        assert!(html.contains(&format!("class=\"pill pill-inbox\">{ICON_INBOX}<span>inbox</span>")));
        assert!(html.contains(&format!("class=\"pill pill-sent\">{ICON_SENT}<span>sent</span>")));
        assert!(html.contains(&format!("class=\"pill pill-spam\">{ICON_WARN}<span>spam</span>")));
    }

    #[tokio::test]
    async fn favicon_routes_and_html_links_work() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("mbox_webmail_favicon_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mbox_dir = dir.join("mbox");
        let upload_dir = dir.join("uploads");
        let db_path = dir.join("mail.db");
        std::fs::create_dir_all(&mbox_dir).unwrap();
        std::fs::create_dir_all(&upload_dir).unwrap();
        db::init_schema(&db_path).unwrap();

        let state = Arc::new(AppState {
            mbox_path: mbox_dir,
            upload_dir,
            db_path,
            indexing: AtomicBool::new(false),
            basic_auth: Some(("admin".to_string(), "secret".to_string())),
            fetch_logos: false,
            csrf_token: generate_csrf_token(),
            logo_locks: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        });

        let html = page_shell(
            "Inbox — MailVault",
            "inbox",
            None,
            &db::FolderCounts::default(),
            false,
            &state.csrf_token,
            "<p>ok</p>",
        );
        assert!(html.contains(r#"<link rel="icon" href="/favicon.ico" sizes="any">"#));
        assert!(html.contains(r#"<link rel="icon" href="/favicon.svg" type="image/svg+xml">"#));
        assert!(html.contains(r#"<link rel="apple-touch-icon" href="/apple-touch-icon.png">"#));

        let _app = router(state.clone());

        let svg_resp = handle_favicon_svg().await;
        assert_eq!(svg_resp.status(), StatusCode::OK);
        assert_eq!(
            svg_resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "image/svg+xml; charset=utf-8"
        );
        assert_eq!(
            svg_resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(
            svg_resp.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
            "default-src 'none'"
        );
        assert_eq!(
            svg_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "public, max-age=604800"
        );
        let svg_text = String::from_utf8(
            to_bytes(svg_resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(svg_text.contains("<svg"));

        let ico_resp = handle_favicon_ico().await;
        assert_eq!(ico_resp.status(), StatusCode::OK);
        assert_eq!(
            ico_resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "image/x-icon"
        );
        assert_eq!(
            ico_resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        let ico_bytes = to_bytes(ico_resp.into_body(), usize::MAX).await.unwrap();
        assert!(ico_bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]));

        let apple_resp = handle_apple_touch_icon().await;
        assert_eq!(apple_resp.status(), StatusCode::OK);
        assert_eq!(
            apple_resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "image/png"
        );
        assert_eq!(
            apple_resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        let apple_bytes = to_bytes(apple_resp.into_body(), usize::MAX).await.unwrap();
        assert!(apple_bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn archive_trash_and_selective_spam_media_controls() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("mbox_webmail_arch_trash_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mbox_dir = dir.join("mbox");
        let upload_dir = dir.join("uploads");
        let db_path = dir.join("mail.db");
        std::fs::create_dir_all(&mbox_dir).unwrap();
        std::fs::create_dir_all(&upload_dir).unwrap();

        let mbox_content = concat!(
            "From MAILER-DAEMON Fri Dec 30 10:00:00 2026\r\n",
            "Delivered-To: user@example.com\r\n",
            "From: Alice <alice@example.com>\r\n",
            "To: user@example.com\r\n",
            "Subject: Project notes\r\n",
            "Message-ID: <note1@example.com>\r\n",
            "Date: Wed, 30 Dec 2026 10:00:00 +0100\r\n",
            "\r\n",
            "Hello!\r\n",
            "\r\n",
            "From MAILER-DAEMON Fri Dec 30 11:00:00 2026\r\n",
            "Delivered-To: user@example.com\r\n",
            "From: PRlME VlDEO <support@phishing-sender.example>\r\n",
            "To: user@example.com\r\n",
            "Subject: Confirm your refund on your annual subscription within 24 hours\r\n",
            "Message-ID: <phish-html@phishing-sender.example>\r\n",
            "Date: Wed, 30 Dec 2026 11:00:00 +0100\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: text/html; charset=utf-8\r\n",
            "\r\n",
            "<html><body><a href=\"https://evil.example/click\">Claim</a><img src=\"https://evil.example/logo.png\"></body></html>\r\n"
        );
        std::fs::write(mbox_dir.join("sample.mbox"), mbox_content).unwrap();
        db::rebuild_index(&db_path, &[mbox_dir.clone(), upload_dir.clone()]).unwrap();

        let state = Arc::new(AppState {
            mbox_path: mbox_dir,
            upload_dir,
            db_path: db_path.clone(),
            indexing: AtomicBool::new(false),
            basic_auth: None,
            fetch_logos: false,
            csrf_token: generate_csrf_token(),
            logo_locks: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        });

        let (inbox_rows, _) = db::list_messages(&db_path, "inbox", "", 1, 10).unwrap();
        let inbox_id = inbox_rows[0].id;
        let (spam_rows, _) = db::list_messages(&db_path, "spam", "", 1, 10).unwrap();
        let spam_id = spam_rows[0].id;

        // Batch multi-select API: star, archive, trash, restore, and validation
        let batch_bad = handle_batch(
            State(state.clone()),
            Json(BatchBody {
                ids: vec![inbox_id],
                action: "invalid_op".to_string(),
            }),
        )
        .await;
        assert_eq!(batch_bad.status(), StatusCode::BAD_REQUEST);

        let batch_star = handle_batch(
            State(state.clone()),
            Json(BatchBody {
                ids: vec![inbox_id, spam_id],
                action: "star".to_string(),
            }),
        )
        .await;
        assert_eq!(batch_star.status(), StatusCode::OK);
        assert_eq!(db::get_counts(&db_path).unwrap().starred, 2);

        let batch_unstar = handle_batch(
            State(state.clone()),
            Json(BatchBody {
                ids: vec![inbox_id, spam_id],
                action: "unstar".to_string(),
            }),
        )
        .await;
        assert_eq!(batch_unstar.status(), StatusCode::OK);
        assert_eq!(db::get_counts(&db_path).unwrap().starred, 0);

        let batch_trash = handle_batch(
            State(state.clone()),
            Json(BatchBody {
                ids: vec![inbox_id, spam_id],
                action: "trash".to_string(),
            }),
        )
        .await;
        assert_eq!(batch_trash.status(), StatusCode::OK);
        let after_batch_trash = db::get_counts(&db_path).unwrap();
        assert_eq!(after_batch_trash.trash, 2);
        assert_eq!(after_batch_trash.all, 0);
        assert_eq!(after_batch_trash.spam, 0);

        let batch_restore = handle_batch(
            State(state.clone()),
            Json(BatchBody {
                ids: vec![inbox_id, spam_id],
                action: "restore".to_string(),
            }),
        )
        .await;
        assert_eq!(batch_restore.status(), StatusCode::OK);
        let after_batch_restore = db::get_counts(&db_path).unwrap();
        assert_eq!(after_batch_restore.inbox, 1);
        assert_eq!(after_batch_restore.spam, 1);
        assert_eq!(after_batch_restore.trash, 0);

        let list_html_resp = handle_list(
            State(state.clone()),
            Query(ListParams {
                folder: Some("inbox".to_string()),
                ..Default::default()
            }),
        )
        .await;
        let list_html_body = String::from_utf8(
            to_bytes(list_html_resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(list_html_body.contains("id=\"select-all-btn\""));
        assert!(list_html_body.contains("id=\"bulk-bar\""));
        assert!(list_html_body.contains("data-select-id="));

        // Archive moves out of Inbox while staying in All Mail and Archive
        db::toggle_star(&db_path, inbox_id).unwrap();
        assert_eq!(db::set_folder_override(&db_path, inbox_id, "archive").unwrap().as_deref(), Some("archive"));
        let c_arch = db::get_counts(&db_path).unwrap();
        assert_eq!(c_arch.inbox, 0);
        assert_eq!(c_arch.archive, 1);
        assert_eq!(c_arch.all, 1);
        assert_eq!(c_arch.starred, 1);

        // Trash (soft delete) hides from Inbox, Archive, All Mail, and Starred
        assert_eq!(db::set_folder_override(&db_path, inbox_id, "trash").unwrap().as_deref(), Some("trash"));
        let c_trash = db::get_counts(&db_path).unwrap();
        assert_eq!(c_trash.archive, 0);
        assert_eq!(c_trash.trash, 1);
        assert_eq!(c_trash.all, 0);
        assert_eq!(c_trash.starred, 0);

        // Restore brings message back to its original Inbox folder and Starred count
        assert_eq!(db::set_folder_override(&db_path, inbox_id, "restore").unwrap().as_deref(), Some("inbox"));
        let c_restored = db::get_counts(&db_path).unwrap();
        assert_eq!(c_restored.inbox, 1);
        assert_eq!(c_restored.trash, 0);
        assert_eq!(c_restored.starred, 1);

        // Single "Load external content" / "Block external content" control on flagged HTML spam
        let blocked_body = String::from_utf8(
            to_bytes(handle_msg(State(state.clone()), AxumPath(spam_id), Query(MsgParams::default())).await.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(blocked_body.contains("Load external content"));
        assert!(!blocked_body.contains("Allow links once"));
        assert!(!blocked_body.contains("Load images once"));
        assert!(blocked_body.contains("data-blocked-href="));
        assert!(blocked_body.contains("data-blocked-src="));
        assert!(blocked_body.contains("img-src data:;"));

        let external_body = String::from_utf8(
            to_bytes(
                handle_msg(
                    State(state.clone()),
                    AxumPath(spam_id),
                    Query(MsgParams {
                        allow_external: Some(1),
                        ..Default::default()
                    }),
                )
                .await
                .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(external_body.contains("Block external content"));
        assert!(!external_body.contains("data-blocked-href="));
        assert!(!external_body.contains("data-blocked-src="));
        assert!(external_body.contains("img-src data: https: http:;"));

        // is:suspicious (and typo alias is:suspcious), is:verified / is:unverified, is:archived / is:trash, ext:, and negated operators
        let (susp_rows, _) = db::list_messages(&db_path, "all", "is:suspicious", 1, 10).unwrap();
        assert_eq!(susp_rows.len(), 1);
        assert_eq!(susp_rows[0].id, spam_id);
        let (alias_rows, _) = db::list_messages(&db_path, "all", "is:suspcious", 1, 10).unwrap();
        assert_eq!(alias_rows.len(), 1);
        assert_eq!(alias_rows[0].id, spam_id);

        let (unver_rows, _) = db::list_messages(&db_path, "inbox", "is:unverified", 1, 10).unwrap();
        assert_eq!(unver_rows.len(), 1);
        let (ver_rows, _) = db::list_messages(&db_path, "inbox", "is:verified", 1, 10).unwrap();
        assert_eq!(ver_rows.len(), 0);

        let (excl_sender, _) = db::list_messages(&db_path, "inbox", "-from:alice@example.com", 1, 10).unwrap();
        assert_eq!(excl_sender.len(), 0);
        let (excl_att, _) = db::list_messages(&db_path, "inbox", "-has:attachment", 1, 10).unwrap();
        assert_eq!(excl_att.len(), 1);

        db::set_folder_override(&db_path, inbox_id, "archive").unwrap();
        let (arch_rows, _) = db::list_messages(&db_path, "inbox", "is:archived", 1, 10).unwrap();
        assert_eq!(arch_rows.len(), 1);
        db::set_folder_override(&db_path, inbox_id, "trash").unwrap();
        let (trash_rows, _) = db::list_messages(&db_path, "inbox", "is:trash", 1, 10).unwrap();
        assert_eq!(trash_rows.len(), 1);
        db::set_folder_override(&db_path, inbox_id, "restore").unwrap();

        // Global spam exceptions: Trust sender button -> /api/trust-sender/:id -> banner removed -> /manage revoke restores Spam
        assert!(blocked_body.contains("Trust sender"));
        let trust_resp = handle_trust_sender(State(state.clone()), AxumPath(spam_id)).await;
        assert_eq!(trust_resp.status(), StatusCode::OK);
        assert_eq!(
            db::list_spam_exceptions(&db_path).unwrap(),
            vec!["support@phishing-sender.example".to_string()]
        );

        let cleared_body = String::from_utf8(
            to_bytes(
                handle_msg(
                    State(state.clone()),
                    AxumPath(spam_id),
                    Query(MsgParams::default()),
                )
                .await
                .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(!cleared_body.contains("Be careful with this message"));
        assert_eq!(db::get_counts(&db_path).unwrap().inbox, 2);

        let mut form_headers = HeaderMap::new();
        form_headers.insert(
            "X-CSRF-Token",
            HeaderValue::from_str(&state.csrf_token).unwrap(),
        );
        let bad_add = handle_add_spam_exception(
            State(state.clone()),
            form_headers.clone(),
            Form(SpamExceptionForm {
                pattern: "gmail.com".to_string(),
                _csrf: String::new(),
            }),
        )
        .await;
        assert_eq!(bad_add.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            bad_add
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some("/manage?err=bad_exception")
        );

        let revoke_resp = handle_delete_spam_exception(
            State(state.clone()),
            form_headers,
            Form(SpamExceptionForm {
                pattern: "support@phishing-sender.example".to_string(),
                _csrf: String::new(),
            }),
        )
        .await;
        assert_eq!(revoke_resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(db::get_counts(&db_path).unwrap().spam, 1);

        let manage_body = String::from_utf8(
            to_bytes(
                handle_upload_page(State(state.clone()), Query(UploadParams::default()))
                    .await
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(manage_body.contains("Trusted Senders"));
        assert!(manage_body.contains("/manage/exceptions/add"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn spam_attachments_blocked_until_external_content_allowed() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("mbox_web_att_block_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mbox_dir = dir.join("mbox");
        let upload_dir = dir.join("uploads");
        let db_path = dir.join("mail.db");
        std::fs::create_dir_all(&mbox_dir).unwrap();
        std::fs::create_dir_all(&upload_dir).unwrap();

        let mbox_content = concat!(
            "From MAILER-DAEMON Fri Dec 30 12:00:00 2026\r\n",
            "Delivered-To: user@example.com\r\n",
            "X-Spam-Flag: YES\r\n",
            "From: Phish <bad@evil.example>\r\n",
            "To: user@example.com\r\n",
            "Subject: Invoice attached\r\n",
            "Message-ID: <att-spam@evil.example>\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"B1\"\r\n",
            "\r\n",
            "--B1\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "See attached.\r\n",
            "--B1\r\n",
            "Content-Type: application/pdf; name=\"invoice.pdf\"\r\n",
            "Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n",
            "\r\n",
            "%PDF-1.4\n",
            "--B1--\r\n"
        );
        std::fs::write(mbox_dir.join("spam_att.mbox"), mbox_content).unwrap();
        db::rebuild_index(&db_path, &[mbox_dir.clone(), upload_dir.clone()]).unwrap();

        let state = Arc::new(AppState {
            mbox_path: mbox_dir,
            upload_dir,
            db_path: db_path.clone(),
            indexing: AtomicBool::new(false),
            basic_auth: None,
            fetch_logos: false,
            csrf_token: generate_csrf_token(),
            logo_locks: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        });

        let (spam_rows, _) = db::list_messages(&db_path, "spam", "", 1, 10).unwrap();
        let spam_id = spam_rows[0].id;

        // UI hides download link and endpoint returns 403 Forbidden while external content is blocked
        let blocked_html = String::from_utf8(
            to_bytes(
                handle_msg(State(state.clone()), AxumPath(spam_id), Query(MsgParams::default()))
                    .await
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(blocked_html.contains("att-blocked"));
        assert!(!blocked_html.contains(&format!("/att/{}/0", spam_id)));

        let att_blocked = handle_att(
            State(state.clone()),
            AxumPath((spam_id, 0)),
            Query(MsgParams::default()),
        )
        .await;
        assert_eq!(att_blocked.status(), StatusCode::FORBIDDEN);

        // Once external content is explicitly allowed, UI exposes ?allow_external=1 link and download succeeds
        let allowed_html = String::from_utf8(
            to_bytes(
                handle_msg(
                    State(state.clone()),
                    AxumPath(spam_id),
                    Query(MsgParams {
                        allow_external: Some(1),
                        ..Default::default()
                    }),
                )
                .await
                .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(allowed_html.contains(&format!("/att/{}/0?allow_external=1", spam_id)));

        let att_allowed = handle_att(
            State(state.clone()),
            AxumPath((spam_id, 0)),
            Query(MsgParams {
                allow_external: Some(1),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(att_allowed.status(), StatusCode::OK);
        let bytes = to_bytes(att_allowed.into_body(), usize::MAX).await.unwrap();
        assert_eq!(bytes.as_ref(), b"%PDF-1.4");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn list_renders_context_menu_container_and_styles() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("mbox_web_ctx_menu_html_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mbox_dir = dir.join("mbox");
        let upload_dir = dir.join("uploads");
        let db_path = dir.join("mail.db");
        std::fs::create_dir_all(&mbox_dir).unwrap();
        std::fs::create_dir_all(&upload_dir).unwrap();

        let mbox_content = concat!(
            "From MAILER-DAEMON Fri Dec 30 12:00:00 2026\r\n",
            "Delivered-To: user@example.com\r\n",
            "From: Alice <alice@example.com>\r\n",
            "To: user@example.com\r\n",
            "Subject: Context menu check\r\n",
            "Message-ID: <ctx1@example.com>\r\n",
            "Date: Wed, 30 Dec 2026 12:00:00 +0100\r\n",
            "\r\n",
            "Body\r\n"
        );
        std::fs::write(mbox_dir.join("inbox.mbox"), mbox_content).unwrap();
        db::rebuild_index(&db_path, &[mbox_dir.clone(), upload_dir.clone()]).unwrap();

        let state = Arc::new(AppState {
            mbox_path: mbox_dir,
            upload_dir,
            db_path: db_path.clone(),
            indexing: AtomicBool::new(false),
            basic_auth: None,
            fetch_logos: false,
            csrf_token: generate_csrf_token(),
            logo_locks: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        });

        let inbox_resp = handle_list(
            State(state.clone()),
            Query(ListParams {
                folder: Some("inbox".to_string()),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(inbox_resp.status(), StatusCode::OK);
        let inbox_html = String::from_utf8(
            to_bytes(inbox_resp.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(inbox_html.contains("id=\"row-ctx-menu\""));
        assert!(inbox_html.contains("role=\"menu\""));
        assert!(inbox_html.contains("tabindex=\"-1\""));
        assert!(inbox_html.contains("id=\"row-ctx-head\""));
        assert!(inbox_html.contains("id=\"row-ctx-items\""));
        let main_end = inbox_html.find("</main>").unwrap();
        let ctx_pos = inbox_html.find("id=\"row-ctx-menu\"").unwrap();
        assert!(ctx_pos > main_end, "#row-ctx-menu must mount outside <main>");
        assert!(CSS.contains(".ctx-menu"));
        assert!(CSS.contains(".ctx-item"));
        assert!(CSS.contains(".ctx-item:focus-visible{"));
        assert!(!CSS.contains(".ctx-item:hover,.ctx-item:focus-visible{background:var(--surface-hover);outline:none}"));
        assert!(CSS.contains(".row.ctx-target"));

        let archive_resp = handle_list(
            State(state.clone()),
            Query(ListParams {
                folder: Some("archive".to_string()),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(archive_resp.status(), StatusCode::OK);
        let archive_html = String::from_utf8(
            to_bytes(archive_resp.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
        .unwrap();
        assert!(!archive_html.contains("class=\"row\" data-msg-id="));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn force_load_icon_popover_and_endpoint() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("mbox_web_force_logo_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mbox_dir = dir.join("mbox");
        let upload_dir = dir.join("uploads");
        let db_path = dir.join("mail.db");
        std::fs::create_dir_all(&mbox_dir).unwrap();
        std::fs::create_dir_all(&upload_dir).unwrap();
        let mbox_content = concat!(
            "From MAILER-DAEMON Fri Dec 30 10:00:00 2026\r\n",
            "Delivered-To: user@example.com\r\n",
            "From: Shop <news@unknown-shop.example>\r\n",
            "To: user@example.com\r\n",
            "Subject: Hello\r\n",
            "Message-ID: <fl1@unknown-shop.example>\r\n",
            "Date: Wed, 30 Dec 2026 10:00:00 +0100\r\n",
            "\r\n",
            "Body\r\n",
            "From MAILER-DAEMON Fri Dec 30 10:01:00 2026\r\n",
            "Delivered-To: user@example.com\r\n",
            "From: Alice <alice@orange.fr>\r\n",
            "To: user@example.com\r\n",
            "Subject: Personal\r\n",
            "Message-ID: <fl2@orange.fr>\r\n",
            "Date: Wed, 30 Dec 2026 10:01:00 +0100\r\n",
            "\r\n",
            "Hi\r\n"
        );
        std::fs::write(mbox_dir.join("f.mbox"), mbox_content).unwrap();
        db::rebuild_index(&db_path, &[mbox_dir.clone(), upload_dir.clone()]).unwrap();
        let mk = |fetch: bool| {
            Arc::new(AppState {
                mbox_path: mbox_dir.clone(),
                upload_dir: upload_dir.clone(),
                db_path: db_path.clone(),
                indexing: AtomicBool::new(false),
                basic_auth: None,
                fetch_logos: fetch,
                csrf_token: generate_csrf_token(),
                logo_locks: tokio::sync::Mutex::new(std::collections::HashMap::new()),
            })
        };
        let (rows, _) = db::list_messages(&db_path, "all", "", 1, 10).unwrap();
        let id = rows.iter().find(|r| r.sender.contains("unknown-shop.example")).unwrap().id;
        let isp_id = rows.iter().find(|r| r.sender.contains("orange.fr")).unwrap().id;

        let isp_html = String::from_utf8(
            to_bytes(
                handle_msg(State(mk(true)), AxumPath(isp_id), Query(MsgParams::default()))
                    .await
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(!isp_html.contains("class=\"av-pop\""));
        assert!(!isp_html.contains("data-force-logo=\""));

        let html = String::from_utf8(
            to_bytes(
                handle_msg(State(mk(true)), AxumPath(id), Query(MsgParams::default()))
                    .await
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(html.contains("data-force-logo=\"unknown-shop.example\""));
        assert!(html.contains("class=\"av-pop\""));
        assert!(!html.contains("/api/logo/unknown-shop.example"));

        // Once authorized (as handle_logo_force does), unverified non-spam mail persists the icon after refresh
        db::add_custom_logo_domain(&db_path, "unknown-shop.example").unwrap();
        let refreshed = String::from_utf8(
            to_bytes(
                handle_msg(State(mk(true)), AxumPath(id), Query(MsgParams::default()))
                    .await
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(refreshed.contains("src=\"/api/logo/unknown-shop.example\""));

        let list_html = String::from_utf8(
            to_bytes(
                handle_list(State(mk(true)), Query(ListParams::default()))
                    .await
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(list_html.contains("src=\"/api/logo/unknown-shop.example\""));

        let off = String::from_utf8(
            to_bytes(
                handle_msg(State(mk(false)), AxumPath(id), Query(MsgParams::default()))
                    .await
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(!off.contains("class=\"av-pop\""));

        let bad = handle_logo_force(State(mk(true)), AxumPath("127.0.0.1".to_string())).await;
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        for isp in ["gmail.com", "orange.fr", "mail.orange.fr", "free.fr", "sfr.fr", "wanadoo.fr", "bbox.fr", "comcast.net"] {
            let rej = handle_logo_force(State(mk(true)), AxumPath(isp.to_string())).await;
            assert_eq!(rej.status(), StatusCode::BAD_REQUEST, "expected 400 for {isp}");
            let logo_rej = handle_logo(State(mk(true)), AxumPath(isp.to_string())).await;
            assert_eq!(logo_rej.status(), StatusCode::FORBIDDEN, "expected 403 for {isp}");
        }
        assert!(!db::is_custom_logo_domain(&db_path, "orange.fr").unwrap());
        assert!(!db::is_custom_logo_domain(&db_path, "mail.orange.fr").unwrap());
        let disabled =
            handle_logo_force(State(mk(false)), AxumPath("unknown-shop.example".to_string())).await;
        assert_eq!(disabled.status(), StatusCode::BAD_REQUEST);

        assert!(isp_html.contains("data-block-id="));

        // Block sender globally -> /api/block-sender/:id -> moves to Spam, visible on /manage -> remove restores Inbox
        let blk_resp = handle_block_sender(State(mk(true)), AxumPath(id)).await;
        assert_eq!(blk_resp.status(), StatusCode::OK);
        assert_eq!(db::list_blocked_senders(&db_path).unwrap(), vec!["news@unknown-shop.example"]);
        assert_eq!(db::get_message_location(&db_path, id).unwrap().unwrap().folder, "spam");
        assert!(db::get_message_location(&db_path, id).unwrap().unwrap().is_spam);

        let manage_blk = String::from_utf8(
            to_bytes(
                handle_upload_page(State(mk(true)), Query(UploadParams::default()))
                    .await
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(manage_blk.contains("Blocked Senders — Global Rules (1)"));
        assert!(manage_blk.contains("news@unknown-shop.example"));

        // Reject bare personal/ISP domain on /manage/blocked/add
        let state_ref = mk(true);
        let mut csrf_hdrs = HeaderMap::new();
        csrf_hdrs.insert("x-csrf-token", HeaderValue::from_str(&state_ref.csrf_token).unwrap());
        let bad_blk = handle_add_blocked_sender(
            State(state_ref.clone()),
            csrf_hdrs.clone(),
            Form(SpamExceptionForm {
                pattern: "orange.fr".to_string(),
                _csrf: state_ref.csrf_token.clone(),
            }),
        )
        .await;
        assert_eq!(bad_blk.headers().get(header::LOCATION).unwrap(), "/manage?err=bad_blocked");

        // Unblock restores message to Inbox
        let unblk = handle_delete_blocked_sender(
            State(state_ref.clone()),
            csrf_hdrs,
            Form(SpamExceptionForm {
                pattern: "news@unknown-shop.example".to_string(),
                _csrf: state_ref.csrf_token.clone(),
            }),
        )
        .await;
        assert_eq!(unblk.headers().get(header::LOCATION).unwrap(), "/manage?blk_removed=1");
        assert!(db::list_blocked_senders(&db_path).unwrap().is_empty());
        assert_eq!(db::get_message_location(&db_path, id).unwrap().unwrap().folder, "inbox");

        // Permanent deletion is strictly allowed only in Trash
        let del_inbox = handle_delete_message(State(state_ref.clone()), AxumPath(id)).await;
        assert_eq!(del_inbox.status(), StatusCode::BAD_REQUEST);
        assert!(!html.contains("data-delete-id=\""));

        // Move to Trash -> message view shows Delete forever, Trash list shows Empty Trash
        db::set_folder_override(&db_path, id, "trash").unwrap();
        let trashed_msg = String::from_utf8(
            to_bytes(
                handle_msg(State(state_ref.clone()), AxumPath(id), Query(MsgParams::default()))
                    .await
                    .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(trashed_msg.contains(&format!("data-delete-id=\"{id}\"")));

        let trash_list = String::from_utf8(
            to_bytes(
                handle_list(
                    State(state_ref.clone()),
                    Query(ListParams {
                        folder: Some("trash".to_string()),
                        ..Default::default()
                    }),
                )
                .await
                .into_body(),
                usize::MAX,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(trash_list.contains("id=\"empty-trash-btn\""));

        let del_trashed = handle_delete_message(State(state_ref.clone()), AxumPath(id)).await;
        assert_eq!(del_trashed.status(), StatusCode::OK);
        assert!(db::get_message_location(&db_path, id).unwrap().is_none());

        // Empty Trash works and clears Trash
        db::set_folder_override(&db_path, isp_id, "trash").unwrap();
        let emptied = handle_empty_trash(State(state_ref.clone())).await;
        assert_eq!(emptied.status(), StatusCode::OK);
        assert_eq!(db::get_counts(&db_path).unwrap().trash, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn context_menu_shares_batch_builder_and_handles_selection() {
        assert!(JS.contains("function getBatchActionSpecs("));
        assert!(JS.contains("function openRowContextMenu("));
        assert!(JS.contains("function closeRowContextMenu("));
        assert!(JS.contains("addEventListener('contextmenu'"));
        assert!(JS.contains("restoreFocus"));
        assert!(JS.contains("}, true);"));

        let mut dir = std::env::temp_dir();
        dir.push(format!("mbox_web_ctx_batch_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mbox_dir = dir.join("mbox");
        let upload_dir = dir.join("uploads");
        let db_path = dir.join("mail.db");
        std::fs::create_dir_all(&mbox_dir).unwrap();
        std::fs::create_dir_all(&upload_dir).unwrap();

        let mbox_content = concat!(
            "From MAILER-DAEMON Fri Dec 30 10:00:00 2026\r\n",
            "Delivered-To: user@example.com\r\n",
            "From: Alice <alice@example.com>\r\n",
            "To: user@example.com\r\n",
            "Subject: First\r\n",
            "Message-ID: <ctx-b1@example.com>\r\n",
            "Date: Wed, 30 Dec 2026 10:00:00 +0100\r\n",
            "\r\n",
            "One\r\n",
            "\r\n",
            "From MAILER-DAEMON Fri Dec 30 11:00:00 2026\r\n",
            "Delivered-To: user@example.com\r\n",
            "From: Bob <bob@example.com>\r\n",
            "To: user@example.com\r\n",
            "Subject: Second\r\n",
            "Message-ID: <ctx-b2@example.com>\r\n",
            "Date: Wed, 30 Dec 2026 11:00:00 +0100\r\n",
            "\r\n",
            "Two\r\n"
        );
        std::fs::write(mbox_dir.join("ctx.mbox"), mbox_content).unwrap();
        db::rebuild_index(&db_path, &[mbox_dir.clone(), upload_dir.clone()]).unwrap();

        let state = Arc::new(AppState {
            mbox_path: mbox_dir,
            upload_dir,
            db_path: db_path.clone(),
            indexing: AtomicBool::new(false),
            basic_auth: None,
            fetch_logos: false,
            csrf_token: generate_csrf_token(),
            logo_locks: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        });

        let (rows, _) = db::list_messages(&db_path, "inbox", "", 1, 10).unwrap();
        assert_eq!(rows.len(), 2);
        let id1 = rows[0].id;
        let id2 = rows[1].id;

        // Single-row action (e.g. right-click on an unselected row)
        let star_resp = handle_batch(
            State(state.clone()),
            Json(BatchBody {
                ids: vec![id1],
                action: "star".to_string(),
            }),
        )
        .await;
        assert_eq!(star_resp.status(), StatusCode::OK);
        assert_eq!(db::get_counts(&db_path).unwrap().starred, 1);

        // Multi-row action (e.g. right-click on a selected row)
        let arch_resp = handle_batch(
            State(state.clone()),
            Json(BatchBody {
                ids: vec![id1, id2],
                action: "archive".to_string(),
            }),
        )
        .await;
        assert_eq!(arch_resp.status(), StatusCode::OK);
        let counts = db::get_counts(&db_path).unwrap();
        assert_eq!(counts.inbox, 0);
        assert_eq!(counts.archive, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
