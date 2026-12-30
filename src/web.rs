use crate::db;
use crate::mbox::{
    defang_plain_urls, disable_remote_urls_html, discover_mbox_files, extract_attachment,
    parse_for_view, read_raw_slice,
};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::Deserialize;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tracing::{error, info};

const PAGE_SIZE: usize = 50;

pub struct AppState {
    pub mbox_path: PathBuf,
    pub upload_dir: PathBuf,
    pub db_path: PathBuf,
    pub indexing: AtomicBool,
    pub basic_auth: Option<(String, String)>,
}

#[derive(Deserialize, Default)]
pub struct ListParams {
    pub folder: Option<String>,
    pub q: Option<String>,
    pub page: Option<usize>,
}

#[derive(Deserialize, Default)]
pub struct MsgParams {
    pub folder: Option<String>,
    pub q: Option<String>,
    pub page: Option<usize>,
    pub view: Option<String>,
    pub allow_links: Option<u8>,
}

#[derive(Deserialize, Default)]
pub struct SuggestParams {
    pub q: Option<String>,
}

#[derive(Deserialize)]
pub struct MoveBody {
    pub folder: String,
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(handle_list))
        .route("/msg/:id", get(handle_msg))
        .route("/att/:id/:idx", get(handle_att))
        .route("/raw/:id", get(handle_raw))
        .route(
            "/upload",
            get(handle_upload_page)
                .post(handle_upload)
                .layer(DefaultBodyLimit::disable()),
        )
        .route("/reindex", post(handle_reindex))
        .route("/api/suggest", get(handle_suggest))
        .route("/api/star/:id", post(handle_toggle_star))
        .route("/api/move/:id", post(handle_move_folder))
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

async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if req.uri().path() == "/health" {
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

    next.run(req).await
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

async fn handle_reindex(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    trigger_background_reindex(state);
    Redirect::to("/")
}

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

fn render_upload_widget(compact: bool) -> String {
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
  <form id="upload-form" class="dropzone" method="post" action="/upload" enctype="multipart/form-data">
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
        icon = ICON_UPLOAD,
        heading = heading,
        sub = sub,
    )
}

async fn handle_upload_page(State(state): State<Arc<AppState>>) -> Response {
    let indexing = state.indexing.load(Ordering::Relaxed);
    let db_path = state.db_path.clone();
    let mbox_path = state.mbox_path.clone();
    let upload_dir = state.upload_dir.clone();

    let (counts, files) = tokio::task::spawn_blocking(move || {
        let counts = db::get_counts(&db_path).unwrap_or_default();
        let mut all_files = Vec::new();
        for root in [mbox_path, upload_dir] {
            if let Ok(list) = discover_mbox_files(&root) {
                for p in list {
                    let size = std::fs::metadata(&p).map(|m| m.len() as usize).unwrap_or(0);
                    let name = p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("archive.mbox")
                        .to_string();
                    all_files.push((name, size, p.to_string_lossy().to_string()));
                }
            }
        }
        (counts, all_files)
    })
    .await
    .unwrap_or_default();

    let mut files_html = String::new();
    if !files.is_empty() {
        files_html.push_str(
            r##"<section class="surface files-card"><div class="files-head">Detected Archives</div>"##,
        );
        for (name, size, full_path) in &files {
            files_html.push_str(&format!(
                r##"<div class="file-row"><div class="file-left">{ic}<span class="file-name">{}</span><span class="file-path">{}</span></div><span class="nav-count">{}</span></div>"##,
                esc(name),
                esc(full_path),
                format_size(*size),
                ic = ICON_ALL,
            ));
        }
        files_html.push_str("</section>");
    }

    let content = format!(
        r##"<header class="topbar">
  <div class="topbar-title">
    <h1>Upload Archive</h1>
    <span class="count-sub">Streamed directly to server storage</span>
  </div>
  <a class="btn ghost" href="/">{icon_left}<span>Back to Inbox</span></a>
</header>
<section class="surface">{widget}</section>
{files_html}"##,
        icon_left = ICON_LEFT,
        widget = render_upload_widget(true),
        files_html = files_html,
    );

    Html(page_shell(
        "Upload — MBOX Mail",
        "upload",
        &counts,
        indexing,
        &content,
    ))
    .into_response()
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
        if field.file_name().is_none() && field.name() != Some("file") {
            continue;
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

fn render_search_section(folder: &str, query: &str) -> String {
    let q_lc = query.to_ascii_lowercase();
    let has_att = q_lc.contains("has:attachment");
    let has_from = q_lc.contains("from:");
    let has_date = q_lc.contains("after:") || q_lc.contains("before:");
    let has_star = q_lc.contains("is:starred");
    let has_spam = q_lc.contains("is:spam");
    let has_large = q_lc.contains("larger:");

    let clear_btn = if !query.is_empty() {
        format!(
            r##"<a class="pill-clear" href="/?folder={}" title="Clear search">{}</a>"##,
            folder, ICON_CLOSE
        )
    } else {
        String::new()
    };

    let chip_cls = |active: bool| if active { "chip active" } else { "chip" };

    format!(
        r##"<div class="search-shell">
  <form id="search-form" class="g-search" method="get" action="/">
    <input type="hidden" id="search-folder" name="folder" value="{folder}">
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
          <option value="starred">Starred</option>
          <option value="spam">Spam</option>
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

  <!-- Quick-Filter Search Chips -->
  <div class="chips-bar">
    <div class="chip-wrap">
      <button type="button" class="{c_from}" id="chip-from">{icon_user}<span>From</span>{icon_chev}</button>
      <div id="pop-from" class="mini-pop" hidden>
        <input id="pop-from-input" type="text" placeholder="Type sender &amp; press Enter…">
      </div>
    </div>
    <button type="button" class="{c_att}" data-toggle-op="has:attachment">{icon_clip}<span>Has attachment</span></button>
    <div class="chip-wrap">
      <button type="button" class="{c_date}" id="chip-date">{icon_cal}<span>Date</span>{icon_chev}</button>
      <div id="pop-date" class="mini-pop menu" hidden>
        <button type="button" data-days="0">Any time</button>
        <button type="button" data-days="7">Past 7 days</button>
        <button type="button" data-days="30">Past 30 days</button>
        <button type="button" data-days="180">Past 6 months</button>
        <button type="button" data-days="365">Past year</button>
      </div>
    </div>
    <button type="button" class="{c_star}" data-toggle-op="is:starred">{icon_star}<span>Starred</span></button>
    <button type="button" class="{c_spam}" data-toggle-op="is:spam">{icon_warn}<span>Spam</span></button>
    <button type="button" class="{c_large}" data-toggle-op="larger:1M"><span>&gt; 1 MB</span></button>
  </div>
</div>"##,
        folder = folder,
        icon_search = ICON_SEARCH,
        q_val = esc(query),
        clear_btn = clear_btn,
        icon_sliders = ICON_SLIDERS,
        icon_close = ICON_CLOSE,
        c_from = chip_cls(has_from),
        c_att = chip_cls(has_att),
        c_date = chip_cls(has_date),
        c_star = chip_cls(has_star),
        c_spam = chip_cls(has_spam),
        c_large = chip_cls(has_large),
        icon_user = ICON_USER,
        icon_chev = ICON_CHEV,
        icon_clip = ICON_CLIP,
        icon_cal = ICON_CAL,
        icon_star = ICON_STAR,
        icon_warn = ICON_WARN,
    )
}

async fn handle_list(
    State(state): State<Arc<AppState>>,
    Query(params): Query<ListParams>,
) -> Response {
    let folder = match params.folder.as_deref() {
        Some("sent") => "sent",
        Some("starred") => "starred",
        Some("spam") => "spam",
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
        Ok::<_, rusqlite::Error>((counts, rows, total))
    })
    .await;

    let (counts, rows, total) = match res {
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
        if counts.all == 0 && !indexing {
            list_html.push_str(&render_upload_widget(false));
        } else if !query.trim().is_empty() {
            list_html.push_str(&format!(
                r##"<div class="empty"><div class="empty-icon">{}</div><h3>No results for &ldquo;{}&rdquo;</h3><p>Try fewer operators, check dates, or switch to <strong>All Mail</strong>.</p></div>"##,
                ICON_SEARCH,
                esc(&query)
            ));
        } else if !indexing {
            list_html.push_str(&format!(
                r##"<div class="empty"><div class="empty-icon">{}</div><h3>This folder is empty</h3><p>Switch mailboxes on the left or upload another <code>.mbox</code> archive.</p></div>"##,
                ICON_INBOX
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
            let (initials, tone) = avatar_info(&display_who);

            let to_prefix = if is_sent_row {
                r##"<span class="to-tag">To</span>"##
            } else {
                ""
            };
            let folder_pill = if folder == "all" || folder == "starred" {
                format!(
                    r##"<span class="pill pill-{f}">{f}</span>"##,
                    f = esc(&r.folder)
                )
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

            list_html.push_str(&format!(
                r##"<div class="row" data-msg-id="{id}" data-href="/msg/{id}?folder={folder}&q={q}&page={page}">
  <button type="button" class="{star_cls}" data-star-id="{id}" aria-label="Star message" title="Star (s)">{icon_star}</button>
  <a class="row-link" href="/msg/{id}?folder={folder}&q={q}&page={page}">
    <div class="who">
      <span class="avatar av-{tone}">{initials}</span>
      {to_prefix}<span class="who-name">{who}</span>
    </div>
    <div class="content-col">
      {spam_pill}{folder_pill}<span class="subj">{subj}</span>{snip}
    </div>
    <div class="meta-col">{clip}<span class="date" title="{size}">{date}</span></div>
  </a>
</div>"##,
                id = r.id,
                folder = folder,
                q = q_enc,
                page = page,
                star_cls = star_cls,
                icon_star = ICON_STAR,
                tone = tone,
                initials = esc(&initials),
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
        "starred" => "Starred",
        "spam" => "Spam",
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

    let content = format!(
        r##"{search_section}
<div class="list-head">
  <h1>{heading}</h1>
  <span class="count-sub">{total} messages</span>
</div>
<section class="surface list">{list_html}</section>
{pager_html}"##,
        search_section = render_search_section(&folder, &query),
        heading = heading,
        total = total,
        list_html = list_html,
        pager_html = pager_html,
    );

    let title = format!("{} — MBOX Mail", heading);
    Html(page_shell(&title, &folder, &counts, indexing, &content)).into_response()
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
        Ok::<_, rusqlite::Error>((counts, loc, thread))
    })
    .await;

    let (counts, Some(loc), thread) = (match res {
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
    let allow_links = params.allow_links == Some(1);
    let allow_qs = if allow_links { "&allow_links=1" } else { "" };
    let back_href = format!("/?folder={}&q={}&page={}", back_folder, back_q, back_page);

    let mut att_html = String::new();
    if !rendered.attachments.is_empty() {
        att_html.push_str(r##"<div class="atts">"##);
        for a in &rendered.attachments {
            att_html.push_str(&format!(
                r##"<a class="att-chip" href="/att/{}/{}" title="{}">{icon}<span class="att-name">{}</span><span class="att-size">{}</span></a>"##,
                loc.id,
                a.index,
                esc(&a.content_type),
                esc(&a.filename),
                format_size(a.size),
                icon = ICON_CLIP,
            ));
        }
        att_html.push_str("</div>");
    }

    let mut thread_html = String::new();
    if thread.len() > 1 {
        thread_html.push_str(&format!(
            r##"<section class="surface thread-card"><div class="files-head">Conversation ({} messages)</div>"##,
            thread.len()
        ));
        for t in &thread {
            let cur_cls = if t.id == loc.id {
                "thread-row current"
            } else {
                "thread-row"
            };
            thread_html.push_str(&format!(
                r##"<a class="{cur_cls}" href="/msg/{tid}?folder={f}&q={q}&page={p}"><span class="pill pill-{tf}">{tf}</span><span class="thread-who">{who}</span><span class="thread-subj">{subj}</span><span class="date">{date}</span></a>"##,
                cur_cls = cur_cls,
                tid = t.id,
                f = back_folder,
                q = back_q,
                p = back_page,
                tf = esc(&t.folder),
                who = esc(&clean_display_name(&t.sender)),
                subj = esc(&t.subject),
                date = esc(&t.date_str),
            ));
        }
        thread_html.push_str("</section>");
    }

    let view_toggle = if rendered.html_body.is_some() {
        let html_cls = if !prefer_text { "seg active" } else { "seg" };
        let text_cls = if prefer_text { "seg active" } else { "seg" };
        format!(
            r##"<div class="segmented">
  <a class="{html_cls}" href="/msg/{id}?folder={f}&q={q}&page={p}&view=html{al}">HTML</a>
  <a class="{text_cls}" href="/msg/{id}?folder={f}&q={q}&page={p}&view=text{al}">Plain</a>
</div>"##,
            html_cls = html_cls,
            text_cls = text_cls,
            id = loc.id,
            f = back_folder,
            q = back_q,
            p = back_page,
            al = allow_qs,
        )
    } else {
        String::new()
    };

    let is_flagged_spam = loc.is_spam || loc.folder == "spam";
    let block_urls = is_flagged_spam && !allow_links;

    let body_view = if let (Some(html_body), false) = (&rendered.html_body, prefer_text) {
        let safe_html = if block_urls {
            disable_remote_urls_html(html_body)
        } else {
            html_body.clone()
        };
        let blocked_css = if block_urls {
            "a[data-blocked-href]{pointer-events:none!important;color:#6b7280!important;text-decoration:line-through!important;cursor:not-allowed!important}a[data-blocked-href]::after{content:\" [link blocked]\";font-size:11px;color:#b45309;font-weight:500}"
        } else {
            ""
        };
        let csp = format!(
            r##"<meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;"><style>body{{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;margin:20px 24px;color:#111;line-height:1.55;word-wrap:break-word}}img{{max-width:100%;height:auto}}{blocked_css}</style>"##,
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
        } else if block_urls {
            defang_plain_urls(&rendered.plain_text)
        } else {
            rendered.plain_text.clone()
        };
        format!(r##"<pre class="plain-body">{}</pre>"##, esc(&text))
    };

    let (initials, tone) = avatar_info(&clean_display_name(&rendered.sender));
    let cc_row = if rendered.cc.is_empty() {
        String::new()
    } else {
        format!(
            r##"<div class="hdr-line"><span class="hdr-k">Cc</span><span class="hdr-v">{}</span></div>"##,
            esc(&rendered.cc)
        )
    };
    let star_cls = if loc.is_starred {
        "btn ghost star-toggle on"
    } else {
        "btn ghost star-toggle"
    };
    let spam_banner = if is_flagged_spam {
        let reason = if loc.spam_reason.is_empty() {
            "This message was routed to Spam.".to_string()
        } else {
            loc.spam_reason.clone()
        };
        let cur_view = if prefer_text { "text" } else { "html" };
        let links_btn = if allow_links {
            format!(
                r##"<a class="btn ghost spam-action" href="/msg/{id}?folder={f}&q={q}&page={p}&view={v}">Block links</a>"##,
                id = loc.id,
                f = back_folder,
                q = back_q,
                p = back_page,
                v = cur_view,
            )
        } else {
            format!(
                r##"<a class="btn ghost spam-action" href="/msg/{id}?folder={f}&q={q}&page={p}&view={v}&allow_links=1">Allow links once</a>"##,
                id = loc.id,
                f = back_folder,
                q = back_q,
                p = back_page,
                v = cur_view,
            )
        };
        let links_note = if allow_links {
            "Remote links temporarily enabled for this view (message stays marked as spam)."
        } else {
            "Remote links, forms, and external media have been automatically disabled."
        };
        let action_btn = if loc.folder == "spam" {
            format!(
                r##"<button type="button" class="btn ghost spam-action" data-move-id="{}" data-move-to="inbox">Not spam</button>"##,
                loc.id
            )
        } else {
            format!(
                r##"<button type="button" class="btn ghost spam-action" data-move-id="{}" data-move-to="spam">Move to Spam</button>"##,
                loc.id
            )
        };
        format!(
            r##"<div class="spam-warn">
  <div class="spam-warn-ic">{icon}</div>
  <div class="spam-warn-body">
    <strong>Be careful with this message</strong>
    <p>{reason}. {links_note}</p>
  </div>
  <div class="spam-warn-actions">{links_btn}{action_btn}</div>
</div>"##,
            icon = ICON_WARN,
            reason = esc(&reason),
            links_note = links_note,
            links_btn = links_btn,
            action_btn = action_btn,
        )
    } else {
        String::new()
    };

    let folder_action_btn = if loc.folder == "inbox" {
        format!(
            r##"<button type="button" class="btn ghost" data-move-id="{}" data-move-to="spam" title="Move to Spam">{icon_warn}<span>Spam</span></button>"##,
            loc.id,
            icon_warn = ICON_WARN,
        )
    } else if loc.folder == "spam" {
        format!(
            r##"<button type="button" class="btn ghost" data-move-id="{}" data-move-to="inbox" title="Move to Inbox">{icon_inbox}<span>Not spam</span></button>"##,
            loc.id,
            icon_inbox = ICON_INBOX,
        )
    } else {
        String::new()
    };

    let content = format!(
        r##"<div class="msg-bar" data-open-id="{id}">
  <a id="back-link" class="btn ghost" href="{back_href}">{icon_left}<span>Back</span><kbd class="kbd">Esc</kbd></a>
  <div class="msg-actions">
    <button type="button" class="{star_cls}" data-star-id="{id}" title="Star / Unstar (s)">{icon_star}<span>Star</span></button>
    {folder_action_btn}
    {view_toggle}
    <a class="btn ghost" href="/raw/{id}">{icon_dl}<span>.eml</span></a>
  </div>
</div>

{spam_banner}
{thread_html}

<article class="surface msg-card">
  <div class="msg-head">
    <div class="msg-title-row">
      <h1 class="msg-subject">{subject}</h1>
      <span class="pill pill-{folder}">{folder}</span>
    </div>
    <div class="msg-sender-row">
      <span class="avatar av-{tone} lg">{initials}</span>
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

{body_view}"##,
        id = loc.id,
        back_href = back_href,
        icon_left = ICON_LEFT,
        star_cls = star_cls,
        icon_star = ICON_STAR,
        folder_action_btn = folder_action_btn,
        view_toggle = view_toggle,
        icon_dl = ICON_DOWNLOAD,
        spam_banner = spam_banner,
        thread_html = thread_html,
        subject = esc(&rendered.subject),
        folder = esc(&loc.folder),
        tone = tone,
        initials = esc(&initials),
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
        &counts,
        indexing,
        &content,
    ))
    .into_response()
}

async fn handle_att(
    State(state): State<Arc<AppState>>,
    AxumPath((id, idx)): AxumPath<(i64, usize)>,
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
const ICON_LOGO: &str = r##"<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6l8 5 8-5"/><rect x="3" y="5" width="18" height="14" rx="3"/></svg>"##;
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

const CSS: &str = r##"
:root{
  --bg:#000000;
  --bg-glow:radial-gradient(ellipse 75% 42% at 55% -12%, rgba(99,102,241,.16), transparent 70%);
  --side:rgba(10,10,12,.86);
  --surface:rgba(15,15,18,.82);
  --surface-solid:#111114;
  --surface-hover:rgba(255,255,255,.04);
  --border:rgba(255,255,255,.085);
  --border-strong:rgba(255,255,255,.17);
  --text:#ededed;
  --text-2:#a1a1aa;
  --text-3:#6b6b76;
  --accent:#6366f1;
  --accent-soft:rgba(99,102,241,.15);
  --pill-bg:rgba(255,255,255,.06);
  --shadow:0 1px 0 rgba(255,255,255,.04) inset, 0 18px 40px -24px rgba(0,0,0,.92);
  --pop-shadow:0 20px 50px -12px rgba(0,0,0,.78), 0 0 0 1px rgba(255,255,255,.1);
  --mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
  --sans:-apple-system,BlinkMacSystemFont,"Inter","SF Pro Text","Segoe UI",Roboto,sans-serif;
}
html[data-theme="light"]{
  --bg:#f6f7f9;
  --bg-glow:radial-gradient(ellipse 75% 42% at 55% -12%, rgba(99,102,241,.09), transparent 70%);
  --side:rgba(255,255,255,.9);
  --surface:rgba(255,255,255,.96);
  --surface-solid:#ffffff;
  --surface-hover:rgba(0,0,0,.028);
  --border:rgba(0,0,0,.085);
  --border-strong:rgba(0,0,0,.17);
  --text:#09090b;
  --text-2:#52525b;
  --text-3:#71717a;
  --accent:#4f46e5;
  --accent-soft:rgba(79,70,229,.10);
  --pill-bg:rgba(0,0,0,.05);
  --shadow:0 1px 2px rgba(0,0,0,.04), 0 14px 32px -20px rgba(0,0,0,.12);
  --pop-shadow:0 16px 40px -10px rgba(0,0,0,.18), 0 0 0 1px rgba(0,0,0,.08);
}

*{box-sizing:border-box}
[hidden]{display:none !important}
html{min-height:100%}
body{
  margin:0;
  min-height:100vh;
  font-family:var(--sans);
  background:var(--bg);
  background-image:var(--bg-glow);
  background-attachment:fixed;
  color:var(--text);
  display:flex;
  align-items:flex-start;
  -webkit-font-smoothing:antialiased;
  -moz-osx-font-smoothing:grayscale;
}
a{color:inherit;text-decoration:none}
.mono{font-family:var(--mono);font-variant-numeric:tabular-nums}

/* Sidebar */
aside{
  width:248px;flex-shrink:0;
  background:var(--side);
  backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);
  border-right:1px solid var(--border);
  padding:18px 14px;
  display:flex;flex-direction:column;justify-content:space-between;
  position:sticky;top:0;align-self:flex-start;
  height:100vh;height:100dvh;overflow-y:auto;
}
.brand{display:flex;align-items:center;gap:10px;padding:4px 8px 18px}
.brand-mark{
  width:30px;height:30px;border-radius:9px;display:grid;place-items:center;
  background:linear-gradient(135deg,#fff 0%,#a1a1aa 100%);color:#000;
  box-shadow:0 2px 10px rgba(255,255,255,.14);
}
html[data-theme="light"] .brand-mark{
  background:linear-gradient(135deg,#18181b 0%,#3f3f46 100%);color:#fff;
  box-shadow:0 2px 10px rgba(0,0,0,.12);
}
.brand-text{display:flex;flex-direction:column}
.brand-name{font-size:14px;font-weight:600;letter-spacing:-.02em;line-height:1.1}
.brand-sub{font-size:11px;color:var(--text-3);display:flex;align-items:center;gap:5px;margin-top:2px}
.dot{width:6px;height:6px;border-radius:50%;background:#22c55e;box-shadow:0 0 8px rgba(34,197,94,.6)}
.dot.busy{background:#f59e0b;box-shadow:0 0 8px rgba(245,158,11,.6);animation:pulse 1.3s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}

.nav-label{
  font-size:11px;font-weight:500;letter-spacing:.04em;text-transform:uppercase;
  color:var(--text-3);padding:0 10px 8px;
}
.nav{display:flex;flex-direction:column;gap:2px}
.nav a{
  display:flex;align-items:center;justify-content:space-between;
  padding:8px 10px;border-radius:9px;font-size:13.5px;font-weight:500;
  color:var(--text-2);border:1px solid transparent;
  transition:background .15s ease,color .15s ease,border-color .15s ease;
}
.nav-left{display:flex;align-items:center;gap:9px}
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

.side-foot{display:flex;flex-direction:column;gap:6px;padding-top:14px;border-top:1px solid var(--border)}
.side-actions{display:flex;gap:6px}
.side-actions form{flex:1}
.side-actions button{width:100%}
.btn.full{width:100%}

/* Main */
main{flex:1;min-width:0;padding:20px 32px 36px;max-width:1240px;margin:0 auto}

/* Gmail-style White Pill Search Bar */
.search-shell{position:relative;max-width:760px;margin-bottom:20px}
.g-search{
  display:flex;align-items:center;
  height:48px;
  background:#ffffff;
  color:#111827;
  border-radius:9999px;
  padding:0 8px 0 10px;
  border:1px solid rgba(0,0,0,.08);
  box-shadow:0 2px 10px rgba(0,0,0,.14), 0 1px 2px rgba(0,0,0,.08);
  transition:box-shadow .18s ease, border-color .18s ease, transform .15s ease;
}
html[data-theme="light"] .g-search{
  box-shadow:0 2px 10px rgba(0,0,0,.07), 0 1px 2px rgba(0,0,0,.05);
}
.g-search:focus-within{
  border-color:rgba(99,102,241,.55);
  box-shadow:0 6px 24px rgba(0,0,0,.22), 0 0 0 3px rgba(99,102,241,.24);
}
.g-search-ic,.g-filter-btn,.pill-clear{
  width:36px;height:36px;border-radius:50%;border:0;background:transparent;
  color:#5f6368;display:grid;place-items:center;cursor:pointer;flex-shrink:0;
  transition:background .14s ease, color .14s ease;
}
.g-search-ic:hover,.g-filter-btn:hover,.pill-clear:hover{
  background:rgba(0,0,0,.06);color:#111827;
}
.g-filter-btn.open{background:rgba(99,102,241,.14);color:#4f46e5}
#search-input{
  flex:1;min-width:0;height:100%;border:0;outline:none;background:transparent;
  color:#111827;font-size:15px;font-family:var(--sans);padding:0 8px;
}
#search-input::placeholder{color:#70757a}
#search-input::-webkit-search-cancel-button{display:none}

/* Popovers (Suggestions + Advanced Search) */
.popover{
  position:absolute;top:56px;left:0;right:0;z-index:40;
  background:var(--surface-solid);
  border:1px solid var(--border-strong);
  border-radius:16px;
  box-shadow:var(--pop-shadow);
  overflow:hidden;
}
.sug-sec{padding:6px 0;border-bottom:1px solid var(--border)}
.sug-sec:last-child{border-bottom:0}
.sug-lbl{
  font-size:10.5px;font-weight:600;text-transform:uppercase;letter-spacing:.05em;
  color:var(--text-3);padding:6px 16px 4px;
}
.sug-item{
  display:flex;align-items:center;justify-content:space-between;gap:10px;
  width:100%;border:0;background:transparent;color:var(--text);
  padding:8px 16px;text-align:left;cursor:pointer;font-size:13.5px;font-family:var(--sans);
  transition:background .1s ease;
}
.sug-item:hover,.sug-item.sel{background:var(--surface-hover)}
.sug-main{display:flex;align-items:center;gap:10px;min-width:0;overflow:hidden}
.sug-ic{color:var(--text-3);display:flex;flex-shrink:0}
.sug-txt{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sug-sub{font-size:12px;color:var(--text-3);font-family:var(--mono);flex-shrink:0}

/* Advanced Search Panel */
.adv-panel{padding:16px 20px}
.adv-head{
  display:flex;align-items:center;justify-content:space-between;
  font-size:14px;font-weight:600;letter-spacing:-.01em;margin-bottom:14px;
}
.adv-x{
  width:28px;height:28px;border-radius:8px;border:0;background:transparent;
  color:var(--text-2);display:grid;place-items:center;cursor:pointer;
}
.adv-x:hover{background:var(--pill-bg);color:var(--text)}
.adv-grid{display:flex;flex-direction:column;gap:10px}
.adv-row{display:grid;grid-template-columns:120px 1fr;gap:12px;align-items:center;font-size:13px}
.adv-row > span{color:var(--text-2);font-weight:500}
.adv-row input[type="text"],.adv-row input[type="number"],.adv-row input[type="date"],.adv-row select{
  width:100%;padding:7px 10px;border-radius:8px;
  border:1px solid var(--border);background:var(--bg);color:var(--text);
  font-size:13px;font-family:var(--sans);outline:none;
}
.adv-row input:focus,.adv-row select:focus{border-color:var(--accent);box-shadow:0 0 0 2px var(--accent-soft)}
.adv-inline{display:flex;align-items:center;gap:8px}
.adv-inline input,.adv-inline select{flex:1;min-width:0}
.adv-sep{color:var(--text-3);font-size:12px}
.adv-check{display:inline-flex;align-items:center;gap:8px;cursor:pointer;color:var(--text)}
.adv-foot{display:flex;justify-content:flex-end;gap:8px;margin-top:16px;padding-top:12px;border-top:1px solid var(--border)}

/* Quick-Filter Search Chips */
.chips-bar{
  display:flex;align-items:center;gap:7px;flex-wrap:wrap;
  margin-top:11px;padding-left:4px;
}
.chip-wrap{position:relative}
.chip{
  display:inline-flex;align-items:center;gap:6px;
  padding:5px 11px;border-radius:8px;font-size:12.5px;font-weight:500;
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
  position:absolute;top:36px;left:0;z-index:35;min-width:210px;
  background:var(--surface-solid);border:1px solid var(--border-strong);
  border-radius:11px;box-shadow:var(--pop-shadow);padding:8px;
}
.mini-pop input{
  width:100%;padding:7px 10px;border-radius:7px;
  border:1px solid var(--border);background:var(--bg);color:var(--text);
  font-size:13px;outline:none;
}
.mini-pop input:focus{border-color:var(--accent)}
.mini-pop.menu{padding:4px;display:flex;flex-direction:column}
.mini-pop.menu button{
  border:0;background:transparent;color:var(--text);text-align:left;
  padding:8px 10px;border-radius:7px;font-size:13px;cursor:pointer;font-family:var(--sans);
}
.mini-pop.menu button:hover{background:var(--surface-hover)}

.list-head{display:flex;align-items:baseline;justify-content:space-between;margin-bottom:10px;padding:0 2px}
.list-head h1{margin:0;font-size:18px;font-weight:600;letter-spacing:-.025em}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:18px;flex-wrap:wrap}
.topbar-title{display:flex;align-items:baseline;gap:10px}
.topbar h1{margin:0;font-size:22px;font-weight:600;letter-spacing:-.03em}
.count-sub{font-family:var(--mono);font-size:12px;color:var(--text-3);font-variant-numeric:tabular-nums}

/* Surface & List */
.surface{
  background:var(--surface);
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  border:1px solid var(--border);border-radius:14px;box-shadow:var(--shadow);overflow:hidden;
}

.banner{
  display:flex;align-items:center;gap:10px;
  padding:11px 16px;font-size:13px;color:var(--text);
  background:var(--accent-soft);border-bottom:1px solid var(--border);
}
.pulse{width:8px;height:8px;border-radius:50%;background:var(--accent);animation:pulse 1.2s infinite}

.row{
  display:flex;align-items:center;gap:4px;
  padding:0 12px 0 8px;
  border-bottom:1px solid var(--border);
  transition:background .12s ease;
}
.row:last-child{border-bottom:0}
.row:hover,.row.kbd-sel{background:var(--surface-hover)}
.row.kbd-sel{box-shadow:inset 2px 0 0 var(--accent)}

.star-btn{
  width:30px;height:30px;border-radius:8px;border:0;background:transparent;
  color:var(--text-3);display:grid;place-items:center;cursor:pointer;flex-shrink:0;
  transition:color .14s ease, background .14s ease;
}
.star-btn:hover{background:var(--pill-bg);color:#f59e0b}
.star-btn.on,.star-toggle.on{color:#f59e0b}
.star-btn.on svg,.star-toggle.on svg{fill:#f59e0b;stroke:#f59e0b}

.row-link{
  flex:1;min-width:0;
  display:grid;grid-template-columns:225px minmax(0,1fr) 136px;
  gap:14px;padding:11px 4px;align-items:center;
}

.who{display:flex;align-items:center;gap:9px;min-width:0}
.who-name{font-size:13.5px;font-weight:500;color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.to-tag{
  font-family:var(--mono);font-size:10px;text-transform:uppercase;
  color:var(--text-3);border:1px solid var(--border);padding:1px 5px;border-radius:4px;flex-shrink:0;
}

.avatar{
  width:26px;height:26px;border-radius:8px;flex-shrink:0;display:grid;place-items:center;
  font-size:10.5px;font-weight:600;letter-spacing:-.02em;border:1px solid var(--border);
}
.avatar.lg{width:38px;height:38px;border-radius:10px;font-size:13px}
.av-0{background:rgba(99,102,241,.16);color:#a5b4fc}
.av-1{background:rgba(16,185,129,.15);color:#6ee7b7}
.av-2{background:rgba(244,63,94,.15);color:#fda4af}
.av-3{background:rgba(245,158,11,.15);color:#fcd34d}
.av-4{background:rgba(14,165,233,.15);color:#7dd3fc}
.av-5{background:rgba(168,85,247,.16);color:#d8b4fe}
html[data-theme="light"] .av-0{color:#4338ca}
html[data-theme="light"] .av-1{color:#047857}
html[data-theme="light"] .av-2{color:#be123c}
html[data-theme="light"] .av-3{color:#b45309}
html[data-theme="light"] .av-4{color:#0369a1}
html[data-theme="light"] .av-5{color:#7e22ce}

.content-col{display:flex;align-items:baseline;gap:8px;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.subj{font-size:13.5px;font-weight:500;color:var(--text);flex-shrink:0;max-width:55%;overflow:hidden;text-overflow:ellipsis}
.snip{font-size:13px;color:var(--text-3);overflow:hidden;text-overflow:ellipsis}
.meta-col{display:flex;align-items:center;justify-content:flex-end;gap:8px}
.clip{color:var(--text-3);display:flex}
.date{font-family:var(--mono);font-size:11.5px;color:var(--text-3);font-variant-numeric:tabular-nums;white-space:nowrap}

.pill{
  font-family:var(--mono);font-size:10.5px;text-transform:capitalize;
  padding:2px 8px;border-radius:999px;border:1px solid var(--border);
  background:var(--pill-bg);color:var(--text-2);flex-shrink:0;
}
.pill-inbox{border-color:rgba(99,102,241,.35);color:#a5b4fc;background:rgba(99,102,241,.1)}
.pill-sent{border-color:rgba(16,185,129,.35);color:#6ee7b7;background:rgba(16,185,129,.1)}
.pill-spam{display:inline-flex;align-items:center;gap:4px;border-color:rgba(245,158,11,.45);color:#fcd34d;background:rgba(245,158,11,.12)}
html[data-theme="light"] .pill-inbox{color:#4338ca}
html[data-theme="light"] .pill-sent{color:#047857}
html[data-theme="light"] .pill-spam{color:#b45309;border-color:rgba(217,119,6,.35);background:rgba(245,158,11,.12)}

.spam-warn{
  display:flex;align-items:center;gap:12px;flex-wrap:wrap;
  padding:14px 18px;margin-bottom:16px;border-radius:14px;
  border:1px solid rgba(245,158,11,.42);
  background:rgba(245,158,11,.1);
  color:var(--text);
}
.spam-warn-body{flex:1;min-width:220px}
.spam-warn-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.spam-action{flex-shrink:0}
.spam-warn-ic{
  width:32px;height:32px;border-radius:9px;flex-shrink:0;
  display:grid;place-items:center;
  background:rgba(245,158,11,.18);color:#f59e0b;
}
.spam-warn-body strong{display:block;font-size:14px;font-weight:600;margin-bottom:2px;color:#fcd34d}
html[data-theme="light"] .spam-warn-body strong{color:#92400e}
.spam-warn-body p{margin:0;font-size:13px;color:var(--text-2);line-height:1.45}

/* Buttons */
.btn{
  display:inline-flex;align-items:center;justify-content:center;gap:6px;
  padding:7px 12px;border-radius:9px;font-size:13px;font-weight:500;
  font-family:var(--sans);cursor:pointer;
  border:1px solid var(--border);background:var(--surface);color:var(--text);
  transition:background .15s ease,border-color .15s ease,transform .1s ease,opacity .15s ease;
}
.btn:hover{background:var(--surface-hover);border-color:var(--border-strong)}
.btn:active{transform:scale(.98)}
.btn.primary{background:var(--text);color:var(--bg);border-color:transparent;padding:8px 16px}
.btn.primary:hover{opacity:.9;background:var(--text);border-color:transparent}
.btn.icon-only{padding:7px 9px}
.btn.disabled{opacity:.38;pointer-events:none}
.kbd{
  font-family:var(--mono);font-size:10.5px;color:var(--text-3);
  border:1px solid var(--border);background:var(--pill-bg);padding:1px 5px;border-radius:5px;line-height:1.4;
}

/* Upload Dropzone */
.upload-wrap{padding:36px 24px}
.dropzone{
  max-width:520px;margin:0 auto;padding:42px 28px;text-align:center;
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

.files-card,.thread-card{margin-bottom:16px}
.files-card{margin-top:16px}
.files-head{padding:11px 16px;font-size:11.5px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;color:var(--text-3);border-bottom:1px solid var(--border)}
.file-row,.thread-row{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 16px;border-bottom:1px solid var(--border);font-size:13px}
.file-row:last-child,.thread-row:last-child{border-bottom:0}
.thread-row:hover{background:var(--surface-hover)}
.thread-row.current{background:var(--accent-soft)}
.thread-who{font-weight:500;color:var(--text);white-space:nowrap}
.thread-subj{flex:1;min-width:0;color:var(--text-2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.file-left{display:flex;align-items:center;gap:9px;min-width:0}
.file-name{font-weight:500;color:var(--text);white-space:nowrap}
.file-path{font-family:var(--mono);font-size:11.5px;color:var(--text-3);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}

/* Pager */
.pager{display:flex;align-items:center;justify-content:space-between;margin-top:16px;font-size:13px;color:var(--text-2)}
.pager-info strong{color:var(--text);font-family:var(--mono);font-weight:500}
.pager-btns{display:flex;gap:8px}

/* Empty state */
.empty{padding:56px 24px;text-align:center}
.empty-icon{width:42px;height:42px;margin:0 auto 14px;border-radius:12px;display:grid;place-items:center;background:var(--pill-bg);border:1px solid var(--border);color:var(--text-2)}
.empty h3{margin:0 0 6px;font-size:15px;font-weight:600;letter-spacing:-.02em}
.empty p{margin:0;font-size:13px;color:var(--text-3)}
.empty code{font-family:var(--mono);font-size:12px;background:var(--pill-bg);padding:2px 6px;border-radius:5px;color:var(--text-2)}

/* Message View */
.msg-bar{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:16px;flex-wrap:wrap}
.msg-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.segmented{display:inline-flex;padding:3px;border-radius:10px;background:var(--surface);border:1px solid var(--border)}
.seg{padding:4px 11px;border-radius:7px;font-size:12.5px;font-weight:500;color:var(--text-2);transition:all .14s ease}
.seg:hover{color:var(--text)}
.seg.active{background:var(--text);color:var(--bg)}

.msg-card{margin-bottom:16px}
.msg-head{padding:20px 22px}
.msg-title-row{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;margin-bottom:16px}
.msg-subject{margin:0;font-size:20px;font-weight:600;letter-spacing:-.03em;line-height:1.3}
.msg-sender-row{display:flex;align-items:flex-start;gap:12px}
.msg-hdrs{flex:1;min-width:0;display:flex;flex-direction:column;gap:4px}
.hdr-line{display:flex;gap:8px;font-size:13px;line-height:1.45}
.hdr-k{color:var(--text-3);width:36px;flex-shrink:0;font-family:var(--mono);font-size:11.5px;padding-top:1px}
.hdr-v{color:var(--text-2);word-break:break-word}
.hdr-v.strong{color:var(--text);font-weight:500}
.msg-date{display:flex;flex-direction:column;align-items:flex-end;gap:3px;font-family:var(--mono);font-size:12px;color:var(--text-3);white-space:nowrap;font-variant-numeric:tabular-nums}
.msg-size{font-size:11px;color:var(--text-3);opacity:.75}

.atts{display:flex;flex-wrap:wrap;gap:8px;padding:12px 22px 16px;border-top:1px solid var(--border);background:rgba(255,255,255,.015)}
.att-chip{display:inline-flex;align-items:center;gap:7px;padding:6px 11px;border-radius:8px;font-size:12.5px;background:var(--surface);border:1px solid var(--border);color:var(--text);transition:border-color .15s ease,background .15s ease}
.att-chip:hover{border-color:var(--border-strong);background:var(--surface-hover)}
.att-name{max-width:220px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.att-size{font-family:var(--mono);font-size:11px;color:var(--text-3)}

.frame-wrap{border-radius:14px;overflow:hidden;border:1px solid var(--border);box-shadow:var(--shadow);background:#fff}
iframe{display:block;width:100%;height:70vh;border:0;background:#fff}
.plain-body{margin:0;padding:22px 24px;white-space:pre-wrap;word-wrap:break-word;font-family:var(--mono);font-size:13px;line-height:1.65;color:var(--text);background:var(--surface);border:1px solid var(--border);border-radius:14px;box-shadow:var(--shadow)}

/* Keyboard Shortcuts Modal */
.modal-bg{
  position:fixed;inset:0;z-index:80;background:rgba(0,0,0,.6);backdrop-filter:blur(6px);
  display:grid;place-items:center;padding:16px;
}
.modal-bg[hidden]{display:none}
.modal{
  width:100%;max-width:440px;background:var(--surface-solid);
  border:1px solid var(--border-strong);border-radius:16px;padding:18px 20px;box-shadow:var(--pop-shadow);
}
.modal h3{margin:0 0 12px;font-size:15px;font-weight:600}
.sc-grid{display:grid;grid-template-columns:1fr auto;gap:8px 14px;font-size:13px;color:var(--text-2);align-items:center}

@media(max-width:860px){
  body{flex-direction:column}
  aside{width:100%;height:auto;position:static;border-right:0;border-bottom:1px solid var(--border);padding:14px}
  .nav{flex-direction:row;overflow-x:auto}
  .nav a{flex:1;white-space:nowrap}
  .side-foot{margin-top:12px;padding-top:10px}
  main{padding:16px 14px 28px}
  .row-link{grid-template-columns:minmax(0,1fr) auto;gap:6px 10px}
  .who{grid-column:1}
  .meta-col{grid-column:2;grid-row:1}
  .content-col{grid-column:1 / -1}
  .subj{max-width:100%}
  .adv-row{grid-template-columns:1fr;gap:4px}
  .msg-sender-row{flex-wrap:wrap}
  .msg-date{width:100%;align-items:flex-start;padding-left:50px}
}
"##;

const JS: &str = r##"
(function(){
  // Theme toggle
  const saved = localStorage.getItem('mbox-theme');
  if (saved === 'light' || saved === 'dark') {
    document.documentElement.setAttribute('data-theme', saved);
  }
  const themeBtn = document.getElementById('theme-toggle');
  if (themeBtn) {
    themeBtn.addEventListener('click', function(){
      const cur = document.documentElement.getAttribute('data-theme') || 'dark';
      const next = cur === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      localStorage.setItem('mbox-theme', next);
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
    { op: 'is:starred', desc: 'Starred messages' },
    { op: 'is:spam', desc: 'Flagged spam & suspicious emails' },
    { op: 'from:', desc: 'Filter by sender' },
    { op: 'to:', desc: 'Filter by recipient' },
    { op: 'subject:', desc: 'Filter by subject' },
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

  const chipFrom = document.getElementById('chip-from');
  const popFrom = document.getElementById('pop-from');
  const popFromInput = document.getElementById('pop-from-input');
  if (chipFrom && popFrom && popFromInput) {
    chipFrom.addEventListener('click', function(e){
      e.stopPropagation();
      const open = popFrom.hidden;
      closePopovers();
      if (open) { popFrom.hidden = false; popFromInput.focus(); }
    });
    popFromInput.addEventListener('keydown', function(e){
      if (e.key === 'Enter') {
        e.preventDefault();
        const v = popFromInput.value.trim();
        let q = (input ? input.value : '').replace(/(?:^|\s)from:(?:"[^"]*"|\S+)/gi, ' ').trim();
        if (v) q = (q ? q + ' ' : '') + 'from:' + quoteVal(v);
        submitQuery(q);
      }
    });
  }

  const chipDate = document.getElementById('chip-date');
  const popDate = document.getElementById('pop-date');
  if (chipDate && popDate) {
    chipDate.addEventListener('click', function(e){
      e.stopPropagation();
      const open = popDate.hidden;
      closePopovers();
      if (open) popDate.hidden = false;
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
    if (!e.target.closest('.search-shell')) closePopovers();
  });

  // Star toggle (AJAX, zero reload)
  function toggleStar(id, btn){
    fetch('/api/star/' + id, { method: 'POST' })
      .then(r => r.ok ? r.json() : null)
      .then(data => {
        if (!data) return;
        document.querySelectorAll('[data-star-id="' + id + '"]').forEach(el => {
          el.classList.toggle('on', !!data.starred);
        });
        const badge = document.getElementById('nav-starred-count');
        if (badge) {
          const cur = parseInt(badge.textContent || '0', 10);
          badge.textContent = Math.max(0, cur + (data.starred ? 1 : -1));
        }
      });
  }
  document.querySelectorAll('[data-star-id]').forEach(btn => {
    btn.addEventListener('click', function(e){
      e.preventDefault();
      e.stopPropagation();
      toggleStar(btn.getAttribute('data-star-id'), btn);
    });
  });

  // Move between Inbox and Spam (persisted across reindexes)
  document.querySelectorAll('[data-move-id]').forEach(btn => {
    btn.addEventListener('click', function(){
      const id = btn.getAttribute('data-move-id');
      const target = btn.getAttribute('data-move-to');
      fetch('/api/move/' + id, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ folder: target })
      }).then(r => {
        if (r.ok) {
          const back = document.getElementById('back-link');
          window.location.href = back ? back.getAttribute('href') : ('/?folder=' + target);
        }
      });
    });
  });

  // Gmail Keyboard Shortcuts (j/k, Enter, s, /, Esc, g+i/s/t/a, ?)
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
      if (scModal && !scModal.hidden) { scModal.hidden = true; return; }
      if (advPanel && !advPanel.hidden) { closePopovers(); return; }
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
      else if (e.key === 't') window.location.href = '/?folder=starred';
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
    xhr.open('POST', '/upload', true);
    xhr.setRequestHeader('Accept', 'application/json');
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
})();
"##;

fn page_shell(
    title: &str,
    active_folder: &str,
    counts: &db::FolderCounts,
    indexing: bool,
    content: &str,
) -> String {
    let nav_item = |key: &str, label: &str, icon: &str, count: i64, id_attr: &str| {
        let cls = if active_folder == key { "active" } else { "" };
        format!(
            r##"<a class="{cls}" href="/?folder={key}"><span class="nav-left">{icon}<span>{label}</span></span><span {id_attr} class="nav-count">{count}</span></a>"##
        )
    };

    let status_dot = if indexing {
        r##"<span class="dot busy"></span>Indexing…"##
    } else {
        r##"<span class="dot"></span>Local Archive"##
    };

    format!(
        r##"<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<script>try{{var t=localStorage.getItem('mbox-theme');if(t)document.documentElement.setAttribute('data-theme',t);}}catch(e){{}}</script>
<style>{css}</style>
</head>
<body>
<aside>
  <div>
    <a class="brand" href="/">
      <span class="brand-mark">{logo}</span>
      <span class="brand-text">
        <span class="brand-name">MBOX Mail</span>
        <span class="brand-sub">{status_dot}</span>
      </span>
    </a>
    <div class="nav-label">Mailboxes</div>
    <nav class="nav">
      {inbox}
      {sent}
      {starred}
      {spam}
      {all}
    </nav>
  </div>
  <div class="side-foot">
    <a class="btn full" href="/upload">{icon_upload}<span>Upload .mbox</span></a>
    <div class="side-actions">
      <form method="post" action="/reindex">
        <button class="btn" type="submit" title="Rescan .mbox files">{icon_refresh}<span>Reindex</span></button>
      </form>
      <button id="theme-toggle" class="btn icon-only" type="button" title="Toggle light / dark theme">{icon_theme}</button>
    </div>
  </div>
</aside>
<main>{content}</main>
<div id="sc-modal" class="modal-bg" hidden>
  <div class="modal">
    <h3>Keyboard Shortcuts</h3>
    <div class="sc-grid">
      <span>Focus search</span><kbd class="kbd">/</kbd>
      <span>Next / previous email</span><span><kbd class="kbd">j</kbd> / <kbd class="kbd">k</kbd></span>
      <span>Open selected email</span><kbd class="kbd">Enter</kbd>
      <span>Star / unstar</span><kbd class="kbd">s</kbd>
      <span>Back to list</span><span><kbd class="kbd">u</kbd> / <kbd class="kbd">Esc</kbd></span>
      <span>Go to Inbox / Sent</span><span><kbd class="kbd">g i</kbd> / <kbd class="kbd">g s</kbd></span>
      <span>Go to Starred / All</span><span><kbd class="kbd">g t</kbd> / <kbd class="kbd">g a</kbd></span>
      <span>Toggle this help</span><kbd class="kbd">?</kbd>
    </div>
  </div>
</div>
<script>{js}</script>
</body>
</html>"##,
        title = esc(title),
        css = CSS,
        logo = ICON_LOGO,
        status_dot = status_dot,
        inbox = nav_item("inbox", "Inbox", ICON_INBOX, counts.inbox, ""),
        sent = nav_item("sent", "Sent", ICON_SENT, counts.sent, ""),
        starred = nav_item(
            "starred",
            "Starred",
            ICON_STAR,
            counts.starred,
            r##"id="nav-starred-count""##
        ),
        spam = nav_item("spam", "Spam", ICON_WARN, counts.spam, ""),
        all = nav_item("all", "All Mail", ICON_ALL, counts.all, ""),
        icon_upload = ICON_UPLOAD,
        icon_refresh = ICON_REFRESH,
        icon_theme = ICON_THEME,
        content = content,
        js = JS,
    )
}
