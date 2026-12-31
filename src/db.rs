//! SQLite FTS5 indexing, Gmail-style query parsing, user flags, and logo cache storage.

use crate::mbox::{
    discover_mbox_files, parse_for_index_with_rules, read_raw_slice, scan_mbox_offsets,
};
use chrono::NaiveDate;
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use tracing::{info, warn};

/// Compact mailbox row returned by [`list_messages`] for list views.
#[derive(Debug, Clone)]
pub struct MessageRow {
    pub id: i64,
    pub folder: String,
    pub subject: String,
    pub sender: String,
    pub recipients: String,
    pub date_str: String,
    pub snippet: String,
    pub has_attachments: bool,
    pub is_starred: bool,
    pub is_spam: bool,
    pub auth_verified: bool,
    pub spam_reason: String,
    pub mbox_length: u64,
}

/// On-disk `.mbox` slice pointer and effective folder/security flags for a single message.
#[derive(Debug, Clone)]
pub struct MessageLocation {
    pub id: i64,
    pub folder: String,
    pub thread_key: String,
    pub is_starred: bool,
    pub is_spam: bool,
    pub auth_verified: bool,
    pub spam_reason: String,
    pub source_file: String,
    pub mbox_offset: u64,
    pub mbox_length: u64,
}

/// Summary entry for a message within a conversation thread (`thread_key`).
#[derive(Debug, Clone)]
pub struct ThreadItem {
    pub id: i64,
    pub folder: String,
    pub sender: String,
    pub subject: String,
    pub date_str: String,
}

/// Per-folder and archive totals used across navigation badges and `/health`.
#[derive(Debug, Default, Clone)]
pub struct FolderCounts {
    pub inbox: i64,
    pub sent: i64,
    pub archive: i64,
    pub starred: i64,
    pub spam: i64,
    pub trash: i64,
    pub all: i64,
    pub archives: i64,
}

/// Cached company logo payload (or negative cache marker when `data` is empty).
#[derive(Debug, Clone)]
pub struct CachedLogo {
    pub content_type: String,
    pub data: Vec<u8>,
    pub fetched_at: i64,
}

/// Autocomplete suggestion payload returned by `/api/suggest`.
#[derive(Debug, Serialize)]
pub struct SuggestResponse {
    pub contacts: Vec<String>,
    pub messages: Vec<SuggestMessage>,
}

/// Matching message preview entry within [`SuggestResponse`].
#[derive(Debug, Serialize)]
pub struct SuggestMessage {
    pub id: i64,
    pub subject: String,
    pub sender: String,
    pub date_str: String,
    pub folder: String,
}

/// Initialize the SQLite schema, FTS5 virtual table, and forward migrations.
pub fn init_schema(db_path: &Path) -> rusqlite::Result<()> {
    if let Some(parent) = db_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let conn = Connection::open(db_path)?;

    // Auto-migrate older schema if `attachment_names` column is missing
    let has_messages_table: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='messages'",
            [],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);

    if has_messages_table {
        let mut stmt = conn.prepare("PRAGMA table_info(messages)")?;
        let cols: HashSet<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))?
            .filter_map(Result::ok)
            .collect();
        if !cols.contains("attachment_names")
            || !cols.contains("msg_uid")
            || !cols.contains("is_spam")
            || !cols.contains("auth_verified")
        {
            info!("Upgrading SQLite schema (search + flags + threads + spam/auth verification)");
            conn.execute_batch(
                "
                DROP TABLE IF EXISTS messages_fts;
                DROP TABLE IF EXISTS messages;
                DROP TABLE IF EXISTS indexed_files;
                ",
            )?;
        }
    }

    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;

        CREATE TABLE IF NOT EXISTS indexed_files (
            path TEXT PRIMARY KEY,
            size INTEGER NOT NULL,
            mtime INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS user_flags (
            msg_uid TEXT PRIMARY KEY,
            is_starred INTEGER NOT NULL DEFAULT 0,
            folder_override TEXT
        );

        CREATE TABLE IF NOT EXISTS schema_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS archive_names (
            path TEXT PRIMARY KEY,
            custom_name TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS logo_cache (
            domain TEXT PRIMARY KEY,
            content_type TEXT NOT NULL,
            data BLOB NOT NULL,
            fetched_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS custom_logo_domains (
            domain TEXT PRIMARY KEY,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS spam_exceptions (
            pattern TEXT PRIMARY KEY,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS blocked_senders (
            pattern TEXT PRIMARY KEY,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS deleted_messages (
            msg_uid TEXT PRIMARY KEY,
            deleted_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY,
            msg_uid TEXT NOT NULL,
            folder TEXT NOT NULL,
            subject TEXT NOT NULL,
            thread_key TEXT NOT NULL,
            sender TEXT NOT NULL,
            recipients TEXT NOT NULL,
            date_str TEXT NOT NULL,
            ts INTEGER NOT NULL,
            snippet TEXT NOT NULL,
            body_text TEXT NOT NULL,
            has_attachments INTEGER NOT NULL DEFAULT 0,
            attachment_names TEXT NOT NULL DEFAULT '',
            is_spam INTEGER NOT NULL DEFAULT 0,
            auth_verified INTEGER NOT NULL DEFAULT 0,
            spam_reason TEXT NOT NULL DEFAULT '',
            source_file TEXT NOT NULL,
            mbox_offset INTEGER NOT NULL,
            mbox_length INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_messages_folder_ts ON messages(folder, ts DESC);
        CREATE INDEX IF NOT EXISTS idx_messages_ts ON messages(ts DESC);
        CREATE INDEX IF NOT EXISTS idx_messages_uid ON messages(msg_uid);
        CREATE INDEX IF NOT EXISTS idx_messages_thread ON messages(thread_key, ts ASC);
        CREATE INDEX IF NOT EXISTS idx_messages_spam ON messages(is_spam, ts DESC);

        CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
            subject, sender, recipients, body_text, attachment_names,
            content='messages', content_rowid='id'
        );
        ",
    )?;

    // Migrate user_flags if folder_override column is missing (preserves stars & triggers reindex for Spam folder)
    let mut uf_stmt = conn.prepare("PRAGMA table_info(user_flags)")?;
    let uf_cols: HashSet<String> = uf_stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(Result::ok)
        .collect();
    if !uf_cols.contains("folder_override") {
        info!("Upgrading user_flags with folder_override and scheduling Spam folder reindex");
        conn.execute_batch(
            "
            ALTER TABLE user_flags ADD COLUMN folder_override TEXT;
            DELETE FROM indexed_files;
            ",
        )?;
    }

    let cur_ver: Option<String> = conn
        .query_row(
            "SELECT value FROM schema_meta WHERE key = 'classifier_version'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if cur_ver.as_deref() != Some("4") {
        info!("Classifier upgraded (v4) — scheduling background reindex");
        conn.execute("DELETE FROM indexed_files", [])?;
        conn.execute(
            "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('classifier_version', '4')",
            [],
        )?;
    }

    Ok(())
}

fn collect_all_mbox_files(roots: &[PathBuf]) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let mut set = BTreeSet::new();
    for root in roots {
        for f in discover_mbox_files(root)? {
            set.insert(f);
        }
    }
    Ok(set.into_iter().collect())
}

/// Returns true if the `.mbox` files on disk differ from the last indexed state.
pub fn needs_reindex(db_path: &Path, mbox_roots: &[PathBuf]) -> Result<bool, Box<dyn std::error::Error>> {
    let files = collect_all_mbox_files(mbox_roots)?;
    let conn = Connection::open(db_path)?;

    let mut stmt = conn.prepare("SELECT path, size, mtime FROM indexed_files")?;
    let existing: HashMap<String, (i64, i64)> = stmt
        .query_map([], |row| Ok((row.get(0)?, (row.get(1)?, row.get(2)?))))?
        .filter_map(Result::ok)
        .collect();

    if existing.len() != files.len() {
        return Ok(true);
    }

    for f in &files {
        let meta = std::fs::metadata(f)?;
        let size = meta.len() as i64;
        let mtime = meta
            .modified()?
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let key = f.to_string_lossy().to_string();
        match existing.get(&key) {
            Some(&(s, m)) if s == size && m == mtime => {}
            _ => return Ok(true),
        }
    }

    Ok(false)
}

/// Rebuild the SQLite FTS5 index from all `.mbox` files in `mbox_roots`.
/// User stars are preserved across reindexes via `user_flags`.
pub fn rebuild_index(
    db_path: &Path,
    mbox_roots: &[PathBuf],
) -> Result<(usize, usize), Box<dyn std::error::Error>> {
    init_schema(db_path)?;
    let custom_domains = list_custom_logo_domain_set(db_path).unwrap_or_default();
    let spam_exceptions = list_spam_exception_set(db_path).unwrap_or_default();
    let blocked_senders = list_blocked_sender_set(db_path).unwrap_or_default();
    let deleted_uids = list_deleted_msg_uid_set(db_path).unwrap_or_default();
    let files = collect_all_mbox_files(mbox_roots)?;

    let mut conn = Connection::open(db_path)?;
    conn.execute_batch("PRAGMA synchronous = OFF;")?;

    let tx = conn.transaction()?;
    tx.execute("DELETE FROM messages", [])?;
    tx.execute("DELETE FROM indexed_files", [])?;

    let mut inbox_count = 0usize;
    let mut sent_count = 0usize;

    {
        let mut insert_msg = tx.prepare(
            "INSERT INTO messages
             (msg_uid, folder, subject, thread_key, sender, recipients, date_str, ts, snippet, body_text, has_attachments, attachment_names, is_spam, auth_verified, spam_reason, source_file, mbox_offset, mbox_length)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
        )?;
        let mut insert_flag = tx.prepare(
            "INSERT OR IGNORE INTO user_flags (msg_uid, is_starred) VALUES (?1, ?2)",
        )?;
        let mut insert_file = tx.prepare(
            "INSERT INTO indexed_files (path, size, mtime) VALUES (?1, ?2, ?3)",
        )?;

        for file_path in &files {
            let path_str = file_path.to_string_lossy().to_string();
            let meta = std::fs::metadata(file_path)?;
            let size = meta.len() as i64;
            let mtime = meta
                .modified()?
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);

            info!("Indexing {}", path_str);

            scan_mbox_offsets(file_path, |offset, length| {
                let raw = match read_raw_slice(file_path, offset, length) {
                    Ok(r) => r,
                    Err(e) => {
                        warn!("Failed reading slice at {}: {}", offset, e);
                        return Ok(());
                    }
                };
                let parsed = parse_for_index_with_rules(
                    &raw,
                    &path_str,
                    offset,
                    length,
                    &custom_domains,
                    &spam_exceptions,
                    &blocked_senders,
                );
                if deleted_uids.contains(&parsed.msg_uid) {
                    return Ok(());
                }
                if parsed.folder == "inbox" {
                    inbox_count += 1;
                } else {
                    sent_count += 1;
                }

                if let Err(e) = insert_msg.execute(params![
                    parsed.msg_uid,
                    parsed.folder,
                    parsed.subject,
                    parsed.thread_key,
                    parsed.sender,
                    parsed.recipients,
                    parsed.date_str,
                    parsed.ts,
                    parsed.snippet,
                    parsed.body_text,
                    parsed.has_attachments as i64,
                    parsed.attachment_names,
                    parsed.is_spam as i64,
                    parsed.auth_verified as i64,
                    parsed.spam_reason,
                    parsed.source_file,
                    parsed.mbox_offset as i64,
                    parsed.mbox_length as i64,
                ]) {
                    warn!("SQLite insert failed at offset {}: {}", offset, e);
                } else if parsed.is_starred_header {
                    let _ = insert_flag.execute(params![parsed.msg_uid, 1]);
                }
                Ok(())
            })?;

            insert_file.execute(params![path_str, size, mtime])?;
        }
    }

    tx.execute(
        "INSERT INTO messages_fts(messages_fts) VALUES('rebuild')",
        [],
    )?;
    tx.commit()?;
    conn.execute_batch("PRAGMA synchronous = NORMAL;")?;

    info!(
        "Indexing complete: {} total (Inbox: {}, Sent: {})",
        inbox_count + sent_count,
        inbox_count,
        sent_count
    );

    Ok((inbox_count, sent_count))
}

/// Compute effective message counts per mailbox folder and archive count.
pub fn get_counts(db_path: &Path) -> rusqlite::Result<FolderCounts> {
    let conn = Connection::open(db_path)?;
    let mut stmt = conn.prepare(
        "SELECT COALESCE(u.folder_override, m.folder) AS eff_folder, COUNT(*)
         FROM messages m
         LEFT JOIN user_flags u ON u.msg_uid = m.msg_uid
         GROUP BY eff_folder",
    )?;
    let mut counts = FolderCounts::default();
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    for row in rows.flatten() {
        match row.0.as_str() {
            "inbox" => {
                counts.inbox = row.1;
                counts.all += row.1;
            }
            "sent" => {
                counts.sent = row.1;
                counts.all += row.1;
            }
            "archive" => {
                counts.archive = row.1;
                counts.all += row.1;
            }
            "spam" => {
                counts.spam = row.1;
            }
            "trash" => {
                counts.trash = row.1;
            }
            _ => {
                counts.all += row.1;
            }
        }
    }
    counts.starred = conn.query_row(
        "SELECT COUNT(*)
         FROM messages m
         JOIN user_flags u ON u.msg_uid = m.msg_uid
         WHERE u.is_starred = 1
           AND COALESCE(u.folder_override, m.folder) != 'trash'",
        [],
        |r| r.get(0),
    )?;
    counts.archives = conn.query_row("SELECT COUNT(*) FROM indexed_files", [], |r| r.get(0))?;
    Ok(counts)
}

/// Remove all indexed messages and file metadata for a deleted `.mbox` archive.
pub fn remove_indexed_file(db_path: &Path, source_file: &str) -> rusqlite::Result<usize> {
    let mut conn = Connection::open(db_path)?;
    let tx = conn.transaction()?;
    let removed = tx.execute("DELETE FROM messages WHERE source_file = ?1", params![source_file])?;
    tx.execute("DELETE FROM indexed_files WHERE path = ?1", params![source_file])?;
    tx.execute("DELETE FROM archive_names WHERE path = ?1", params![source_file])?;
    tx.execute("INSERT INTO messages_fts(messages_fts) VALUES('rebuild')", [])?;
    tx.commit()?;
    Ok(removed)
}

/// Store a custom display name for an archive.
pub fn set_archive_alias(db_path: &Path, path: &str, custom_name: &str) -> rusqlite::Result<()> {
    let conn = Connection::open(db_path)?;
    conn.execute(
        "INSERT INTO archive_names (path, custom_name) VALUES (?1, ?2)
         ON CONFLICT(path) DO UPDATE SET custom_name = excluded.custom_name",
        params![path, custom_name],
    )?;
    Ok(())
}

/// Return custom display names keyed by archive file path.
pub fn get_archive_aliases(db_path: &Path) -> rusqlite::Result<HashMap<String, String>> {
    let conn = Connection::open(db_path)?;
    let mut stmt = conn.prepare("SELECT path, custom_name FROM archive_names")?;
    let map = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .filter_map(Result::ok)
        .collect();
    Ok(map)
}

/// Return indexed message counts keyed by `source_file` path.
pub fn get_file_message_counts(db_path: &Path) -> rusqlite::Result<HashMap<String, i64>> {
    let conn = Connection::open(db_path)?;
    let mut stmt = conn.prepare("SELECT source_file, COUNT(*) FROM messages GROUP BY source_file")?;
    let map = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
        .filter_map(Result::ok)
        .collect();
    Ok(map)
}

// ---------- Gmail Search Operator Parser ----------

#[derive(Debug, Default)]
struct ParsedSearch {
    from: Vec<String>,
    not_from: Vec<String>,
    to: Vec<String>,
    not_to: Vec<String>,
    subject: Vec<String>,
    not_subject: Vec<String>,
    filename: Vec<String>,
    not_filename: Vec<String>,
    ext: Vec<String>,
    not_ext: Vec<String>,
    after_ts: Option<i64>,
    before_ts: Option<i64>,
    has_attachment: Option<bool>,
    larger_bytes: Option<i64>,
    smaller_bytes: Option<i64>,
    in_folder: Option<String>,
    not_in_folder: Vec<String>,
    is_starred: Option<bool>,
    is_spam: Option<bool>,
    is_suspicious: Option<bool>,
    is_verified: Option<bool>,
    excludes: Vec<String>,
    keywords: Vec<String>,
}

fn tokenize_query(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(c);
            }
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        t[1..t.len() - 1].to_string()
    } else {
        t.trim_matches('"').to_string()
    }
}

fn parse_date_ts(raw: &str, end_of_day: bool) -> Option<i64> {
    let s = raw.trim().replace('/', "-");
    let date = NaiveDate::parse_from_str(&s, "%Y-%m-%d")
        .or_else(|_| NaiveDate::parse_from_str(&format!("{}-01", s), "%Y-%m-%d"))
        .or_else(|_| NaiveDate::parse_from_str(&format!("{}-01-01", s), "%Y-%m-%d"))
        .ok()?;
    let dt = if end_of_day {
        date.and_hms_opt(23, 59, 59)?
    } else {
        date.and_hms_opt(0, 0, 0)?
    };
    Some(dt.and_utc().timestamp())
}

fn parse_size_bytes(raw: &str) -> Option<i64> {
    let s = raw.trim().to_ascii_uppercase();
    if s.is_empty() {
        return None;
    }
    let (num_str, mult): (&str, f64) = if let Some(n) = s.strip_suffix("GB").or_else(|| s.strip_suffix('G')) {
        (n, 1024.0 * 1024.0 * 1024.0)
    } else if let Some(n) = s.strip_suffix("MB").or_else(|| s.strip_suffix('M')) {
        (n, 1024.0 * 1024.0)
    } else if let Some(n) = s.strip_suffix("KB").or_else(|| s.strip_suffix('K')) {
        (n, 1024.0)
    } else if let Some(n) = s.strip_suffix('B') {
        (n, 1.0)
    } else {
        (s.as_str(), 1.0)
    };
    let val: f64 = num_str.trim().parse().ok()?;
    if val < 0.0 {
        return None;
    }
    Some((val * mult) as i64)
}

fn apply_search_operator(ps: &mut ParsedSearch, op_lc: &str, val: &str, negated: bool) -> bool {
    match op_lc {
        "from" => {
            if negated {
                ps.not_from.push(val.to_lowercase());
            } else {
                ps.from.push(val.to_lowercase());
            }
            true
        }
        "to" => {
            if negated {
                ps.not_to.push(val.to_lowercase());
            } else {
                ps.to.push(val.to_lowercase());
            }
            true
        }
        "subject" => {
            if negated {
                ps.not_subject.push(val.to_lowercase());
            } else {
                ps.subject.push(val.to_lowercase());
            }
            true
        }
        "filename" => {
            if negated {
                ps.not_filename.push(val.to_lowercase());
            } else {
                ps.filename.push(val.to_lowercase());
            }
            true
        }
        "ext" | "filetype" => {
            let clean = val
                .trim()
                .trim_start_matches('.')
                .replace(['%', '_'], "")
                .to_ascii_lowercase();
            if clean.is_empty() {
                return false;
            }
            if negated {
                ps.not_ext.push(clean);
            } else {
                ps.ext.push(clean);
            }
            true
        }
        "after" if !negated => {
            if let Some(ts) = parse_date_ts(val, false) {
                ps.after_ts = Some(ts);
                true
            } else {
                false
            }
        }
        "before" if !negated => {
            if let Some(ts) = parse_date_ts(val, true) {
                ps.before_ts = Some(ts);
                true
            } else {
                false
            }
        }
        "has" => {
            if val.eq_ignore_ascii_case("attachment") || val.eq_ignore_ascii_case("attachments") {
                ps.has_attachment = Some(!negated);
                true
            } else {
                false
            }
        }
        "larger" | "size" if !negated => {
            if let Some(b) = parse_size_bytes(val) {
                ps.larger_bytes = Some(b);
                true
            } else {
                false
            }
        }
        "smaller" if !negated => {
            if let Some(b) = parse_size_bytes(val) {
                ps.smaller_bytes = Some(b);
                true
            } else {
                false
            }
        }
        "in" => {
            let f = match val.to_ascii_lowercase().as_str() {
                "archived" => "archive".to_string(),
                "trashed" => "trash".to_string(),
                other => other.to_string(),
            };
            if matches!(
                f.as_str(),
                "inbox" | "sent" | "archive" | "all" | "starred" | "spam" | "trash"
            ) {
                if negated {
                    ps.not_in_folder.push(f);
                } else {
                    ps.in_folder = Some(f);
                }
                true
            } else {
                false
            }
        }
        "is" => match val.to_ascii_lowercase().as_str() {
            "starred" => {
                ps.is_starred = Some(!negated);
                true
            }
            "spam" => {
                ps.is_spam = Some(!negated);
                true
            }
            "suspicious" | "suspcious" => {
                ps.is_suspicious = Some(!negated);
                true
            }
            "verified" => {
                ps.is_verified = Some(!negated);
                true
            }
            "unverified" => {
                ps.is_verified = Some(negated);
                true
            }
            "archived" | "archive" => {
                if negated {
                    ps.not_in_folder.push("archive".to_string());
                } else {
                    ps.in_folder = Some("archive".to_string());
                }
                true
            }
            "trash" | "trashed" => {
                if negated {
                    ps.not_in_folder.push("trash".to_string());
                } else {
                    ps.in_folder = Some("trash".to_string());
                }
                true
            }
            _ => false,
        },
        _ => false,
    }
}

fn parse_search_query(input: &str) -> ParsedSearch {
    let mut ps = ParsedSearch::default();
    for tok in tokenize_query(input) {
        let (negated, body) = match tok.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, tok.as_str()),
        };

        if let Some((op, val_raw)) = body.split_once(':') {
            let op_lc = op.to_ascii_lowercase();
            let val = unquote(val_raw);
            if !val.is_empty() && apply_search_operator(&mut ps, &op_lc, &val, negated) {
                continue;
            }
        }

        if negated {
            let clean = unquote(body);
            if !clean.is_empty() {
                ps.excludes.push(clean.to_lowercase());
            }
            continue;
        }

        let clean = unquote(&tok);
        if !clean.is_empty() {
            ps.keywords.push(clean);
        }
    }
    ps
}

fn build_fts_match(keywords: &[String]) -> String {
    keywords
        .iter()
        .map(|k| format!("\"{}\"", k.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(" ")
}

/// List paginated messages for `folder` matching an optional Gmail-style search `query`.
pub fn list_messages(
    db_path: &Path,
    folder: &str,
    query: &str,
    page: usize,
    page_size: usize,
) -> rusqlite::Result<(Vec<MessageRow>, i64)> {
    let conn = Connection::open(db_path)?;
    let offset = ((page.saturating_sub(1)) * page_size) as i64;
    let limit = page_size as i64;

    let ps = parse_search_query(query);
    let effective_folder = ps.in_folder.as_deref().unwrap_or(folder);

    let mut joins = String::from("LEFT JOIN user_flags u ON u.msg_uid = m.msg_uid");
    let mut wheres: Vec<String> = Vec::new();
    let mut vals: Vec<SqlValue> = Vec::new();

    if !ps.keywords.is_empty() {
        joins = format!("JOIN messages_fts f ON f.rowid = m.id {}", joins);
        vals.push(SqlValue::Text(build_fts_match(&ps.keywords)));
        wheres.push(format!("messages_fts MATCH ?{}", vals.len()));
    }

    match effective_folder {
        "inbox" | "sent" | "archive" | "spam" | "trash" => {
            vals.push(SqlValue::Text(effective_folder.to_string()));
            wheres.push(format!("COALESCE(u.folder_override, m.folder) = ?{}", vals.len()));
        }
        "starred" => {
            wheres.push(
                "COALESCE(u.is_starred, 0) = 1 AND COALESCE(u.folder_override, m.folder) != 'trash'"
                    .to_string(),
            );
        }
        _ => {
            // Like Gmail / Proton Mail, "All Mail" excludes Spam and Trash unless explicitly queried
            if ps.is_spam != Some(true) && ps.is_suspicious != Some(true) {
                wheres.push(
                    "COALESCE(u.folder_override, m.folder) NOT IN ('spam', 'trash')".to_string(),
                );
            } else {
                wheres.push("COALESCE(u.folder_override, m.folder) != 'trash'".to_string());
            }
        }
    }

    for (col, list, pos) in [
        ("m.sender", &ps.from, true),
        ("m.sender", &ps.not_from, false),
        ("m.recipients", &ps.to, true),
        ("m.recipients", &ps.not_to, false),
        ("m.subject", &ps.subject, true),
        ("m.subject", &ps.not_subject, false),
        ("m.attachment_names", &ps.filename, true),
        ("m.attachment_names", &ps.not_filename, false),
    ] {
        let cmp = if pos { "LIKE" } else { "NOT LIKE" };
        for v in list {
            vals.push(SqlValue::Text(format!("%{}%", v)));
            wheres.push(format!("LOWER({col}) {cmp} ?{}", vals.len()));
        }
    }
    for (list, pos) in [(&ps.ext, true), (&ps.not_ext, false)] {
        for ext in list {
            vals.push(SqlValue::Text(format!("%.{}", ext)));
            let i1 = vals.len();
            vals.push(SqlValue::Text(format!("%.{} %", ext)));
            let i2 = vals.len();
            let expr = format!(
                "(LOWER(m.attachment_names) LIKE ?{i1} OR LOWER(m.attachment_names) LIKE ?{i2})"
            );
            wheres.push(if pos { expr } else { format!("NOT {expr}") });
        }
    }
    if let Some(ts) = ps.after_ts {
        vals.push(SqlValue::Integer(ts));
        wheres.push(format!("m.ts >= ?{}", vals.len()));
    }
    if let Some(ts) = ps.before_ts {
        vals.push(SqlValue::Integer(ts));
        wheres.push(format!("m.ts <= ?{}", vals.len()));
    }
    match ps.has_attachment {
        Some(true) => wheres.push("m.has_attachments = 1".to_string()),
        Some(false) => wheres.push("m.has_attachments = 0".to_string()),
        None => {}
    }
    if let Some(sz) = ps.larger_bytes {
        vals.push(SqlValue::Integer(sz));
        wheres.push(format!("m.mbox_length >= ?{}", vals.len()));
    }
    if let Some(sz) = ps.smaller_bytes {
        vals.push(SqlValue::Integer(sz));
        wheres.push(format!("m.mbox_length <= ?{}", vals.len()));
    }
    for f in &ps.not_in_folder {
        vals.push(SqlValue::Text(f.clone()));
        wheres.push(format!("COALESCE(u.folder_override, m.folder) != ?{}", vals.len()));
    }
    match ps.is_starred {
        Some(true) => wheres.push("COALESCE(u.is_starred, 0) = 1".to_string()),
        Some(false) => wheres.push("COALESCE(u.is_starred, 0) = 0".to_string()),
        None => {}
    }
    match ps.is_verified {
        Some(true) => wheres.push("m.auth_verified = 1".to_string()),
        Some(false) => wheres.push("m.auth_verified = 0".to_string()),
        None => {}
    }
    let spam_expr = "(COALESCE(u.folder_override, m.folder) = 'spam' OR (m.is_spam = 1 AND COALESCE(u.folder_override, '') NOT IN ('inbox', 'archive')))";
    match ps.is_spam {
        Some(true) => wheres.push(spam_expr.to_string()),
        Some(false) => wheres.push(format!("NOT {spam_expr}")),
        None => {}
    }
    let susp_expr = "(m.is_spam = 1 AND m.spam_reason != '' AND COALESCE(u.folder_override, '') NOT IN ('inbox', 'archive'))";
    match ps.is_suspicious {
        Some(true) => wheres.push(susp_expr.to_string()),
        Some(false) => wheres.push(format!("NOT {susp_expr}")),
        None => {}
    }
    for ex in &ps.excludes {
        vals.push(SqlValue::Text(format!("%{}%", ex)));
        let idx = vals.len();
        wheres.push(format!(
            "(LOWER(m.subject) NOT LIKE ?{i} AND LOWER(m.body_text) NOT LIKE ?{i} AND LOWER(m.sender) NOT LIKE ?{i})",
            i = idx
        ));
    }

    let where_sql = if wheres.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", wheres.join(" AND "))
    };

    let count_sql = format!("SELECT COUNT(*) FROM messages m {} {}", joins, where_sql);
    let total: i64 = conn.query_row(
        &count_sql,
        rusqlite::params_from_iter(vals.iter()),
        |r| r.get(0),
    )?;

    let limit_idx = vals.len() + 1;
    let offset_idx = vals.len() + 2;
    let mut query_vals = vals;
    query_vals.push(SqlValue::Integer(limit));
    query_vals.push(SqlValue::Integer(offset));

    let list_sql = format!(
        "SELECT m.id, COALESCE(u.folder_override, m.folder), m.subject, m.sender, m.recipients, m.date_str, m.snippet,
                m.has_attachments, COALESCE(u.is_starred, 0),
                CASE WHEN u.folder_override IN ('inbox', 'archive') THEN 0 WHEN u.folder_override = 'spam' THEN 1 ELSE m.is_spam END,
                m.auth_verified,
                CASE WHEN u.folder_override IN ('inbox', 'archive') THEN '' WHEN u.folder_override = 'spam' AND m.spam_reason = '' THEN 'Manually moved to Spam' ELSE m.spam_reason END,
                m.mbox_length
         FROM messages m
         {}
         {}
         ORDER BY m.ts DESC
         LIMIT ?{} OFFSET ?{}",
        joins, where_sql, limit_idx, offset_idx
    );

    let mut stmt = conn.prepare(&list_sql)?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(query_vals.iter()), map_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    Ok((rows, total))
}

fn map_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<MessageRow> {
    Ok(MessageRow {
        id: r.get(0)?,
        folder: r.get(1)?,
        subject: r.get(2)?,
        sender: r.get(3)?,
        recipients: r.get(4)?,
        date_str: r.get(5)?,
        snippet: r.get(6)?,
        has_attachments: r.get::<_, i64>(7)? != 0,
        is_starred: r.get::<_, i64>(8)? != 0,
        is_spam: r.get::<_, i64>(9)? != 0,
        auth_verified: r.get::<_, i64>(10)? != 0,
        spam_reason: r.get(11)?,
        mbox_length: r.get::<_, i64>(12)? as u64,
    })
}

/// Fetch the on-disk `.mbox` offset and effective flags for message `id`.
pub fn get_message_location(db_path: &Path, id: i64) -> rusqlite::Result<Option<MessageLocation>> {
    let conn = Connection::open(db_path)?;
    conn.query_row(
        "SELECT m.id, COALESCE(u.folder_override, m.folder), m.thread_key,
                COALESCE(u.is_starred, 0),
                CASE WHEN u.folder_override IN ('inbox', 'archive') THEN 0 WHEN u.folder_override = 'spam' THEN 1 ELSE m.is_spam END,
                m.auth_verified,
                CASE WHEN u.folder_override IN ('inbox', 'archive') THEN '' WHEN u.folder_override = 'spam' AND m.spam_reason = '' THEN 'Manually moved to Spam' ELSE m.spam_reason END,
                m.source_file, m.mbox_offset, m.mbox_length
         FROM messages m
         LEFT JOIN user_flags u ON u.msg_uid = m.msg_uid
         WHERE m.id = ?1",
        params![id],
        |r| {
            Ok(MessageLocation {
                id: r.get(0)?,
                folder: r.get(1)?,
                thread_key: r.get(2)?,
                is_starred: r.get::<_, i64>(3)? != 0,
                is_spam: r.get::<_, i64>(4)? != 0,
                auth_verified: r.get::<_, i64>(5)? != 0,
                spam_reason: r.get(6)?,
                source_file: r.get(7)?,
                mbox_offset: r.get::<_, i64>(8)? as u64,
                mbox_length: r.get::<_, i64>(9)? as u64,
            })
        },
    )
    .optional()
}

/// Return up to 25 chronologically ordered messages belonging to `thread_key`.
pub fn get_thread_messages(
    db_path: &Path,
    thread_key: &str,
) -> rusqlite::Result<Vec<ThreadItem>> {
    if thread_key.trim().is_empty() {
        return Ok(Vec::new());
    }
    let conn = Connection::open(db_path)?;
    let mut stmt = conn.prepare(
        "SELECT m.id, COALESCE(u.folder_override, m.folder), m.sender, m.subject, m.date_str
         FROM messages m
         LEFT JOIN user_flags u ON u.msg_uid = m.msg_uid
         WHERE m.thread_key = ?1
         ORDER BY m.ts ASC
         LIMIT 25",
    )?;
    let rows = stmt
        .query_map(params![thread_key], |r| {
            Ok(ThreadItem {
                id: r.get(0)?,
                folder: r.get(1)?,
                sender: r.get(2)?,
                subject: r.get(3)?,
                date_str: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Toggle the persistent star flag for message `id`, returning the updated state.
pub fn toggle_star(db_path: &Path, id: i64) -> rusqlite::Result<Option<bool>> {
    let conn = Connection::open(db_path)?;
    let uid: Option<String> = conn
        .query_row("SELECT msg_uid FROM messages WHERE id = ?1", params![id], |r| {
            r.get(0)
        })
        .optional()?;
    let Some(uid) = uid else {
        return Ok(None);
    };
    let cur: i64 = conn
        .query_row(
            "SELECT is_starred FROM user_flags WHERE msg_uid = ?1",
            params![uid],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    let next = if cur == 0 { 1 } else { 0 };
    conn.execute(
        "INSERT INTO user_flags (msg_uid, is_starred) VALUES (?1, ?2)
         ON CONFLICT(msg_uid) DO UPDATE SET is_starred = excluded.is_starred",
        params![uid, next],
    )?;
    Ok(Some(next == 1))
}

/// Move a message between folders (`inbox`, `archive`, `spam`, `trash`, or `restore` to clear override).
pub fn set_folder_override(
    db_path: &Path,
    id: i64,
    folder: &str,
) -> rusqlite::Result<Option<String>> {
    if !matches!(folder, "inbox" | "archive" | "spam" | "trash" | "restore") {
        return Ok(None);
    }
    let conn = Connection::open(db_path)?;
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT msg_uid, folder FROM messages WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((uid, orig_folder)) = row else {
        return Ok(None);
    };
    if folder == "restore" {
        conn.execute(
            "UPDATE user_flags SET folder_override = NULL WHERE msg_uid = ?1",
            params![uid],
        )?;
        return Ok(Some(orig_folder));
    }
    conn.execute(
        "INSERT INTO user_flags (msg_uid, is_starred, folder_override) VALUES (?1, 0, ?2)
         ON CONFLICT(msg_uid) DO UPDATE SET folder_override = excluded.folder_override",
        params![uid, folder],
    )?;
    Ok(Some(folder.to_string()))
}

/// Apply a bulk action (`star`, `unstar`, `archive`, `inbox`, `spam`, `trash`, `restore`, or
/// `delete_forever`) across multiple message IDs inside a single SQLite transaction.
///
/// `delete_forever` only deletes messages currently in `trash`, returning `Ok(None)` if none match.
pub fn batch_update_messages(
    db_path: &Path,
    ids: &[i64],
    action: &str,
) -> rusqlite::Result<Option<usize>> {
    if action == "delete_forever" {
        if ids.is_empty() {
            return Ok(None);
        }
        let deleted = delete_trashed_messages(db_path, ids)?;
        return Ok((deleted > 0).then_some(deleted));
    }
    if ids.is_empty()
        || !matches!(
            action,
            "star" | "unstar" | "archive" | "inbox" | "spam" | "trash" | "restore"
        )
    {
        return Ok(None);
    }

    let mut conn = Connection::open(db_path)?;
    let tx = conn.transaction()?;
    let mut updated = 0usize;

    {
        let mut find_uid = tx.prepare_cached("SELECT msg_uid FROM messages WHERE id = ?1")?;
        let mut set_star = tx.prepare_cached(
            "INSERT INTO user_flags (msg_uid, is_starred) VALUES (?1, ?2)
             ON CONFLICT(msg_uid) DO UPDATE SET is_starred = excluded.is_starred",
        )?;
        let mut set_folder = tx.prepare_cached(
            "INSERT INTO user_flags (msg_uid, is_starred, folder_override) VALUES (?1, 0, ?2)
             ON CONFLICT(msg_uid) DO UPDATE SET folder_override = excluded.folder_override",
        )?;
        let mut clear_folder =
            tx.prepare_cached("UPDATE user_flags SET folder_override = NULL WHERE msg_uid = ?1")?;

        let mut seen = HashSet::new();
        for &id in ids.iter().take(500) {
            if !seen.insert(id) {
                continue;
            }
            let Some(uid): Option<String> =
                find_uid.query_row(params![id], |r| r.get(0)).optional()?
            else {
                continue;
            };
            match action {
                "star" => {
                    set_star.execute(params![uid, 1i64])?;
                }
                "unstar" => {
                    set_star.execute(params![uid, 0i64])?;
                }
                "restore" => {
                    clear_folder.execute(params![uid])?;
                }
                folder => {
                    set_folder.execute(params![uid, folder])?;
                }
            }
            updated += 1;
        }
    }

    tx.commit()?;
    Ok(Some(updated))
}

/// Return all permanently deleted message UIDs (tombstones honored across reindexes).
pub fn list_deleted_msg_uid_set(db_path: &Path) -> rusqlite::Result<HashSet<String>> {
    let conn = Connection::open(db_path)?;
    let mut stmt = conn.prepare("SELECT msg_uid FROM deleted_messages")?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<HashSet<_>>>()?;
    Ok(rows)
}

/// Permanently delete the given message `ids` **only if** their effective folder is `trash`.
///
/// Removes matching rows from `messages`, `messages_fts`, and `user_flags`, and records their
/// `msg_uid` in `deleted_messages` so they stay deleted across future reindexes (without modifying
/// read-only `.mbox` archive files on disk).
pub fn delete_trashed_messages(db_path: &Path, ids: &[i64]) -> rusqlite::Result<usize> {
    if ids.is_empty() {
        return Ok(0);
    }
    let mut conn = Connection::open(db_path)?;
    let tx = conn.transaction()?;
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let mut deleted = 0usize;
    {
        let mut find_trashed = tx.prepare_cached(
            "SELECT m.id, m.msg_uid, m.subject, m.sender, m.recipients, m.body_text, m.attachment_names
             FROM messages m
             LEFT JOIN user_flags u ON u.msg_uid = m.msg_uid
             WHERE m.id = ?1 AND COALESCE(u.folder_override, m.folder) = 'trash'",
        )?;
        let mut add_tombstone = tx.prepare_cached(
            "INSERT INTO deleted_messages (msg_uid, deleted_at) VALUES (?1, ?2)
             ON CONFLICT(msg_uid) DO UPDATE SET deleted_at = excluded.deleted_at",
        )?;
        let mut del_fts = tx.prepare_cached(
            "INSERT INTO messages_fts(messages_fts, rowid, subject, sender, recipients, body_text, attachment_names)
             VALUES('delete', ?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        let mut del_msg = tx.prepare_cached("DELETE FROM messages WHERE id = ?1")?;
        let mut del_flag = tx.prepare_cached("DELETE FROM user_flags WHERE msg_uid = ?1")?;

        let mut seen = HashSet::new();
        for &id in ids.iter().take(500) {
            if !seen.insert(id) {
                continue;
            }
            let row: Option<(i64, String, String, String, String, String, String)> = find_trashed
                .query_row(params![id], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                })
                .optional()?;
            let Some((row_id, uid, subject, sender, recipients, body_text, attachment_names)) = row
            else {
                continue;
            };
            add_tombstone.execute(params![uid, now])?;
            del_fts.execute(params![
                row_id,
                subject,
                sender,
                recipients,
                body_text,
                attachment_names
            ])?;
            del_msg.execute(params![row_id])?;
            del_flag.execute(params![uid])?;
            deleted += 1;
        }
    }

    tx.commit()?;
    Ok(deleted)
}

/// Permanently delete every message currently in `trash`, recording tombstones so they stay
/// deleted across reindexes.
pub fn empty_trash(db_path: &Path) -> rusqlite::Result<usize> {
    let mut conn = Connection::open(db_path)?;
    let tx = conn.transaction()?;
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let trashed: Vec<(i64, String, String, String, String, String, String)> = {
        let mut stmt = tx.prepare(
            "SELECT m.id, m.msg_uid, m.subject, m.sender, m.recipients, m.body_text, m.attachment_names
             FROM messages m
             LEFT JOIN user_flags u ON u.msg_uid = m.msg_uid
             WHERE COALESCE(u.folder_override, m.folder) = 'trash'",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };

    let deleted = trashed.len();
    {
        let mut add_tombstone = tx.prepare_cached(
            "INSERT INTO deleted_messages (msg_uid, deleted_at) VALUES (?1, ?2)
             ON CONFLICT(msg_uid) DO UPDATE SET deleted_at = excluded.deleted_at",
        )?;
        let mut del_fts = tx.prepare_cached(
            "INSERT INTO messages_fts(messages_fts, rowid, subject, sender, recipients, body_text, attachment_names)
             VALUES('delete', ?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        let mut del_msg = tx.prepare_cached("DELETE FROM messages WHERE id = ?1")?;
        let mut del_flag = tx.prepare_cached("DELETE FROM user_flags WHERE msg_uid = ?1")?;

        for (row_id, uid, subject, sender, recipients, body_text, attachment_names) in trashed {
            add_tombstone.execute(params![uid, now])?;
            del_fts.execute(params![
                row_id,
                subject,
                sender,
                recipients,
                body_text,
                attachment_names
            ])?;
            del_msg.execute(params![row_id])?;
            del_flag.execute(params![uid])?;
        }
    }

    tx.commit()?;
    Ok(deleted)
}

/// Fast autocomplete suggestions for Gmail-like search bar (contacts + matching messages).
pub fn suggest(db_path: &Path, query: &str) -> rusqlite::Result<SuggestResponse> {
    let conn = Connection::open(db_path)?;
    let q = query.trim();

    let mut contacts = Vec::new();
    let mut seen = HashSet::new();

    if q.is_empty() {
        let mut stmt = conn.prepare(
            "SELECT sender, COUNT(*) as c FROM messages WHERE sender != '' GROUP BY sender ORDER BY c DESC LIMIT 5",
        )?;
        for s in stmt.query_map([], |r| r.get::<_, String>(0))?.flatten() {
            if seen.insert(s.to_lowercase()) {
                contacts.push(s);
            }
        }
        return Ok(SuggestResponse {
            contacts,
            messages: Vec::new(),
        });
    }

    let like = format!("%{}%", q.to_lowercase());
    {
        let mut stmt = conn.prepare(
            "SELECT sender FROM messages WHERE LOWER(sender) LIKE ?1 GROUP BY sender ORDER BY COUNT(*) DESC LIMIT 5",
        )?;
        for s in stmt.query_map(params![&like], |r| r.get::<_, String>(0))?.flatten() {
            if seen.insert(s.to_lowercase()) {
                contacts.push(s);
            }
        }
    }
    if contacts.len() < 5 {
        let mut stmt = conn.prepare(
            "SELECT recipients FROM messages WHERE LOWER(recipients) LIKE ?1 GROUP BY recipients ORDER BY COUNT(*) DESC LIMIT 5",
        )?;
        for s in stmt.query_map(params![&like], |r| r.get::<_, String>(0))?.flatten() {
            if contacts.len() >= 5 {
                break;
            }
            if seen.insert(s.to_lowercase()) {
                contacts.push(s);
            }
        }
    }

    // Matching messages via FTS5 (safe prefix/phrase match)
    let fts_terms: Vec<String> = q
        .split_whitespace()
        .filter(|t| !t.contains(':'))
        .map(|t| format!("\"{}\"", t.replace('"', "\"\"")))
        .collect();

    let mut messages = Vec::new();
    if !fts_terms.is_empty() {
        let fts_q = fts_terms.join(" ");
        let mut stmt = conn.prepare(
            "SELECT m.id, m.subject, m.sender, m.date_str, COALESCE(u.folder_override, m.folder)
             FROM messages_fts f
             JOIN messages m ON m.id = f.rowid
             LEFT JOIN user_flags u ON u.msg_uid = m.msg_uid
             WHERE messages_fts MATCH ?1
               AND COALESCE(u.folder_override, m.folder) != 'trash'
             ORDER BY m.ts DESC
             LIMIT 4",
        )?;
        messages = stmt
            .query_map(params![fts_q], |r| {
                Ok(SuggestMessage {
                    id: r.get(0)?,
                    subject: r.get(1)?,
                    sender: r.get(2)?,
                    date_str: r.get(3)?,
                    folder: r.get(4)?,
                })
            })?
            .flatten()
            .collect();
    }

    Ok(SuggestResponse { contacts, messages })
}

/// Retrieve a cached company logo (or negative miss record) by registrable `domain`.
pub fn get_cached_logo(db_path: &Path, domain: &str) -> rusqlite::Result<Option<CachedLogo>> {
    let conn = Connection::open(db_path)?;
    conn.query_row(
        "SELECT content_type, data, fetched_at FROM logo_cache WHERE domain = ?1",
        params![domain],
        |r| {
            Ok(CachedLogo {
                content_type: r.get(0)?,
                data: r.get(1)?,
                fetched_at: r.get(2)?,
            })
        },
    )
    .optional()
}

/// Insert or refresh a cached company logo (or negative miss entry when `data` is empty).
pub fn put_cached_logo(
    db_path: &Path,
    domain: &str,
    content_type: &str,
    data: &[u8],
) -> rusqlite::Result<()> {
    let conn = Connection::open(db_path)?;
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    conn.execute(
        "INSERT INTO logo_cache (domain, content_type, data, fetched_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(domain) DO UPDATE SET
           content_type = excluded.content_type,
           data = excluded.data,
           fetched_at = excluded.fetched_at",
        params![domain, content_type, data, now],
    )?;
    Ok(())
}

/// Return all user-authorized custom logo domains sorted alphabetically.
pub fn list_custom_logo_domains(db_path: &Path) -> rusqlite::Result<Vec<String>> {
    let conn = Connection::open(db_path)?;
    let mut stmt = conn.prepare("SELECT domain FROM custom_logo_domains ORDER BY domain ASC")?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Return all user-authorized custom logo domains as a lookup set.
pub fn list_custom_logo_domain_set(db_path: &Path) -> rusqlite::Result<HashSet<String>> {
    Ok(list_custom_logo_domains(db_path)?.into_iter().collect())
}

/// Check whether `domain` is present in the user-authorized `custom_logo_domains` table.
pub fn is_custom_logo_domain(db_path: &Path, domain: &str) -> rusqlite::Result<bool> {
    let conn = Connection::open(db_path)?;
    let hit: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM custom_logo_domains WHERE domain = ?1",
            params![domain],
            |r| r.get(0),
        )
        .optional()?;
    Ok(hit.is_some())
}

/// Authorize `domain` in `custom_logo_domains` for verified logo lookups.
pub fn add_custom_logo_domain(db_path: &Path, domain: &str) -> rusqlite::Result<()> {
    let conn = Connection::open(db_path)?;
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    conn.execute(
        "INSERT INTO custom_logo_domains (domain, created_at) VALUES (?1, ?2)
         ON CONFLICT(domain) DO UPDATE SET created_at = excluded.created_at",
        params![domain, now],
    )?;
    Ok(())
}

/// Remove `domain` from `custom_logo_domains` and purge its cached icon from `logo_cache`.
pub fn remove_custom_logo_domain(db_path: &Path, domain: &str) -> rusqlite::Result<()> {
    let conn = Connection::open(db_path)?;
    conn.execute("DELETE FROM custom_logo_domains WHERE domain = ?1", params![domain])?;
    conn.execute("DELETE FROM logo_cache WHERE domain = ?1", params![domain])?;
    Ok(())
}

/// Return all user-configured global spam exceptions sorted alphabetically.
pub fn list_spam_exceptions(db_path: &Path) -> rusqlite::Result<Vec<String>> {
    let conn = Connection::open(db_path)?;
    let mut stmt = conn.prepare("SELECT pattern FROM spam_exceptions ORDER BY pattern ASC")?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Return all user-configured global spam exceptions as a lookup set.
pub fn list_spam_exception_set(db_path: &Path) -> rusqlite::Result<HashSet<String>> {
    Ok(list_spam_exceptions(db_path)?.into_iter().collect())
}

/// Add a global spam-exception `pattern` (normalized exact email or company domain) and
/// immediately move non-trashed/non-archived/non-auth-failed flagged messages from that sender to `inbox`.
pub fn add_spam_exception(db_path: &Path, pattern: &str) -> rusqlite::Result<usize> {
    let mut conn = Connection::open(db_path)?;
    let tx = conn.transaction()?;
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    tx.execute(
        "INSERT INTO spam_exceptions (pattern, created_at) VALUES (?1, ?2)
         ON CONFLICT(pattern) DO UPDATE SET created_at = excluded.created_at",
        params![pattern, now],
    )?;
    tx.execute("DELETE FROM blocked_senders WHERE pattern = ?1", params![pattern])?;

    let mut pat_set = HashSet::new();
    pat_set.insert(pattern.to_string());

    let mut to_promote = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT m.msg_uid, m.sender, m.spam_reason, COALESCE(u.folder_override, m.folder)
             FROM messages m
             LEFT JOIN user_flags u ON u.msg_uid = m.msg_uid
             WHERE m.is_spam = 1 OR COALESCE(u.folder_override, m.folder) = 'spam'",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        for row in rows.flatten() {
            let (uid, sender, spam_reason, eff_folder) = row;
            if matches!(eff_folder.as_str(), "trash" | "archive" | "sent") {
                continue;
            }
            if crate::brands::spam_reason_indicates_auth_failure(&spam_reason) {
                continue;
            }
            if crate::brands::sender_matches_exception(&sender, false, &pat_set) {
                to_promote.push(uid);
            }
        }
    }

    let promoted = to_promote.len();
    {
        let mut upsert = tx.prepare_cached(
            "INSERT INTO user_flags (msg_uid, is_starred, folder_override) VALUES (?1, 0, 'inbox')
             ON CONFLICT(msg_uid) DO UPDATE SET folder_override = 'inbox'",
        )?;
        for uid in to_promote {
            upsert.execute(params![uid])?;
        }
    }

    tx.commit()?;
    Ok(promoted)
}

/// Trust the sender of message `id` globally (unless the message failed DMARC/DKIM authentication),
/// returning the added exception pattern on success.
pub fn trust_sender_for_message(
    db_path: &Path,
    id: i64,
) -> rusqlite::Result<Result<String, &'static str>> {
    let conn = Connection::open(db_path)?;
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT sender, spam_reason FROM messages WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    drop(conn);

    let Some((sender, spam_reason)) = row else {
        return Ok(Err("notfound"));
    };
    if crate::brands::spam_reason_indicates_auth_failure(&spam_reason) {
        return Ok(Err("auth_failed"));
    }
    let Some(email) = crate::brands::extract_sender_email(&sender) else {
        return Ok(Err("invalid_sender"));
    };
    add_spam_exception(db_path, &email)?;
    Ok(Ok(email))
}

/// Remove `pattern` from `spam_exceptions` and restore `folder_override = NULL` on spam-flagged
/// messages that were promoted by `pattern` (and are not covered by another exception).
pub fn remove_spam_exception(db_path: &Path, pattern: &str) -> rusqlite::Result<()> {
    let mut conn = Connection::open(db_path)?;
    let tx = conn.transaction()?;
    tx.execute("DELETE FROM spam_exceptions WHERE pattern = ?1", params![pattern])?;

    let remaining: HashSet<String> = {
        let mut stmt = tx.prepare("SELECT pattern FROM spam_exceptions")?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<HashSet<_>>>()?;
        rows
    };

    let mut removed_set = HashSet::new();
    removed_set.insert(pattern.to_string());

    let mut to_clear = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT m.msg_uid, m.sender
             FROM messages m
             JOIN user_flags u ON u.msg_uid = m.msg_uid
             WHERE m.is_spam = 1 AND u.folder_override = 'inbox'",
        )?;
        for row in stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .flatten()
        {
            let (uid, sender) = row;
            if crate::brands::sender_matches_exception(&sender, false, &removed_set)
                && !crate::brands::sender_matches_exception(&sender, false, &remaining)
            {
                to_clear.push(uid);
            }
        }
    }

    {
        let mut clear =
            tx.prepare_cached("UPDATE user_flags SET folder_override = NULL WHERE msg_uid = ?1")?;
        for uid in to_clear {
            clear.execute(params![uid])?;
        }
    }

    tx.commit()?;
    Ok(())
}

/// Return all user-configured global blocked-sender patterns sorted alphabetically.
pub fn list_blocked_senders(db_path: &Path) -> rusqlite::Result<Vec<String>> {
    let conn = Connection::open(db_path)?;
    let mut stmt = conn.prepare("SELECT pattern FROM blocked_senders ORDER BY pattern ASC")?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Return all user-configured global blocked-sender patterns as a lookup set.
pub fn list_blocked_sender_set(db_path: &Path) -> rusqlite::Result<HashSet<String>> {
    Ok(list_blocked_senders(db_path)?.into_iter().collect())
}

/// Add a global blocked-sender `pattern` (normalized exact email or company domain), remove any
/// conflicting trusted-sender exception for the same pattern, and immediately move matching
/// non-trashed/non-sent messages to `spam`.
pub fn add_blocked_sender(db_path: &Path, pattern: &str) -> rusqlite::Result<usize> {
    let mut conn = Connection::open(db_path)?;
    let tx = conn.transaction()?;
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    tx.execute(
        "INSERT INTO blocked_senders (pattern, created_at) VALUES (?1, ?2)
         ON CONFLICT(pattern) DO UPDATE SET created_at = excluded.created_at",
        params![pattern, now],
    )?;
    tx.execute("DELETE FROM spam_exceptions WHERE pattern = ?1", params![pattern])?;

    let mut pat_set = HashSet::new();
    pat_set.insert(pattern.to_string());

    let mut to_block = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT m.msg_uid, m.sender, COALESCE(u.folder_override, m.folder)
             FROM messages m
             LEFT JOIN user_flags u ON u.msg_uid = m.msg_uid
             WHERE COALESCE(u.folder_override, m.folder) NOT IN ('spam', 'trash', 'sent')",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for row in rows.flatten() {
            let (uid, sender, _eff_folder) = row;
            if crate::brands::sender_matches_blocked(&sender, &pat_set) {
                to_block.push(uid);
            }
        }
    }

    let blocked_count = to_block.len();
    {
        let mut upsert = tx.prepare_cached(
            "INSERT INTO user_flags (msg_uid, is_starred, folder_override) VALUES (?1, 0, 'spam')
             ON CONFLICT(msg_uid) DO UPDATE SET folder_override = 'spam'",
        )?;
        for uid in to_block {
            upsert.execute(params![uid])?;
        }
    }

    tx.commit()?;
    Ok(blocked_count)
}

/// Block the sender of message `id` globally (refusing Sent messages), returning the added pattern.
pub fn block_sender_for_message(
    db_path: &Path,
    id: i64,
) -> rusqlite::Result<Result<String, &'static str>> {
    let conn = Connection::open(db_path)?;
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT sender, folder FROM messages WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    drop(conn);

    let Some((sender, folder)) = row else {
        return Ok(Err("notfound"));
    };
    if folder == "sent" {
        return Ok(Err("sent"));
    }
    let Some(email) = crate::brands::extract_sender_email(&sender) else {
        return Ok(Err("invalid_sender"));
    };
    add_blocked_sender(db_path, &email)?;
    Ok(Ok(email))
}

/// Remove `pattern` from `blocked_senders` and restore messages that were placed in Spam solely by
/// `pattern` (and are not covered by another remaining blocked-sender rule) back to Inbox.
pub fn remove_blocked_sender(db_path: &Path, pattern: &str) -> rusqlite::Result<()> {
    let mut conn = Connection::open(db_path)?;
    let tx = conn.transaction()?;
    tx.execute("DELETE FROM blocked_senders WHERE pattern = ?1", params![pattern])?;

    let remaining: HashSet<String> = {
        let mut stmt = tx.prepare("SELECT pattern FROM blocked_senders")?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<HashSet<_>>>()?;
        rows
    };

    let mut removed_set = HashSet::new();
    removed_set.insert(pattern.to_string());

    let mut to_clear_override = Vec::new();
    let mut to_unblock_indexed = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT m.msg_uid, m.sender, m.is_spam, m.spam_reason, u.folder_override
             FROM messages m
             LEFT JOIN user_flags u ON u.msg_uid = m.msg_uid
             WHERE (m.is_spam = 0 AND u.folder_override = 'spam')
                OR (m.is_spam = 1 AND m.spam_reason = 'Blocked sender')",
        )?;
        for row in stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)? != 0,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            })?
            .flatten()
        {
            let (uid, sender, is_spam, spam_reason, folder_override) = row;
            if crate::brands::sender_matches_blocked(&sender, &removed_set)
                && !crate::brands::sender_matches_blocked(&sender, &remaining)
            {
                if is_spam && spam_reason == "Blocked sender" {
                    to_unblock_indexed.push(uid.clone());
                }
                if folder_override.as_deref() == Some("spam") {
                    to_clear_override.push(uid);
                }
            }
        }
    }

    {
        let mut clear =
            tx.prepare_cached("UPDATE user_flags SET folder_override = NULL WHERE msg_uid = ?1")?;
        for uid in to_clear_override {
            clear.execute(params![uid])?;
        }
    }
    {
        let mut unblock = tx.prepare_cached(
            "UPDATE messages SET folder = 'inbox', is_spam = 0, spam_reason = '' WHERE msg_uid = ?1",
        )?;
        for uid in to_unblock_indexed {
            unblock.execute(params![uid])?;
        }
    }

    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ext_and_filetype_operators_match_exact_extensions() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("mbox_db_ext_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("mail.db");
        init_schema(&db_path).unwrap();

        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO messages
             (id, msg_uid, folder, subject, thread_key, sender, recipients, date_str, ts, snippet, body_text, has_attachments, attachment_names, is_spam, auth_verified, spam_reason, source_file, mbox_offset, mbox_length)
             VALUES
             (1, 'u1', 'inbox', 'Invoice', 'invoice', 'billing@acme.example', 'user@example.com', 'Dec 30', 100, '', '', 1, 'invoice.pdf report.docx', 0, 1, '', 'a.mbox', 0, 100),
             (2, 'u2', 'inbox', 'Contract', 'contract', 'legal@acme.example', 'user@example.com', 'Dec 30', 200, '', '', 1, 'contract.doc', 0, 0, '', 'a.mbox', 100, 100)",
            [],
        )
        .unwrap();
        drop(conn);

        let (pdf_rows, _) = list_messages(&db_path, "inbox", "ext:pdf", 1, 10).unwrap();
        assert_eq!(pdf_rows.len(), 1);
        assert_eq!(pdf_rows[0].id, 1);

        let (docx_rows, _) = list_messages(&db_path, "inbox", "filetype:.docx", 1, 10).unwrap();
        assert_eq!(docx_rows.len(), 1);
        assert_eq!(docx_rows[0].id, 1);

        let (doc_rows, _) = list_messages(&db_path, "inbox", "ext:doc", 1, 10).unwrap();
        assert_eq!(doc_rows.len(), 1);
        assert_eq!(doc_rows[0].id, 2);

        let (no_pdf, _) = list_messages(&db_path, "inbox", "-ext:pdf", 1, 10).unwrap();
        assert_eq!(no_pdf.len(), 1);
        assert_eq!(no_pdf[0].id, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spam_exceptions_add_remove_and_preserve_auth_failures() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("mbox_db_exc_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("mail.db");
        init_schema(&db_path).unwrap();

        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO messages
             (id, msg_uid, folder, subject, thread_key, sender, recipients, date_str, ts, snippet, body_text, has_attachments, attachment_names, is_spam, auth_verified, spam_reason, source_file, mbox_offset, mbox_length)
             VALUES
             (1, 'u1', 'spam', 'Promo', 'promo', 'Alert <news@company.example>', 'user@example.com', 'Dec 30', 100, '', '', 0, '', 1, 0, 'X-Spam-Flag: YES', 'a.mbox', 0, 100),
             (2, 'u2', 'spam', 'Spoof', 'spoof', 'Fake <news@company.example>', 'user@example.com', 'Dec 30', 200, '', '', 0, '', 1, 0, 'DMARC authentication failed (possible spoofing)', 'a.mbox', 100, 100),
             (3, 'u3', 'inbox', 'Deleted spam', 'del', 'Old <old@company.example>', 'user@example.com', 'Dec 30', 300, '', '', 0, '', 1, 0, 'X-Spam-Flag: YES', 'a.mbox', 200, 100)",
            [],
        )
        .unwrap();
        drop(conn);
        set_folder_override(&db_path, 3, "trash").unwrap();

        // Adding domain exception promotes u1 to inbox, leaves auth-failed u2 in spam, and leaves trashed u3 in trash
        let promoted = add_spam_exception(&db_path, "company.example").unwrap();
        assert_eq!(promoted, 1);
        assert_eq!(get_message_location(&db_path, 1).unwrap().unwrap().folder, "inbox");
        assert!(!get_message_location(&db_path, 1).unwrap().unwrap().is_spam);
        assert_eq!(get_message_location(&db_path, 2).unwrap().unwrap().folder, "spam");
        assert_eq!(get_message_location(&db_path, 3).unwrap().unwrap().folder, "trash");

        // Removing exception restores u1 back to spam without affecting u2 or u3
        remove_spam_exception(&db_path, "company.example").unwrap();
        assert_eq!(get_message_location(&db_path, 1).unwrap().unwrap().folder, "spam");
        assert!(get_message_location(&db_path, 1).unwrap().unwrap().is_spam);
        assert_eq!(get_message_location(&db_path, 3).unwrap().unwrap().folder, "trash");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn blocked_senders_add_remove_and_override_trust() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("mbox_db_blk_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("mail.db");
        init_schema(&db_path).unwrap();

        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO messages
             (id, msg_uid, folder, subject, thread_key, sender, recipients, date_str, ts, snippet, body_text, has_attachments, attachment_names, is_spam, auth_verified, spam_reason, source_file, mbox_offset, mbox_length)
             VALUES
             (1, 'b1', 'inbox', 'Deals', 'deals', 'Promo <promo@mail.noisy.example>', 'user@example.com', 'Dec 30', 100, '', '', 0, '', 0, 1, '', 'a.mbox', 0, 100),
             (2, 'b2', 'sent', 'Reply', 'reply', 'Me <me@noisy.example>', 'other@example.com', 'Dec 30', 200, '', '', 0, '', 0, 0, '', 'a.mbox', 100, 100),
             (3, 'b3', 'inbox', 'Trashed', 'tr', 'Promo <promo@mail.noisy.example>', 'user@example.com', 'Dec 30', 300, '', '', 0, '', 0, 1, '', 'a.mbox', 200, 100),
             (4, 'b4', 'spam', 'Indexed Blocked', 'ib', 'Promo <promo@mail.noisy.example>', 'user@example.com', 'Dec 30', 400, '', '', 0, '', 1, 0, 'Blocked sender', 'a.mbox', 300, 100)",
            [],
        )
        .unwrap();
        drop(conn);
        set_folder_override(&db_path, 3, "trash").unwrap();
        // Adding trust exception promotes b4 from spam to inbox; blocking then overrides trust and moves b1 & b4 to spam
        add_spam_exception(&db_path, "noisy.example").unwrap();
        assert_eq!(get_message_location(&db_path, 4).unwrap().unwrap().folder, "inbox");

        // Blocking removes conflicting trust exception, moves b1 & b4 to spam, leaves sent b2 & trashed b3 untouched
        let moved = add_blocked_sender(&db_path, "noisy.example").unwrap();
        assert_eq!(moved, 2);
        assert!(list_spam_exceptions(&db_path).unwrap().is_empty());
        assert_eq!(list_blocked_senders(&db_path).unwrap(), vec!["noisy.example"]);
        assert_eq!(get_message_location(&db_path, 1).unwrap().unwrap().folder, "spam");
        assert!(get_message_location(&db_path, 1).unwrap().unwrap().is_spam);
        assert_eq!(get_message_location(&db_path, 2).unwrap().unwrap().folder, "sent");
        assert_eq!(get_message_location(&db_path, 3).unwrap().unwrap().folder, "trash");

        // Sent message cannot be blocked via block_sender_for_message
        assert_eq!(block_sender_for_message(&db_path, 2).unwrap(), Err("sent"));

        // Removing block restores both override-blocked b1 and index-blocked b4 to inbox without touching trashed b3
        remove_blocked_sender(&db_path, "noisy.example").unwrap();
        assert_eq!(get_message_location(&db_path, 1).unwrap().unwrap().folder, "inbox");
        assert!(!get_message_location(&db_path, 1).unwrap().unwrap().is_spam);
        assert_eq!(get_message_location(&db_path, 4).unwrap().unwrap().folder, "inbox");
        assert!(!get_message_location(&db_path, 4).unwrap().unwrap().is_spam);
        assert_eq!(get_message_location(&db_path, 3).unwrap().unwrap().folder, "trash");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn permanent_delete_only_in_trash_and_persists_across_reindex() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("mbox_db_del_trash_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mbox_dir = dir.join("mbox");
        std::fs::create_dir_all(&mbox_dir).unwrap();
        let db_path = dir.join("mail.db");

        let mbox_content = concat!(
            "From MAILER-DAEMON Fri Dec 30 10:00:00 2026\r\n",
            "Delivered-To: user@example.com\r\n",
            "From: Alice <alice@example.com>\r\n",
            "To: user@example.com\r\n",
            "Subject: Keep this inbox mail\r\n",
            "Message-ID: <keep1@example.com>\r\n",
            "Date: Wed, 30 Dec 2026 10:00:00 +0100\r\n",
            "\r\n",
            "Keep body uniquealpha\r\n",
            "From MAILER-DAEMON Fri Dec 30 10:01:00 2026\r\n",
            "Delivered-To: user@example.com\r\n",
            "From: Bob <bob@example.com>\r\n",
            "To: user@example.com\r\n",
            "Subject: Delete me from trash\r\n",
            "Message-ID: <del1@example.com>\r\n",
            "Date: Wed, 30 Dec 2026 10:01:00 +0100\r\n",
            "\r\n",
            "Trash body uniquebeta\r\n",
            "From MAILER-DAEMON Fri Dec 30 10:02:00 2026\r\n",
            "Delivered-To: user@example.com\r\n",
            "From: Carol <carol@example.com>\r\n",
            "To: user@example.com\r\n",
            "Subject: Second trashed mail\r\n",
            "Message-ID: <del2@example.com>\r\n",
            "Date: Wed, 30 Dec 2026 10:02:00 +0100\r\n",
            "\r\n",
            "Trash body uniquegamma\r\n"
        );
        std::fs::write(mbox_dir.join("a.mbox"), mbox_content).unwrap();
        rebuild_index(&db_path, &[mbox_dir.clone()]).unwrap();

        let (rows, _) = list_messages(&db_path, "all", "", 1, 10).unwrap();
        assert_eq!(rows.len(), 3);
        let keep_id = rows.iter().find(|r| r.subject.contains("Keep")).unwrap().id;
        let del1_id = rows.iter().find(|r| r.subject.contains("Delete me")).unwrap().id;
        let del2_id = rows.iter().find(|r| r.subject.contains("Second")).unwrap().id;

        // Refuses deleting messages that are NOT in trash
        assert_eq!(delete_trashed_messages(&db_path, &[keep_id, del1_id]).unwrap(), 0);
        assert_eq!(batch_update_messages(&db_path, &[keep_id], "delete_forever").unwrap(), None);
        assert!(get_message_location(&db_path, keep_id).unwrap().is_some());

        // Move del1 and del2 to trash; permanently delete del1 (and try keep_id alongside it — keep_id must survive)
        set_folder_override(&db_path, del1_id, "trash").unwrap();
        set_folder_override(&db_path, del2_id, "trash").unwrap();
        assert_eq!(batch_update_messages(&db_path, &[keep_id, del1_id], "delete_forever").unwrap(), Some(1));
        assert!(get_message_location(&db_path, del1_id).unwrap().is_none());
        assert!(get_message_location(&db_path, keep_id).unwrap().is_some());
        // FTS search no longer returns deleted message
        assert_eq!(list_messages(&db_path, "all", "uniquebeta", 1, 10).unwrap().1, 0);

        // Empty Trash permanently removes del2 while keeping keep_id
        assert_eq!(empty_trash(&db_path).unwrap(), 1);
        assert!(get_message_location(&db_path, del2_id).unwrap().is_none());
        assert_eq!(get_counts(&db_path).unwrap().trash, 0);
        assert_eq!(get_counts(&db_path).unwrap().inbox, 1);

        // Reindexing honors deleted_messages tombstones so deleted mail never returns
        rebuild_index(&db_path, &[mbox_dir.clone()]).unwrap();
        let (after, total) = list_messages(&db_path, "all", "", 1, 10).unwrap();
        assert_eq!(total, 1);
        assert_eq!(after[0].subject, "Keep this inbox mail");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
