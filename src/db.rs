use crate::mbox::{discover_mbox_files, parse_for_index, read_raw_slice, scan_mbox_offsets};
use chrono::NaiveDate;
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use tracing::{info, warn};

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
    pub spam_reason: String,
    pub mbox_length: u64,
}

#[derive(Debug, Clone)]
pub struct MessageLocation {
    pub id: i64,
    pub folder: String,
    pub thread_key: String,
    pub is_starred: bool,
    pub is_spam: bool,
    pub spam_reason: String,
    pub source_file: String,
    pub mbox_offset: u64,
    pub mbox_length: u64,
}

#[derive(Debug, Clone)]
pub struct ThreadItem {
    pub id: i64,
    pub folder: String,
    pub sender: String,
    pub subject: String,
    pub date_str: String,
}

#[derive(Debug, Default, Clone)]
pub struct FolderCounts {
    pub inbox: i64,
    pub sent: i64,
    pub starred: i64,
    pub spam: i64,
    pub all: i64,
}

#[derive(Debug, Serialize)]
pub struct SuggestResponse {
    pub contacts: Vec<String>,
    pub messages: Vec<SuggestMessage>,
}

#[derive(Debug, Serialize)]
pub struct SuggestMessage {
    pub id: i64,
    pub subject: String,
    pub sender: String,
    pub date_str: String,
    pub folder: String,
}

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
        if !cols.contains("attachment_names") || !cols.contains("msg_uid") || !cols.contains("is_spam") {
            info!("Upgrading SQLite schema (search + flags + threads + spam detection)");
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
             (msg_uid, folder, subject, thread_key, sender, recipients, date_str, ts, snippet, body_text, has_attachments, attachment_names, is_spam, spam_reason, source_file, mbox_offset, mbox_length)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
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
                let parsed = parse_for_index(&raw, &path_str, offset, length);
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
            "spam" => {
                counts.spam = row.1;
            }
            _ => {
                counts.all += row.1;
            }
        }
    }
    counts.starred = conn.query_row(
        "SELECT COUNT(*) FROM messages m JOIN user_flags u ON u.msg_uid = m.msg_uid WHERE u.is_starred = 1",
        [],
        |r| r.get(0),
    )?;
    Ok(counts)
}

// ---------- Gmail Search Operator Parser ----------

#[derive(Debug, Default)]
struct ParsedSearch {
    from: Vec<String>,
    to: Vec<String>,
    subject: Vec<String>,
    filename: Vec<String>,
    after_ts: Option<i64>,
    before_ts: Option<i64>,
    has_attachment: bool,
    larger_bytes: Option<i64>,
    smaller_bytes: Option<i64>,
    in_folder: Option<String>,
    is_starred: Option<bool>,
    is_spam: Option<bool>,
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

fn parse_search_query(input: &str) -> ParsedSearch {
    let mut ps = ParsedSearch::default();
    for tok in tokenize_query(input) {
        if let Some(rest) = tok.strip_prefix('-') {
            let clean = unquote(rest);
            if !clean.is_empty() {
                ps.excludes.push(clean.to_lowercase());
            }
            continue;
        }

        if let Some((op, val_raw)) = tok.split_once(':') {
            let op_lc = op.to_ascii_lowercase();
            let val = unquote(val_raw);
            if !val.is_empty() {
                match op_lc.as_str() {
                    "from" => {
                        ps.from.push(val.to_lowercase());
                        continue;
                    }
                    "to" => {
                        ps.to.push(val.to_lowercase());
                        continue;
                    }
                    "subject" => {
                        ps.subject.push(val.to_lowercase());
                        continue;
                    }
                    "filename" => {
                        ps.filename.push(val.to_lowercase());
                        continue;
                    }
                    "after" => {
                        if let Some(ts) = parse_date_ts(&val, false) {
                            ps.after_ts = Some(ts);
                            continue;
                        }
                    }
                    "before" => {
                        if let Some(ts) = parse_date_ts(&val, true) {
                            ps.before_ts = Some(ts);
                            continue;
                        }
                    }
                    "has" => {
                        if val.eq_ignore_ascii_case("attachment")
                            || val.eq_ignore_ascii_case("attachments")
                        {
                            ps.has_attachment = true;
                            continue;
                        }
                    }
                    "larger" | "size" => {
                        if let Some(b) = parse_size_bytes(&val) {
                            ps.larger_bytes = Some(b);
                            continue;
                        }
                    }
                    "smaller" => {
                        if let Some(b) = parse_size_bytes(&val) {
                            ps.smaller_bytes = Some(b);
                            continue;
                        }
                    }
                    "in" => {
                        let f = val.to_ascii_lowercase();
                        if matches!(f.as_str(), "inbox" | "sent" | "all" | "starred" | "spam") {
                            ps.in_folder = Some(f);
                            continue;
                        }
                    }
                    "is" => match val.to_ascii_lowercase().as_str() {
                        "starred" => {
                            ps.is_starred = Some(true);
                            continue;
                        }
                        "spam" => {
                            ps.is_spam = Some(true);
                            continue;
                        }
                        _ => {}
                    },
                    _ => {}
                }
            }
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
        "inbox" | "sent" | "spam" => {
            vals.push(SqlValue::Text(effective_folder.to_string()));
            wheres.push(format!("COALESCE(u.folder_override, m.folder) = ?{}", vals.len()));
        }
        "starred" => {
            wheres.push("COALESCE(u.is_starred, 0) = 1".to_string());
        }
        _ => {
            // Like Gmail / Proton Mail, "All Mail" excludes Spam unless explicitly queried via is:spam
            if ps.is_spam != Some(true) {
                wheres.push("COALESCE(u.folder_override, m.folder) != 'spam'".to_string());
            }
        }
    }

    for v in &ps.from {
        vals.push(SqlValue::Text(format!("%{}%", v)));
        wheres.push(format!("LOWER(m.sender) LIKE ?{}", vals.len()));
    }
    for v in &ps.to {
        vals.push(SqlValue::Text(format!("%{}%", v)));
        wheres.push(format!("LOWER(m.recipients) LIKE ?{}", vals.len()));
    }
    for v in &ps.subject {
        vals.push(SqlValue::Text(format!("%{}%", v)));
        wheres.push(format!("LOWER(m.subject) LIKE ?{}", vals.len()));
    }
    for v in &ps.filename {
        vals.push(SqlValue::Text(format!("%{}%", v)));
        wheres.push(format!("LOWER(m.attachment_names) LIKE ?{}", vals.len()));
    }
    if let Some(ts) = ps.after_ts {
        vals.push(SqlValue::Integer(ts));
        wheres.push(format!("m.ts >= ?{}", vals.len()));
    }
    if let Some(ts) = ps.before_ts {
        vals.push(SqlValue::Integer(ts));
        wheres.push(format!("m.ts <= ?{}", vals.len()));
    }
    if ps.has_attachment {
        wheres.push("m.has_attachments = 1".to_string());
    }
    if let Some(sz) = ps.larger_bytes {
        vals.push(SqlValue::Integer(sz));
        wheres.push(format!("m.mbox_length >= ?{}", vals.len()));
    }
    if let Some(sz) = ps.smaller_bytes {
        vals.push(SqlValue::Integer(sz));
        wheres.push(format!("m.mbox_length <= ?{}", vals.len()));
    }
    if let Some(true) = ps.is_starred {
        wheres.push("COALESCE(u.is_starred, 0) = 1".to_string());
    }
    if let Some(true) = ps.is_spam {
        wheres.push("(COALESCE(u.folder_override, m.folder) = 'spam' OR (m.is_spam = 1 AND COALESCE(u.folder_override, '') != 'inbox'))".to_string());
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
                CASE WHEN u.folder_override = 'inbox' THEN 0 WHEN u.folder_override = 'spam' THEN 1 ELSE m.is_spam END,
                CASE WHEN u.folder_override = 'inbox' THEN '' WHEN u.folder_override = 'spam' AND m.spam_reason = '' THEN 'Manually moved to Spam' ELSE m.spam_reason END,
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
        spam_reason: r.get(10)?,
        mbox_length: r.get::<_, i64>(11)? as u64,
    })
}

pub fn get_message_location(db_path: &Path, id: i64) -> rusqlite::Result<Option<MessageLocation>> {
    let conn = Connection::open(db_path)?;
    conn.query_row(
        "SELECT m.id, COALESCE(u.folder_override, m.folder), m.thread_key,
                COALESCE(u.is_starred, 0),
                CASE WHEN u.folder_override = 'inbox' THEN 0 WHEN u.folder_override = 'spam' THEN 1 ELSE m.is_spam END,
                CASE WHEN u.folder_override = 'inbox' THEN '' WHEN u.folder_override = 'spam' AND m.spam_reason = '' THEN 'Manually moved to Spam' ELSE m.spam_reason END,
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
                spam_reason: r.get(5)?,
                source_file: r.get(6)?,
                mbox_offset: r.get::<_, i64>(7)? as u64,
                mbox_length: r.get::<_, i64>(8)? as u64,
            })
        },
    )
    .optional()
}

pub fn get_thread_messages(
    db_path: &Path,
    thread_key: &str,
) -> rusqlite::Result<Vec<ThreadItem>> {
    if thread_key.trim().is_empty() {
        return Ok(Vec::new());
    }
    let conn = Connection::open(db_path)?;
    let mut stmt = conn.prepare(
        "SELECT id, folder, sender, subject, date_str
         FROM messages
         WHERE thread_key = ?1
         ORDER BY ts ASC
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

/// Move a message between `inbox` and `spam` (persisted across reindexes via `user_flags.folder_override`).
pub fn set_folder_override(
    db_path: &Path,
    id: i64,
    folder: &str,
) -> rusqlite::Result<Option<String>> {
    if !matches!(folder, "inbox" | "spam") {
        return Ok(None);
    }
    let conn = Connection::open(db_path)?;
    let uid: Option<String> = conn
        .query_row("SELECT msg_uid FROM messages WHERE id = ?1", params![id], |r| {
            r.get(0)
        })
        .optional()?;
    let Some(uid) = uid else {
        return Ok(None);
    };
    conn.execute(
        "INSERT INTO user_flags (msg_uid, is_starred, folder_override) VALUES (?1, 0, ?2)
         ON CONFLICT(msg_uid) DO UPDATE SET folder_override = excluded.folder_override",
        params![uid, folder],
    )?;
    Ok(Some(folder.to_string()))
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
            "SELECT m.id, m.subject, m.sender, m.date_str, m.folder
             FROM messages_fts f
             JOIN messages m ON m.id = f.rowid
             WHERE messages_fts MATCH ?1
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
