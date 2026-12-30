use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, Local, Utc};
use mail_parser::{Address, MessageParser, MimeHeaders};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct IndexedMessage {
    pub msg_uid: String,
    pub folder: String,
    pub subject: String,
    pub thread_key: String,
    pub sender: String,
    pub recipients: String,
    pub date_str: String,
    pub ts: i64,
    pub snippet: String,
    pub body_text: String,
    pub has_attachments: bool,
    pub attachment_names: String,
    pub is_starred_header: bool,
    pub is_spam: bool,
    pub spam_reason: String,
    pub source_file: String,
    pub mbox_offset: u64,
    pub mbox_length: u64,
}

#[derive(Debug, Clone)]
pub struct AttachmentInfo {
    pub index: usize,
    pub filename: String,
    pub content_type: String,
    pub size: usize,
}

#[derive(Debug)]
pub struct RenderedMessage {
    pub subject: String,
    pub sender: String,
    pub recipients: String,
    pub cc: String,
    pub date_str: String,
    pub plain_text: String,
    pub html_body: Option<String>,
    pub attachments: Vec<AttachmentInfo>,
}

#[derive(Debug)]
pub struct AttachmentPayload {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
}

/// Discover all `.mbox` files in a directory (sorted) or return a single `.mbox` file.
pub fn discover_mbox_files(path: &Path) -> io::Result<Vec<PathBuf>> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    if !path.is_dir() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_file() {
            if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                if ext.eq_ignore_ascii_case("mbox") {
                    files.push(p);
                }
            }
        }
    }
    files.sort();
    Ok(files)
}

/// Stream `(byte_offset, byte_length)` for each message inside an `.mbox` file with O(1) memory.
pub fn scan_mbox_offsets<F>(path: &Path, mut on_message: F) -> io::Result<usize>
where
    F: FnMut(u64, u64) -> io::Result<()>,
{
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut buf = Vec::with_capacity(4096);
    let mut pos: u64 = 0;
    let mut msg_start: Option<u64> = None;
    let mut count = 0usize;

    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            if let Some(start) = msg_start {
                if pos > start {
                    on_message(start, pos - start)?;
                    count += 1;
                }
            }
            break;
        }
        if buf.starts_with(b"From ") {
            if let Some(start) = msg_start {
                if pos > start {
                    on_message(start, pos - start)?;
                    count += 1;
                }
            }
            msg_start = Some(pos + n as u64);
        }
        pos += n as u64;
    }

    Ok(count)
}

/// Read the raw RFC 5322 bytes of a single message from an `.mbox` file in O(1) time.
pub fn read_raw_slice(path: &Path, offset: u64, length: u64) -> io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; length as usize];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

/// Classify a message into `(folder, is_starred, is_spam, spam_reason)` without needing a hardcoded address list.
/// High-confidence spam on inbound messages is routed directly to the `spam` folder (like Gmail / Proton Mail).
pub fn classify_headers(raw: &[u8]) -> (String, bool, bool, String) {
    let header_end = find_header_end(raw);
    let header_bytes = &raw[..header_end];
    let header_str = String::from_utf8_lossy(header_bytes);

    let mut received_count = 0usize;
    let mut has_delivery_header = false;
    let mut gmail_labels: Option<String> = None;
    let mut high_conf_spam = false;
    let mut spam_reasons: Vec<String> = Vec::new();

    for line in unfold_headers(&header_str) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name_lc = name.trim().to_ascii_lowercase();
        let val = value.trim();
        let val_lc = val.to_ascii_lowercase();

        match name_lc.as_str() {
            "x-gmail-labels" => {
                gmail_labels = Some(val.to_string());
            }
            "delivered-to" | "x-original-to" | "return-path" => {
                if !val.is_empty() {
                    has_delivery_header = true;
                }
            }
            "x-pm-spamscore" => {
                if !val.is_empty() {
                    has_delivery_header = true;
                }
                if let Ok(score) = val.parse::<f64>() {
                    if score >= 10.0 {
                        high_conf_spam = true;
                        spam_reasons.push(format!("High Proton spam score ({:.0})", score));
                    } else if score >= 6.0 {
                        spam_reasons.push(format!("Elevated Proton spam score ({:.1})", score));
                    }
                }
            }
            "x-pm-spam-action" => {
                if val_lc == "spam" {
                    high_conf_spam = true;
                    spam_reasons.push("Marked as spam by Proton Mail".to_string());
                }
            }
            "x-pm-spam" => {
                if val_lc == "true" || val_lc == "yes" || val_lc == "1" {
                    high_conf_spam = true;
                    spam_reasons.push("Flagged as spam by Proton Mail".to_string());
                }
            }
            "x-spam-flag" => {
                if val_lc.starts_with("yes") {
                    high_conf_spam = true;
                    spam_reasons.push("Flagged as spam (X-Spam-Flag: YES)".to_string());
                }
            }
            "x-spam-status" => {
                if val_lc.starts_with("yes") {
                    high_conf_spam = true;
                    spam_reasons.push("Flagged as spam (X-Spam-Status: Yes)".to_string());
                }
            }
            "x-spam-score" => {
                if let Ok(score) = val.parse::<f64>() {
                    if score >= 8.0 {
                        high_conf_spam = true;
                        spam_reasons.push(format!("High spam score ({:.1})", score));
                    } else if score >= 5.0 {
                        spam_reasons.push(format!("Elevated spam score ({:.1})", score));
                    }
                }
            }
            "x-spam-level" => {
                let stars = val.chars().filter(|&c| c == '*').count();
                if stars >= 8 {
                    high_conf_spam = true;
                    spam_reasons.push(format!("High spam level ({} stars)", stars));
                } else if stars >= 5 {
                    spam_reasons.push(format!("Elevated spam level ({} stars)", stars));
                }
            }
            "authentication-results" => {
                if !val.is_empty() {
                    has_delivery_header = true;
                }
                if val_lc.contains("dmarc=reject")
                    || (val_lc.contains("dmarc=fail") && val_lc.contains("spf=fail"))
                {
                    high_conf_spam = true;
                    spam_reasons.push("DMARC & SPF authentication failed (likely spoofing)".to_string());
                } else if val_lc.contains("dmarc=fail") {
                    spam_reasons.push("DMARC authentication failed (possible spoofing)".to_string());
                } else if val_lc.contains("spf=fail") && val_lc.contains("dkim=fail") {
                    high_conf_spam = true;
                    spam_reasons.push("SPF and DKIM verification failed".to_string());
                }
            }
            "x-pm-origin" => {
                if val_lc == "external" {
                    has_delivery_header = true;
                }
            }
            "received" => {
                received_count += 1;
            }
            _ => {}
        }
    }

    let mut starred = false;
    let mut folder_override = None;
    if let Some(labels) = gmail_labels {
        let parts: Vec<String> = labels
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .collect();
        starred = parts.iter().any(|l| l == "starred");
        if parts.iter().any(|l| l == "spam") {
            high_conf_spam = true;
            spam_reasons.push("Labeled as Spam".to_string());
        }
        if parts.iter().any(|l| l == "sent") {
            folder_override = Some("sent".to_string());
        } else if parts.iter().any(|l| l == "inbox") {
            folder_override = Some("inbox".to_string());
        }
    }

    let mut folder = folder_override.unwrap_or_else(|| {
        if has_delivery_header || received_count >= 2 {
            "inbox".to_string()
        } else {
            "sent".to_string()
        }
    });

    // Sent messages shouldn't be moved or flagged by inbound heuristics
    if folder == "sent" {
        spam_reasons.clear();
    } else if high_conf_spam {
        // Move confident spam directly out of Inbox into the Spam folder
        folder = "spam".to_string();
    }

    let is_spam = !spam_reasons.is_empty();
    let spam_reason = spam_reasons.join(" • ");
    (folder, starred, is_spam, spam_reason)
}

fn find_header_end(raw: &[u8]) -> usize {
    for i in 0..raw.len() {
        if raw[i..].starts_with(b"\r\n\r\n") {
            return i;
        }
        if raw[i..].starts_with(b"\n\n") {
            return i;
        }
    }
    raw.len().min(64 * 1024)
}

fn unfold_headers(header_str: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for raw_line in header_str.lines() {
        let line = raw_line.trim_end_matches('\r');
        if (line.starts_with(' ') || line.starts_with('\t')) && !lines.is_empty() {
            if let Some(last) = lines.last_mut() {
                last.push(' ');
                last.push_str(line.trim());
            }
        } else if !line.is_empty() {
            lines.push(line.to_string());
        }
    }
    lines
}

fn format_address(addr: Option<&Address<'_>>) -> String {
    let Some(addr) = addr else {
        return String::new();
    };
    let mut parts = Vec::new();
    for a in addr.iter() {
        match (a.name(), a.address()) {
            (Some(name), Some(email)) if !name.is_empty() => {
                parts.push(format!("{} <{}>", name.trim(), email.trim()));
            }
            (_, Some(email)) => parts.push(email.trim().to_string()),
            (Some(name), None) => parts.push(name.trim().to_string()),
            (None, None) => {}
        }
    }
    parts.join(", ")
}

fn format_timestamp(ts: i64) -> String {
    if ts == 0 {
        return String::new();
    }
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|dt| dt.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_default()
}

/// Normalize subject into a thread grouping key (strips Re:, Fwd:, Aw:, Tr:, etc.).
pub fn normalize_thread_key(subject: &str) -> String {
    let mut s = subject.trim();
    loop {
        let lower = s.to_ascii_lowercase();
        let stripped = if lower.starts_with("re:") {
            Some(&s[3..])
        } else if lower.starts_with("fwd:") {
            Some(&s[4..])
        } else if lower.starts_with("fw:") {
            Some(&s[3..])
        } else if lower.starts_with("aw:") {
            Some(&s[3..])
        } else if lower.starts_with("tr:") {
            Some(&s[3..])
        } else {
            None
        };
        match stripped {
            Some(rest) => s = rest.trim_start(),
            None => break,
        }
    }
    collapse_whitespace(&s.to_lowercase())
}

fn stable_hash_uid(ts: i64, sender: &str, subject: &str, len: u64) -> String {
    let mut h: u64 = 14695981039346656037;
    for chunk in [
        ts.to_le_bytes().as_slice(),
        sender.as_bytes(),
        subject.as_bytes(),
        len.to_le_bytes().as_slice(),
    ] {
        for &b in chunk {
            h ^= b as u64;
            h = h.wrapping_mul(1099511628211);
        }
    }
    format!("hash:{:016x}", h)
}

/// Strip HTML tags into clean searchable plain text.
pub fn strip_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() / 2);
    let mut in_tag = false;
    let mut in_skip_block = false;
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let lower_bytes = lower.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if !in_skip_block
            && (lower_bytes[i..].starts_with(b"<script")
                || lower_bytes[i..].starts_with(b"<style"))
        {
            in_skip_block = true;
            i += 6;
            continue;
        }
        if in_skip_block {
            if lower_bytes[i..].starts_with(b"</script>") {
                in_skip_block = false;
                i += 9;
                continue;
            }
            if lower_bytes[i..].starts_with(b"</style>") {
                in_skip_block = false;
                i += 8;
                continue;
            }
            i += 1;
            continue;
        }

        let ch = input[i..].chars().next().unwrap_or(' ');
        let step = ch.len_utf8();
        match ch {
            '<' => {
                in_tag = true;
                out.push(' ');
            }
            '>' => {
                in_tag = false;
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
        i += step;
    }

    collapse_whitespace(&decode_basic_entities(&out))
}

fn decode_basic_entities(s: &str) -> String {
    s.replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = true;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out.trim().to_string()
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

/// Parse a raw message slice into an `IndexedMessage` ready for SQLite FTS5 insertion.
pub fn parse_for_index(
    raw: &[u8],
    source_file: &str,
    mbox_offset: u64,
    mbox_length: u64,
) -> IndexedMessage {
    let (folder, is_starred_header, is_spam, spam_reason) = classify_headers(raw);
    let parser = MessageParser::default();

    let Some(msg) = parser.parse(raw) else {
        return IndexedMessage {
            msg_uid: stable_hash_uid(0, "", source_file, mbox_offset),
            folder,
            subject: "(Unparseable message)".to_string(),
            thread_key: String::new(),
            sender: String::new(),
            recipients: String::new(),
            date_str: String::new(),
            ts: 0,
            snippet: String::new(),
            body_text: String::new(),
            has_attachments: false,
            attachment_names: String::new(),
            is_starred_header,
            is_spam,
            spam_reason,
            source_file: source_file.to_string(),
            mbox_offset,
            mbox_length,
        };
    };

    let subject = msg
        .subject()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("(No subject)")
        .to_string();
    let thread_key = normalize_thread_key(&subject);
    let sender = format_address(msg.from());
    let recipients = format_address(msg.to());
    let ts = msg.date().map(|d| d.to_timestamp()).unwrap_or(0);
    let date_str = format_timestamp(ts);

    let msg_uid = msg
        .message_id()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| stable_hash_uid(ts, &sender, &subject, mbox_length));

    let plain = msg
        .body_text(0)
        .map(|s| s.into_owned())
        .unwrap_or_default();
    let body_text = if !plain.trim().is_empty() {
        collapse_whitespace(&plain)
    } else if let Some(html) = msg.body_html(0) {
        strip_html(&html)
    } else {
        String::new()
    };

    let snippet = truncate_chars(&body_text, 150);
    let indexed_body = truncate_chars(&body_text, 50_000);

    let mut att_names = Vec::new();
    let mut has_attachments = false;
    for a in msg.attachments() {
        if let Some(name) = a.attachment_name() {
            let clean = name.trim();
            if !clean.is_empty() {
                att_names.push(clean.to_string());
            }
            has_attachments = true;
        } else if a.content_id().is_none() {
            has_attachments = true;
        }
    }

    IndexedMessage {
        msg_uid,
        folder,
        subject,
        thread_key,
        sender,
        recipients,
        date_str,
        ts,
        snippet,
        body_text: indexed_body,
        has_attachments,
        attachment_names: att_names.join(" "),
        is_starred_header,
        is_spam,
        spam_reason,
        source_file: source_file.to_string(),
        mbox_offset,
        mbox_length,
    }
}

/// Parse a raw message on demand for rendering in the web viewer (resolves inline `cid:` images).
pub fn parse_for_view(raw: &[u8]) -> RenderedMessage {
    let parser = MessageParser::default();
    let Some(msg) = parser.parse(raw) else {
        return RenderedMessage {
            subject: "(Unparseable message)".to_string(),
            sender: String::new(),
            recipients: String::new(),
            cc: String::new(),
            date_str: String::new(),
            plain_text: String::from_utf8_lossy(raw).into_owned(),
            html_body: None,
            attachments: Vec::new(),
        };
    };

    let subject = msg
        .subject()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("(No subject)")
        .to_string();
    let sender = format_address(msg.from());
    let recipients = format_address(msg.to());
    let cc = format_address(msg.cc());
    let ts = msg.date().map(|d| d.to_timestamp()).unwrap_or(0);
    let date_str = format_timestamp(ts);

    let plain_text = msg
        .body_text(0)
        .map(|s| s.into_owned())
        .unwrap_or_default();

    let mut cid_map: HashMap<String, String> = HashMap::new();
    let mut attachments = Vec::new();

    for (idx, part) in msg.attachments().enumerate() {
        let ctype = part
            .content_type()
            .map(|ct| match ct.subtype() {
                Some(sub) => format!("{}/{}", ct.ctype(), sub),
                None => ct.ctype().to_string(),
            })
            .unwrap_or_else(|| "application/octet-stream".to_string());

        let contents = part.contents();
        if let Some(cid) = part.content_id() {
            let clean_cid = cid.trim().trim_matches(|c| c == '<' || c == '>');
            if !clean_cid.is_empty() && !contents.is_empty() {
                cid_map.insert(
                    clean_cid.to_string(),
                    format!("data:{};base64,{}", ctype, B64.encode(contents)),
                );
            }
        }

        let filename = part
            .attachment_name()
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("attachment_{}", idx + 1));

        attachments.push(AttachmentInfo {
            index: idx,
            filename,
            content_type: ctype,
            size: contents.len(),
        });
    }

    let html_body = msg.body_html(0).map(|h| {
        let mut s = h.into_owned();
        for (cid, data_uri) in &cid_map {
            s = s.replace(&format!("cid:{}", cid), data_uri);
        }
        s
    });

    RenderedMessage {
        subject,
        sender,
        recipients,
        cc,
        date_str,
        plain_text,
        html_body,
        attachments,
    }
}

/// Extract a single attachment payload by index from raw message bytes.
pub fn extract_attachment(raw: &[u8], target_idx: usize) -> Option<AttachmentPayload> {
    let parser = MessageParser::default();
    let msg = parser.parse(raw)?;
    let part = msg.attachments().nth(target_idx)?;

    let ctype = part
        .content_type()
        .map(|ct| match ct.subtype() {
            Some(sub) => format!("{}/{}", ct.ctype(), sub),
            None => ct.ctype().to_string(),
        })
        .unwrap_or_else(|| "application/octet-stream".to_string());

    let filename = part
        .attachment_name()
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("attachment_{}", target_idx + 1));

    Some(AttachmentPayload {
        filename,
        content_type: ctype,
        data: part.contents().to_vec(),
    })
}

fn is_remote_url(val: &str) -> bool {
    let t = val.trim().to_ascii_lowercase();
    t.starts_with("http://")
        || t.starts_with("https://")
        || t.starts_with("//")
        || t.starts_with("ftp://")
}

/// Neutralize remote URLs (`href`, `src`, `srcset`, `action`, `background`) inside HTML tags
/// for suspected spam / phishing messages so links cannot be clicked or navigated.
pub fn disable_remote_urls_html(html: &str) -> String {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + 128);
    let mut i = 0;

    while i < len {
        if bytes[i] != b'<' {
            let start = i;
            while i < len && bytes[i] != b'<' {
                i += 1;
            }
            out.push_str(&html[start..i]);
            continue;
        }

        // Handle HTML comments <!-- ... --> verbatim
        if html[i..].starts_with("<!--") {
            if let Some(rel_end) = html[i + 4..].find("-->") {
                let end = i + 4 + rel_end + 3;
                out.push_str(&html[i..end]);
                i = end;
                continue;
            }
        }

        // Copy opening '<' and tag name
        out.push('<');
        i += 1;
        let tag_start = i;
        while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/' {
            i += 1;
        }
        out.push_str(&html[tag_start..i]);

        // Process attributes until '>'
        while i < len && bytes[i] != b'>' {
            // Preserve whitespace and '/'
            let ws_start = i;
            while i < len && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
                i += 1;
            }
            out.push_str(&html[ws_start..i]);
            if i >= len || bytes[i] == b'>' {
                break;
            }

            // Attribute name
            let name_start = i;
            while i < len
                && !bytes[i].is_ascii_whitespace()
                && bytes[i] != b'='
                && bytes[i] != b'>'
                && bytes[i] != b'/'
            {
                i += 1;
            }
            let attr_name = &html[name_start..i];

            let eq_ws_start = i;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= len || bytes[i] != b'=' {
                out.push_str(attr_name);
                out.push_str(&html[eq_ws_start..i]);
                continue;
            }
            // Skip '=' and trailing whitespace
            i += 1;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }

            // Attribute value (quoted or unquoted)
            let (raw_val_slice, inner_val) = if i < len && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                let v_start = i;
                i += 1;
                let inner_start = i;
                while i < len && bytes[i] != quote {
                    i += 1;
                }
                let inner_end = i;
                if i < len {
                    i += 1; // closing quote
                }
                (&html[v_start..i], &html[inner_start..inner_end])
            } else {
                let v_start = i;
                while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                (&html[v_start..i], &html[v_start..i])
            };

            let name_lc = attr_name.to_ascii_lowercase();
            let is_url_attr = matches!(
                name_lc.as_str(),
                "href" | "src" | "srcset" | "action" | "background" | "poster"
            );

            if is_url_attr && is_remote_url(inner_val) {
                out.push_str("data-blocked-");
                out.push_str(&name_lc);
                out.push('=');
                out.push_str(raw_val_slice);
                if name_lc == "href" {
                    out.push_str(" title=\"Blocked remote URL (spam protection)\"");
                }
            } else {
                out.push_str(attr_name);
                out.push('=');
                out.push_str(raw_val_slice);
            }
        }

        if i < len && bytes[i] == b'>' {
            out.push('>');
            i += 1;
        }
    }

    out
}

/// Defang remote URLs in plain text for suspected spam messages (`https://` -> `hxxps://`).
pub fn defang_plain_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i..].starts_with(b"https://") {
            out.push_str("hxxps://");
            i += 8;
        } else if bytes[i..].starts_with(b"http://") {
            out.push_str("hxxp://");
            i += 7;
        } else {
            let ch = text[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}
