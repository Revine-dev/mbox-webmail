//! Streaming RFC 5322 / `.mbox` parser, phishing/spam heuristics, and HTML defanging.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, Local, Utc};
use mail_parser::{Address, Message, MessageParser, MimeHeaders};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Security or diagnostic header summary chip shown in the message header inspector.
#[derive(Debug, Clone, Serialize)]
pub struct HeaderHighlight {
    pub label: String,
    pub value: String,
    pub tone: String,
}

/// Extracted metadata, search text, spam analysis, and byte offset for indexing a message.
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
    pub auth_verified: bool,
    pub spam_reason: String,
    pub source_file: String,
    pub mbox_offset: u64,
    pub mbox_length: u64,
}

/// Lightweight descriptor for an email attachment shown in the viewer UI.
#[derive(Debug, Clone)]
pub struct AttachmentInfo {
    pub index: usize,
    pub filename: String,
    pub content_type: String,
    pub size: usize,
}

/// Parsed email bodies (`plain_text` and optional `html_body`) and attachment list.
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

/// Decoded attachment bytes and headers served on download.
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

struct HeaderSignals {
    folder: String,
    starred: bool,
    high_conf_spam: bool,
    base_score: u32,
    reasons: Vec<String>,
    dmarc_pass: bool,
    auth_failed: bool,
    dkim_pass_domains: Vec<String>,
}

fn has_auth_token(s: &str, tok: &str) -> bool {
    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '=' && c != '-' && c != '_')
        .any(|w| w == tok)
}

fn extract_dkim_header_domains(clause: &str, out: &mut Vec<String>) {
    for part in clause.split_whitespace() {
        if let Some(d) = part.strip_prefix("header.d=") {
            let clean = d.trim_matches(|c: char| c == ';' || c == '"' || c == '\'').trim_end_matches('.');
            if !clean.is_empty() {
                out.push(clean.to_string());
            }
        } else if let Some(i_val) = part.strip_prefix("header.i=") {
            if let Some((_, d)) = i_val.rsplit_once('@') {
                let clean = d.trim_matches(|c: char| c == ';' || c == '"' || c == '\'').trim_end_matches('.');
                if !clean.is_empty() {
                    out.push(clean.to_string());
                }
            }
        }
    }
}

fn sender_email_domain(sender: &str) -> Option<String> {
    let first = sender.split(',').next()?.trim();
    let addr = if let Some((_, after)) = first.rsplit_once('<') {
        after.split('>').next().unwrap_or("").trim()
    } else {
        first
    };
    let (_, dom) = addr.rsplit_once('@')?;
    let clean = dom.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn classify_headers_detailed(raw: &[u8]) -> HeaderSignals {
    let header_end = find_header_end(raw);
    let header_bytes = &raw[..header_end];
    let header_str = String::from_utf8_lossy(header_bytes);

    let mut received_count = 0usize;
    let mut has_delivery_header = false;
    let mut gmail_labels: Option<String> = None;
    let mut high_conf_spam = false;
    let mut base_score = 0u32;
    let mut spam_reasons: Vec<String> = Vec::new();
    let mut dmarc_pass = false;
    let mut auth_failed = false;
    let mut dkim_pass_domains: Vec<String> = Vec::new();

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
                        base_score += 10;
                        spam_reasons.push(format!("High Proton spam score ({:.0})", score));
                    } else if score >= 6.0 {
                        base_score += 6;
                        spam_reasons.push(format!("Elevated Proton spam score ({:.1})", score));
                    }
                }
            }
            "x-pm-spam-action" => {
                if val_lc == "spam" {
                    high_conf_spam = true;
                    base_score += 10;
                    spam_reasons.push("Marked as spam by Proton Mail".to_string());
                }
            }
            "x-pm-spam" => {
                if val_lc == "true" || val_lc == "yes" || val_lc == "1" {
                    high_conf_spam = true;
                    base_score += 10;
                    spam_reasons.push("Flagged as spam by Proton Mail".to_string());
                }
            }
            "x-spam-flag" => {
                if val_lc.starts_with("yes") {
                    high_conf_spam = true;
                    base_score += 10;
                    spam_reasons.push("Flagged as spam (X-Spam-Flag: YES)".to_string());
                }
            }
            "x-spam-status" => {
                if val_lc.starts_with("yes") {
                    high_conf_spam = true;
                    base_score += 10;
                    spam_reasons.push("Flagged as spam (X-Spam-Status: Yes)".to_string());
                }
            }
            "x-spam-score" => {
                if let Ok(score) = val.parse::<f64>() {
                    if score >= 8.0 {
                        high_conf_spam = true;
                        base_score += 10;
                        spam_reasons.push(format!("High spam score ({:.1})", score));
                    } else if score >= 5.0 {
                        base_score += 6;
                        spam_reasons.push(format!("Elevated spam score ({:.1})", score));
                    }
                }
            }
            "x-spam-level" => {
                let stars = val.chars().filter(|&c| c == '*').count();
                if stars >= 8 {
                    high_conf_spam = true;
                    base_score += 10;
                    spam_reasons.push(format!("High spam level ({} stars)", stars));
                } else if stars >= 5 {
                    base_score += 6;
                    spam_reasons.push(format!("Elevated spam level ({} stars)", stars));
                }
            }
            "authentication-results" => {
                if !val.is_empty() {
                    has_delivery_header = true;
                }
                for clause in val_lc.split(';') {
                    if has_auth_token(clause, "dmarc=pass") {
                        dmarc_pass = true;
                    }
                    if has_auth_token(clause, "dmarc=fail")
                        || has_auth_token(clause, "dmarc=reject")
                        || has_auth_token(clause, "dkim=fail")
                    {
                        auth_failed = true;
                    }
                    if has_auth_token(clause, "dkim=pass") {
                        extract_dkim_header_domains(clause, &mut dkim_pass_domains);
                    }
                }
                if val_lc.contains("dmarc=reject")
                    || (val_lc.contains("dmarc=fail") && val_lc.contains("spf=fail"))
                {
                    high_conf_spam = true;
                    base_score += 10;
                    spam_reasons.push("DMARC & SPF authentication failed (likely spoofing)".to_string());
                } else if val_lc.contains("dmarc=fail") {
                    base_score += 6;
                    spam_reasons.push("DMARC authentication failed (possible spoofing)".to_string());
                } else if val_lc.contains("spf=fail") && val_lc.contains("dkim=fail") {
                    high_conf_spam = true;
                    base_score += 10;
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
            base_score += 10;
            spam_reasons.push("Labeled as Spam".to_string());
        }
        if parts.iter().any(|l| l == "sent") {
            folder_override = Some("sent".to_string());
        } else if parts.iter().any(|l| l == "inbox") {
            folder_override = Some("inbox".to_string());
        }
    }

    let folder = folder_override.unwrap_or_else(|| {
        if has_delivery_header || received_count >= 2 {
            "inbox".to_string()
        } else {
            "sent".to_string()
        }
    });

    if folder == "sent" {
        spam_reasons.clear();
        high_conf_spam = false;
        base_score = 0;
    }

    HeaderSignals {
        folder,
        starred,
        high_conf_spam,
        base_score,
        reasons: spam_reasons,
        dmarc_pass,
        auth_failed,
        dkim_pass_domains,
    }
}

/// Classify a message into `(folder, is_starred, is_spam, spam_reason)` without needing a hardcoded address list.
/// High-confidence spam on inbound messages is routed directly to the `spam` folder (like Gmail / Proton Mail).
#[cfg(test)]
pub fn classify_headers(raw: &[u8]) -> (String, bool, bool, String) {
    let sig = classify_headers_detailed(raw);
    let mut folder = sig.folder;
    if folder != "sent" && sig.high_conf_spam {
        folder = "spam".to_string();
    }
    let is_spam = !sig.reasons.is_empty();
    (folder, sig.starred, is_spam, sig.reasons.join(" • "))
}

/// Extract raw RFC 5322 headers for the "View headers" inspector.
pub fn extract_raw_headers(raw: &[u8]) -> String {
    let end = find_header_end(raw);
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

/// Extract highlighted security/diagnostic header entries for the "View headers" panel.
pub fn summarize_headers(raw: &[u8]) -> Vec<HeaderHighlight> {
    let end = find_header_end(raw);
    let header_str = String::from_utf8_lossy(&raw[..end]);
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for line in unfold_headers(&header_str) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let key = name.trim().to_ascii_lowercase();
        let val = value.trim();
        if val.is_empty() {
            continue;
        }
        let (label, tone) = match key.as_str() {
            "return-path" => ("Return-Path", "neutral"),
            "reply-to" => ("Reply-To", "neutral"),
            "authentication-results" => {
                let lc = val.to_ascii_lowercase();
                let t = if lc.contains("fail") || lc.contains("reject") || lc.contains("softfail") {
                    "bad"
                } else if lc.contains("pass") {
                    "ok"
                } else {
                    "neutral"
                };
                ("Authentication-Results", t)
            }
            "received-spf" => {
                let lc = val.to_ascii_lowercase();
                let t = if lc.starts_with("fail") || lc.starts_with("softfail") {
                    "bad"
                } else if lc.starts_with("pass") {
                    "ok"
                } else {
                    "neutral"
                };
                ("Received-SPF", t)
            }
            "x-pm-spamscore" => {
                let t = match val.parse::<f64>() {
                    Ok(s) if s >= 6.0 => "bad",
                    Ok(_) => "ok",
                    Err(_) => "neutral",
                };
                ("X-Pm-Spamscore", t)
            }
            "x-spam-status" | "x-spam-flag" => {
                let t = if val.to_ascii_lowercase().starts_with("yes") {
                    "bad"
                } else {
                    "ok"
                };
                (name.trim(), t)
            }
            "message-id" => ("Message-ID", "neutral"),
            _ => continue,
        };
        if seen.insert(label.to_string()) {
            out.push(HeaderHighlight {
                label: label.to_string(),
                value: val.to_string(),
                tone: tone.to_string(),
            });
        }
    }
    out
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

struct BrandRule {
    label: &'static str,
    keywords: &'static [&'static str],
    allowed_domains: &'static [&'static str],
    whole_word: bool,
}

const BRAND_RULES: &[BrandRule] = &[
    BrandRule {
        label: "Prime Video / Amazon",
        keywords: &["prime video", "primevideo", "amazon prime", "amazon"],
        allowed_domains: &[
            "amazon.com", "amazon.fr", "amazon.co.uk", "amazon.de", "amazon.es",
            "amazon.it", "amazon.ca", "amazon.nl", "amazon.be", "amazon.com.au",
            "amazon.co.jp", "primevideo.com", "audible.com", "audible.fr",
        ],
        whole_word: false,
    },
    BrandRule {
        label: "Netflix",
        keywords: &["netflix"],
        allowed_domains: &["netflix.com", "netflix.net"],
        whole_word: false,
    },
    BrandRule {
        label: "PayPal",
        keywords: &["paypal"],
        allowed_domains: &[
            "paypal.com", "paypal.fr", "paypal.co.uk", "paypal.de", "paypal-communication.com",
        ],
        whole_word: false,
    },
    BrandRule {
        label: "Apple",
        keywords: &["apple support", "apple id", "icloud", "app store", "apple billing"],
        allowed_domains: &["apple.com", "icloud.com", "itunes.com"],
        whole_word: false,
    },
    BrandRule {
        label: "Microsoft",
        keywords: &["microsoft", "office 365", "outlook team"],
        allowed_domains: &[
            "microsoft.com", "microsoftonline.com", "office.com", "live.com", "outlook.com",
        ],
        whole_word: false,
    },
    BrandRule {
        label: "Google",
        keywords: &["google support", "google account", "google play", "gmail team"],
        allowed_domains: &["google.com", "youtube.com"],
        whole_word: false,
    },
    BrandRule {
        label: "Disney+",
        keywords: &["disney+", "disney plus", "disneyplus"],
        allowed_domains: &["disney.com", "disneyplus.com", "disneymail.com", "disneymail.fr"],
        whole_word: false,
    },
    BrandRule {
        label: "La Poste / Colissimo",
        keywords: &["la poste", "laposte", "colissimo"],
        allowed_domains: &["laposte.fr", "laposte.net", "colissimo.fr"],
        whole_word: false,
    },
    BrandRule {
        label: "Chronopost",
        keywords: &["chronopost"],
        allowed_domains: &["chronopost.fr"],
        whole_word: false,
    },
    BrandRule {
        label: "Mondial Relay",
        keywords: &["mondial relay", "mondialrelay"],
        allowed_domains: &["mondialrelay.fr"],
        whole_word: false,
    },
    BrandRule {
        label: "DHL",
        keywords: &["dhl"],
        allowed_domains: &["dhl.com", "dhl.de", "dhl.fr"],
        whole_word: true,
    },
    BrandRule {
        label: "FedEx",
        keywords: &["fedex"],
        allowed_domains: &["fedex.com"],
        whole_word: true,
    },
    BrandRule {
        label: "Ameli / Assurance Maladie",
        keywords: &["ameli", "assurance maladie", "carte vitale"],
        allowed_domains: &["ameli.fr", "assurance-maladie.fr"],
        whole_word: false,
    },
    BrandRule {
        label: "Impots / Finances Publiques",
        keywords: &["dgfip", "finances publiques", "impots.gouv", "antai"],
        allowed_domains: &["gouv.fr"],
        whole_word: false,
    },
    BrandRule {
        label: "Doctolib",
        keywords: &["doctolib"],
        allowed_domains: &["doctolib.fr", "doctolib.com"],
        whole_word: false,
    },
    BrandRule {
        label: "SNCF",
        keywords: &["sncf"],
        allowed_domains: &["sncf.com", "sncf-connect.com", "oui.sncf"],
        whole_word: true,
    },
    BrandRule {
        label: "Revolut",
        keywords: &["revolut"],
        allowed_domains: &["revolut.com"],
        whole_word: true,
    },
    BrandRule {
        label: "BoursoBank / Boursorama",
        keywords: &["boursobank", "boursorama"],
        allowed_domains: &["boursobank.com", "boursorama.com", "boursorama.fr"],
        whole_word: false,
    },
    BrandRule {
        label: "Credit Agricole",
        keywords: &["credit agricole"],
        allowed_domains: &["credit-agricole.fr", "credit-agricole.com"],
        whole_word: false,
    },
    BrandRule {
        label: "BNP Paribas",
        keywords: &["bnp paribas"],
        allowed_domains: &["bnpparibas.com", "bnpparibas.fr", "mabanque.bnpparibas"],
        whole_word: false,
    },
    BrandRule {
        label: "Societe Generale",
        keywords: &["societe generale"],
        allowed_domains: &["societegenerale.fr", "sg.fr"],
        whole_word: false,
    },
    BrandRule {
        label: "Ledger",
        keywords: &["ledger live", "ledger support"],
        allowed_domains: &["ledger.com"],
        whole_word: false,
    },
    BrandRule {
        label: "Binance",
        keywords: &["binance"],
        allowed_domains: &["binance.com", "binance.us"],
        whole_word: true,
    },
    BrandRule {
        label: "Coinbase",
        keywords: &["coinbase"],
        allowed_domains: &["coinbase.com"],
        whole_word: true,
    },
];

fn is_zero_width(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}'
    )
}

fn map_confusable_char(ch: char) -> char {
    match ch {
        // Cyrillic lookalikes
        'а' | 'А' => 'a',
        'в' | 'В' => 'b',
        'с' | 'С' => 'c',
        'е' | 'Е' => 'e',
        'н' | 'Н' => 'h',
        'і' | 'І' | 'ї' | 'Ї' => 'i',
        'к' | 'К' => 'k',
        'м' | 'М' => 'm',
        'о' | 'О' => 'o',
        'р' | 'Р' => 'p',
        'т' | 'Т' => 't',
        'у' | 'У' => 'y',
        'х' | 'Х' => 'x',
        // Greek lookalikes
        'α' | 'Α' => 'a',
        'β' | 'Β' => 'b',
        'ε' | 'Ε' => 'e',
        'ι' | 'Ι' => 'i',
        'κ' | 'Κ' => 'k',
        'μ' | 'Μ' => 'm',
        'ν' | 'Ν' => 'n',
        'ο' | 'Ο' => 'o',
        'ρ' | 'Ρ' => 'p',
        'τ' | 'Τ' => 't',
        'χ' | 'Χ' => 'x',
        // Accented Latin
        'à' | 'á' | 'â' | 'ä' | 'ã' | 'å' | 'À' | 'Á' | 'Â' | 'Ä' | 'Ã' | 'Å' => 'a',
        'ç' | 'Ç' => 'c',
        'è' | 'é' | 'ê' | 'ë' | 'È' | 'É' | 'Ê' | 'Ë' => 'e',
        'ì' | 'í' | 'î' | 'ï' | 'Ì' | 'Í' | 'Î' | 'Ï' => 'i',
        'ñ' | 'Ñ' => 'n',
        'ò' | 'ó' | 'ô' | 'ö' | 'õ' | 'Ò' | 'Ó' | 'Ô' | 'Ö' | 'Õ' => 'o',
        'ù' | 'ú' | 'û' | 'ü' | 'Ù' | 'Ú' | 'Û' | 'Ü' => 'u',
        'ý' | 'ÿ' | 'Ý' => 'y',
        // Leetspeak digits
        '0' => 'o',
        '1' | '|' => 'i',
        '3' => 'e',
        '4' | '@' => 'a',
        '5' | '$' => 's',
        '7' => 't',
        _ => ch.to_ascii_lowercase(),
    }
}

fn normalize_for_lure(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = true;
    for ch in s.chars() {
        if is_zero_width(ch) {
            continue;
        }
        let mapped = match ch {
            'à' | 'á' | 'â' | 'ä' | 'ã' | 'å' | 'À' | 'Á' | 'Â' | 'Ä' | 'Ã' | 'Å' => 'a',
            'ç' | 'Ç' => 'c',
            'è' | 'é' | 'ê' | 'ë' | 'È' | 'É' | 'Ê' | 'Ë' => 'e',
            'ì' | 'í' | 'î' | 'ï' | 'Ì' | 'Í' | 'Î' | 'Ï' => 'i',
            'ñ' | 'Ñ' => 'n',
            'ò' | 'ó' | 'ô' | 'ö' | 'õ' | 'Ò' | 'Ó' | 'Ô' | 'Ö' | 'Õ' => 'o',
            'ù' | 'ú' | 'û' | 'ü' | 'Ù' | 'Ú' | 'Û' | 'Ü' => 'u',
            'ý' | 'ÿ' | 'Ý' => 'y',
            _ => ch.to_ascii_lowercase(),
        };
        if mapped.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(mapped);
            prev_ws = false;
        }
    }
    out.trim().to_string()
}

fn normalize_confusables(s: &str, l_as_i: bool) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = true;
    for ch in s.chars() {
        if is_zero_width(ch) {
            continue;
        }
        let mut mapped = map_confusable_char(ch);
        if l_as_i && mapped == 'l' {
            mapped = 'i';
        }
        if mapped.is_alphanumeric() || mapped == '+' || mapped == '.' {
            out.push(mapped);
            prev_ws = false;
        } else if !prev_ws {
            out.push(' ');
            prev_ws = true;
        }
    }
    out.trim().to_string()
}

fn has_mixed_script_token(s: &str) -> bool {
    for tok in s.split(|c: char| !c.is_alphabetic()) {
        if tok.chars().count() < 2 {
            continue;
        }
        let has_latin = tok.chars().any(|c| c.is_ascii_alphabetic());
        let has_cyr_or_greek = tok
            .chars()
            .any(|c| ('\u{0370}'..='\u{03FF}').contains(&c) || ('\u{0400}'..='\u{04FF}').contains(&c));
        if has_latin && has_cyr_or_greek {
            return true;
        }
    }
    false
}

/// Detect obfuscated uppercase words using lowercase 'l' for 'I' (e.g. "PRlME", "VlDEO", "PAYPAl")
/// or digits for letters inside brand/phishing words (e.g. "AMAZ0N", "PR1ME").
fn find_lookalike_words(s: &str) -> Vec<String> {
    const BRAND_OR_LURE_WORDS: &[&str] = &[
        "amazon", "prime", "video", "paypal", "netflix", "microsoft", "google", "apple",
        "disney", "chronopost", "colissimo", "laposte", "ameli", "impots", "revolut",
        "boursobank", "boursorama", "urgent", "client", "service", "support", "compte",
        "account", "remboursement", "facture", "invoice",
    ];
    let mut hits = Vec::new();
    for raw_tok in s.split(|c: char| !c.is_alphanumeric()) {
        let tok: String = raw_tok.chars().filter(|&c| !is_zero_width(c)).collect();
        let len = tok.chars().count();
        if len < 4 {
            continue;
        }
        let upper_cnt = tok.chars().filter(|c| c.is_ascii_uppercase()).count();
        let l_cnt = tok.chars().filter(|&c| c == 'l').count();
        let other_lower = tok
            .chars()
            .any(|c| c.is_ascii_lowercase() && c != 'l');
        let digit_cnt = tok.chars().filter(|c| c.is_ascii_digit()).count();

        if upper_cnt >= 3 && l_cnt >= 1 && !other_lower && digit_cnt == 0 {
            hits.push(tok);
            continue;
        }

        if upper_cnt >= 3 && digit_cnt >= 1 && !other_lower {
            let norm = normalize_confusables(&tok, true);
            if BRAND_OR_LURE_WORDS.iter().any(|w| norm == *w) {
                hits.push(tok);
            }
        }
    }
    hits
}

fn contains_whole_word(haystack: &str, needle: &str) -> bool {
    haystack.split_whitespace().any(|w| w == needle)
}

fn domain_matches_brand(domain: &str, allowed: &[&str]) -> bool {
    if domain.is_empty() {
        return false;
    }
    allowed.iter().any(|&a| {
        domain == a || domain.ends_with(&format!(".{}", a))
    })
}

fn extract_embedded_domain(display_name: &str) -> Option<String> {
    for tok in display_name.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | ',')) {
        if let Some((_, dom)) = tok.split_once('@') {
            let dom = dom.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-');
            if dom.contains('.') && dom.len() >= 4 {
                return Some(dom.to_ascii_lowercase());
            }
        }
    }
    None
}

fn analyze_phishing_heuristics(
    msg: &Message<'_>,
    subject: &str,
    body_text: &str,
    skip_brand_mismatch: bool,
    score: &mut u32,
    reasons: &mut Vec<String>,
) {
    let mut from_name = String::new();
    let mut from_email = String::new();
    if let Some(addr) = msg.from() {
        if let Some(first) = addr.iter().next() {
            if let Some(n) = first.name() {
                from_name = n.trim().to_string();
            }
            if let Some(e) = first.address() {
                from_email = e.trim().to_ascii_lowercase();
            }
        }
    }
    let sender_domain = from_email
        .split_once('@')
        .map(|(_, d)| d.to_string())
        .unwrap_or_default();
    let sender_local = from_email
        .split_once('@')
        .map(|(l, _)| l.to_string())
        .unwrap_or_default();

    // 1. Invisible zero-width obfuscation characters
    if from_name.chars().any(is_zero_width) || subject.chars().any(is_zero_width) {
        *score += 5;
        reasons.push("Contains invisible obfuscation characters".to_string());
    }

    // 2. Mixed-script homoglyphs (Cyrillic/Greek mixed with Latin)
    if has_mixed_script_token(&from_name) || has_mixed_script_token(subject) {
        *score += 7;
        reasons.push("Uses mixed-script lookalike characters (homoglyph spoofing)".to_string());
    }

    // 3. Lookalike characters in uppercase display name (e.g. "PRlME VlDEO") or subject
    let name_lookalikes = find_lookalike_words(&from_name);
    if !name_lookalikes.is_empty() {
        *score += 7;
        reasons.push(format!(
            "Sender name uses lookalike characters ({})",
            name_lookalikes.join(", ")
        ));
    } else {
        let subj_lookalikes = find_lookalike_words(subject);
        if !subj_lookalikes.is_empty() {
            *score += 5;
            reasons.push(format!(
                "Subject uses lookalike characters ({})",
                subj_lookalikes.join(", ")
            ));
        }
    }

    // 4. Display name spoofing an unrelated email address
    if let Some(embedded_dom) = extract_embedded_domain(&from_name) {
        if !sender_domain.is_empty()
            && embedded_dom != sender_domain
            && !sender_domain.ends_with(&format!(".{}", embedded_dom))
        {
            *score += 6;
            reasons.push(format!(
                "Sender display name spoofs domain ({})",
                embedded_dom
            ));
        }
    }

    // 5. Brand impersonation: display name claims brand, actual sender domain is unrelated
    if !skip_brand_mismatch && !from_name.is_empty() && !sender_domain.is_empty() {
        let norm_name_l = normalize_confusables(&from_name, true);
        let norm_name_exact = normalize_confusables(&from_name, false);
        for rule in BRAND_RULES {
            if domain_matches_brand(&sender_domain, rule.allowed_domains) {
                continue;
            }
            let matched = rule.keywords.iter().any(|&kw| {
                let kw_l = normalize_confusables(kw, true);
                if rule.whole_word {
                    contains_whole_word(&norm_name_exact, kw)
                        || contains_whole_word(&norm_name_l, &kw_l)
                } else {
                    norm_name_exact.contains(kw) || norm_name_l.contains(&kw_l)
                }
            });
            if matched {
                *score += 6;
                reasons.push(format!(
                    "Impersonates {} from unrelated domain ({})",
                    rule.label, sender_domain
                ));
                break;
            }
        }
    }

    // 6. Punycode or lookalike brand in sender domain itself
    if sender_domain.contains("xn--") {
        *score += 4;
        reasons.push(format!("Sender domain uses Punycode IDN ({})", sender_domain));
    } else if !sender_domain.is_empty() {
        let dom_norm = normalize_confusables(&sender_domain, true).replace(' ', "");
        for rule in BRAND_RULES {
            if rule.whole_word || domain_matches_brand(&sender_domain, rule.allowed_domains) {
                continue;
            }
            let brand_hit = rule.keywords.iter().any(|&kw| {
                let kw_compact = normalize_confusables(kw, true).replace(' ', "");
                kw_compact.len() >= 6 && dom_norm.contains(&kw_compact)
            });
            if brand_hit {
                *score += 7;
                reasons.push(format!(
                    "Sender domain mimics {} ({})",
                    rule.label, sender_domain
                ));
                break;
            }
        }
    }

    // 7. Reply-To domain mismatch on service/support/freemail
    if let Some(rt) = msg.reply_to() {
        if let Some(first_rt) = rt.iter().next() {
            if let Some(rt_email) = first_rt.address() {
                if let Some((_, rt_dom_raw)) = rt_email.trim().split_once('@') {
                    let rt_dom = rt_dom_raw.to_ascii_lowercase();
                    if !sender_domain.is_empty() && !rt_dom.is_empty() && rt_dom != sender_domain {
                        let freemail_rt = matches!(
                            rt_dom.as_str(),
                            "gmail.com"
                                | "yahoo.com"
                                | "hotmail.com"
                                | "outlook.com"
                                | "proton.me"
                                | "icloud.com"
                                | "mail.ru"
                                | "yandex.ru"
                        );
                        let service_sender = matches!(
                            sender_local.as_str(),
                            "support" | "service" | "billing" | "noreply" | "no-reply" | "admin" | "info"
                        );
                        if freemail_rt || service_sender {
                            *score += 3;
                            reasons.push(format!(
                                "Reply-To domain ({}) differs from sender ({})",
                                rt_dom, sender_domain
                            ));
                        }
                    }
                }
            }
        }
    }

    // 8. Phishing / scam lure phrases (Subject + leading Body, capped so legitimate mails aren't flagged alone)
    let subj_norm = normalize_for_lure(subject);
    let body_sample = truncate_chars(body_text, 4000);
    let body_norm = normalize_for_lure(&body_sample);
    let combined_norm = format!("{} {}", subj_norm, body_norm);

    let mut lure_score = 0u32;
    let refund_lures = [
        "etre rembourse",
        "souhaitez etre rembourse",
        "remboursement",
        "abonnement annuel",
        "claim your refund",
        "confirm your refund",
        "annual subscription",
        "paiement refuse",
        "payment declined",
        "billing problem",
        "mise a jour de paiement",
        "renouvellement automatique",
    ];
    let urgency_lures = [
        "veuillez confirmer",
        "action requise",
        "derniere relance",
        "compte suspendu",
        "compte bloque",
        "account suspended",
        "verify your account",
        "confirm your identity",
        "within 24 hours",
        "sous 24h",
        "sous 48h",
    ];
    let delivery_tax_lures = [
        "colis en attente",
        "frais de livraison",
        "frais de douane",
        "carte vitale",
        "avis de contravention",
        "customs fee",
        "delivery attempt failed",
    ];
    let prize_crypto_lures = [
        "vous avez gagne",
        "claim your prize",
        "seed phrase",
        "recovery phrase",
        "wallet compromised",
    ];

    let mut lure_hits = Vec::new();
    if refund_lures.iter().any(|p| subj_norm.contains(p)) {
        lure_score += 3;
        lure_hits.push("refund/subscription");
    } else if refund_lures.iter().any(|p| body_norm.contains(p)) {
        lure_score += 2;
        lure_hits.push("refund/subscription");
    }
    if urgency_lures.iter().any(|p| combined_norm.contains(p)) {
        lure_score += 2;
        lure_hits.push("urgent verification");
    }
    if delivery_tax_lures.iter().any(|p| combined_norm.contains(p)) {
        lure_score += 2;
        lure_hits.push("delivery/tax");
    }
    if prize_crypto_lures.iter().any(|p| combined_norm.contains(p)) {
        lure_score += 3;
        lure_hits.push("prize/crypto");
    }

    if lure_score > 0 {
        *score += lure_score.min(5);
        reasons.push(format!("Phishing lure pattern ({})", lure_hits.join(", ")));
    }
}

/// Test shorthand for [`parse_for_index_with_custom`] with an empty custom-domain set.
/// Test shorthand for [`parse_for_index_with_rules`] with empty custom-domain and spam-exception sets.
#[cfg(test)]
pub fn parse_for_index(
    raw: &[u8],
    source_file: &str,
    mbox_offset: u64,
    mbox_length: u64,
) -> IndexedMessage {
    let empty = HashSet::new();
    parse_for_index_with_rules(raw, source_file, mbox_offset, mbox_length, &empty, &empty, &empty)
}

/// Test shorthand for [`parse_for_index_with_rules`] with empty spam-exception and blocked-sender sets.
#[cfg(test)]
pub fn parse_for_index_with_custom(
    raw: &[u8],
    source_file: &str,
    mbox_offset: u64,
    mbox_length: u64,
    custom_domains: &HashSet<String>,
) -> IndexedMessage {
    let empty = HashSet::new();
    parse_for_index_with_rules(
        raw,
        source_file,
        mbox_offset,
        mbox_length,
        custom_domains,
        &empty,
        &empty,
    )
}

/// Parse a raw message slice into an `IndexedMessage` ready for SQLite FTS5 insertion,
/// honoring user-authorized custom domains, global spam exceptions, and global blocked-sender rules.
pub fn parse_for_index_with_rules(
    raw: &[u8],
    source_file: &str,
    mbox_offset: u64,
    mbox_length: u64,
    custom_domains: &HashSet<String>,
    spam_exceptions: &HashSet<String>,
    blocked_senders: &HashSet<String>,
) -> IndexedMessage {
    let sig = classify_headers_detailed(raw);
    let is_starred_header = sig.starred;
    let parser = MessageParser::default();

    let Some(msg) = parser.parse(raw) else {
        let mut folder = sig.folder;
        if folder != "sent" && sig.high_conf_spam {
            folder = "spam".to_string();
        }
        let is_spam = !sig.reasons.is_empty();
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
            auth_verified: false,
            spam_reason: sig.reasons.join(" • "),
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

    let mut folder = sig.folder;
    let mut score = sig.base_score;
    let mut high_conf_spam = sig.high_conf_spam;
    let mut reasons = sig.reasons;

    let dkim_aligned = sender_email_domain(&sender).is_some_and(|from_dom| {
        sig.dkim_pass_domains.iter().any(|d| {
            d == &from_dom
                || from_dom.ends_with(&format!(".{d}"))
                || d.ends_with(&format!(".{from_dom}"))
        })
    });
    let raw_auth_ok = !sig.auth_failed && (sig.dmarc_pass || dkim_aligned);
    let custom_domain_ok = raw_auth_ok
        && sender_email_domain(&sender).is_some_and(|d| {
            custom_domains.contains(&d)
                || crate::brands::extract_registrable_domain(&d)
                    .is_some_and(|root| custom_domains.contains(&root))
        });

    let sender_blocked = crate::brands::sender_matches_blocked(&sender, blocked_senders);
    let spam_exempt = !sender_blocked
        && crate::brands::sender_matches_exception(&sender, sig.auth_failed, spam_exceptions);

    if folder != "sent" && !spam_exempt && !sender_blocked {
        analyze_phishing_heuristics(
            &msg,
            &subject,
            &body_text,
            custom_domain_ok,
            &mut score,
            &mut reasons,
        );
        if score >= 8 {
            high_conf_spam = true;
        }
        if high_conf_spam {
            folder = "spam".to_string();
        }
    }

    // Blocked senders always route to Spam. Otherwise flag as spam/suspicious if score >= 6
    // or a strong header rule triggered, unless exempted without auth failures.
    let (is_spam, spam_reason) = if folder != "sent" && sender_blocked {
        folder = "spam".to_string();
        (true, "Blocked sender".to_string())
    } else if folder != "sent" && spam_exempt {
        folder = "inbox".to_string();
        (false, String::new())
    } else if folder != "sent" && (high_conf_spam || score >= 6) {
        (true, reasons.join(" • "))
    } else {
        (false, String::new())
    };

    let auth_verified = !is_spam && raw_auth_ok;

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
        auth_verified,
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

/// Selectively neutralize remote links (`href`, `action`) and/or remote media/image URLs
/// (`src`, `srcset`, `background`, `poster`) inside HTML tags.
pub fn filter_remote_urls_html(html: &str, block_links: bool, block_images: bool) -> String {
    if !block_links && !block_images {
        return html.to_string();
    }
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
            let is_link_attr = matches!(name_lc.as_str(), "href" | "action");
            let is_media_attr = matches!(name_lc.as_str(), "src" | "srcset" | "background" | "poster");
            let should_block = (block_links && is_link_attr) || (block_images && is_media_attr);

            if should_block && is_remote_url(inner_val) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_prime_video_homoglyph_phishing() {
        let raw = concat!(
            "Delivered-To: user@example.com\r\n",
            "Return-Path: <bounce@phishing-sender.example>\r\n",
            "Authentication-Results: mx.example.com; dmarc=pass; spf=pass\r\n",
            "From: PRlME VlDEO <support@phishing-sender.example>\r\n",
            "To: user@example.com\r\n",
            "Subject: =?UTF-8?Q?Alex_Martin_=E2=80=94_Confirm_your_refund_on_your_annual_subscription.?=\r\n",
            "Message-ID: <fake123@phishing-sender.example>\r\n",
            "\r\n",
            "Hello, click here to claim your refund within 24 hours.\r\n"
        );
        let idx = parse_for_index(raw.as_bytes(), "test.mbox", 0, raw.len() as u64);
        assert_eq!(idx.folder, "spam", "Expected phishing to route to spam, got {:?}", idx);
        assert!(idx.is_spam);
        assert!(idx.spam_reason.contains("lookalike"), "reason: {}", idx.spam_reason);
        assert!(idx.spam_reason.contains("Prime Video"), "reason: {}", idx.spam_reason);
    }

    #[test]
    fn allows_legitimate_prime_video_mail() {
        let raw = concat!(
            "Delivered-To: user@example.com\r\n",
            "Authentication-Results: mx.example.com; dmarc=pass; spf=pass\r\n",
            "From: Prime Video <no-reply@primevideo.com>\r\n",
            "To: user@example.com\r\n",
            "Subject: Confirmation of your refund for your annual subscription\r\n",
            "Message-ID: <legit123@primevideo.com>\r\n",
            "\r\n",
            "Your refund has been processed.\r\n"
        );
        let idx = parse_for_index(raw.as_bytes(), "test.mbox", 0, raw.len() as u64);
        assert_eq!(idx.folder, "inbox");
        assert!(!idx.is_spam, "Unexpected spam reason: {}", idx.spam_reason);
        assert!(idx.auth_verified);
    }

    #[test]
    fn allows_multi_domain_brand_rules() {
        let raw = concat!(
            "Delivered-To: user@example.com\r\n",
            "Authentication-Results: mx.example.com; dmarc=pass; spf=pass\r\n",
            "From: PayPal Service <service@intl.paypal-communication.com>\r\n",
            "To: user@example.com\r\n",
            "Subject: Your monthly statement is ready\r\n",
            "Message-ID: <pp123@intl.paypal-communication.com>\r\n",
            "\r\n",
            "View your account activity.\r\n"
        );
        let idx = parse_for_index(raw.as_bytes(), "test.mbox", 0, raw.len() as u64);
        assert_eq!(idx.folder, "inbox");
        assert!(!idx.is_spam, "Unexpected spam reason: {}", idx.spam_reason);
        assert!(idx.auth_verified);

        let fake = concat!(
            "Delivered-To: user@example.com\r\n",
            "Authentication-Results: mx.example.com; dmarc=pass; spf=pass\r\n",
            "From: PayPal Support <alert@paypal-verify.example>\r\n",
            "To: user@example.com\r\n",
            "Subject: Action required: account suspended\r\n",
            "Message-ID: <ppfake@paypal-verify.example>\r\n",
            "\r\n",
            "Verify your account within 24 hours.\r\n"
        );
        let fake_idx = parse_for_index(fake.as_bytes(), "test.mbox", 0, fake.len() as u64);
        assert_eq!(fake_idx.folder, "spam");
        assert!(fake_idx.is_spam);
        assert!(fake_idx.spam_reason.contains("PayPal"));

        let custom: HashSet<String> = ["bank-regional.example".to_string()].into_iter().collect();
        let regional_raw = concat!(
            "Delivered-To: user@example.com\r\n",
            "Authentication-Results: mx.example.com; dmarc=pass; spf=pass\r\n",
            "From: Credit Agricole Regional <noreply@mail.bank-regional.example>\r\n",
            "To: user@example.com\r\n",
            "Subject: Your statement is ready\r\n",
            "Message-ID: <reg1@mail.bank-regional.example>\r\n",
            "\r\n",
            "View your statement.\r\n"
        );
        let reg_idx =
            parse_for_index_with_custom(regional_raw.as_bytes(), "test.mbox", 0, regional_raw.len() as u64, &custom);
        assert_eq!(reg_idx.folder, "inbox");
        assert!(!reg_idx.is_spam);
        assert!(reg_idx.auth_verified);
    }

    #[test]
    fn allows_normal_personal_mail_about_refund() {
        let raw = concat!(
            "Delivered-To: user@example.com\r\n",
            "From: John Doe <john.doe@gmail.com>\r\n",
            "To: user@example.com\r\n",
            "Subject: Please confirm regarding the refund\r\n",
            "Message-ID: <personal1@gmail.com>\r\n",
            "\r\n",
            "Hi, could you confirm whether you received the transfer?\r\n"
        );
        let idx = parse_for_index(raw.as_bytes(), "test.mbox", 0, raw.len() as u64);
        assert_eq!(idx.folder, "inbox");
        assert!(!idx.is_spam, "Unexpected spam reason: {}", idx.spam_reason);
        assert!(!idx.auth_verified);
    }

    #[test]
    fn detects_cyrillic_homoglyph_spoofing() {
        let raw = concat!(
            "Delivered-To: user@example.com\r\n",
            "From: P\u{0430}yPal <service@weird-host.xyz>\r\n",
            "To: user@example.com\r\n",
            "Subject: Action required\r\n",
            "Message-ID: <cyr1@weird-host.xyz>\r\n",
            "\r\n",
            "Verify your account.\r\n"
        );
        let idx = parse_for_index(raw.as_bytes(), "test.mbox", 0, raw.len() as u64);
        assert_eq!(idx.folder, "spam");
        assert!(idx.is_spam);
    }

    #[test]
    fn extracts_raw_headers_and_summary() {
        let raw = b"From: Alice <alice@example.com>\r\nAuthentication-Results: mx; spf=pass\r\nSubject: Hi\r\n\r\nBody text here";
        assert_eq!(
            extract_raw_headers(raw),
            "From: Alice <alice@example.com>\r\nAuthentication-Results: mx; spf=pass\r\nSubject: Hi"
        );
        let summary = summarize_headers(raw);
        assert_eq!(summary.len(), 1);
        assert_eq!(summary[0].label, "Authentication-Results");
        assert_eq!(summary[0].tone, "ok");

        let (folder, starred, is_spam, _) = classify_headers(b"X-Spam-Flag: YES\r\nDelivered-To: a@b.com\r\n\r\nhi");
        assert_eq!(folder, "spam");
        assert!(!starred);
        assert!(is_spam);
    }

    #[test]
    fn spam_exceptions_exempt_non_forged_mail_but_never_dmarc_fail() {
        let empty = HashSet::new();
        let exceptions: HashSet<String> = ["friend@gmail.com".to_string()].into_iter().collect();

        let noisy_raw = concat!(
            "Delivered-To: user@example.com\r\n",
            "X-Spam-Flag: YES\r\n",
            "From: Friend <friend@gmail.com>\r\n",
            "To: user@example.com\r\n",
            "Subject: Forwarded deal alert\r\n",
            "Message-ID: <exc1@gmail.com>\r\n",
            "\r\n",
            "Check this out.\r\n"
        );
        let exempt_idx = parse_for_index_with_rules(
            noisy_raw.as_bytes(),
            "test.mbox",
            0,
            noisy_raw.len() as u64,
            &empty,
            &exceptions,
            &empty,
        );
        assert_eq!(exempt_idx.folder, "inbox");
        assert!(!exempt_idx.is_spam);

        let forged_raw = concat!(
            "Delivered-To: user@example.com\r\n",
            "Authentication-Results: mx.example; dmarc=fail spf=fail\r\n",
            "From: Friend <friend@gmail.com>\r\n",
            "To: user@example.com\r\n",
            "Subject: Urgent wire\r\n",
            "Message-ID: <exc-forged@gmail.com>\r\n",
            "\r\n",
            "Wire money now.\r\n"
        );
        let forged_idx = parse_for_index_with_rules(
            forged_raw.as_bytes(),
            "test.mbox",
            0,
            forged_raw.len() as u64,
            &empty,
            &exceptions,
            &empty,
        );
        assert_eq!(forged_idx.folder, "spam");
        assert!(forged_idx.is_spam);

        // Blocked senders always route to Spam, even if DMARC passes and even if also in exceptions
        let blocked: HashSet<String> = ["spam-shop.example".to_string()].into_iter().collect();
        let clean_blocked_raw = concat!(
            "Delivered-To: user@example.com\r\n",
            "Authentication-Results: mx.example; dmarc=pass spf=pass\r\n",
            "From: Promo <promo@mail.spam-shop.example>\r\n",
            "To: user@example.com\r\n",
            "Subject: Big Sale\r\n",
            "Message-ID: <blk1@spam-shop.example>\r\n",
            "\r\n",
            "Buy now.\r\n"
        );
        let blocked_idx = parse_for_index_with_rules(
            clean_blocked_raw.as_bytes(),
            "test.mbox",
            0,
            clean_blocked_raw.len() as u64,
            &empty,
            &blocked,
            &blocked,
        );
        assert_eq!(blocked_idx.folder, "spam");
        assert!(blocked_idx.is_spam);
        assert!(!blocked_idx.auth_verified);
        assert_eq!(blocked_idx.spam_reason, "Blocked sender");
    }
}
