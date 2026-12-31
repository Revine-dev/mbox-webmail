//! Trusted company brand resolution and SSRF-hardened logo fetching.
//!
//! Only messages verified via email authentication (`auth_verified`) whose registrable
//! domain matches the curated exact-domain allowlist resolve external logos, cached in SQLite
//! and sanitized down to strict raster image bytes.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

const MAX_LOGO_BYTES: usize = 131_072; // 128 KB cap per cached icon
const MAX_HTML_BYTES: usize = 131_072; // 128 KB head scan cap when discovering <link rel="icon">
const FETCH_TIMEOUT: Duration = Duration::from_secs(4);
const USER_AGENT: &str = "MailVault-LogoProxy/1.0";

/// Extract the first email address token from a header value such as
/// `"Stripe" <notifications@mail.stripe.com>`.
fn extract_raw_addr(raw: &str) -> Option<&str> {
    let first = raw.split(',').next()?.trim();
    if first.is_empty() {
        return None;
    }
    let addr = if let Some((_, after)) = first.rsplit_once('<') {
        after.split('>').next().unwrap_or("").trim()
    } else {
        first
    };
    if addr.is_empty() {
        None
    } else {
        Some(addr)
    }
}

/// Extract and validate the lowercase ASCII domain from an email header value like
/// `"Stripe" <notifications@mail.stripe.com>`.
pub fn extract_sender_domain(raw: &str) -> Option<String> {
    let addr = extract_raw_addr(raw)?;
    let (_, domain_raw) = addr.rsplit_once('@')?;
    let domain = domain_raw
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if !is_valid_public_hostname(&domain) {
        return None;
    }

    Some(domain)
}

/// Extract and normalize a full lowercase email address (`local@domain.tld`) from a header
/// value or form input, validating the domain via [`is_valid_public_hostname`].
pub fn extract_sender_email(raw: &str) -> Option<String> {
    let addr = extract_raw_addr(raw)?;
    let (local_raw, domain_raw) = addr.rsplit_once('@')?;
    let local = local_raw.trim().trim_matches('"').to_ascii_lowercase();
    if local.is_empty()
        || local.len() > 128
        || !local.is_ascii()
        || local.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'<' || b == b'>' || b == b'*')
    {
        return None;
    }
    let domain = domain_raw
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if !is_valid_public_hostname(&domain) {
        return None;
    }
    Some(format!("{local}@{domain}"))
}

/// Validate a lowercase ASCII DNS hostname (rejecting IPs, punycode `xn--`, and malformed labels).
pub fn is_valid_public_hostname(domain: &str) -> bool {
    if domain.is_empty()
        || domain.len() > 253
        || !domain.is_ascii()
        || domain.contains(char::is_whitespace)
        || !domain.contains('.')
        || domain.parse::<IpAddr>().is_ok()
    {
        return false;
    }
    domain.split('.').all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && !lbl.starts_with("xn--")
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// Map official transactional mailer domains or subdomains to their canonical brand website.
fn canonical_logo_domain(domain: &str) -> Option<&'static str> {
    match domain {
        "insideicloud.icloud.com" | "itunes.com" => Some("apple.com"),
        "facebookmail.com" => Some("facebook.com"),
        "mail.proton.me" | "notify.proton.me" | "proton.ch" => Some("proton.me"),
        "assistance.free.fr" => Some("free.fr"),
        "service-client.orange.fr" => Some("orange.fr"),
        "paypal-communication.com" => Some("paypal.com"),
        "disneymail.com" | "disneymail.fr" => Some("disneyplus.com"),
        "dropboxmail.com" => Some("dropbox.com"),
        "redditmail.com" => Some("reddit.com"),
        "licdn.com" => Some("linkedin.com"),
        "discordapp.com" => Some("discord.com"),
        "aexp.com" => Some("americanexpress.com"),
        "binance.us" => Some("binance.com"),
        "mabanque.bnpparibas" => Some("bnpparibas.fr"),
        "all.accor.com" => Some("accor.com"),
        _ => None,
    }
}

/// Test shorthand for [`logo_lookup_domain_with_custom`] with an empty custom set.
#[cfg(test)]
pub fn logo_lookup_domain(raw_addr: &str, is_spam: bool, auth_verified: bool) -> Option<String> {
    let empty = HashSet::new();
    logo_lookup_domain_with_custom(raw_addr, is_spam, auth_verified, &empty)
}

/// Resolve the canonical website domain for a sender address, returning `None` for invalid
/// hostnames and personal/relay webmail providers.
pub fn resolve_logo_root_domain(raw_addr: &str) -> Option<String> {
    let domain = extract_sender_domain(raw_addr)?;

    if let Some(mapped) = canonical_logo_domain(&domain) {
        return Some(mapped.to_string());
    }
    if domain.ends_with(".facebookmail.com") {
        return Some("facebook.com".to_string());
    }
    if is_personal_or_relay_domain(&domain) {
        return None;
    }
    let r = extract_registrable_domain(&domain)?;
    if is_personal_or_relay_domain(&r) {
        return None;
    }
    Some(canonical_logo_domain(&r).map(str::to_string).unwrap_or(r))
}

/// Resolve the target website domain to look up a sender's real logo safely.
///
/// Security invariants:
/// - Always returns `None` when `is_spam` is true.
/// - Built-in allowlisted domains require `auth_verified` (`dmarc=pass` or aligned `dkim=pass`) so spoofed `From:` headers never get logos automatically.
/// - Domains explicitly authorized by the user in `custom_domains` (via `/manage` or "Load icon") also resolve on non-spam unverified mail.
/// - Never matches on display name and always skips personal/relay webmail domains.
pub fn logo_lookup_domain_with_custom(
    raw_addr: &str,
    is_spam: bool,
    auth_verified: bool,
    custom_domains: &HashSet<String>,
) -> Option<String> {
    if is_spam {
        return None;
    }
    let root = resolve_logo_root_domain(raw_addr)?;

    if custom_domains.contains(&root) {
        Some(root)
    } else if auth_verified && is_trusted_company_domain(&root) {
        Some(root)
    } else {
        None
    }
}

/// Normalize and validate a domain or URL submitted by the user for custom brand logo loading.
///
/// Rejects IPs, punycode (`xn--`), wildcards, paths-only inputs, and personal webmail providers.
pub fn normalize_custom_logo_domain(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if let Some(rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    {
        s = rest;
    }
    if let Some((_, after_at)) = s.rsplit_once('@') {
        s = after_at;
    }
    let host_port = s.split(['/', '?', '#']).next()?.trim();
    let host = host_port.split(':').next()?.trim().trim_end_matches('.');
    let lower = host.to_ascii_lowercase();
    let stripped = lower.strip_prefix("www.").unwrap_or(&lower);

    if !is_valid_public_hostname(stripped) || is_personal_or_relay_domain(stripped) {
        return None;
    }
    let root = extract_registrable_domain(stripped)?;
    if !is_valid_public_hostname(&root) || is_personal_or_relay_domain(&root) {
        return None;
    }
    Some(root)
}

/// Normalize a global spam-exception rule entered by the user.
///
/// Accepts either:
/// - An exact email address (e.g. `friend@gmail.com` or `Friend <friend@gmail.com>`), including personal webmail accounts.
/// - A bare non-personal company domain (e.g. `company.example`), validated via [`normalize_custom_logo_domain`].
pub fn normalize_spam_exception(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let no_mailto = trimmed
        .strip_prefix("mailto:")
        .or_else(|| trimmed.strip_prefix("MAILTO:"))
        .unwrap_or(trimmed)
        .trim();
    if no_mailto.is_empty() || no_mailto.contains('*') {
        return None;
    }
    if no_mailto.contains('@') {
        return extract_sender_email(no_mailto);
    }
    normalize_custom_logo_domain(no_mailto)
}

/// Return `true` when `spam_reason` records an explicit email authentication failure
/// (`DMARC` fail/reject or `DKIM` fail) that must never be silenced by a global exception.
pub fn spam_reason_indicates_auth_failure(spam_reason: &str) -> bool {
    let lc = spam_reason.to_ascii_lowercase();
    lc.contains("authentication failed")
        || lc.contains("verification failed")
        || lc.contains("dmarc=fail")
        || lc.contains("dmarc=reject")
        || lc.contains("dkim=fail")
}

/// Return `true` if `raw_sender` matches any user-configured global blocked-sender rule.
///
/// Exact email patterns match any valid email address; domain patterns match the sender domain
/// or its registrable root domain when that domain is not a personal/relay email provider.
/// Always matches regardless of DMARC/DKIM authentication status.
pub fn sender_matches_blocked(raw_sender: &str, blocked: &HashSet<String>) -> bool {
    sender_matches_exception(raw_sender, false, blocked)
}

/// Return `true` if `raw_sender` matches any user-configured global spam exception and `auth_failed` is false.
///
/// Exact email patterns match any valid email address; domain patterns match the sender domain
/// or its registrable root domain when that domain is not a personal/relay email provider.
pub fn sender_matches_exception(
    raw_sender: &str,
    auth_failed: bool,
    exceptions: &HashSet<String>,
) -> bool {
    if auth_failed || exceptions.is_empty() {
        return false;
    }
    if let Some(email) = extract_sender_email(raw_sender) {
        if exceptions.contains(&email) {
            return true;
        }
    }
    let Some(domain) = extract_sender_domain(raw_sender) else {
        return false;
    };
    if is_personal_or_relay_domain(&domain) {
        return false;
    }
    if exceptions.contains(&domain) {
        return true;
    }
    extract_registrable_domain(&domain)
        .is_some_and(|root| !is_personal_or_relay_domain(&root) && exceptions.contains(&root))
}

/// Authority allowlist of major global companies, banks, brokers, tech platforms, and services.
/// Unknown domains stay on light-gray fallback icons with zero external requests.
pub fn is_trusted_company_domain(domain: &str) -> bool {
    if !is_valid_public_hostname(domain) || is_personal_or_relay_domain(domain) {
        return false;
    }

    if let Some((brand, tld)) = domain.split_once('.') {
        const EXACT_BRAND_TLDS: &[(&str, &[&str])] = &[
            ("amazon", &["com", "fr", "de", "co.uk", "es", "it", "nl", "be", "se", "pl", "ca", "co.jp", "com.au", "in", "com.br", "com.mx", "sg", "ae"]),
            ("ebay", &["com", "fr", "de", "co.uk", "es", "it", "nl", "be", "ch", "at", "ca", "com.au"]),
            ("paypal", &["com", "fr", "de", "co.uk", "es", "it", "nl", "be", "ch", "ca", "com.au", "eu"]),
            ("zalando", &["com", "fr", "de", "co.uk", "es", "it", "nl", "be", "ch", "at", "pl", "se", "dk"]),
            ("decathlon", &["com", "fr", "de", "co.uk", "es", "it", "nl", "be", "ch", "pl", "pt"]),
            ("ikea", &["com", "fr", "de", "co.uk", "es", "it", "nl", "be", "ch", "se"]),
            ("carrefour", &["com", "fr", "es", "it", "be", "pl"]),
            ("klarna", &["com", "se", "de", "fr", "co.uk", "nl", "es", "it"]),
            ("allianz", &["com", "fr", "de", "co.uk", "it", "es", "nl", "be", "ch"]),
            ("axa", &["com", "fr", "de", "co.uk", "es", "it", "be", "ch"]),
            ("ing", &["com", "nl", "fr", "de", "be", "es", "it", "pl", "ro", "com.au"]),
            ("hsbc", &["com", "co.uk", "fr", "us", "com.hk"]),
            ("santander", &["com", "co.uk", "es", "de", "fr", "pl", "pt", "com.br", "com.mx"]),
            ("visa", &["com", "fr", "co.uk", "de", "eu"]),
            ("mastercard", &["com", "fr", "co.uk", "de", "eu"]),
            ("degiro", &["nl", "fr", "de", "co.uk", "es", "it", "ch", "at", "ie", "pt", "be", "dk", "se", "pl", "eu", "com"]),
            ("nintendo", &["com", "fr", "de", "co.uk", "es", "it", "nl", "ch", "co.jp", "eu"]),
            ("samsung", &["com", "fr", "de", "co.uk", "es", "it", "nl"]),
            ("vodafone", &["com", "co.uk", "de", "es", "it", "nl", "pt", "ie"]),
            ("deliveroo", &["com", "fr", "co.uk", "be", "it", "nl", "ie"]),
            ("airbnb", &["com", "fr", "de", "co.uk", "es", "it", "nl", "be", "ch", "ca", "eu"]),
            ("vinted", &["com", "fr", "de", "co.uk", "es", "it", "nl", "be", "pl", "lt"]),
            ("blablacar", &["com", "fr", "de", "co.uk", "es", "it", "pl"]),
            ("dhl", &["com", "fr", "de", "co.uk", "es", "it", "nl", "be", "ch", "eu"]),
        ];
        if EXACT_BRAND_TLDS
            .iter()
            .any(|(b, tlds)| *b == brand && tlds.contains(&tld))
        {
            return true;
        }
    }

    matches!(
        domain,
        // Big Tech, Hardware & Enterprise
        "google.com"
            | "apple.com"
            | "microsoft.com"
            | "microsoftonline.com"
            | "office.com"
            | "xbox.com"
            | "meta.com"
            | "facebook.com"
            | "instagram.com"
            | "whatsapp.com"
            | "sony.com"
            | "sony.net"
            | "playstation.com"
            | "nvidia.com"
            | "intel.com"
            | "amd.com"
            | "dell.com"
            | "hp.com"
            | "hpsmart.com"
            | "lenovo.com"
            | "adobe.com"
            | "oracle.com"
            | "ibm.com"
            | "sap.com"
            | "salesforce.com"
            | "cisco.com"
            | "zoom.us"
            | "zoom.com"
            | "webex.com"
            // AI, Cloud & Dev
            | "github.com"
            | "github.io"
            | "gitlab.com"
            | "atlassian.com"
            | "trello.com"
            | "bitbucket.org"
            | "cloudflare.com"
            | "vercel.com"
            | "netlify.com"
            | "digitalocean.com"
            | "hetzner.com"
            | "hetzner.de"
            | "linode.com"
            | "akamai.com"
            | "ovh.com"
            | "ovhcloud.com"
            | "ovh.net"
            | "scaleway.com"
            | "fly.io"
            | "render.com"
            | "railway.app"
            | "heroku.com"
            | "tailscale.com"
            | "hashicorp.com"
            | "terraform.io"
            | "grafana.com"
            | "elastic.co"
            | "snowflake.com"
            | "databricks.com"
            | "twilio.com"
            | "sendgrid.com"
            | "mailgun.com"
            | "postmarkapp.com"
            | "docker.com"
            | "npmjs.com"
            | "jetbrains.com"
            | "cursor.com"
            | "raycast.com"
            | "linear.app"
            | "sentry.io"
            | "datadoghq.com"
            | "supabase.com"
            | "mongodb.com"
            | "redis.io"
            | "redis.com"
            | "postman.com"
            | "openai.com"
            | "chatgpt.com"
            | "anthropic.com"
            | "claude.ai"
            | "huggingface.co"
            | "perplexity.ai"
            | "mistral.ai"
            | "deepl.com"
            | "grammarly.com"
            | "leetcode.com"
            // SaaS, Productivity, Jobs & Social
            | "linkedin.com"
            | "licdn.com"
            | "slack.com"
            | "discord.com"
            | "discordapp.com"
            | "notion.so"
            | "makenotion.com"
            | "notion.site"
            | "figma.com"
            | "canva.com"
            | "miro.com"
            | "asana.com"
            | "monday.com"
            | "clickup.com"
            | "airtable.com"
            | "typeform.com"
            | "todoist.com"
            | "evernote.com"
            | "obsidian.md"
            | "dropbox.com"
            | "dropboxmail.com"
            | "box.com"
            | "1password.com"
            | "bitwarden.com"
            | "dashlane.com"
            | "lastpass.com"
            | "yubico.com"
            | "okta.com"
            | "auth0.com"
            | "crowdstrike.com"
            | "nordvpn.com"
            | "nordaccount.com"
            | "protonvpn.com"
            | "mullvad.net"
            | "expressvpn.com"
            | "surfshark.com"
            | "proton.me"
            | "proton.ch"
            | "docusign.com"
            | "docusign.net"
            | "calendly.com"
            | "hubspot.com"
            | "zendesk.com"
            | "intercom.io"
            | "intercom.com"
            | "shopify.com"
            | "wordpress.com"
            | "automattic.com"
            | "substack.com"
            | "medium.com"
            | "patreon.com"
            | "indeed.com"
            | "glassdoor.com"
            | "welcometothejungle.com"
            | "malt.fr"
            | "upwork.com"
            | "fiverr.com"
            | "trustpilot.com"
            | "coursera.org"
            | "udemy.com"
            | "edx.org"
            | "khanacademy.org"
            | "codecademy.com"
            // Finance, Banks, Brokers & Crypto
            | "americanexpress.com"
            | "aexp.com"
            | "stripe.com"
            | "wise.com"
            | "transferwise.com"
            | "revolut.com"
            | "n26.com"
            | "monzo.com"
            | "adyen.com"
            | "squareup.com"
            | "square.com"
            | "robinhood.com"
            | "fidelity.com"
            | "schwab.com"
            | "vanguard.com"
            | "interactivebrokers.com"
            | "interactivebrokers.co.uk"
            | "ibkr.com"
            | "flatexdegiro.com"
            | "traderepublic.com"
            | "boursedirect.fr"
            | "bnpparibas.com"
            | "bnpparibas.fr"
            | "mabanque.bnpparibas"
            | "credit-agricole.fr"
            | "credit-agricole.com"
            | "societegenerale.fr"
            | "sg.fr"
            | "banquepopulaire.fr"
            | "bpce.fr"
            | "lcl.fr"
            | "lcl.com"
            | "creditmutuel.fr"
            | "cmcic.com"
            | "cic.fr"
            | "labanquepostale.fr"
            | "hellobank.fr"
            | "bforbank.com"
            | "monabanq.com"
            | "compte-nickel.fr"
            | "nickel.eu"
            | "home.saxo"
            | "saxobank.com"
            | "saxobanque.fr"
            | "etoro.com"
            | "trading212.com"
            | "swissquote.com"
            | "swissquote.ch"
            | "swissquote.eu"
            | "barclays.co.uk"
            | "barclays.com"
            | "chase.com"
            | "jpmorgan.com"
            | "jpmorganchase.com"
            | "bankofamerica.com"
            | "citi.com"
            | "citibank.com"
            | "wellsfargo.com"
            | "capitalone.com"
            | "goldmansachs.com"
            | "morganstanley.com"
            | "sofi.com"
            | "chime.com"
            | "venmo.com"
            | "cash.app"
            | "intuit.com"
            | "creditkarma.com"
            | "lloydsbank.com"
            | "lloydsbank.co.uk"
            | "natwest.com"
            | "rbs.co.uk"
            | "halifax.co.uk"
            | "starlingbank.com"
            | "nationwide.co.uk"
            | "bunq.com"
            | "commerzbank.de"
            | "deutsche-bank.de"
            | "db.com"
            | "sparkasse.de"
            | "dkb.de"
            | "comdirect.de"
            | "scalable.capital"
            | "rabobank.nl"
            | "abnamro.nl"
            | "abnamro.com"
            | "bbva.com"
            | "bbva.es"
            | "caixabank.es"
            | "unicredit.it"
            | "intesasanpaolo.com"
            | "postfinance.ch"
            | "zkb.ch"
            | "raiffeisen.ch"
            | "kbc.be"
            | "belfius.be"
            | "bred.fr"
            | "arkea.com"
            | "alan.com"
            | "finary.com"
            | "linxea.com"
            | "swile.co"
            | "edenred.fr"
            | "edenred.com"
            | "pluxee.fr"
            | "maif.fr"
            | "macif.fr"
            | "matmut.fr"
            | "gmf.fr"
            | "mma.fr"
            | "groupama.fr"
            | "generali.fr"
            | "generali.com"
            | "zurich.com"
            | "geico.com"
            | "progressive.com"
            | "statefarm.com"
            | "bancosantander.es"
            | "ubs.com"
            | "qonto.com"
            | "lydia-app.com"
            | "sumeria.eu"
            | "coinbase.com"
            | "binance.com"
            | "binance.us"
            | "kraken.com"
            | "bitpanda.com"
            | "swissborg.com"
            | "ledger.com"
            | "paypal-communication.com"
            // Retail, Delivery, Food, Logistics & Travel
            | "aliexpress.com"
            | "alibaba.com"
            | "walmart.com"
            | "target.com"
            | "costco.com"
            | "bestbuy.com"
            | "homedepot.com"
            | "lowes.com"
            | "macys.com"
            | "nordstrom.com"
            | "gap.com"
            | "asos.com"
            | "wayfair.com"
            | "chewy.com"
            | "newegg.com"
            | "bhphotovideo.com"
            | "rakuten.com"
            | "rakuten.fr"
            | "rakuten.co.jp"
            | "backmarket.com"
            | "backmarket.fr"
            | "otto.de"
            | "mediamarkt.de"
            | "saturn.de"
            | "coolblue.nl"
            | "coolblue.be"
            | "bol.com"
            | "elcorteingles.es"
            | "johnlewis.com"
            | "argos.co.uk"
            | "currys.co.uk"
            | "tesco.com"
            | "sainsburys.co.uk"
            | "zara.com"
            | "hm.com"
            | "uniqlo.com"
            | "nike.com"
            | "adidas.com"
            | "adidas.fr"
            | "adidas.de"
            | "adidas.co.uk"
            | "sephora.com"
            | "sephora.fr"
            | "shein.com"
            | "temu.com"
            | "etsy.com"
            | "stockx.com"
            | "goat.com"
            | "poshmark.com"
            | "mercari.com"
            | "leboncoin.fr"
            | "fnac.com"
            | "cdiscount.com"
            | "darty.com"
            | "boulanger.com"
            | "ldlc.com"
            | "veepee.fr"
            | "showroomprive.com"
            | "leroymerlin.fr"
            | "castorama.fr"
            | "manomano.fr"
            | "laredoute.fr"
            | "auchan.fr"
            | "intermarche.com"
            | "monoprix.fr"
            | "picard.fr"
            | "fedex.com"
            | "ups.com"
            | "laposte.fr"
            | "colissimo.fr"
            | "mondialrelay.fr"
            | "chronopost.fr"
            | "dpd.com"
            | "dpd.fr"
            | "dpd.co.uk"
            | "dpd.de"
            | "gls-group.eu"
            | "evri.com"
            | "royalmail.com"
            | "usps.com"
            | "deutschepost.de"
            | "post.ch"
            | "bpost.be"
            | "postnl.nl"
            | "correos.es"
            | "uber.com"
            | "ubereats.com"
            | "lyft.com"
            | "bolt.eu"
            | "doordash.com"
            | "grubhub.com"
            | "instacart.com"
            | "just-eat.co.uk"
            | "just-eat.fr"
            | "takeaway.com"
            | "thuisbezorgd.nl"
            | "lieferando.de"
            | "glovoapp.com"
            | "wolt.com"
            | "toogoodtogo.com"
            | "starbucks.com"
            | "booking.com"
            | "expedia.com"
            | "expedia.fr"
            | "expedia.co.uk"
            | "tripadvisor.com"
            | "tripadvisor.fr"
            | "skyscanner.net"
            | "skyscanner.com"
            | "hotels.com"
            | "agoda.com"
            | "kayak.com"
            | "getyourguide.com"
            | "viator.com"
            | "marriott.com"
            | "hilton.com"
            | "hyatt.com"
            | "ihg.com"
            | "accor.com"
            | "all.accor.com"
            | "airfrance.fr"
            | "airfrance.com"
            | "klm.com"
            | "klm.nl"
            | "transavia.com"
            | "delta.com"
            | "united.com"
            | "aa.com"
            | "southwest.com"
            | "jetblue.com"
            | "alaskaair.com"
            | "aircanada.com"
            | "qantas.com"
            | "lufthansa.com"
            | "swiss.com"
            | "austrian.com"
            | "brusselsairlines.com"
            | "ba.com"
            | "britishairways.com"
            | "iberia.com"
            | "vueling.com"
            | "tapairportugal.com"
            | "flytap.com"
            | "emirates.com"
            | "qatarairways.com"
            | "singaporeair.com"
            | "turkishairlines.com"
            | "ana.co.jp"
            | "jal.co.jp"
            | "ryanair.com"
            | "easyjet.com"
            | "eurostar.com"
            | "sncf-connect.com"
            | "oui.sncf"
            | "sncf.fr"
            | "thetrainline.com"
            | "trainline.com"
            | "flixbus.com"
            | "flixbus.fr"
            | "flixbus.de"
            | "bahn.de"
            | "ns.nl"
            | "sbb.ch"
            | "renfe.com"
            | "trenitalia.com"
            | "ratp.fr"
            | "iledefrance-mobilites.fr"
            | "tfl.gov.uk"
            | "ulys.com"
            | "fulli.com"
            | "sixt.com"
            | "hertz.com"
            | "avis.com"
            | "europcar.com"
            | "enterprise.com"
            | "tesla.com"
            // Streaming, News, Music, Tickets, Fitness & Gaming
            | "netflix.com"
            | "netflix.net"
            | "spotify.com"
            | "deezer.com"
            | "qobuz.com"
            | "tidal.com"
            | "soundcloud.com"
            | "bandcamp.com"
            | "youtube.com"
            | "disneyplus.com"
            | "disney.com"
            | "disneymail.com"
            | "disneymail.fr"
            | "primevideo.com"
            | "audible.com"
            | "audible.fr"
            | "audible.co.uk"
            | "audible.de"
            | "goodreads.com"
            | "kobo.com"
            | "hulu.com"
            | "max.com"
            | "hbomax.com"
            | "peacocktv.com"
            | "paramountplus.com"
            | "crunchyroll.com"
            | "canalplus.com"
            | "bbc.co.uk"
            | "bbc.com"
            | "nytimes.com"
            | "wsj.com"
            | "washingtonpost.com"
            | "ft.com"
            | "economist.com"
            | "bloomberg.com"
            | "reuters.com"
            | "theguardian.com"
            | "lemonde.fr"
            | "mediapart.fr"
            | "lefigaro.fr"
            | "spiegel.de"
            | "zeit.de"
            | "ticketmaster.com"
            | "ticketmaster.fr"
            | "ticketmaster.co.uk"
            | "eventbrite.com"
            | "meetup.com"
            | "shotgun.live"
            | "dice.fm"
            | "pathe.fr"
            | "ugc.fr"
            | "twitch.tv"
            | "tiktok.com"
            | "snapchat.com"
            | "pinterest.com"
            | "pinterest.fr"
            | "reddit.com"
            | "redditmail.com"
            | "x.com"
            | "twitter.com"
            | "strava.com"
            | "garmin.com"
            | "whoop.com"
            | "ouraring.com"
            | "fitbit.com"
            | "peloton.com"
            | "steampowered.com"
            | "epicgames.com"
            | "gog.com"
            | "humblebundle.com"
            | "itch.io"
            | "riotgames.com"
            | "blizzard.com"
            | "battle.net"
            | "ea.com"
            | "ubisoft.com"
            | "roblox.com"
            | "minecraft.net"
            | "hoyoverse.com"
            | "chess.com"
            | "lichess.org"
            | "duolingo.com"
            // Health, Utilities, Telecom & Public Services
            | "doctolib.fr"
            | "doctolib.com"
            | "ameli.fr"
            | "assurance-maladie.fr"
            | "impots.gouv.fr"
            | "dgfip.finances.gouv.fr"
            | "caf.fr"
            | "francetravail.fr"
            | "urssaf.fr"
            | "service-public.fr"
            | "ants.gouv.fr"
            | "moncompteformation.gouv.fr"
            | "ensap.gouv.fr"
            | "msa.fr"
            | "mgen.fr"
            | "harmonie-mutuelle.fr"
            | "irs.gov"
            | "ssa.gov"
            | "gov.uk"
            | "hmrc.gov.uk"
            | "edf.fr"
            | "engie.fr"
            | "totalenergies.fr"
            | "octopusenergy.fr"
            | "octopus.energy"
            | "free.fr"
            | "orange.fr"
            | "sfr.fr"
            | "red-by-sfr.fr"
            | "bouyguestelecom.fr"
            | "sosh.fr"
            | "ee.co.uk"
            | "o2.co.uk"
            | "three.co.uk"
            | "bt.com"
            | "telekom.de"
            | "telekom.com"
            | "telefonica.com"
            | "movistar.es"
            | "swisscom.ch"
            | "kpn.com"
            | "proximus.be"
            | "rogers.com"
            | "bell.ca"
            | "telstra.com.au"
            | "t-mobile.com"
            | "att.com"
            | "verizon.com"
    )
}

/// Collapse mail subdomains (`notifications.stripe.com`, `info.mail.paypal.com`) to the main
/// registrable website domain while preserving common 2-label ccTLDs (`co.uk`, `gouv.fr`, etc.).
pub fn extract_registrable_domain(domain: &str) -> Option<String> {
    if !is_valid_public_hostname(domain) {
        return None;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() <= 2 {
        return Some(domain.to_string());
    }
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let take = if matches!(
        last_two.as_str(),
        "co.uk"
            | "org.uk"
            | "ac.uk"
            | "gov.uk"
            | "com.au"
            | "net.au"
            | "co.jp"
            | "ne.jp"
            | "co.kr"
            | "com.br"
            | "com.mx"
            | "co.in"
            | "co.nz"
            | "gouv.fr"
            | "asso.fr"
            | "tm.fr"
            | "com.sg"
            | "com.hk"
            | "co.za"
    ) && labels.len() >= 3
    {
        3
    } else {
        2
    };
    Some(labels[labels.len() - take..].join("."))
}

/// Detect whether `raw` comes from an automated / system mailbox (e.g., `noreply@`,
/// `support@`, `notifications@`, `billing@`) so unknown services can render a unified
/// service icon instead of awkward abbreviations like `NR` or `SU`.
pub fn is_automated_sender(raw: &str) -> bool {
    let Some(first) = raw.split(',').next().map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let addr = if let Some((_, after)) = first.rsplit_once('<') {
        after.split('>').next().unwrap_or("").trim()
    } else {
        first
    };
    let Some((local_raw, domain_raw)) = addr.rsplit_once('@') else {
        return false;
    };
    let local = local_raw.trim().to_ascii_lowercase();
    let domain = domain_raw.trim().to_ascii_lowercase();
    if is_personal_or_relay_domain(&domain) && !local.contains("noreply") && !local.contains("no-reply") {
        return false;
    }

    let base = local.split('+').next().unwrap_or(&local);
    let cleaned = base.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_');
    matches!(
        cleaned,
        "noreply"
            | "no-reply"
            | "no_reply"
            | "donotreply"
            | "do-not-reply"
            | "do_not_reply"
            | "nepasrepondre"
            | "ne-pas-repondre"
            | "notifications"
            | "notification"
            | "notify"
            | "newsletter"
            | "newsletters"
            | "news"
            | "mailer"
            | "mailer-daemon"
            | "postmaster"
            | "bounce"
            | "bounces"
            | "billing"
            | "facturation"
            | "invoice"
            | "invoices"
            | "receipt"
            | "receipts"
            | "orders"
            | "order"
            | "commandes"
            | "support"
            | "help"
            | "aide"
            | "info"
            | "contact"
            | "security"
            | "securite"
            | "alerts"
            | "alert"
            | "team"
            | "hello"
            | "bonjour"
            | "accounts"
            | "account"
            | "updates"
            | "update"
            | "service"
            | "services"
            | "admin"
            | "robot"
            | "bot"
            | "system"
            | "communication"
            | "communications"
            | "marketing"
            | "auto"
    ) || cleaned.starts_with("noreply")
        || cleaned.starts_with("no-reply")
        || cleaned.starts_with("donotreply")
}

/// Return `true` if `domain` (or its registrable root) is a personal webmail, ISP, or relay email provider.
pub fn is_personal_or_relay_domain(domain: &str) -> bool {
    is_personal_or_relay_exact(domain)
        || extract_registrable_domain(domain)
            .is_some_and(|root| root != domain && is_personal_or_relay_exact(&root))
}

fn is_personal_or_relay_exact(domain: &str) -> bool {
    // Major multi-TLD global consumer webmail families
    if let Some((brand, tld)) = domain.split_once('.') {
        const PERSONAL_BRAND_TLDS: &[(&str, &[&str])] = &[
            ("outlook", &["com", "fr", "de", "co.uk", "es", "it", "be", "nl", "pt", "ie", "dk", "se", "jp", "kr", "sa", "com.au", "com.br", "com.mx", "co.nz", "in", "at", "ch", "cz", "pl", "hu", "gr"]),
            ("hotmail", &["com", "fr", "de", "co.uk", "es", "it", "be", "nl", "ca", "se", "ch", "jp", "co.nz", "com.au", "com.br", "com.mx", "com.ar", "co.za", "gr", "dk", "no", "fi"]),
            ("live", &["com", "fr", "de", "co.uk", "es", "it", "be", "nl", "ca", "se", "dk", "no", "jp", "cn", "ru", "in", "com.au", "com.mx", "com.ar", "com.pt", "co.za", "ie", "at"]),
            ("yahoo", &["com", "fr", "de", "co.uk", "es", "it", "be", "nl", "ca", "se", "dk", "no", "ie", "gr", "pl", "ro", "in", "co.in", "co.jp", "co.id", "co.nz", "com.au", "com.br", "com.mx", "com.ar", "com.tw", "com.hk", "com.sg", "com.ph", "com.my", "com.vn"]),
            ("gmx", &["com", "net", "de", "fr", "at", "ch", "li", "us", "co.uk", "es", "it", "eu"]),
            ("aol", &["com", "fr", "de", "co.uk", "ca", "it", "es", "jp", "com.au"]),
            ("fastmail", &["com", "fm", "us", "co.uk", "net", "org", "to", "cn", "es", "jp", "nl", "se"]),
            ("posteo", &["de", "net", "org", "eu", "com", "at", "ch", "co", "dk", "es", "fi", "fr", "ie", "in", "it", "jp", "li", "lu", "me", "mx", "nl", "no", "pl", "pt", "se", "uk", "us"]),
            ("tiscali", &["it", "co.uk", "fr", "nl", "be", "de", "cz"]),
            ("yopmail", &["com", "fr", "net"]),
        ];
        if PERSONAL_BRAND_TLDS
            .iter()
            .any(|(b, tlds)| *b == brand && tlds.contains(&tld))
        {
            return true;
        }
    }

    matches!(
        domain,
        // Google
        "gmail.com"
            | "googlemail.com"
            // Microsoft legacy
            | "msn.com"
            | "passport.com"
            | "windowslive.com"
            // Yahoo / AOL legacy
            | "ymail.com"
            | "rocketmail.com"
            | "myyahoo.com"
            | "aim.com"
            // Apple & Hide My Email
            | "icloud.com"
            | "me.com"
            | "mac.com"
            | "privaterelay.appleid.com"
            // Proton & Proton Pass aliases
            | "proton.me"
            | "protonmail.com"
            | "protonmail.ch"
            | "pm.me"
            | "passmail.net"
            | "passinbox.com"
            | "passfwd.com"
            // US & Canada ISPs
            | "comcast.net"
            | "xfinity.com"
            | "verizon.net"
            | "att.net"
            | "sbcglobal.net"
            | "bellsouth.net"
            | "ameritech.net"
            | "pacbell.net"
            | "swbell.net"
            | "prodigy.net"
            | "flash.net"
            | "nvbell.net"
            | "snet.net"
            | "cox.net"
            | "charter.net"
            | "spectrum.net"
            | "rr.com"
            | "roadrunner.com"
            | "twc.com"
            | "earthlink.net"
            | "mindspring.com"
            | "optonline.net"
            | "optimum.net"
            | "juno.com"
            | "netzero.net"
            | "netzero.com"
            | "frontier.com"
            | "frontiernet.net"
            | "centurylink.net"
            | "q.com"
            | "windstream.net"
            | "embarqmail.com"
            | "mediacombb.net"
            | "suddenlink.net"
            | "rcn.com"
            | "wowway.com"
            | "sonic.net"
            | "shaw.ca"
            | "sympatico.ca"
            | "telus.net"
            | "videotron.ca"
            | "bell.net"
            | "cogeco.ca"
            | "cgocable.ca"
            | "eastlink.ca"
            | "sasktel.net"
            | "globetrotter.net"
            // UK & Ireland ISPs
            | "btinternet.com"
            | "btopenworld.com"
            | "talk21.com"
            | "sky.com"
            | "virginmedia.com"
            | "virgin.net"
            | "ntlworld.com"
            | "blueyonder.co.uk"
            | "talktalk.net"
            | "plus.com"
            | "fsmail.net"
            | "lineone.net"
            | "supanet.com"
            | "tesco.net"
            | "eircom.net"
            | "eir.ie"
            | "vodafone.ie"
            | "upcmail.ie"
            // DACH (Germany, Austria, Switzerland) ISPs & webmail
            | "web.de"
            | "t-online.de"
            | "freenet.de"
            | "arcor.de"
            | "vodafone.de"
            | "1und1.de"
            | "online.de"
            | "onlinehome.de"
            | "email.de"
            | "kabelmail.de"
            | "unitybox.de"
            | "o2online.de"
            | "alice-dsl.de"
            | "alice-dsl.net"
            | "versanet.de"
            | "ewetel.net"
            | "osnanet.de"
            | "netcologne.de"
            | "mnet-online.de"
            | "aon.at"
            | "a1.net"
            | "chello.at"
            | "inode.at"
            | "liwest.at"
            | "bluewin.ch"
            | "sunrise.ch"
            | "hispeed.ch"
            | "cablecom.ch"
            | "vtx.ch"
            | "romandie.com"
            | "netplus.ch"
            | "citycable.ch"
            // Benelux (Netherlands, Belgium) ISPs
            | "ziggo.nl"
            | "kpnmail.nl"
            | "kpnplanet.nl"
            | "planet.nl"
            | "hetnet.nl"
            | "xs4all.nl"
            | "chello.nl"
            | "home.nl"
            | "upcmail.nl"
            | "casema.nl"
            | "quicknet.nl"
            | "telfort.nl"
            | "zonnet.nl"
            | "caiway.nl"
            | "solcon.nl"
            | "zeelandnet.nl"
            | "skynet.be"
            | "telenet.be"
            | "scarlet.be"
            | "voo.be"
            | "belgacom.net"
            | "pandora.be"
            | "edpnet.be"
            | "base.be"
            // France ISPs & personal webmail
            | "orange.fr"
            | "wanadoo.fr"
            | "free.fr"
            | "aliceadsl.fr"
            | "sfr.fr"
            | "neuf.fr"
            | "cegetel.net"
            | "club-internet.fr"
            | "numericable.fr"
            | "numericable.com"
            | "noos.fr"
            | "laposte.net"
            | "bbox.fr"
            | "voila.fr"
            | "caramail.com"
            | "caramail.fr"
            | "libertysurf.fr"
            | "worldonline.fr"
            | "9online.fr"
            | "nordnet.fr"
            | "dartybox.com"
            | "infonie.fr"
            | "tele2.fr"
            | "estvideo.fr"
            | "mailo.com"
            | "netcourrier.com"
            | "lilo.org"
            | "etik.com"
            | "ik.me"
            | "infomaniak.com"
            // Southern Europe (Italy, Spain, Portugal) ISPs & webmail
            | "libero.it"
            | "virgilio.it"
            | "alice.it"
            | "tin.it"
            | "tim.it"
            | "fastwebnet.it"
            | "email.it"
            | "katamail.com"
            | "inwind.it"
            | "iol.it"
            | "blu.it"
            | "windtre.it"
            | "telefonica.net"
            | "terra.es"
            | "ono.com"
            | "jazztel.es"
            | "ya.com"
            | "eresmas.com"
            | "wanadoo.es"
            | "orange.es"
            | "sapo.pt"
            | "clix.pt"
            | "netcabo.pt"
            | "iol.pt"
            // Central & Eastern Europe / CIS webmail & ISPs
            | "wp.pl"
            | "onet.pl"
            | "interia.pl"
            | "o2.pl"
            | "tlen.pl"
            | "gazeta.pl"
            | "poczta.fm"
            | "seznam.cz"
            | "email.cz"
            | "post.cz"
            | "centrum.cz"
            | "volny.cz"
            | "azet.sk"
            | "centrum.sk"
            | "freemail.hu"
            | "citromail.hu"
            | "yandex.com"
            | "yandex.ru"
            | "ya.ru"
            | "mail.ru"
            | "bk.ru"
            | "inbox.ru"
            | "list.ru"
            | "rambler.ru"
            | "ukr.net"
            | "i.ua"
            | "meta.ua"
            // Nordics ISPs & webmail
            | "telia.com"
            | "comhem.se"
            | "bredband.net"
            | "spray.se"
            | "passagen.se"
            | "online.no"
            | "broadpark.no"
            | "getmail.no"
            | "mail.dk"
            | "tdcadsl.dk"
            | "stofanet.dk"
            | "youmail.dk"
            | "jubii.dk"
            | "luukku.com"
            | "kolumbus.fi"
            | "elisa.fi"
            | "saunalahti.fi"
            | "suomi24.fi"
            | "pp.inet.fi"
            // Oceania (Australia, New Zealand) ISPs
            | "bigpond.com"
            | "bigpond.net.au"
            | "optusnet.com.au"
            | "iinet.net.au"
            | "internode.on.net"
            | "tpg.com.au"
            | "dodo.com.au"
            | "westnet.com.au"
            | "xtra.co.nz"
            | "spark.co.nz"
            | "slingshot.co.nz"
            | "orcon.net.nz"
            // Latin America webmail & ISPs
            | "uol.com.br"
            | "bol.com.br"
            | "terra.com.br"
            | "ig.com.br"
            | "globo.com"
            | "globomail.com"
            | "r7.com"
            | "prodigy.net.mx"
            | "infinitummail.com"
            // Asia (Japan, Korea, China, India) webmail & mobile/ISP carriers
            | "naver.com"
            | "daum.net"
            | "hanmail.net"
            | "nate.com"
            | "kakao.com"
            | "qq.com"
            | "foxmail.com"
            | "163.com"
            | "126.com"
            | "yeah.net"
            | "sina.com"
            | "sina.cn"
            | "sohu.com"
            | "aliyun.com"
            | "rediffmail.com"
            | "docomo.ne.jp"
            | "ezweb.ne.jp"
            | "au.com"
            | "softbank.ne.jp"
            | "nifty.com"
            | "biglobe.ne.jp"
            | "ocn.ne.jp"
            | "so-net.ne.jp"
            | "plala.or.jp"
            // Global personal webmail, privacy mail, aliases & disposable addresses
            | "zoho.com"
            | "zohomail.com"
            | "zohomail.eu"
            | "hey.com"
            | "mail.com"
            | "email.com"
            | "usa.com"
            | "iname.com"
            | "europe.com"
            | "tutanota.com"
            | "tutanota.de"
            | "tuta.com"
            | "tutamail.com"
            | "keemail.me"
            | "mailbox.org"
            | "mailfence.com"
            | "hushmail.com"
            | "hush.com"
            | "runbox.com"
            | "startmail.com"
            | "skiff.com"
            | "disroot.org"
            | "riseup.net"
            | "autistici.org"
            | "migadu.com"
            | "pobox.com"
            | "kolabnow.com"
            | "lavabit.com"
            | "cock.li"
            | "duck.com"
            | "mozmail.com"
            | "simplelogin.com"
            | "simplelogin.co"
            | "simplelogin.io"
            | "slmail.me"
            | "aleeas.com"
            | "anonaddy.com"
            | "addy.io"
            | "guerrillamail.com"
            | "temp-mail.org"
            | "10minutemail.com"
            | "trashmail.com"
            | "sharklasers.com"
            | "mailinator.com"
            // Transactional relays
            | "sendgrid.net"
            | "amazonses.com"
            | "mailgun.org"
            | "mcsv.net"
            | "rsgsv.net"
    )
}

/// Reject loopback, private, link-local, CGNAT, multicast, unspecified, and IPv4-mapped private IPs.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_ipv4(mapped);
            }
            is_public_ipv6(v6)
        }
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64; // 100.64.0.0/10
    let is_benchmark = oct[0] == 198 && (oct[1] == 18 || oct[1] == 19); // 198.18.0.0/15
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_documentation()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !is_cgnat
        && !is_benchmark
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    let is_ula = (seg[0] & 0xfe00) == 0xfc00; // fc00::/7
    let is_link_local = (seg[0] & 0xffc0) == 0xfe80; // fe80::/10
    let is_doc = seg[0] == 0x2001 && seg[1] == 0x0db8; // 2001:db8::/32
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !is_ula
        && !is_link_local
        && !is_doc
}

/// Inspect magic bytes and allow only safe raster image formats (never SVG/HTML/JS).
pub fn detect_raster_image_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") && bytes.len() >= 24 {
        return Some("image/png");
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) && bytes.len() >= 24 {
        return Some("image/jpeg");
    }
    if (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) && bytes.len() >= 24 {
        return Some("image/gif");
    }
    if bytes.len() >= 24 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if bytes.len() >= 22
        && (bytes.starts_with(&[0x00, 0x00, 0x01, 0x00])
            || bytes.starts_with(&[0x00, 0x00, 0x02, 0x00]))
    {
        return Some("image/x-icon");
    }
    None
}

/// Extract prioritized HTTPS icon URLs from HTML `<link rel="...">` tags (excluding `.svg`).
pub fn extract_html_icon_hrefs(html: &str, base_url: &str) -> Vec<String> {
    let mut scored: Vec<(u8, String)> = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut search_from = 0usize;

    while let Some(rel_idx) = lower[search_from..].find("<link") {
        let start = search_from + rel_idx;
        let Some(end_rel) = lower[start..].find('>') else {
            break;
        };
        let end = start + end_rel + 1;
        let tag_orig = &html[start..end];
        let tag_lc = &lower[start..end];
        search_from = end;

        let Some(rel_val) = extract_attr(tag_orig, tag_lc, "rel") else {
            continue;
        };
        let rel_lc = rel_val.to_ascii_lowercase();
        let priority = if rel_lc.contains("apple-touch-icon") {
            0
        } else if rel_lc.split_whitespace().any(|t| t == "icon") || rel_lc.contains("shortcut icon") {
            1
        } else {
            continue;
        };

        let Some(href_raw) = extract_attr(tag_orig, tag_lc, "href") else {
            continue;
        };
        let href_unescaped = href_raw.trim().replace("&amp;", "&");
        let href = href_unescaped.trim();
        if href.is_empty()
            || href.starts_with("data:")
            || href.to_ascii_lowercase().contains(".svg")
        {
            continue;
        }
        if let Some(resolved) = resolve_https_url(base_url, href) {
            if !scored.iter().any(|(_, u)| u == &resolved) {
                scored.push((priority, resolved));
            }
        }
    }

    scored.sort_by_key(|(p, _)| *p);
    scored.into_iter().take(4).map(|(_, u)| u).collect()
}

fn extract_attr<'a>(tag_orig: &'a str, tag_lc: &str, attr_name: &str) -> Option<&'a str> {
    let bytes = tag_lc.as_bytes();
    let mut pos = 0usize;
    while let Some(found) = tag_lc[pos..].find(attr_name) {
        let idx = pos + found;
        let before_ok = idx == 0 || bytes[idx - 1].is_ascii_whitespace();
        let after_idx = idx + attr_name.len();
        if before_ok && after_idx < bytes.len() {
            let rest = &tag_orig[after_idx..];
            let trimmed = rest.trim_start();
            if let Some(after_eq) = trimmed.strip_prefix('=') {
                let val_start = after_eq.trim_start();
                if let Some(quoted) = val_start.strip_prefix('"') {
                    if let Some(end_q) = quoted.find('"') {
                        return Some(&quoted[..end_q]);
                    }
                } else if let Some(quoted) = val_start.strip_prefix('\'') {
                    if let Some(end_q) = quoted.find('\'') {
                        return Some(&quoted[..end_q]);
                    }
                } else {
                    let end_u = val_start
                        .find(|c: char| c.is_ascii_whitespace() || c == '>')
                        .unwrap_or(val_start.len());
                    return Some(&val_start[..end_u]);
                }
            }
        }
        pos = after_idx;
    }
    None
}

fn parse_https_url(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("https://")?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let host = host_port.split(':').next()?.trim().to_ascii_lowercase();
    if host_port.contains('@') || !is_valid_public_hostname(&host) {
        return None;
    }
    Some((host, path.to_string()))
}

fn resolve_https_url(base_url: &str, location: &str) -> Option<String> {
    let loc = location.trim();
    if loc.starts_with("https://") {
        return Some(loc.to_string());
    }
    if let Some(no_scheme) = loc.strip_prefix("//") {
        return Some(format!("https://{no_scheme}"));
    }
    let (base_host, base_path) = parse_https_url(base_url)?;
    if loc.starts_with('/') {
        Some(format!("https://{base_host}{loc}"))
    } else if !loc.contains("://") {
        let dir = match base_path.rfind('/') {
            Some(i) => &base_path[..=i],
            None => "/",
        };
        Some(format!("https://{base_host}{dir}{loc}"))
    } else {
        None
    }
}

async fn fetch_https_public_bytes(
    start_url: &str,
    max_bytes: usize,
    truncate_at_limit: bool,
) -> Option<(String, Vec<u8>)> {
    let mut url = start_url.to_string();

    for _hop in 0..=3 {
        let (host, _path) = parse_https_url(&url)?;
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 443))
            .await
            .ok()?
            .collect();
        if addrs.is_empty() || addrs.iter().any(|a| !is_public_ip(a.ip())) {
            return None;
        }
        let pinned_addr = addrs[0];

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(FETCH_TIMEOUT)
            .user_agent(USER_AGENT)
            .resolve(&host, pinned_addr)
            .build()
            .ok()?;

        let mut resp = client.get(&url).send().await.ok()?;
        let status = resp.status();
        if status.is_redirection() {
            let loc = resp.headers().get(reqwest::header::LOCATION)?.to_str().ok()?;
            url = resolve_https_url(&url, loc)?;
            continue;
        }
        if !status.is_success() {
            return None;
        }

        if !truncate_at_limit {
            if let Some(len) = resp.content_length() {
                if len as usize > max_bytes {
                    return None;
                }
            }
        }
        let mut buf = Vec::with_capacity(max_bytes.min(16_384));
        while let Some(chunk) = resp.chunk().await.ok()? {
            if buf.len() + chunk.len() > max_bytes {
                if truncate_at_limit {
                    let take = max_bytes - buf.len();
                    buf.extend_from_slice(&chunk[..take]);
                    break;
                }
                return None;
            }
            buf.extend_from_slice(&chunk);
        }
        return Some((url, buf));
    }
    None
}

async fn try_fetch_raster(url: &str) -> Option<(String, Vec<u8>)> {
    let (_final_url, bytes) = fetch_https_public_bytes(url, MAX_LOGO_BYTES, false).await?;
    let mime = detect_raster_image_type(&bytes)?;
    Some((mime.to_string(), bytes))
}

/// Safely fetch the official website icon for `domain` over validated public HTTPS.
///
/// When `allow_custom` is true, permits fetching user-authorized custom domains after
/// syntax/personal-provider checks (`is_valid_public_hostname` and `!is_personal_or_relay_domain`).
///
/// Order:
/// 1. `apple-touch-icon.png` on root or `www.` (crisp Retina PNG)
/// 2. `<link rel="apple-touch-icon" | "icon">` discovered from homepage HTML
/// 3. `favicon.ico` on root or `www.`
/// 4. DuckDuckGo icon proxy (`icons.duckduckgo.com/ip3/{domain}.ico`) when site WAF blocks bots
pub async fn fetch_site_logo(domain: &str, allow_custom: bool) -> Option<(String, Vec<u8>)> {
    if !is_valid_public_hostname(domain) || is_personal_or_relay_domain(domain) {
        return None;
    }
    if !allow_custom && !is_trusted_company_domain(domain) {
        return None;
    }

    let direct_candidates = [
        format!("https://{domain}/apple-touch-icon.png"),
        format!("https://www.{domain}/apple-touch-icon.png"),
    ];
    for url in &direct_candidates {
        if let Some(hit) = try_fetch_raster(url).await {
            return Some(hit);
        }
    }

    for home in [format!("https://{domain}/"), format!("https://www.{domain}/")] {
        if let Some((final_home, html_bytes)) =
            fetch_https_public_bytes(&home, MAX_HTML_BYTES, true).await
        {
            let html = String::from_utf8_lossy(&html_bytes);
            for icon_url in extract_html_icon_hrefs(&html, &final_home) {
                if let Some(hit) = try_fetch_raster(&icon_url).await {
                    return Some(hit);
                }
            }
            break;
        }
    }

    let ico_candidates = [
        format!("https://{domain}/favicon.ico"),
        format!("https://www.{domain}/favicon.ico"),
        format!("https://icons.duckduckgo.com/ip3/{domain}.ico"),
        format!("https://icons.duckduckgo.com/ip3/www.{domain}.ico"),
    ];
    for url in &ico_candidates {
        if let Some(hit) = try_fetch_raster(url).await {
            return Some(hit);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_registrable_logo_domains_and_blocks_spoofing() {
        assert_eq!(
            logo_lookup_domain("Stripe <notifications@mail.stripe.com>", false, true).as_deref(),
            Some("stripe.com")
        );
        assert_eq!(
            logo_lookup_domain("GitHub <noreply@notifications.github.com>", false, true).as_deref(),
            Some("github.com")
        );
        assert_eq!(
            logo_lookup_domain("HSBC <alerts@mail.hsbc.co.uk>", false, true).as_deref(),
            Some("hsbc.co.uk")
        );
        assert_eq!(
            logo_lookup_domain("Amazon <order-update@amazon.de>", false, true).as_deref(),
            Some("amazon.de")
        );
        assert_eq!(
            logo_lookup_domain("Google <no-reply@accounts.google.com>", false, true).as_deref(),
            Some("google.com")
        );
        assert_eq!(
            logo_lookup_domain("PayPal <service@intl.paypal-communication.com>", false, true)
                .as_deref(),
            Some("paypal.com")
        );
        assert_eq!(
            logo_lookup_domain("Disney+ <hello@mail.disneymail.com>", false, true).as_deref(),
            Some("disneyplus.com")
        );
        assert_eq!(
            logo_lookup_domain("Reddit <noreply@redditmail.com>", false, true).as_deref(),
            Some("reddit.com")
        );
        assert_eq!(
            logo_lookup_domain("Chase <no-reply@alertsp.chase.com>", false, true).as_deref(),
            Some("chase.com")
        );
        assert_eq!(
            logo_lookup_domain("KLM <news@klm.com>", false, true).as_deref(),
            Some("klm.com")
        );
        assert_eq!(
            logo_lookup_domain("HMRC <noreply@hmrc.gov.uk>", false, true).as_deref(),
            Some("hmrc.gov.uk")
        );
        assert_eq!(
            logo_lookup_domain("Tailscale <notifications@tailscale.com>", false, true).as_deref(),
            Some("tailscale.com")
        );

        // Lookalike TLDs registered by an attacker must be rejected even if authenticated
        assert_eq!(
            logo_lookup_domain("Stripe <security@stripe.co>", false, true),
            None
        );
        assert_eq!(
            logo_lookup_domain("PayPal <support@paypal.xyz>", false, true),
            None
        );
        assert_eq!(
            logo_lookup_domain("HSBC <info@hsbc.ru>", false, true),
            None
        );

        // Unauthenticated mails (no dmarc=pass / aligned dkim=pass) never trigger logo fetches
        assert_eq!(
            logo_lookup_domain("Stripe <notifications@mail.stripe.com>", false, false),
            None
        );
        // Untrusted / random domains never trigger logo fetches even when authenticated
        assert_eq!(
            logo_lookup_domain("Random Blog <news@random-tracker-blog.com>", false, true),
            None
        );
        // Phishing lookalike domain rejected even if authenticated
        assert_eq!(
            logo_lookup_domain("Amazon <help@amazon.evil.com>", false, true),
            None
        );
        // Spam messages never resolve to logos
        assert_eq!(
            logo_lookup_domain("LinkedIn <messages-noreply@linkedin.com>", true, true),
            None
        );
        // Personal webmail stays as light-gray initials
        assert_eq!(logo_lookup_domain("Alice <alice@gmail.com>", false, true), None);
        assert_eq!(logo_lookup_domain("Bob <bob@proton.me>", false, true), None);
        assert_eq!(logo_lookup_domain("Jean <jean@free.fr>", false, true), None);
        // Punycode and IP literals rejected
        assert_eq!(
            logo_lookup_domain("Support <a@xn--linkedn-9ya.com>", false, true),
            None
        );
        assert_eq!(logo_lookup_domain("Admin <a@127.0.0.1>", false, true), None);

        // User-authorized custom domains resolve on non-spam mail (verified or unverified),
        // but still never on spam or personal webmail providers.
        let custom: HashSet<String> = [
            "my-regional-bank.example".to_string(),
            "credit-agricole.fr".to_string(),
            "gmail.com".to_string(),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            logo_lookup_domain_with_custom(
                "My Bank <info@mail.my-regional-bank.example>",
                false,
                true,
                &custom,
            )
            .as_deref(),
            Some("my-regional-bank.example")
        );
        assert_eq!(
            logo_lookup_domain_with_custom(
                "My Bank <info@mail.my-regional-bank.example>",
                false,
                false,
                &custom,
            )
            .as_deref(),
            Some("my-regional-bank.example")
        );
        assert_eq!(
            logo_lookup_domain_with_custom(
                "CA <contact@credit-agricole.fr>",
                false,
                false,
                &custom,
            )
            .as_deref(),
            Some("credit-agricole.fr")
        );
        assert_eq!(
            logo_lookup_domain_with_custom(
                "My Bank <info@mail.my-regional-bank.example>",
                true,
                false,
                &custom,
            ),
            None
        );
        assert_eq!(
            logo_lookup_domain_with_custom("Alice <alice@gmail.com>", false, false, &custom),
            None
        );

        assert_eq!(
            normalize_custom_logo_domain("https://www.MyBank.example/login").as_deref(),
            Some("mybank.example")
        );
        assert_eq!(normalize_custom_logo_domain("gmail.com"), None);
        assert_eq!(normalize_custom_logo_domain("mail.orange.fr"), None);
        assert_eq!(normalize_custom_logo_domain("wanadoo.fr"), None);
        assert_eq!(normalize_custom_logo_domain("free.fr"), None);
        assert_eq!(normalize_custom_logo_domain("sfr.fr"), None);
        assert_eq!(normalize_custom_logo_domain("bbox.fr"), None);
        assert_eq!(normalize_custom_logo_domain("laposte.net"), None);
        assert_eq!(normalize_custom_logo_domain("outlook.fr"), None);
        assert_eq!(normalize_custom_logo_domain("comcast.net"), None);
        assert_eq!(normalize_custom_logo_domain("btinternet.com"), None);
        assert_eq!(normalize_custom_logo_domain("privaterelay.appleid.com"), None);
        assert_eq!(normalize_custom_logo_domain("mozmail.com"), None);
        assert_eq!(normalize_custom_logo_domain("bigpond.net.au"), None);
        assert_eq!(normalize_custom_logo_domain("naver.com"), None);
        assert_eq!(normalize_custom_logo_domain("wp.pl"), None);
        assert_eq!(normalize_custom_logo_domain("seznam.cz"), None);
        assert_eq!(normalize_custom_logo_domain("uol.com.br"), None);
        assert_eq!(normalize_custom_logo_domain("1und1.de"), None);
        assert_eq!(normalize_custom_logo_domain("aon.at"), None);
        assert_eq!(normalize_custom_logo_domain("docomo.ne.jp"), None);
        assert_eq!(normalize_custom_logo_domain("127.0.0.1"), None);
        assert_eq!(normalize_custom_logo_domain("xn--fake-9ya.com"), None);
    }

    #[test]
    fn enforces_public_ip_and_raster_magic_bytes() {
        assert!(!is_public_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("10.0.0.5".parse().unwrap()));
        assert!(!is_public_ip("172.16.1.1".parse().unwrap()));
        assert!(!is_public_ip("192.168.1.10".parse().unwrap()));
        assert!(!is_public_ip("169.254.169.254".parse().unwrap()));
        assert!(!is_public_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_public_ip("::1".parse().unwrap()));
        assert!(!is_public_ip("fc00::1".parse().unwrap()));
        assert!(!is_public_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_public_ip("93.184.216.34".parse().unwrap()));

        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(&[0u8; 20]);
        assert_eq!(detect_raster_image_type(&png), Some("image/png"));
        assert_eq!(detect_raster_image_type(b"<svg><script>alert(1)</script></svg>"), None);
        assert_eq!(detect_raster_image_type(b"<html>forbidden</html>"), None);
    }

    #[test]
    fn extracts_and_prioritizes_html_icon_links() {
        let html = r#"
          <html><head>
            <link rel="icon" href="/favicon.svg" type="image/svg+xml">
            <link rel="icon" type="image/png" href="/img/icon-32.png">
            <link rel="apple-touch-icon" sizes="180x180" href="//cdn.example.com/apple-180.png">
          </head></html>
        "#;
        let icons = extract_html_icon_hrefs(html, "https://example.com/en/");
        assert_eq!(
            icons,
            vec![
                "https://cdn.example.com/apple-180.png",
                "https://example.com/img/icon-32.png",
            ]
        );
    }

    #[test]
    fn detects_automated_senders_vs_human_contacts() {
        assert!(is_automated_sender("Acme <noreply@unknown-shop.io>"));
        assert!(is_automated_sender("Support <support@random-saas.com>"));
        assert!(is_automated_sender("ne-pas-repondre@service-public.example"));
        assert!(!is_automated_sender("Alice Martin <alice.martin@gmail.com>"));
        assert!(!is_automated_sender("John Doe <john.doe@acme-corp.example>"));
    }

    #[test]
    fn validates_and_matches_global_spam_exceptions() {
        assert_eq!(
            normalize_spam_exception("Friend <Friend.Name@GMAIL.com>").as_deref(),
            Some("friend.name@gmail.com")
        );
        assert_eq!(
            normalize_spam_exception("https://news.MyCompany.example/alerts").as_deref(),
            Some("mycompany.example")
        );
        // Bare personal domains and wildcards must be rejected
        assert_eq!(normalize_spam_exception("gmail.com"), None);
        assert_eq!(normalize_spam_exception("*@gmail.com"), None);
        assert_eq!(normalize_spam_exception("@mycompany.example"), None);

        let exceptions: HashSet<String> = [
            "friend@gmail.com".to_string(),
            "mycompany.example".to_string(),
        ]
        .into_iter()
        .collect();

        assert!(sender_matches_exception(
            "Friend <friend@gmail.com>",
            false,
            &exceptions
        ));
        assert!(!sender_matches_exception(
            "Stranger <other@gmail.com>",
            false,
            &exceptions
        ));
        assert!(sender_matches_exception(
            "Alerts <alerts@news.mycompany.example>",
            false,
            &exceptions
        ));
        // Forged auth failures never get exempted
        assert!(!sender_matches_exception(
            "Alerts <alerts@news.mycompany.example>",
            true,
            &exceptions
        ));
        assert!(spam_reason_indicates_auth_failure(
            "DMARC authentication failed (possible spoofing)"
        ));
        assert!(!spam_reason_indicates_auth_failure(
            "Claims to be Acme from unrelated domain"
        ));
    }
}
