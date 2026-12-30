//! MailVault (`mbox-webmail`) entry point, configuration parser, and Axum HTTP server.

mod brands;
mod db;
mod mbox;
mod web;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info};

struct Config {
    mbox_path: PathBuf,
    upload_dir: PathBuf,
    db_path: PathBuf,
    host: String,
    port: u16,
    basic_auth: Option<(String, String)>,
    fetch_logos: bool,
}

fn parse_config() -> (bool, Config) {
    let mut mbox_path = std::env::var("MBOX_PATH").unwrap_or_else(|_| "/data/mbox".to_string());
    let mut db_path = std::env::var("DB_PATH").unwrap_or_else(|_| "/data/db/mail.db".to_string());
    let mut upload_dir = std::env::var("UPLOAD_DIR").ok().filter(|s| !s.is_empty());
    let mut host = std::env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
    let mut port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8080);
    let mut fetch_logos = std::env::var("OFFLINE_LOGOS")
        .map(|v| v != "1" && !v.eq_ignore_ascii_case("true"))
        .unwrap_or(true);

    let mut healthcheck = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--healthcheck" => healthcheck = true,
            "--mbox" => {
                if let Some(v) = args.next() {
                    mbox_path = v;
                }
            }
            "--db" => {
                if let Some(v) = args.next() {
                    db_path = v;
                }
            }
            "--upload-dir" => {
                if let Some(v) = args.next() {
                    upload_dir = Some(v);
                }
            }
            "--host" => {
                if let Some(v) = args.next() {
                    host = v;
                }
            }
            "--port" => {
                if let Some(v) = args.next() {
                    if let Ok(p) = v.parse() {
                        port = p;
                    }
                }
            }
            "--offline-logos" => fetch_logos = false,
            _ => {}
        }
    }

    let db_pb = PathBuf::from(&db_path);
    let resolved_upload_dir = upload_dir.map(PathBuf::from).unwrap_or_else(|| {
        db_pb
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("uploads")
    });

    let basic_auth = match (
        std::env::var("BASIC_AUTH_USER").ok().filter(|s| !s.is_empty()),
        std::env::var("BASIC_AUTH_PASS").ok().filter(|s| !s.is_empty()),
    ) {
        (Some(u), Some(p)) => Some((u, p)),
        _ => None,
    };

    (
        healthcheck,
        Config {
            mbox_path: PathBuf::from(mbox_path),
            upload_dir: resolved_upload_dir,
            db_path: db_pb,
            host,
            port,
            basic_auth,
            fetch_logos,
        },
    )
}

fn run_healthcheck(port: u16) -> i32 {
    let addr = format!("127.0.0.1:{}", port);
    let Ok(mut stream) = TcpStream::connect_timeout(
        &addr
            .parse()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], port))),
        Duration::from_secs(3),
    ) else {
        return 1;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let req = format!(
        "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        port
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return 1;
    }
    let mut buf = [0u8; 64];
    let Ok(n) = stream.read(&mut buf) else {
        return 1;
    };
    let head = String::from_utf8_lossy(&buf[..n]);
    if head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200") {
        0
    } else {
        1
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("Shutting down gracefully...");
}

#[tokio::main]
async fn main() {
    let (is_healthcheck, cfg) = parse_config();
    if is_healthcheck {
        std::process::exit(run_healthcheck(cfg.port));
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "mbox_webmail=info".to_string()),
        )
        .init();

    if let Err(e) = db::init_schema(&cfg.db_path) {
        error!("Failed initializing SQLite schema at {:?}: {}", cfg.db_path, e);
        std::process::exit(1);
    }
    let _ = std::fs::create_dir_all(&cfg.upload_dir);

    let state = Arc::new(web::AppState {
        mbox_path: cfg.mbox_path.clone(),
        upload_dir: cfg.upload_dir.clone(),
        db_path: cfg.db_path.clone(),
        indexing: AtomicBool::new(false),
        basic_auth: cfg.basic_auth,
        fetch_logos: cfg.fetch_logos,
        csrf_token: web::generate_csrf_token(),
        logo_locks: tokio::sync::Mutex::new(std::collections::HashMap::new()),
    });

    let roots = vec![cfg.mbox_path.clone(), cfg.upload_dir.clone()];
    match db::needs_reindex(&cfg.db_path, &roots) {
        Ok(true) => {
            info!("MBOX changes detected — triggering initial background index");
            web::trigger_background_reindex(state.clone());
        }
        Ok(false) => {
            info!("Index is up-to-date");
        }
        Err(e) => {
            error!("Failed checking index state: {}", e);
        }
    }

    let addr: SocketAddr = format!("{}:{}", cfg.host, cfg.port)
        .parse()
        .expect("Invalid HOST:PORT");

    let app = web::router(state);
    info!("MBOX Webmail listening on http://{}", addr);

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("Failed to bind TCP listener");

    if let Err(e) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        error!("Server error: {}", e);
    }
}
