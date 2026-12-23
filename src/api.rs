//! `filescan api`: a small HTTP API next to the scanner.
//!
//!   GET /scan                                   send every file in the inbox to the scanner;
//!                                               returns a job_id (POST works too)
//!   GET /scan/{job_id}                          progress and verdicts of that job
//!   GET /scan/result?filename=NAME[&limit=N]    files whose original or stored name contains NAME
//!   GET /health                                 200 when the database answers
//!
//! Sending follows the README's sender rule: copy as NAME.part, then rename into incoming/.
//! The scanner still finds and scans the files on its own; the API only records which files
//! a job sent and reads their progress (migrations/002_status_api.sql).
//! Every route except /health needs `Authorization: Bearer <API_KEY>` (or API_KEY_FILE).
//! The API refuses to start without a key.
use crate::config::Settings;
use crate::db::Db;
use crate::storage::{ident, Ident};
use anyhow::{bail, Context, Result};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tiny_http::{Header, Method, Request, Response, Server};
use tracing::{error, info, warn};
use uuid::Uuid;

const THREADS: usize = 4;
const DEFAULT_LIMIT: i64 = 100;
const MAX_LIMIT: i64 = 1000;

/// One GET /scan at a time, so two requests never send the same inbox file.
static SENDING: Mutex<()> = Mutex::new(());

struct Cfg {
    inbox: PathBuf,
    path_code: String,
    /// SHA-256 of the API key; requests are compared by hash so timing reveals nothing.
    key_hash: [u8; 32],
}

const MIN_KEY_LEN: usize = 16;

fn api_key() -> Result<String> {
    let key = match (std::env::var("API_KEY").ok().filter(|k| !k.is_empty()), std::env::var("API_KEY_FILE").ok()) {
        (Some(k), _) => k,
        (None, Some(f)) => std::fs::read_to_string(&f).with_context(|| format!("API_KEY_FILE {f}"))?,
        (None, None) => bail!("set API_KEY or API_KEY_FILE (e.g. `openssl rand -hex 32`)"),
    };
    let key = key.trim().to_string();
    if key.len() < MIN_KEY_LEN {
        bail!("API_KEY must be at least {MIN_KEY_LEN} characters");
    }
    Ok(key)
}

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// True when the request carries `Authorization: Bearer <key>` with the right key.
fn authorized(req: &Request, key_hash: &[u8; 32]) -> bool {
    let Some(h) = req.headers().iter().find(|h| h.field.equiv("Authorization")) else {
        return false;
    };
    let v = h.value.as_str().trim();
    let Some(token) = v.get(..7).filter(|p| p.eq_ignore_ascii_case("bearer ")).map(|_| v[7..].trim()) else {
        return false;
    };
    // Compare fixed-length hashes without an early exit.
    sha256(token.as_bytes()).iter().zip(key_hash).fold(0u8, |d, (a, b)| d | (a ^ b)) == 0
}

/// Most recent `limit` matches, returned oldest first (as `ORDER BY scanned_at`).
const SEARCH: &str = "
SELECT json_build_object('filename', $1::text, 'count', count(*), 'results', coalesce(json_agg(f ORDER BY f.created_at), '[]'))::text
FROM (SELECT scanned_at, stored_name, source_name, verdict, reasons, status, detected_type,
             sha256, size_bytes, path_code, job_id, created_at
      FROM file_status
      WHERE source_name ILIKE $2 ESCAPE '\\' OR stored_name ILIKE $2 ESCAPE '\\'
      ORDER BY created_at DESC LIMIT $3) f";

const PROGRESS: &str = "
SELECT json_build_object(
  'job_id', b.id,
  'created_at', b.created_at,
  'status', CASE WHEN count(f.file_name) FILTER (WHERE f.status NOT IN ('done','cancelled','failed_to_send')) = 0
                 THEN 'finished' ELSE 'running' END,
  'total', count(f.file_name),
  'finished', count(f.file_name) FILTER (WHERE f.status IN ('done','cancelled','failed_to_send')),
  'progress_percent', CASE WHEN count(f.file_name) = 0 THEN 100 ELSE
      round(100.0 * count(f.file_name) FILTER (WHERE f.status IN ('done','cancelled','failed_to_send')) / count(f.file_name)) END,
  'counts', json_build_object(
      'waiting',  count(f.file_name) FILTER (WHERE f.status IN ('waiting','queued')),
      'scanning', count(f.file_name) FILTER (WHERE f.status IN ('scanning','publishing')),
      'done',     count(f.file_name) FILTER (WHERE f.status = 'done'),
      'failed',   count(f.file_name) FILTER (WHERE f.status IN ('failed_to_send','cancelled')),
      'allow',    count(f.file_name) FILTER (WHERE f.verdict = 'ALLOW'),
      'review',   count(f.file_name) FILTER (WHERE f.verdict = 'REVIEW'),
      'block',    count(f.file_name) FILTER (WHERE f.verdict = 'BLOCK')),
  'files', coalesce(json_agg(json_build_object(
      'file_name', f.file_name, 'status', f.status, 'verdict', f.verdict, 'reasons', f.reasons,
      'stored_name', f.stored_name, 'scanned_at', f.scanned_at, 'error', f.error)
      ORDER BY f.file_name) FILTER (WHERE f.file_name IS NOT NULL), '[]'))::text
FROM scan_batch b
LEFT JOIN scan_batch_progress f ON f.batch_id = b.id
WHERE b.id = $1
GROUP BY b.id, b.created_at";

pub fn main() -> Result<()> {
    let s = Settings::from_env(true)?;
    let addr = std::env::var("API_LISTEN").unwrap_or("0.0.0.0:8080".into());
    let cfg = Arc::new(Cfg {
        inbox: std::env::var("API_INBOX").unwrap_or("/inbox".into()).into(),
        path_code: std::env::var("API_PATH_CODE").unwrap_or("demo".into()),
        key_hash: sha256(api_key()?.as_bytes()),
    });
    let server = Arc::new(Server::http(&addr).map_err(|e| anyhow::anyhow!("listen on {addr}: {e}"))?);
    info!(addr, inbox = %cfg.inbox.display(), path = cfg.path_code, "api started");
    let workers: Vec<_> = (0..THREADS)
        .map(|_| {
            let (server, cfg) = (server.clone(), cfg.clone());
            let mut db = Db::new(&s)?;
            Ok(std::thread::spawn(move || {
                for req in server.incoming_requests() {
                    handle(&mut db, &cfg, req);
                }
            }))
        })
        .collect::<Result<_>>()?;
    for w in workers {
        let _ = w.join();
    }
    Ok(())
}

fn handle(db: &mut Db, cfg: &Cfg, req: Request) {
    let path = req.url().split('?').next().unwrap_or("").trim_end_matches('/');
    let open = path == "/health";
    let (status, body) = if open || authorized(&req, &cfg.key_hash) {
        route(db, cfg, req.method(), req.url())
    } else {
        warn!(path, from = ?req.remote_addr(), "rejected request without a valid API key");
        err(401, "missing or wrong API key; send Authorization: Bearer <API_KEY>")
    };
    let mut res = Response::from_string(body)
        .with_status_code(status)
        .with_header(Header::from_bytes("Content-Type", "application/json").unwrap());
    if status == 401 {
        res = res.with_header(Header::from_bytes("WWW-Authenticate", "Bearer").unwrap());
    }
    let _ = req.respond(res);
}

fn route(db: &mut Db, cfg: &Cfg, method: &Method, url: &str) -> (u16, String) {
    let (path, query) = url.split_once('?').unwrap_or((url, ""));
    let path = path.trim_end_matches('/');
    match (method, path) {
        (Method::Get | Method::Post, "/scan") => start_scan(db, cfg),
        (Method::Get, "/scan/result") => search(db, query),
        (Method::Get, "/health") => match db.with(|c| Ok(c.simple_query("SELECT 1")?)) {
            Ok(_) => (200, r#"{"status":"ok"}"#.into()),
            Err(e) => db_err(e),
        },
        (Method::Get, p) if p.starts_with("/scan/") => match Uuid::parse_str(&p["/scan/".len()..]) {
            Ok(id) => progress(db, id),
            Err(_) => err(404, "job_id must be a UUID, e.g. /scan/3f2b…"),
        },
        (_, "/scan" | "/scan/result" | "/health") => err(405, "method not allowed"),
        _ => err(404, "not found; use GET /scan, GET /scan/{job_id} or GET /scan/result?filename=NAME"),
    }
}

fn start_scan(db: &mut Db, cfg: &Cfg) -> (u16, String) {
    let _one = SENDING.lock().unwrap_or_else(|e| e.into_inner());
    let folder = db.with(|c| {
        Ok(c.query_opt("SELECT id, incoming_path FROM api_scan_path WHERE code = $1", &[&cfg.path_code])?
            .map(|r| (r.get::<_, i64>(0), PathBuf::from(r.get::<_, String>(1)))))
    });
    let (path_id, incoming) = match folder {
        Ok(Some(f)) => f,
        Ok(None) => return err(503, &format!("folder '{}' is not enabled in the active config", cfg.path_code)),
        Err(e) => return db_err(e),
    };
    let names = match list_inbox(&cfg.inbox) {
        Ok(n) => n,
        Err(e) => {
            error!(error = format!("{e:#}"), "cannot read inbox");
            return err(500, "cannot read the inbox folder");
        }
    };
    if names.is_empty() {
        return (200, json!({ "job_id": null, "files": 0, "message": "inbox is empty" }).to_string());
    }

    let id = Uuid::new_v4();
    if let Err(e) = db.with(|c| Ok(c.execute("INSERT INTO scan_batch (id, path_id) VALUES ($1, $2)", &[&id, &path_id])?)) {
        return db_err(e);
    }
    let (mut sent, mut failed) = (vec![], vec![]);
    for name in names {
        let r = send(&cfg.inbox, &incoming, &name);
        let (size, mtime, error) = match &r {
            Ok(i) => (Some(i.size), Some(i.mtime_ns), None),
            Err(e) => (None, None, Some(format!("{e:#}"))),
        };
        let row = db.with(|c| {
            Ok(c.execute(
                "INSERT INTO scan_batch_file (batch_id, file_name, size_bytes, mtime_ns, error) VALUES ($1, $2, $3, $4, $5)",
                &[&id, &name, &size, &mtime, &error],
            )?)
        });
        if let Err(e) = row {
            // The file may already be in incoming/; it is scanned, just not listed in this job.
            error!(job = %id, file = name, error = format!("{e:#}"), "could not record file");
            return db_err(e);
        }
        match error {
            None => sent.push(name),
            Some(e) => failed.push(json!({ "file_name": name, "error": e })),
        }
    }
    info!(job = %id, sent = sent.len(), failed = failed.len(), "scan job started");
    let body = json!({ "job_id": id.to_string(), "files": sent.len(), "sent": sent, "failed": failed, "progress": format!("/scan/{id}") });
    (202, body.to_string())
}

/// Regular files in the inbox the scanner would accept by name, sorted.
fn list_inbox(inbox: &Path) -> Result<Vec<String>> {
    let mut v = vec![];
    for e in std::fs::read_dir(inbox).with_context(|| inbox.display().to_string())? {
        let e = e?;
        if !e.file_type()?.is_file() || crate::pipeline::skip_name(&e.file_name()) {
            continue;
        }
        match e.file_name().into_string() {
            Ok(n) => v.push(n),
            Err(n) => warn!(name = ?n, "skipping inbox file whose name is not UTF-8"),
        }
    }
    v.sort();
    Ok(v)
}

/// Copy as NAME.part, rename into incoming/, then remove it from the inbox.
/// Returns the identity the scanner will record for it.
fn send(inbox: &Path, incoming: &Path, name: &str) -> Result<Ident> {
    let dest = incoming.join(name);
    if dest.exists() {
        bail!("a file with this name is still waiting in incoming/; it stays in the inbox");
    }
    let part = incoming.join(format!("{name}.part"));
    let r = (|| -> Result<Ident> {
        std::fs::copy(inbox.join(name), &part)?;
        std::fs::File::open(&part)?.sync_all()?;
        let id = ident(&std::fs::metadata(&part)?); // rename keeps size and mtime
        std::fs::rename(&part, &dest)?;
        Ok(id)
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    let id = r.context("copy into incoming/")?;
    if let Err(e) = std::fs::remove_file(inbox.join(name)) {
        warn!(file = name, error = %e, "sent, but could not remove it from the inbox");
    }
    Ok(id)
}

fn progress(db: &mut Db, id: Uuid) -> (u16, String) {
    match db.with(|c| Ok(c.query_opt(PROGRESS, &[&id])?.map(|r| r.get::<_, String>(0)))) {
        Ok(Some(json)) => (200, json),
        Ok(None) => err(404, "no scan job with this id"),
        Err(e) => db_err(e),
    }
}

fn search(db: &mut Db, query: &str) -> (u16, String) {
    let mut filename = None;
    let mut limit = DEFAULT_LIMIT;
    for (k, v) in form_urlencoded::parse(query.as_bytes()) {
        match &*k {
            "filename" => filename = Some(v.trim().to_string()),
            "limit" => match v.parse::<i64>() {
                Ok(n) if (1..=MAX_LIMIT).contains(&n) => limit = n,
                _ => return err(400, &format!("limit must be 1 to {MAX_LIMIT}")),
            },
            _ => {}
        }
    }
    let Some(name) = filename.filter(|n| !n.is_empty()) else {
        return err(400, "filename is required, e.g. /scan/result?filename=report.pdf");
    };
    let pattern = format!("%{}%", escape_like(&name));
    match db.with(|c| Ok(c.query_one(SEARCH, &[&name, &pattern, &limit])?.get::<_, String>(0))) {
        Ok(json) => (200, json),
        Err(e) => db_err(e),
    }
}

fn db_err(e: anyhow::Error) -> (u16, String) {
    error!(error = format!("{e:#}"), "database error");
    err(503, "database unavailable")
}

fn err(status: u16, msg: &str) -> (u16, String) {
    (status, json!({ "error": msg }).to_string())
}

/// Makes `%`, `_` and `\` in the user's text match literally.
fn escape_like(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | '%' | '_') {
            o.push('\\');
        }
        o.push(c);
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_token_is_checked() {
        let key = sha256(b"0123456789abcdef-secret");
        let req = |auth: Option<&str>| {
            let mut r = tiny_http::TestRequest::new().with_path("/scan");
            if let Some(a) = auth {
                r = r.with_header(Header::from_bytes("Authorization", a).unwrap());
            }
            Request::from(r)
        };
        assert!(authorized(&req(Some("Bearer 0123456789abcdef-secret")), &key));
        assert!(authorized(&req(Some("bearer  0123456789abcdef-secret ")), &key));
        assert!(!authorized(&req(Some("Bearer 0123456789abcdef-secreT")), &key));
        assert!(!authorized(&req(Some("Bearer ")), &key));
        assert!(!authorized(&req(Some("Basic 0123456789abcdef-secret")), &key));
        assert!(!authorized(&req(Some("0123456789abcdef-secret")), &key));
        assert!(!authorized(&req(None), &key));
    }

    #[test]
    fn like_wildcards_are_literal() {
        assert_eq!(escape_like("a_b%c\\d.png"), "a\\_b\\%c\\\\d.png");
        assert_eq!(escape_like("photo.png"), "photo.png");
    }

    #[test]
    fn send_moves_file_and_inbox_skips_ignored_names() {
        let root = std::env::temp_dir().join(format!("filescan-api-{}", Uuid::new_v4()));
        let (inbox, incoming) = (root.join("inbox"), root.join("incoming"));
        std::fs::create_dir_all(&inbox).unwrap();
        std::fs::create_dir_all(&incoming).unwrap();
        for n in ["b.pdf", "a.png", ".hidden.pdf", "c.pdf.part", "d.tmp"] {
            std::fs::write(inbox.join(n), b"data").unwrap();
        }
        std::fs::create_dir(inbox.join("sub")).unwrap();
        assert_eq!(list_inbox(&inbox).unwrap(), ["a.png", "b.pdf"]);

        let id = send(&inbox, &incoming, "a.png").unwrap();
        assert!(!inbox.join("a.png").exists());
        assert_eq!(ident(&std::fs::metadata(incoming.join("a.png")).unwrap()).mtime_ns, id.mtime_ns);
        assert_eq!(id.size, 4);
        assert!(!incoming.join("a.png.part").exists());

        // Same name still waiting: refused, file stays in the inbox.
        std::fs::write(inbox.join("a.png"), b"again").unwrap();
        assert!(send(&inbox, &incoming, "a.png").is_err());
        assert!(inbox.join("a.png").exists());
        std::fs::remove_dir_all(root).unwrap();
    }
}
