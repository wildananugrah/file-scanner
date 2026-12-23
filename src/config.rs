use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use crate::storage::{self, Kind};

/// Settings that are not in the database: how to reach it, and the outer limits
/// that database config cannot exceed.
#[derive(Clone)]
pub struct Settings {
    pub database_url: String,
    pub db_ca_file: Option<PathBuf>,
    pub allowed_roots: Vec<PathBuf>,
    pub work_dir: PathBuf,
    pub rules_dir: PathBuf,
    pub clamd: Option<String>,
    pub max_file_bytes: u64,
    pub max_parallel: usize,
    pub scan_timeout: Duration,
    pub worker_memory: u64,
    pub config_poll: Duration,
    pub shutdown_grace: Duration,
    pub lease_secs: f64,
    pub max_attempts: i32,
    pub instance: String,
}

fn var(k: &str) -> Option<String> {
    std::env::var(k).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn num(k: &str, default: u64) -> Result<u64> {
    match var(k) {
        None => Ok(default),
        Some(s) => s.parse::<u64>().ok().filter(|&n| n > 0).with_context(|| format!("{k} must be a positive number")),
    }
}

impl Settings {
    pub fn from_env(need_db: bool) -> Result<Self> {
        let database_url = match (var("DATABASE_URL"), var("DATABASE_URL_FILE")) {
            (Some(u), _) => u,
            (None, Some(f)) => std::fs::read_to_string(&f).with_context(|| format!("DATABASE_URL_FILE {f}"))?.trim().into(),
            _ if need_db => bail!("set DATABASE_URL or DATABASE_URL_FILE"),
            _ => String::new(),
        };
        let mut allowed_roots = vec![];
        for r in var("ALLOWED_ROOTS").unwrap_or("/data/uploads".into()).split(':') {
            let p = clean_path(r).context("ALLOWED_ROOTS")?;
            if p == Path::new("/") {
                bail!("ALLOWED_ROOTS cannot be /");
            }
            allowed_roots.push(p.canonicalize().unwrap_or(p));
        }
        let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_string();
        Ok(Settings {
            database_url,
            db_ca_file: var("DB_CA_FILE").map(Into::into),
            allowed_roots,
            work_dir: var("WORK_DIR").unwrap_or("/var/lib/filescan".into()).into(),
            rules_dir: var("RULES_DIR").unwrap_or("/etc/filescan/rules".into()).into(),
            clamd: var("CLAMD_ADDR"),
            max_file_bytes: num("MAX_FILE_BYTES", 100 << 20)?,
            max_parallel: num("MAX_PARALLEL_SCANS", std::thread::available_parallelism().map_or(2, |n| n.get() as u64))? as usize,
            scan_timeout: Duration::from_secs(num("SCAN_TIMEOUT_SECS", 60)?),
            worker_memory: num("WORKER_MEMORY_MB", 1024)? << 20,
            config_poll: Duration::from_secs(num("CONFIG_POLL_SECS", 10)?),
            shutdown_grace: Duration::from_secs(num("SHUTDOWN_GRACE_SECS", 90)?),
            lease_secs: num("LEASE_SECS", 900)? as f64,
            max_attempts: num("MAX_ATTEMPTS", 3)? as i32,
            instance: var("INSTANCE").unwrap_or(hostname),
        })
    }
}

/// One row of the published snapshot. Unknown fields are an error so that a
/// newer schema is not silently misread.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathCfg {
    pub id: i64,
    pub code: String,
    pub incoming_path: PathBuf,
    pub incoming_storage: Kind,
    pub clean_path: PathBuf,
    pub rejected_path: PathBuf,
    pub output_storage: Kind,
    pub allowed_types: Vec<String>,
    pub max_size_bytes: i64,
    pub use_clamav: bool,
    pub parallel_scans: i32,
    poll_seconds: Option<i32>,
    settle_seconds: Option<i32>,
    #[allow(dead_code)]
    enabled: bool,
}

impl PathCfg {
    pub fn poll(&self) -> Duration {
        let d = if self.incoming_storage == Kind::Local { 60 } else { 10 };
        Duration::from_secs(self.poll_seconds.unwrap_or(d).max(1) as u64)
    }
    pub fn settle(&self) -> Duration {
        let d = if self.incoming_storage == Kind::Local { 2 } else { 10 };
        Duration::from_secs(self.settle_seconds.unwrap_or(d).max(1) as u64)
    }
}

fn clean_path(s: impl AsRef<Path>) -> Result<PathBuf> {
    let p = s.as_ref();
    if !p.is_absolute() {
        bail!("'{}' is not an absolute path", p.display());
    }
    if p.components().any(|c| !matches!(c, Component::RootDir | Component::Normal(_))) || p.as_os_str().to_string_lossy().contains('\0') {
        bail!("'{}' must not contain '..'", p.display());
    }
    Ok(p.components().collect())
}

/// Check a snapshot before it is used. Returns every problem, not just the first.
/// An unreachable network share is not a config error: it is retried at runtime.
pub fn validate(snapshot: &serde_json::Value, s: &Settings) -> Result<Vec<PathCfg>, String> {
    let mut paths: Vec<PathCfg> = serde_json::from_value(snapshot.clone()).map_err(|e| format!("unreadable config: {e}"))?;
    let mut errs = vec![];
    let mut dirs: Vec<(String, &'static str, PathBuf)> = vec![];
    for p in &mut paths {
        let code = p.code.clone();
        let (ik, ok) = (p.incoming_storage, p.output_storage);
        for (role, dir, kind) in [("incoming_path", &mut p.incoming_path, ik), ("clean_path", &mut p.clean_path, ok), ("rejected_path", &mut p.rejected_path, ok)] {
            let mut check = || -> Result<()> {
                *dir = clean_path(&*dir)?;
                // Resolve symlinks so a link cannot lead outside the roots. A stuck
                // share could hang here, so network folders are resolved when used.
                let real = if kind == Kind::Local {
                    dir.canonicalize().with_context(|| format!("{} cannot be opened", dir.display()))?
                } else {
                    dir.clone()
                };
                if !s.allowed_roots.iter().any(|r| real.starts_with(r) && real != *r) {
                    bail!("{} is not inside an allowed root", real.display());
                }
                if kind == Kind::Local {
                    storage::check_dir(&real, kind)?;
                }
                *dir = real;
                Ok(())
            };
            if let Err(e) = check() {
                errs.push(format!("{code}.{role}: {e:#}"));
            }
            dirs.push((code.clone(), role, dir.clone()));
        }
        if p.max_size_bytes as u64 > s.max_file_bytes {
            errs.push(format!("{code}.max_size_bytes is above the limit of {}", s.max_file_bytes));
        }
        if p.use_clamav && s.clamd.is_none() {
            errs.push(format!("{code}.use_clamav is on but CLAMD_ADDR is not set"));
        }
        if let Some(t) = p.allowed_types.iter().find(|t| !["pdf", "docx", "xlsx", "jpg", "png"].contains(&t.as_str())) {
            errs.push(format!("{code}.allowed_types: '{t}' is not supported"));
        }
    }
    // Overlap would let scanned files re-enter a queue, or unscanned files be
    // read as clean. Only output folders of the same kind may be shared.
    for (i, a) in dirs.iter().enumerate() {
        for b in &dirs[i + 1..] {
            let shared = a.2 == b.2 && a.1 == b.1 && a.1 != "incoming_path";
            if !shared && (a.2.starts_with(&b.2) || b.2.starts_with(&a.2)) {
                errs.push(format!("{}.{} overlaps {}.{}", a.0, a.1, b.0, b.1));
            }
        }
    }
    if errs.is_empty() {
        Ok(paths)
    } else {
        Err(errs.join("; "))
    }
}

/// Type claimed by the file name, or why the name itself is refused.
pub fn declared_type(name: &str) -> Result<&'static str, (&'static str, String)> {
    if name.chars().any(|c| c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}')) {
        return Err(("SUSPICIOUS_NAME", "hidden or direction-changing characters in the name".into()));
    }
    let parts: Vec<String> = name.split('.').skip(1).map(|p| p.trim().to_lowercase()).collect();
    const RUNS: &[&str] = &[
        "exe", "dll", "scr", "com", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "msi", "lnk", "jar", "php", "phtml", "phar", "jsp",
        "jspx", "asp", "aspx", "cgi", "sh", "py", "pl", "svg", "html", "htm", "docm", "xlsm",
    ];
    if parts.len() > 1 {
        if let Some(p) = parts[..parts.len() - 1].iter().find(|p| RUNS.contains(&p.as_str())) {
            return Err(("DOUBLE_EXTENSION", format!(".{p} hidden inside the name")));
        }
    }
    match parts.last().map(String::as_str) {
        Some("pdf") => Ok("pdf"),
        Some("docx") => Ok("docx"),
        Some("xlsx") => Ok("xlsx"),
        Some("jpg" | "jpeg") => Ok("jpg"),
        Some("png") => Ok("png"),
        other => Err(("TYPE_NOT_ALLOWED", format!("extension '{}'", other.unwrap_or("")))),
    }
}
