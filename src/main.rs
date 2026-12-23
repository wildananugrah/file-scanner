mod api;
mod checks;
mod clamav;
mod config;
mod db;
mod pipeline;
mod sandbox;
mod storage;
mod worker;

use anyhow::{bail, Context, Result};
use config::{PathCfg, Settings};
use pipeline::{stopping, Shared, Slots, STOP};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

const HELP: &str = "filescan - checks uploaded files before your app uses them

  filescan run           watch the folders configured in the database
  filescan scan FILE     check one file and print the result (no database)
  filescan check-config  validate the newest published config and exit
  filescan api           HTTP API: GET /scan/result?filename=NAME (API_LISTEN, default 0.0.0.0:8080)";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let r = match args.iter().skip(1).map(String::as_str).collect::<Vec<_>>()[..] {
        ["worker", task] => worker::main(task),
        ["sandbox-self-test"] => sandbox::self_test(),
        ["run"] => {
            tracing_subscriber::fmt().json().flatten_event(true).with_target(false).init();
            run()
        }
        ["scan", file] => scan_one(file),
        ["check-config"] => check_config(),
        ["api"] => {
            tracing_subscriber::fmt().json().flatten_event(true).with_target(false).init();
            api::main()
        }
        _ => {
            eprintln!("{HELP}");
            std::process::exit(2);
        }
    };
    if let Err(e) = r {
        eprintln!("error: {e:#}");
        std::process::exit(3);
    }
}

fn save_rules(s: &Settings, file: &Path) -> Result<()> {
    let rules = worker::compile_rules(&s.rules_dir)?;
    let mut f = std::fs::File::create(file).with_context(|| file.display().to_string())?;
    rules.serialize_into(&mut f)?;
    f.flush()?;
    Ok(())
}

fn scan_one(file: &str) -> Result<()> {
    let s = Settings::from_env(false)?;
    let mut rep = checks::Report::default();
    let name = Path::new(file).file_name().context("not a file")?.to_string_lossy();
    match config::declared_type(&name) {
        Err((c, d)) => rep.block(c, d),
        Ok(t) => {
            let rules = std::env::temp_dir().join(format!("filescan-{}.rules", uuid::Uuid::new_v4()));
            save_rules(&s, &rules)?;
            let r = std::fs::File::open(file)
                .map_err(Into::into)
                .and_then(|f| worker::run(&pipeline::task(&s, &rules, t, s.max_file_bytes), f, s.scan_timeout));
            let _ = std::fs::remove_file(&rules);
            rep = r?;
        }
    }
    let v = rep.verdict();
    println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "file": name, "verdict": v, "detected_type": rep.detected_type, "reasons": rep.reasons }))?);
    std::process::exit(match v {
        checks::Verdict::Allow => 0,
        checks::Verdict::Review => 1,
        checks::Verdict::Block => 2,
    })
}

fn check_config() -> Result<()> {
    let s = Settings::from_env(true)?;
    let Some((v, status, snap)) = db::Db::new(&s)?.latest_config()? else { bail!("no config published") };
    match config::validate(&snap, &s) {
        Ok(p) => println!("version {v} ({status}): valid, {} folder(s)", p.len()),
        Err(e) => bail!("version {v} ({status}): {e}"),
    }
    Ok(())
}

/// Wait until there is a usable config. Never crash-loop on a bad one.
fn load_config(db: &mut db::Db, s: &Settings) -> Option<(i64, Vec<PathCfg>)> {
    let mut said = String::new();
    while !stopping() {
        let msg = match db.latest_config() {
            Err(e) => format!("{e:#}"),
            Ok(None) => "no config published yet: fill scan_path, then SELECT filescan.publish_config()".into(),
            Ok(Some((v, status, snap))) => match config::validate(&snap, s) {
                Ok(p) => match db.config_active(v) {
                    Ok(()) => return Some((v, p)),
                    Err(e) => format!("{e:#}"),
                },
                Err(e) if status == "pending" => {
                    error!(version = v, error = e, "config rejected, trying the previous one");
                    if db.config_invalid(v, &e).is_ok() {
                        continue;
                    }
                    "cannot store config status".into()
                }
                Err(e) => format!("active config {v} no longer works: {e}"),
            },
        };
        if msg != said {
            error!(error = msg, "waiting for a usable config");
            said = msg;
        }
        pipeline::pause(s.config_poll);
    }
    None
}

fn run() -> Result<()> {
    let s = Settings::from_env(true)?;
    ctrlc::set_handler(|| STOP.store(true, Ordering::SeqCst))?;
    worker::verify_sandbox()?;

    std::fs::create_dir_all(&s.work_dir).with_context(|| s.work_dir.display().to_string())?;
    let lock = std::fs::File::create(s.work_dir.join("lock"))?;
    // SAFETY: valid descriptor.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        bail!("{} is used by another scanner: give each instance its own WORK_DIR", s.work_dir.display());
    }
    for e in std::fs::read_dir(&s.work_dir)?.flatten() {
        if e.file_name().to_string_lossy().starts_with("job-") {
            let _ = std::fs::remove_file(e.path());
        }
    }

    let mut writable = s.allowed_roots.clone();
    writable.push(s.work_dir.clone());
    let mut readable = vec![s.rules_dir.clone(), std::env::current_exe()?];
    readable.extend(s.db_ca_file.clone());
    if !sandbox::supervisor(&writable, &readable)? {
        warn!("this kernel has no Landlock: the main process is not limited to the allowed roots");
    }

    let rules_version = worker::rules_version(&s.rules_dir)?;
    let rules_file = s.work_dir.join("rules.bin");
    save_rules(&s, &rules_file)?;

    let mut db = db::Db::new(&s)?;
    let Some((version, paths)) = load_config(&mut db, &s) else { return Ok(()) };
    info!(version, folders = paths.len(), rules = rules_version, instance = s.instance, "scanner started");

    let sh = Arc::new(Shared { version, rules_file, rules_version: rules_version.clone(), slots: Slots::new(s.max_parallel), settings: s.clone() });
    let mut threads = vec![];
    for p in paths {
        let (p, bell) = (Arc::new(p), Arc::new(pipeline::Bell::default()));
        let (a, b, c) = (sh.clone(), p.clone(), bell.clone());
        threads.push(std::thread::spawn(move || pipeline::watch(a, b, c)));
        for i in 0..p.parallel_scans as usize {
            let (a, b, c) = (sh.clone(), p.clone(), bell.clone());
            threads.push(std::thread::spawn(move || pipeline::process(a, b, c, i)));
        }
    }

    let mut bad_rules = String::new();
    while !stopping() {
        pipeline::pause(s.config_poll);
        // A dead thread means a bug: restart instead of silently ignoring a folder.
        if !stopping() && threads.iter().any(|t| t.is_finished()) {
            error!("internal thread stopped, restarting");
            STOP.store(true, Ordering::SeqCst);
        }
        if let Err(e) = watch_config(&mut db, &s, version) {
            warn!(error = format!("{e:#}"), "cannot check for config changes");
        }
        match worker::rules_version(&s.rules_dir) {
            Ok(r) if r != rules_version && r != bad_rules => match worker::compile_rules(&s.rules_dir) {
                Ok(_) => {
                    info!(rules = r, "scan rules changed, restarting");
                    STOP.store(true, Ordering::SeqCst);
                }
                Err(e) => {
                    error!(error = format!("{e:#}"), "new scan rules are broken, keeping the old ones");
                    bad_rules = r;
                }
            },
            _ => {}
        }
    }

    // Finish running scans, but do not wait forever for a stuck share.
    let end = Instant::now() + s.shutdown_grace;
    while threads.iter().any(|t| !t.is_finished()) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    let stuck = threads.iter().filter(|t| !t.is_finished()).count();
    if stuck > 0 {
        warn!(stuck, "stopping with unfinished work; it is retried after the lease ends");
    }
    info!("scanner stopped");
    std::process::exit(0)
}

fn watch_config(db: &mut db::Db, s: &Settings, running: i64) -> Result<()> {
    if db.latest_version()? <= running {
        return Ok(());
    }
    let Some((v, status, snap)) = db.latest_config()? else { return Ok(()) };
    match config::validate(&snap, s) {
        Ok(_) => {
            info!(from = running, to = v, "config changed, finishing current scans and restarting");
            STOP.store(true, Ordering::SeqCst);
        }
        Err(e) if status == "pending" => {
            error!(version = v, error = e, "new config rejected, keeping the current one");
            db.config_invalid(v, &e)?;
        }
        // Accepted by another instance but not usable here.
        Err(e) => error!(version = v, error = e, "config is active elsewhere but not valid on this instance"),
    }
    Ok(())
}
