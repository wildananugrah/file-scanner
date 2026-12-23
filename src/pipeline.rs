//! Per folder: one thread finds new files, `parallel_scans` threads process
//! them. Folders do not share threads, so a stuck share only stops itself.
use crate::checks::{Limits, Report, Verdict};
use crate::clamav;
use crate::config::{declared_type, PathCfg, Settings};
use crate::db::{Db, Job, LostLease, Outcome};
use crate::storage::{self, Ident, Kind};
use crate::worker::{self, Task};
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

pub static STOP: AtomicBool = AtomicBool::new(false);

pub fn stopping() -> bool {
    STOP.load(Ordering::SeqCst)
}

pub fn pause(d: Duration) {
    let end = Instant::now() + d;
    while !stopping() {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        std::thread::sleep(left.min(Duration::from_millis(200)));
    }
}

/// Limits parallel workers over all folders, so memory use has a ceiling.
pub struct Slots(Mutex<usize>, Condvar);
pub struct Slot<'a>(&'a Slots);
impl Slots {
    pub fn new(n: usize) -> Self {
        Slots(Mutex::new(n), Condvar::new())
    }
    fn take(&self) -> Slot<'_> {
        let mut n = self.1.wait_while(self.0.lock().unwrap(), |n| *n == 0).unwrap();
        *n -= 1;
        Slot(self)
    }
}
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        *self.0 .0.lock().unwrap() += 1;
        self.0 .1.notify_one();
    }
}

pub struct Shared {
    pub settings: Settings,
    pub version: i64,
    pub rules_file: PathBuf,
    pub rules_version: String,
    pub slots: Slots,
}

#[derive(Default)]
pub struct Bell(Mutex<bool>, Condvar);
impl Bell {
    fn ring(&self) {
        *self.0.lock().unwrap() = true;
        self.1.notify_all();
    }
    fn wait(&self, d: Duration) {
        let (mut g, _) = self.1.wait_timeout_while(self.0.lock().unwrap(), d, |r| !*r).unwrap();
        *g = false;
    }
}

pub(crate) fn skip_name(n: &OsStr) -> bool {
    let b = n.as_bytes().to_ascii_lowercase();
    b.starts_with(b".") || [&b".part"[..], b".tmp", b".filepart", b".crdownload"].iter().any(|x| b.ends_with(x))
}

fn available(p: &PathCfg, s: &Settings) -> Result<()> {
    for (d, k) in [(&p.incoming_path, p.incoming_storage), (&p.clean_path, p.output_storage), (&p.rejected_path, p.output_storage)] {
        storage::check_dir(d, k)?;
        storage::check_inside(d, &s.allowed_roots)?;
    }
    Ok(())
}

pub fn watch(sh: Arc<Shared>, p: Arc<PathCfg>, bell: Arc<Bell>) {
    let mut db = Db::new(&sh.settings).expect("already validated");
    let mut seen: HashMap<OsString, (Ident, Instant)> = HashMap::new();
    let mut warned: HashMap<OsString, ()> = HashMap::new();
    let mut last_state: Option<(Option<String>, Instant)> = None;
    let mut notify = None;
    while !stopping() {
        let problem = available(&p, &sh.settings).err().map(|e| format!("{e:#}"));
        if last_state.as_ref().is_none_or(|(s, t)| *s != problem || t.elapsed() > Duration::from_secs(30)) {
            if last_state.as_ref().is_none_or(|(s, _)| *s != problem) {
                match &problem {
                    Some(e) => error!(path = p.code, error = e, "folder unavailable, will retry"),
                    None => info!(path = p.code, "folder ready"),
                }
            }
            match db.path_status(p.id, &sh.settings.instance, problem.as_deref()) {
                Ok(()) => last_state = Some((problem.clone(), Instant::now())),
                Err(e) => warn!(path = p.code, error = format!("{e:#}"), "cannot store folder status"),
            }
        }
        if problem.is_some() {
            seen.clear();
            notify = None;
            pause(p.poll().min(Duration::from_secs(10)));
            continue;
        }
        // File events work on local disks only; network shares are polled.
        if p.incoming_storage == Kind::Local && notify.is_none() {
            use inotify::{Inotify, WatchMask as M};
            notify = Inotify::init()
                .and_then(|n| n.watches().add(&p.incoming_path, M::CLOSE_WRITE | M::MOVED_TO).map(|_| n))
                .map_err(|e| warn!(path = p.code, error = e.to_string(), "no file events, polling only"))
                .ok();
        }
        let waiting = match sweep(&sh, &p, &mut db, &mut seen, &mut warned) {
            Ok((new, waiting)) => {
                if new > 0 {
                    bell.ring();
                }
                waiting
            }
            Err(e) => {
                warn!(path = p.code, error = format!("{e:#}"), "sweep failed, will retry");
                pause(Duration::from_secs(5));
                continue;
            }
        };
        let next = if waiting { Duration::from_secs(1).min(p.settle()) } else { p.poll() };
        match &mut notify {
            None => pause(next),
            Some(n) => wait_events(n, next),
        }
    }
}

fn wait_events(n: &mut inotify::Inotify, d: Duration) {
    let end = Instant::now() + d;
    while !stopping() && Instant::now() < end {
        let mut fd = libc::pollfd { fd: n.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd.
        if unsafe { libc::poll(&mut fd, 1, 200) } > 0 {
            let mut b = [0u8; 4096];
            while n.read_events(&mut b).is_ok_and(|mut e| e.next().is_some()) {}
            return;
        }
    }
}

/// Queue files whose size and time stopped changing. Returns (new jobs, some still changing).
fn sweep(sh: &Shared, p: &PathCfg, db: &mut Db, seen: &mut HashMap<OsString, (Ident, Instant)>, warned: &mut HashMap<OsString, ()>) -> Result<(u64, bool)> {
    let mut now = HashMap::new();
    let mut ready = vec![];
    let mut waiting = false;
    for e in std::fs::read_dir(&p.incoming_path)? {
        let e = e?;
        let name = e.file_name();
        if skip_name(&name) {
            continue;
        }
        let m = match std::fs::symlink_metadata(e.path()) {
            Ok(m) => m,
            Err(x) if x.kind() == std::io::ErrorKind::NotFound => continue,
            Err(x) => return Err(x.into()),
        };
        if !m.is_file() {
            if warned.len() < 10_000 && warned.insert(name.clone(), ()).is_none() {
                warn!(path = p.code, name = %name.to_string_lossy(), "ignored: subfolders and links are not scanned");
            }
            continue;
        }
        let id = storage::ident(&m);
        let since = match seen.get(&name) {
            Some((old, t)) if *old == id => *t,
            _ => Instant::now(),
        };
        if since.elapsed() >= p.settle() {
            ready.push((name.clone().into_vec(), id));
        } else {
            waiting = true;
        }
        now.insert(name, (id, since));
    }
    *seen = now;
    let n = if ready.is_empty() { 0 } else { db.enqueue(p.id, sh.version, &ready)? };
    Ok((n, waiting))
}

pub fn process(sh: Arc<Shared>, p: Arc<PathCfg>, bell: Arc<Bell>, thread: usize) {
    let mut db = Db::new(&sh.settings).expect("already validated");
    while !stopping() {
        // Do not claim work while a folder is missing.
        if available(&p, &sh.settings).is_err() {
            pause(Duration::from_secs(5));
            continue;
        }
        let job = match db.claim(p.id, sh.version, sh.settings.lease_secs) {
            Ok(Some(j)) => j,
            Ok(None) => {
                bell.wait(Duration::from_secs(2));
                continue;
            }
            Err(e) => {
                warn!(path = p.code, error = format!("{e:#}"), "cannot get work, will retry");
                pause(Duration::from_secs(5));
                continue;
            }
        };
        let staged = sh.settings.work_dir.join(format!("job-{}-{thread}", p.id));
        let r = handle(&sh, &p, &mut db, &job, &staged);
        let _ = std::fs::remove_file(&staged);
        if let Err(e) = r {
            if e.downcast_ref::<LostLease>().is_some() {
                warn!(job = %job.id, "job taken over by another instance");
                continue;
            }
            let msg = format!("{e:#}");
            warn!(job = %job.id, path = p.code, error = msg, "not finished, will retry");
            if let Err(e) = db.release(&job, 15.0, &msg) {
                // The lease runs out by itself.
                warn!(job = %job.id, error = format!("{e:#}"), "cannot release job");
            }
        }
    }
}

fn handle(sh: &Shared, p: &PathCfg, db: &mut Db, job: &Job, staged: &PathBuf) -> Result<()> {
    let s = &sh.settings;
    let name = OsStr::from_bytes(&job.name);
    let id = job.id.to_string();
    let shown = String::from_utf8_lossy(&job.name).into_owned();

    // A restart hit between moving the file and closing the job: just close it.
    if job.publishing {
        if let (Some(n), Some(v)) = (&job.stored_name, &job.verdict) {
            let dir = if v == "ALLOW" { &p.clean_path } else { &p.rejected_path };
            let got = storage::hash_file(&dir.join(n))?;
            if got.is_some() && (got == job.sha256 || job.sha256.is_none()) {
                storage::remove_source(&p.incoming_path, name, job.ident, &id)?;
                db.finish(job, "done", got.as_deref(), None)?;
                info!(job = id, file = shown, "finished after restart");
                return Ok(());
            }
        }
    }

    let src_path = p.incoming_path.join(name);
    let Some((mut src, now)) = storage::open_source(&src_path)? else {
        db.finish(job, "cancelled", None, Some("file was removed before it was scanned"))?;
        info!(job = id, file = shown, "file is gone, job cancelled");
        return Ok(());
    };
    if now != job.ident {
        db.finish(job, "cancelled", None, Some("file changed before it was scanned; it gets a new job"))?;
        return Ok(());
    }

    let started = Instant::now();
    let mut rep = Report::default();
    let declared = declared_type(&shown);
    match &declared {
        Err((code, d)) => rep.block(code, d.clone()),
        Ok(t) if !p.allowed_types.iter().any(|a| a == t) => rep.block("TYPE_NOT_ALLOWED", format!("{t} is not allowed in this folder")),
        _ => {}
    }

    let mut last = Instant::now();
    let mut sha = None;
    let mut clam_version = None;
    let too_large = job.ident.size > p.max_size_bytes;
    if too_large {
        rep.block("TOO_LARGE", format!("{} bytes, limit is {}", job.ident.size, p.max_size_bytes));
    } else {
        // From here on only our private copy is used, so the sender can no
        // longer change what we scan or deliver.
        let mut tick = || renew_if_due(db, job, s.lease_secs, &mut last);
        let h = storage::copy_hashed(&mut src, staged, job.ident.size as u64, 0o600, &mut tick)?;
        let after = src.metadata()?;
        if storage::ident(&after) != job.ident || std::fs::metadata(staged)?.len() != job.ident.size as u64 {
            db.finish(job, "cancelled", None, Some("file changed while it was copied; it gets a new job"))?;
            return Ok(());
        }
        if let Some(note) = db.known_bad(&h)? {
            rep.block("KNOWN_BAD_HASH", note);
        }
        sha = Some(h);
        if let (Ok(t), Verdict::Allow) = (&declared, rep.verdict()) {
            scan_content(sh, p, db, job, staged, t, &mut rep, &mut clam_version)?;
        }
    }

    let verdict = rep.verdict();
    let ext = declared.as_ref().map_or("bin", |t| t);
    let stored = format!("{id}.{ext}");
    let ms = started.elapsed().as_millis() as i64;
    db.save_result(
        job,
        &Outcome { report: &rep, sha256: sha.as_deref(), stored_name: &stored, rules_version: &sh.rules_version, clamav_version: clam_version.as_deref(), duration_ms: ms },
    )?;

    let (dir, other, mode) = if verdict == Verdict::Allow { (&p.clean_path, &p.rejected_path, 0o640) } else { (&p.rejected_path, &p.clean_path, 0o600) };
    // An earlier interrupted attempt may have used the other folder.
    let _ = std::fs::remove_file(other.join(&stored));
    // The share may have dropped during the scan.
    available(p, s)?;
    let mut tick = || renew_if_due(db, job, s.lease_secs, &mut last);
    let copied = if too_large {
        storage::publish(&mut src, None, dir, &stored, mode, &mut tick)?
    } else {
        let mut f = std::fs::File::open(staged)?;
        storage::publish(&mut f, Some(staged), dir, &stored, mode, &mut tick)?
    };
    if let (Some(a), Some(b)) = (&copied, &sha) {
        anyhow::ensure!(a == b, "delivered copy does not match the scanned file");
    }
    storage::remove_source(&p.incoming_path, name, job.ident, &id)?;
    db.finish(job, "done", copied.as_deref(), None)?;
    let reasons: Vec<&str> = rep.reasons.iter().map(|r| r.code.as_str()).collect();
    info!(job = id, path = p.code, file = shown, sha256 = sha.or(copied), verdict = verdict.as_str(), reasons = reasons.join(","), ms, "scanned");
    Ok(())
}

fn renew_if_due(db: &mut Db, job: &Job, lease: f64, last: &mut Instant) -> Result<()> {
    if last.elapsed().as_secs_f64() > lease / 3.0 {
        db.renew(job, lease)?;
        *last = Instant::now();
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn scan_content(sh: &Shared, p: &PathCfg, db: &mut Db, job: &Job, staged: &PathBuf, declared: &str, rep: &mut Report, clam: &mut Option<String>) -> Result<()> {
    let s = &sh.settings;
    if job.attempts >= s.max_attempts {
        rep.block("SCAN_FAILED", format!("scanner crashed or timed out {} times on this file", job.attempts));
        return Ok(());
    }
    db.count_attempt(job, 1)?;
    let found = {
        let _slot = sh.slots.take();
        worker::run(&task(s, &sh.rules_file, declared, p.max_size_bytes as u64), std::fs::File::open(staged)?, s.scan_timeout)?
    };
    // The worker answered, so later problems (share, database) are not the file's fault.
    db.count_attempt(job, -1)?;
    rep.detected_type = found.detected_type;
    rep.reasons.extend(found.reasons);
    if p.use_clamav && rep.verdict() != Verdict::Block {
        let addr = s.clamd.as_deref().context("CLAMD_ADDR")?;
        *clam = Some(clamav::version(addr)?);
        match clamav::scan(addr, &mut std::fs::File::open(staged)?, s.scan_timeout)? {
            clamav::Answer::Clean => {}
            clamav::Answer::Found(n) => rep.block("CLAMAV", n),
            clamav::Answer::TooLarge => rep.review("CLAMAV_SIZE_LIMIT", "file is larger than ClamAV's StreamMaxLength"),
        }
    }
    Ok(())
}

pub fn task(s: &Settings, rules: &std::path::Path, declared: &str, max_size: u64) -> Task {
    Task {
        declared: declared.into(),
        rules: rules.into(),
        max_size,
        memory_bytes: s.worker_memory,
        cpu_secs: s.scan_timeout.as_secs() + 1,
        limits: Limits::default(),
    }
}
