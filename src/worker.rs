//! The sandboxed process that parses one untrusted file, and the code that starts it.
use crate::checks::{self, Ctx, Limits, Report, Verdict};
use crate::sandbox;
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Serialize, Deserialize)]
pub struct Task {
    pub declared: String,
    pub rules: PathBuf,
    pub max_size: u64,
    pub memory_bytes: u64,
    pub cpu_secs: u64,
    pub limits: Limits,
}

/// Hash of all rule files; stored with each result as rules_version.
pub fn rules_version(dir: &Path) -> Result<String> {
    let mut h = Sha256::new();
    for (name, body) in read_rules(dir)? {
        h.update((name.len() as u64).to_le_bytes());
        h.update(name.as_bytes());
        h.update((body.len() as u64).to_le_bytes());
        h.update(&body);
    }
    Ok(hex(&h.finalize())[..16].to_string())
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn read_rules(dir: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    let mut v = vec![];
    for e in std::fs::read_dir(dir).with_context(|| format!("rules folder {}", dir.display()))? {
        let p = e?.path();
        if p.extension().is_some_and(|x| x == "yar" || x == "yara") {
            v.push((p.file_name().unwrap_or_default().to_string_lossy().into_owned(), std::fs::read(&p)?));
        }
    }
    if v.is_empty() {
        bail!("no .yar files in {}", dir.display());
    }
    v.sort();
    Ok(v)
}

pub fn compile_rules(dir: &Path) -> Result<yara_x::Rules> {
    let mut c = yara_x::Compiler::new();
    for (name, body) in read_rules(dir)? {
        c.new_namespace(&name);
        c.add_source(yara_x::SourceCode::from(body.as_slice()).with_origin(&name)).map_err(|e| anyhow!("{name}: {e}"))?;
    }
    Ok(c.build())
}

/// Entry point of the `worker` subcommand.
pub fn main(task: &str) -> Result<()> {
    let t: Task = serde_json::from_str(task)?;
    // Our own compiled rules, loaded before any untrusted byte is read.
    let rules = yara_x::Rules::deserialize(std::fs::read(&t.rules)?)?;
    let mut scanner = yara_x::Scanner::new(&rules);
    sandbox::worker(t.memory_bytes, t.cpu_secs)?;

    let mut data = Vec::new();
    std::io::stdin().lock().take(t.max_size + 1).read_to_end(&mut data)?;
    if data.len() as u64 > t.max_size {
        bail!("input larger than announced");
    }
    let mut failed = None;
    let mut scan = |d: &[u8], place: &str, rep: &mut Report| match scanner.scan(d) {
        Ok(r) => {
            for m in r.matching_rules() {
                let mut v = Verdict::Block;
                let mut about = String::new();
                for (k, val) in m.metadata() {
                    if let yara_x::MetaValue::String(s) = val {
                        match k {
                            "verdict" if s == "review" => v = Verdict::Review,
                            "description" => about = s.to_string(),
                            _ => {}
                        }
                    }
                }
                rep.add(v, &format!("YARA:{}", m.identifier()), format!("{about} (in {place})"));
            }
        }
        Err(e) => failed = Some(e.to_string()),
    };
    let mut rep = Report::default();
    let mut ctx = Ctx { limits: &t.limits, unpacked_left: t.limits.max_unpacked_bytes, entries_left: t.limits.max_entries, scan: &mut scan };
    checks::check_file(&mut ctx, &t.declared, &data, &mut rep);
    if let Some(e) = failed {
        bail!("pattern scan failed: {e}");
    }
    let mut out = std::io::stdout().lock();
    out.write_all(&serde_json::to_vec(&rep)?)?;
    out.flush()?;
    Ok(())
}

fn own_exe() -> Command {
    let mut c = Command::new("/proc/self/exe");
    c.env_clear().stderr(Stdio::piped());
    c
}

/// Start a worker for `file`. Any crash, timeout or odd output is an error,
/// never a clean result.
pub fn run(task: &Task, file: File, timeout: Duration) -> Result<Report> {
    let mut c = own_exe();
    c.arg("worker").arg(serde_json::to_string(task)?).stdin(file).stdout(Stdio::piped());
    // SAFETY: prctl is async-signal-safe.
    unsafe {
        c.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        })
    };
    let mut child = c.spawn().context("cannot start worker")?;
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            bail!("scan timed out after {} s", timeout.as_secs());
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    child.stdout.take().unwrap().take(64 << 10).read_to_end(&mut out)?;
    child.stderr.take().unwrap().take(2 << 10).read_to_end(&mut err)?;
    if !status.success() {
        bail!("worker failed ({status}): {}", String::from_utf8_lossy(&err).trim());
    }
    serde_json::from_slice(&out).context("worker gave an unreadable answer")
}

/// Refuse to run if the sandbox does not actually hold on this machine.
pub fn verify_sandbox() -> Result<()> {
    let o = own_exe().arg("sandbox-self-test").stdin(Stdio::null()).stdout(Stdio::piped()).output()?;
    let s = String::from_utf8_lossy(&o.stdout);
    match s.trim() {
        "sandbox:" => Ok(()),
        x => bail!("worker sandbox is not effective here (result '{x}', {})", String::from_utf8_lossy(&o.stderr).trim()),
    }
}
