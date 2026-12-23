//! Two sandboxes.
//! * supervisor(): Landlock. Files can be written only under the allowed roots
//!   and the work folder.
//! * worker(): seccomp allowlist plus Landlock. No files, no network, no new
//!   programs; it can only read its already-open input and write its answer.
use anyhow::{Context, Result};
use landlock::{path_beneath_rules, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, ABI};
use seccompiler::{BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule};
use std::collections::BTreeMap;
use std::path::PathBuf;

const ABI_USED: ABI = ABI::V3;

pub fn supervisor(writable: &[PathBuf], readable: &[PathBuf]) -> Result<bool> {
    let all = AccessFs::from_all(ABI_USED);
    let read = AccessFs::from_read(ABI_USED);
    let system = ["/usr", "/lib", "/lib64", "/bin", "/etc", "/proc", "/dev", "/run", "/sys/fs/cgroup"];
    let st = Ruleset::default()
        .handle_access(all)?
        .create()?
        .add_rules(path_beneath_rules(writable, all))?
        .add_rules(path_beneath_rules(readable, read))?
        .add_rules(path_beneath_rules(system, read))?
        .add_rules(path_beneath_rules(["/dev/null"], all))?
        .restrict_self()?;
    Ok(st.ruleset != RulesetStatus::NotEnforced)
}

fn set_limit(what: i32, v: u64) -> Result<()> {
    let r = libc::rlimit { rlim_cur: v, rlim_max: v };
    // SAFETY: plain syscall with a valid pointer.
    if unsafe { libc::setrlimit(what as _, &r) } != 0 {
        return Err(std::io::Error::last_os_error()).context("setrlimit");
    }
    Ok(())
}

pub fn worker(memory_bytes: u64, cpu_secs: u64) -> Result<()> {
    // RLIMIT_DATA, not RLIMIT_AS: the YARA engine reserves address space it never uses.
    set_limit(libc::RLIMIT_DATA as i32, memory_bytes)?;
    set_limit(libc::RLIMIT_CPU as i32, cpu_secs)?;
    set_limit(libc::RLIMIT_FSIZE as i32, 0)?;
    set_limit(libc::RLIMIT_CORE as i32, 0)?;

    // Second layer; seccomp below already blocks opening files.
    let _ = Ruleset::default().handle_access(AccessFs::from_all(ABI_USED)).and_then(|r| r.create()).and_then(|r| r.restrict_self());

    let plain = [
        libc::SYS_read, libc::SYS_write, libc::SYS_readv, libc::SYS_writev, libc::SYS_lseek, libc::SYS_close,
        libc::SYS_fstat, libc::SYS_mmap, libc::SYS_munmap, libc::SYS_mremap, libc::SYS_mprotect, libc::SYS_madvise,
        libc::SYS_brk, libc::SYS_futex, libc::SYS_rt_sigaction, libc::SYS_rt_sigprocmask, libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack, libc::SYS_exit, libc::SYS_exit_group, libc::SYS_getrandom, libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep, libc::SYS_nanosleep, libc::SYS_sched_yield, libc::SYS_sched_getaffinity,
        libc::SYS_gettid, libc::SYS_getpid, libc::SYS_restart_syscall, libc::SYS_membarrier,
    ];
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = plain.iter().map(|&n| (n as i64, vec![])).collect();
    // abort() signals its own process; nobody else's.
    let me = SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, std::process::id() as u64)?;
    rules.insert(libc::SYS_tgkill as i64, vec![SeccompRule::new(vec![me])?]);
    let filter = SeccompFilter::new(rules, SeccompAction::Errno(libc::EPERM as u32), SeccompAction::Allow, std::env::consts::ARCH.try_into()?)?;
    let prog: BpfProgram = filter.try_into()?;
    seccompiler::apply_filter(&prog)?;
    Ok(())
}

/// Run by the supervisor at startup in a child process. Prints the escapes that still work.
pub fn self_test() -> Result<()> {
    let udp = std::net::UdpSocket::bind("127.0.0.1:0");
    drop(udp);
    worker(1 << 30, 10)?;
    let mut open = vec![];
    if std::fs::File::open("/etc/passwd").is_ok() {
        open.push("file");
    }
    if std::net::UdpSocket::bind("127.0.0.1:0").is_ok() {
        open.push("network");
    }
    // SAFETY: fork with an immediate exit in the child.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe { libc::_exit(0) };
    }
    if pid > 0 {
        open.push("process");
    }
    println!("sandbox:{}", open.join(","));
    Ok(())
}
