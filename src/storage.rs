//! File operations that behave the same on local disks and network shares.
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Local,
    Network,
}

/// Size and modification time: how we notice that a file changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ident {
    pub size: i64,
    pub mtime_ns: i64,
}

pub fn ident(m: &std::fs::Metadata) -> Ident {
    Ident { size: m.size() as i64, mtime_ns: m.mtime().saturating_mul(1_000_000_000).saturating_add(m.mtime_nsec()) }
}

fn fs_magic(p: &Path) -> Result<i64> {
    let c = std::ffi::CString::new(p.as_os_str().as_bytes())?;
    // SAFETY: valid C string and output buffer.
    unsafe {
        let mut s: libc::statfs = std::mem::zeroed();
        if libc::statfs(c.as_ptr(), &mut s) != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| p.display().to_string());
        }
        Ok(s.f_type as i64 & 0xFFFF_FFFF)
    }
}

fn is_network_magic(m: i64) -> bool {
    // NFS, SMB1, SMB2/3, CIFS, FUSE (sshfs, S3, Gluster), 9p, Ceph, AFS, Lustre, GPFS, virtiofs uses FUSE
    matches!(m, 0x6969 | 0x517B | 0xFE53_4D42 | 0xFF53_4D42 | 0x6573_5546 | 0x0102_1997 | 0x00C3_6400 | 0x5346_414F | 0x0BD0_0BD0 | 0x4750_4653)
}

/// When a share is not mounted, its mount point is an ordinary empty local
/// folder. Without this check we would "deliver" files into that folder.
pub fn check_dir(p: &Path, kind: Kind) -> Result<()> {
    let m = std::fs::metadata(p).with_context(|| p.display().to_string())?;
    if !m.is_dir() {
        bail!("{} is not a folder", p.display());
    }
    let net = is_network_magic(fs_magic(p)?);
    match kind {
        Kind::Network if !net => bail!("{} is not on a network share (share not mounted?)", p.display()),
        Kind::Local if net => bail!("{} is on a network share: set the storage to 'network'", p.display()),
        _ => {}
    }
    let c = std::ffi::CString::new(p.as_os_str().as_bytes())?;
    // SAFETY: valid C string.
    if unsafe { libc::access(c.as_ptr(), libc::R_OK | libc::W_OK | libc::X_OK) } != 0 {
        bail!("{} is not readable and writable for the scanner", p.display());
    }
    Ok(())
}

/// Runtime check that a network folder did not become a link out of the roots.
pub fn check_inside(p: &Path, roots: &[PathBuf]) -> Result<()> {
    let real = p.canonicalize().with_context(|| p.display().to_string())?;
    if !roots.iter().any(|r| real.starts_with(r)) {
        bail!("{} leads outside the allowed roots", p.display());
    }
    Ok(())
}

/// Open an upload. Links, devices and pipes are refused. Ok(None) = not there.
pub fn open_source(p: &Path) -> Result<Option<(File, Ident)>> {
    match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p) {
        Ok(f) => {
            let m = f.metadata()?;
            if !m.is_file() {
                return Ok(None);
            }
            Ok(Some((f, ident(&m))))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ELOOP) => Ok(None),
        Err(e) => Err(e).with_context(|| p.display().to_string()),
    }
}

/// Copy at most `max` bytes into a new private file and hash them.
/// `tick` runs between blocks so that slow shares can renew the job lease.
pub fn copy_hashed(src: &mut File, dst: &Path, max: u64, mode: u32, tick: &mut dyn FnMut() -> Result<()>) -> Result<String> {
    let _ = std::fs::remove_file(dst);
    let mut out = OpenOptions::new().write(true).create_new(true).mode(0o600).open(dst).with_context(|| dst.display().to_string())?;
    let mut run = || -> Result<String> {
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 256 << 10];
        let mut total = 0u64;
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > max {
                bail!("file grew while it was being copied");
            }
            h.update(&buf[..n]);
            out.write_all(&buf[..n])?;
            tick()?;
        }
        // SMB mounts often refuse chmod; their permissions come from mount options.
        let _ = out.set_permissions(std::fs::Permissions::from_mode(mode));
        out.sync_all()?;
        Ok(crate::worker::hex(&h.finalize()))
    };
    let r = run();
    if r.is_err() {
        let _ = std::fs::remove_file(dst);
    }
    r
}

pub fn hash_file(p: &Path) -> Result<Option<String>> {
    let Some((mut f, _)) = open_source(p)? else { return Ok(None) };
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 << 10];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(Some(crate::worker::hex(&h.finalize())))
}

/// Make `src` appear in `dir` under `name`, complete or not at all.
/// Returns the hash when the data had to be copied.
pub fn publish(src: &mut File, staged: Option<&Path>, dir: &Path, name: &str, mode: u32, tick: &mut dyn FnMut() -> Result<()>) -> Result<Option<String>> {
    let dst = dir.join(name);
    let mut hash = None;
    let moved = match staged {
        Some(s) => {
            src.set_permissions(std::fs::Permissions::from_mode(mode))?;
            std::fs::rename(s, &dst).is_ok()
        }
        None => false,
    };
    if !moved {
        use std::io::Seek;
        src.rewind()?;
        let part = dir.join(format!(".{name}.part"));
        hash = Some(copy_hashed(src, &part, u64::MAX, mode, tick)?);
        std::fs::rename(&part, &dst).with_context(|| dst.display().to_string())?;
    }
    // Make the new name durable before the original is deleted.
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(hash)
}

/// Delete the upload we scanned, but not a new file that took its name.
/// The rename makes the check and the delete refer to the same file.
pub fn remove_source(dir: &Path, name: &OsStr, id: Ident, job: &str) -> Result<()> {
    let src = dir.join(name);
    let tomb = dir.join(format!(".filescan-del-{job}"));
    match std::fs::rename(&src, &tomb) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("cannot remove {}", src.display())),
    }
    let m = match std::fs::symlink_metadata(&tomb) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if m.is_file() && ident(&m) == id {
        std::fs::remove_file(&tomb)?;
        return Ok(());
    }
    // A newer upload: put it back so it gets its own scan.
    let mut back = src.clone();
    if std::fs::symlink_metadata(&back).is_ok() {
        let mut n = std::ffi::OsString::from(format!("restored-{}-", &job[..8]));
        n.push(name);
        back = dir.join(n);
    }
    std::fs::rename(&tomb, &back)?;
    Ok(())
}
