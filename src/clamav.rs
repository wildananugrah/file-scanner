//! Minimal clamd client (INSTREAM).
use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::time::Duration;

pub enum Answer {
    Clean,
    Found(String),
    TooLarge,
}

trait Conn: Read + Write {}
impl<T: Read + Write> Conn for T {}

fn connect(addr: &str, timeout: Duration) -> Result<Box<dyn Conn>> {
    if let Some(p) = addr.strip_prefix("unix:") {
        let s = UnixStream::connect(p)?;
        s.set_read_timeout(Some(timeout))?;
        s.set_write_timeout(Some(timeout))?;
        return Ok(Box::new(s));
    }
    let a = addr.to_socket_addrs()?.next().context("no address")?;
    let s = TcpStream::connect_timeout(&a, Duration::from_secs(5))?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    Ok(Box::new(s))
}

fn reply(c: &mut dyn Conn) -> Result<String> {
    let mut v = Vec::new();
    c.take(4096).read_to_end(&mut v)?;
    Ok(String::from_utf8_lossy(&v).trim_matches(['\0', '\n', ' ']).to_string())
}

pub fn version(addr: &str) -> Result<String> {
    let mut c = connect(addr, Duration::from_secs(10)).context("ClamAV is not reachable")?;
    c.write_all(b"zVERSION\0")?;
    let v = reply(&mut *c)?;
    if v.is_empty() {
        bail!("ClamAV gave no version");
    }
    Ok(v)
}

pub fn scan(addr: &str, f: &mut File, timeout: Duration) -> Result<Answer> {
    f.rewind()?;
    let mut c = connect(addr, timeout).context("ClamAV is not reachable")?;
    c.write_all(b"zINSTREAM\0")?;
    let mut buf = vec![0u8; 128 << 10];
    let mut sent = Ok(());
    loop {
        let n = f.read(&mut buf)?;
        sent = sent.and_then(|_| c.write_all(&(n as u32).to_be_bytes())).and_then(|_| c.write_all(&buf[..n]));
        // clamd may answer and close early (size limit): still read its answer.
        if n == 0 || sent.is_err() {
            break;
        }
    }
    let r = reply(&mut *c).unwrap_or_default();
    if r.contains("size limit exceeded") {
        Ok(Answer::TooLarge)
    } else if let Some(x) = r.strip_suffix(" FOUND") {
        Ok(Answer::Found(x.trim_start_matches("stream: ").to_string()))
    } else if sent.is_ok() && r == "stream: OK" {
        Ok(Answer::Clean)
    } else {
        bail!("ClamAV scan failed: '{r}'")
    }
}
