//! Content checks. Everything here runs inside the sandboxed worker and must
//! treat its input as hostile: bounded loops, bounded memory, no panics.
pub mod image;
pub mod ooxml;
pub mod pdf;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Verdict {
    Allow,
    Review,
    Block,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Allow => "ALLOW",
            Verdict::Review => "REVIEW",
            Verdict::Block => "BLOCK",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Reason {
    pub verdict: Verdict,
    pub code: String,
    pub detail: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Report {
    pub detected_type: Option<String>,
    pub reasons: Vec<Reason>,
}

const MAX_REASONS: usize = 50;

impl Report {
    pub fn add(&mut self, verdict: Verdict, code: &str, detail: impl Into<String>) {
        if self.reasons.iter().any(|r| r.code == code && r.verdict >= verdict) && self.reasons.len() > 10 {
            return;
        }
        let mut detail: String = detail.into();
        // Details may quote attacker-controlled names: keep them short and printable.
        detail = detail.chars().map(|c| if c.is_control() { '?' } else { c }).take(200).collect();
        let r = Reason { verdict, code: code.into(), detail };
        if self.reasons.len() < MAX_REASONS {
            self.reasons.push(r);
        } else if verdict > self.verdict() {
            // Never lose the most severe finding because the list is full.
            self.reasons[MAX_REASONS - 1] = r;
        }
    }
    pub fn block(&mut self, code: &str, d: impl Into<String>) {
        self.add(Verdict::Block, code, d)
    }
    pub fn review(&mut self, code: &str, d: impl Into<String>) {
        self.add(Verdict::Review, code, d)
    }
    pub fn verdict(&self) -> Verdict {
        self.reasons.iter().map(|r| r.verdict).max().unwrap_or(Verdict::Allow)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Limits {
    pub max_unpacked_bytes: u64,
    pub max_entries: usize,
    pub max_ratio: u64,
    pub max_depth: u32,
    pub max_pixels: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_unpacked_bytes: 200 << 20,
            max_entries: 5000,
            max_ratio: 200,
            max_depth: 3,
            max_pixels: 100_000_000,
        }
    }
}

/// Shared budget and pattern scanner, passed through nested content.
pub struct Ctx<'a> {
    pub limits: &'a Limits,
    pub unpacked_left: u64,
    pub entries_left: usize,
    pub scan: &'a mut dyn FnMut(&[u8], &str, &mut Report),
}

pub fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    find_from(h, n, 0)
}

pub fn find_from(h: &[u8], n: &[u8], from: usize) -> Option<usize> {
    if n.is_empty() || from >= h.len() || h.len() - from < n.len() {
        return None;
    }
    // memchr on the first byte, then compare.
    let mut i = from;
    let last = h.len() - n.len();
    while i <= last {
        match h[i..=last].iter().position(|&b| b == n[0]) {
            None => return None,
            Some(p) => {
                i += p;
                if &h[i..i + n.len()] == n {
                    return Some(i);
                }
                i += 1;
            }
        }
    }
    None
}

pub fn sniff(d: &[u8]) -> &'static str {
    let s = |m: &[u8]| d.starts_with(m);
    if s(b"%PDF-") {
        "pdf"
    } else if s(b"PK\x03\x04") || s(b"PK\x05\x06") {
        "zip"
    } else if s(b"\xFF\xD8\xFF") {
        "jpg"
    } else if s(b"\x89PNG\r\n\x1a\n") {
        "png"
    } else if s(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        "ole"
    } else if s(b"MZ") {
        "exe"
    } else if s(b"\x7FELF") {
        "elf"
    } else if s(b"\xCF\xFA\xED\xFE") || s(b"\xCE\xFA\xED\xFE") || s(b"\xCA\xFE\xBA\xBE") {
        "macho_or_class"
    } else if s(b"Rar!\x1A\x07") || s(b"7z\xBC\xAF\x27\x1C") || s(b"\x1F\x8B") || s(b"BZh") || s(b"\xFD7zXZ\0") {
        "archive"
    } else if s(b"L\0\0\0\x01\x14\x02\0") {
        "lnk"
    } else if s(b"#!") {
        "script"
    } else if d.iter().take(1024).skip_while(|b| b.is_ascii_whitespace()).take(1).any(|&b| b == b'<') {
        "markup"
    } else {
        "unknown"
    }
}

fn is_executable(t: &str) -> bool {
    matches!(t, "exe" | "elf" | "macho_or_class" | "lnk" | "script")
}

/// Bytes after the logical end of a file. Cameras add harmless trailers, so
/// only report trailers that contain another file format.
pub fn check_trailer(rep: &mut Report, t: &[u8]) {
    let skip = t.iter().position(|b| !matches!(b, 0 | b'\r' | b'\n' | b' ')).unwrap_or(t.len());
    let t = &t[skip..];
    let kind = sniff(t);
    if is_executable(kind) || kind == "archive" {
        rep.block("HIDDEN_FILE_APPENDED", format!("{kind} data after the end of the file"));
    } else if find(t, b"PK\x03\x04").is_some() || find(t, b"PK\x05\x06").is_some() {
        rep.block("HIDDEN_FILE_APPENDED", "zip data after the end of the file");
    } else if find(t, b"%PDF-").is_some() || kind == "markup" {
        rep.review("HIDDEN_FILE_APPENDED", "document or markup after the end of the file");
    }
}

/// `declared` is one of the types in config.rs, taken from the extension.
pub fn check_file(ctx: &mut Ctx, declared: &str, data: &[u8], rep: &mut Report) {
    (ctx.scan)(data, "file", rep);
    if data.is_empty() {
        rep.block("EMPTY_FILE", "file is empty");
        return;
    }
    let mut kind = sniff(data);
    if kind == "zip" {
        kind = ooxml::detect(data).unwrap_or("zip");
    }
    // PDF readers accept junk before the header, so attackers use it too.
    if kind != "pdf" && declared == "pdf" && find(&data[..data.len().min(1024)], b"%PDF-").is_some() {
        rep.review("PDF_HEADER_NOT_FIRST", "data before the PDF header");
        kind = "pdf";
    }
    rep.detected_type = Some(kind.into());
    if kind != declared {
        if kind == "ole" && matches!(declared, "docx" | "xlsx") && ooxml::is_encrypted_ole(data) {
            rep.review("PASSWORD_PROTECTED", "encrypted Office file cannot be inspected");
        } else {
            rep.block("TYPE_MISMATCH", format!("extension says {declared}, content is {kind}"));
        }
        return;
    }
    match kind {
        "pdf" => pdf::check(ctx, data, rep),
        "docx" | "xlsx" => ooxml::check(ctx, data, 1, rep),
        "jpg" => image::check_jpeg(ctx.limits, data, rep),
        "png" => image::check_png(ctx.limits, data, rep),
        _ => rep.block("TYPE_NOT_SUPPORTED", kind),
    }
}
