//! PDF checks. This is a token scanner, not a full parser: names are searched
//! in the raw bytes and in every Flate stream, so objects hidden in compressed
//! object streams or behind #xx escapes are still seen.
use super::{check_trailer, find, find_from, Ctx, Report, Verdict};
use std::io::Read;

const TOKENS: &[(&[u8], Verdict, &str, &str)] = &[
    (b"/Launch", Verdict::Block, "PDF_LAUNCH_ACTION", "PDF can start a program"),
    (b"/JavaScript", Verdict::Review, "PDF_JAVASCRIPT", "PDF contains JavaScript"),
    (b"/EmbeddedFile", Verdict::Review, "PDF_EMBEDDED_FILE", "PDF contains an attached file"),
    (b"/EmbeddedFiles", Verdict::Review, "PDF_EMBEDDED_FILE", "PDF contains an attached file"),
    (b"/RichMedia", Verdict::Review, "PDF_RICH_MEDIA", "PDF contains active media"),
    (b"/XFA", Verdict::Review, "PDF_XFA_FORM", "PDF contains an XFA form"),
    (b"/ImportData", Verdict::Review, "PDF_IMPORT_DATA", "PDF can import form data"),
    (b"/SubmitForm", Verdict::Review, "PDF_SUBMIT_FORM", "PDF can send form data"),
    (b"/GoToE", Verdict::Review, "PDF_GOTO_EMBEDDED", "PDF opens an embedded document"),
    (b"/GoToR", Verdict::Review, "PDF_GOTO_REMOTE", "PDF opens an external document"),
    (b"/Encrypt", Verdict::Review, "PASSWORD_PROTECTED", "encrypted PDF cannot be inspected"),
];

/// Decode `#4A` style escapes, which are legal inside PDF names.
fn unescape_names(d: &[u8]) -> Vec<u8> {
    let hex = |b: u8| (b as char).to_digit(16).map(|v| v as u8);
    let mut out = Vec::with_capacity(d.len());
    let mut i = 0;
    while i < d.len() {
        if d[i] == b'#' && i + 2 < d.len() {
            if let (Some(a), Some(b)) = (hex(d[i + 1]), hex(d[i + 2])) {
                out.push(a << 4 | b);
                i += 3;
                continue;
            }
        }
        out.push(d[i]);
        i += 1;
    }
    out
}

fn name_ends(d: &[u8], at: usize) -> bool {
    d.get(at).is_none_or(|b| matches!(b, 0 | 9 | 10 | 12 | 13 | 32 | b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'))
}

fn has_name(d: &[u8], n: &[u8]) -> bool {
    let mut p = 0;
    while let Some(i) = find_from(d, n, p) {
        if name_ends(d, i + n.len()) {
            return true;
        }
        p = i + 1;
    }
    false
}

fn tokens(d: &[u8], rep: &mut Report) {
    let d = unescape_names(d);
    for (n, v, code, detail) in TOKENS {
        if has_name(&d, n) && !rep.reasons.iter().any(|r| r.code == *code) {
            rep.add(*v, code, *detail);
        }
    }
}

pub fn check(ctx: &mut Ctx, d: &[u8], rep: &mut Report) {
    if find(d, b"startxref").is_none() || find(d, b"%%EOF").is_none() {
        rep.review("PDF_DAMAGED", "PDF structure is incomplete");
    }
    tokens(d, rep);

    let mut p = 0;
    let mut streams = 0usize;
    while let Some(i) = find_from(d, b"stream", p) {
        p = i + 6;
        if i >= 3 && &d[i - 3..i] == b"end" {
            continue;
        }
        let start = match (d.get(p), d.get(p + 1)) {
            (Some(b'\r'), Some(b'\n')) => p + 2,
            (Some(b'\n'), _) | (Some(b'\r'), _) => p + 1,
            _ => continue,
        };
        streams += 1;
        if streams > ctx.limits.max_entries * 20 {
            return rep.block("TOO_MANY_OBJECTS", "too many PDF streams");
        }
        // Stream dictionary: back to the start of the object, at most 4 KB.
        let from = i.saturating_sub(4096);
        let head = &d[from..i];
        let obj = (0..head.len().saturating_sub(2)).rev().find(|&k| &head[k..k + 3] == b"obj").map_or(0, |k| k + 3);
        let dict = unescape_names(&head[obj..]);
        let objstm = has_name(&dict, b"/ObjStm");

        let cap = ctx.unpacked_left;
        let mut out = Vec::new();
        let mut dec = flate2::read::ZlibDecoder::new(&d[start..]).take(cap + 1);
        let ok = dec.read_to_end(&mut out).is_ok();
        if out.len() as u64 > cap {
            return rep.block("DECOMPRESSION_BOMB", "PDF streams unpack past the limit");
        }
        ctx.unpacked_left -= out.len() as u64;
        if !out.is_empty() {
            tokens(&out, rep);
            (ctx.scan)(&out, "PDF stream", rep);
        }
        let multi_filter = [&b"/LZWDecode"[..], b"/ASCIIHexDecode", b"/ASCII85Decode", b"/AHx", b"/A85", b"/LZW", b"/RunLengthDecode", b"/Crypt"]
            .iter()
            .any(|f| has_name(&dict, f));
        if objstm && (multi_filter || (!ok && has_name(&dict, b"/FlateDecode"))) {
            rep.review("PDF_HIDDEN_OBJECTS", "object stream uses an encoding that cannot be inspected");
        }
    }
    let mut end = None;
    p = 0;
    while let Some(i) = find_from(d, b"%%EOF", p) {
        end = Some(i + 5);
        p = i + 5;
    }
    if let Some(e) = end {
        check_trailer(rep, &d[e..]);
    }
}
