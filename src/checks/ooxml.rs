use super::{find, find_from, is_executable, sniff, Ctx, Report};
use quick_xml::events::Event;
use std::collections::HashSet;
use std::io::{Cursor, Read};

pub fn detect(d: &[u8]) -> Option<&'static str> {
    let z = zip::ZipArchive::new(Cursor::new(d)).ok()?;
    let has = |n: &str| z.index_for_name(n).is_some();
    if !has("[Content_Types].xml") {
        None
    } else if has("word/document.xml") {
        Some("docx")
    } else if has("xl/workbook.xml") {
        Some("xlsx")
    } else {
        None
    }
}

pub fn is_encrypted_ole(d: &[u8]) -> bool {
    let w: Vec<u8> = "EncryptedPackage".bytes().flat_map(|b| [b, 0]).collect();
    find(d, &w).is_some()
}

/// Entry count from the end-of-central-directory record. The zip library drops
/// duplicate names silently; other readers may pick the other copy.
fn declared_entries(d: &[u8]) -> Option<usize> {
    let from = d.len().saturating_sub(65_557);
    let i = (from..d.len().saturating_sub(21)).rev().find(|&i| &d[i..i + 4] == b"PK\x05\x06")?;
    Some(u16::from_le_bytes([d[i + 10], d[i + 11]]) as usize)
}

fn xml_text(b: Vec<u8>) -> String {
    let u16s = |b: &[u8], be: bool| {
        let v: Vec<u16> = b.chunks_exact(2).map(|c| if be { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_le_bytes([c[0], c[1]]) }).collect();
        String::from_utf16_lossy(&v)
    };
    match b.as_slice() {
        [0xFF, 0xFE, r @ ..] => u16s(r, false),
        [0xFE, 0xFF, r @ ..] => u16s(r, true),
        [b'<', 0, ..] => u16s(&b, false),
        [0, b'<', ..] => u16s(&b, true),
        [0xEF, 0xBB, 0xBF, r @ ..] => String::from_utf8_lossy(r).into_owned(),
        _ => String::from_utf8_lossy(&b).into_owned(),
    }
}

fn unescape(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    quick_xml::escape::unescape(&s).map(|c| c.into_owned()).unwrap_or_else(|_| s.into_owned())
}

fn check_rels(name: &str, xml: &str, rep: &mut Report) {
    let mut r = quick_xml::Reader::from_str(xml);
    loop {
        match r.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => return rep.block("XML_DOCTYPE", format!("DTD in {name}")),
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                if e.local_name().as_ref() != b"Relationship" {
                    continue;
                }
                let (mut ty, mut target, mut mode) = (String::new(), String::new(), String::new());
                for a in e.attributes().with_checks(false) {
                    let Ok(a) = a else {
                        return rep.review("MALFORMED_XML", name);
                    };
                    let v = unescape(&a.value);
                    match a.key.local_name().as_ref() {
                        b"Type" => ty = v,
                        b"Target" => target = v,
                        b"TargetMode" => mode = v,
                        _ => {}
                    }
                }
                let kind = ty.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
                let t = target.trim().to_ascii_lowercase();
                if kind == "hyperlink" {
                    if ["javascript:", "vbscript:", "ms-msdt:", "search-ms:", "file:"].iter().any(|p| t.starts_with(p)) {
                        rep.block("DANGEROUS_LINK", target);
                    }
                } else if mode.trim().eq_ignore_ascii_case("external") || t.contains("://") || t.starts_with("\\\\") {
                    if matches!(kind.as_str(), "attachedtemplate" | "oleobject" | "frame" | "subdocument" | "package") {
                        rep.block("REMOTE_CONTENT", format!("{kind} loads {target}"));
                    } else {
                        rep.review("EXTERNAL_REFERENCE", format!("{kind} points to {target}"));
                    }
                }
            }
            Ok(_) => {}
            Err(_) => return rep.review("MALFORMED_XML", name),
        }
    }
}

/// Field codes can be split over many runs, so join them before searching.
fn check_word_fields(name: &str, xml: &str, rep: &mut Report) {
    let mut r = quick_xml::Reader::from_str(xml);
    let (mut inside, mut code) = (false, String::new());
    loop {
        match r.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::DocType(_)) => return rep.block("XML_DOCTYPE", format!("DTD in {name}")),
            Ok(Event::Start(e)) => {
                inside = e.local_name().as_ref() == b"instrText";
                simple_field(&e, &mut code);
            }
            Ok(Event::Empty(e)) => {
                simple_field(&e, &mut code);
            }
            Ok(Event::End(_)) => inside = false,
            Ok(Event::Text(t)) if inside => code.push_str(&unescape(&t)),
            Ok(Event::CData(t)) if inside => code.push_str(&String::from_utf8_lossy(&t)),
            // Character references arrive as their own events.
            Ok(Event::GeneralRef(t)) if inside => {
                let mut b = vec![b'&'];
                b.extend_from_slice(&t);
                b.push(b';');
                code.push_str(&unescape(&b));
            }
            Ok(_) => {}
            Err(_) => {
                rep.review("MALFORMED_XML", name);
                break;
            }
        }
    }
    let up = code.to_ascii_uppercase();
    if up.contains("DDEAUTO") || up.split_whitespace().any(|w| w == "DDE") {
        rep.block("OFFICE_DDE", "document can start a program through DDE");
    }
    if up.contains("INCLUDETEXT") || up.contains("INCLUDEPICTURE") {
        rep.review("EXTERNAL_REFERENCE", "field loads external content");
    }
}

fn simple_field(e: &quick_xml::events::BytesStart, code: &mut String) {
    if e.local_name().as_ref() == b"fldSimple" {
        for a in e.attributes().with_checks(false).flatten() {
            if a.key.local_name().as_ref() == b"instr" {
                code.push(' ');
                code.push_str(&unescape(&a.value));
                code.push(' ');
            }
        }
    }
}

pub fn check(ctx: &mut Ctx, d: &[u8], depth: u32, rep: &mut Report) {
    if depth > ctx.limits.max_depth {
        return rep.block("NESTED_TOO_DEEP", format!("more than {} levels of nested files", ctx.limits.max_depth));
    }
    let mut z = match zip::ZipArchive::new(Cursor::new(d)) {
        Ok(z) => z,
        Err(_) => return rep.block("MALFORMED_ZIP", "Office file is not a readable zip"),
    };
    if declared_entries(d) != Some(z.len()) {
        rep.block("ZIP_AMBIGUOUS", "duplicate names or inconsistent zip directory");
    }
    if z.offset() != 0 {
        rep.review("DATA_BEFORE_ZIP", "extra data before the zip content");
    }
    let mut seen = HashSet::new();
    for i in 0..z.len() {
        if ctx.entries_left == 0 {
            return rep.block("TOO_MANY_ENTRIES", "too many files inside the document");
        }
        ctx.entries_left -= 1;
        let f = match z.by_index(i) {
            Ok(f) => f,
            Err(zip::result::ZipError::UnsupportedArchive(m)) if m.contains("assword") => {
                rep.review("PASSWORD_PROTECTED", "encrypted entry cannot be inspected");
                continue;
            }
            Err(_) => {
                rep.block("MALFORMED_ZIP", "unreadable entry inside the document");
                continue;
            }
        };
        let name = f.name().to_string();
        let low = name.to_ascii_lowercase().replace('\\', "/");
        if low.starts_with('/') || low.split('/').any(|c| c == "..") || low.contains(':') || name.contains('\0') {
            rep.block("PATH_TRAVERSAL", name.clone());
        }
        if !seen.insert(low.clone()) {
            rep.block("ZIP_AMBIGUOUS", format!("duplicate entry {name}"));
        }
        let packed = f.compressed_size();
        let cap = ctx.unpacked_left;
        let mut b = Vec::new();
        // Read with a hard cap: the size in the header may be a lie.
        if f.take(cap + 1).read_to_end(&mut b).is_err() {
            rep.block("MALFORMED_ZIP", format!("cannot unpack {name}"));
            continue;
        }
        let n = b.len() as u64;
        if n > cap {
            return rep.block("DECOMPRESSION_BOMB", "document unpacks past the limit");
        }
        ctx.unpacked_left -= n;
        if n > (10 << 20) && n / packed.max(1) > ctx.limits.max_ratio {
            return rep.block("DECOMPRESSION_BOMB", format!("{name} expands {}x", n / packed.max(1)));
        }
        if b.is_empty() {
            continue;
        }
        (ctx.scan)(&b, &name, rep);

        let file = low.rsplit('/').next().unwrap_or("");
        if file.starts_with("vbaproject") || file == "vbadata.xml" {
            rep.block("OFFICE_MACRO", "macro code in a file type that must not have macros");
        }
        if low.contains("/macrosheets/") {
            rep.block("OFFICE_MACRO", "Excel 4.0 macro sheet");
        }
        if low.contains("/activex/") {
            rep.review("OFFICE_ACTIVEX", name.clone());
        }
        match sniff(&b) {
            k if is_executable(k) => rep.block("EMBEDDED_EXECUTABLE", format!("{name} is {k}")),
            "archive" => rep.block("EMBEDDED_ARCHIVE", name.clone()),
            "ole" => {
                if !file.starts_with("vbaproject") {
                    rep.review("EMBEDDED_OBJECT", name.clone());
                }
            }
            "zip" => match detect(&b) {
                // Charts embed a normal .xlsx, so inspect it instead of rejecting.
                Some(_) => check(ctx, &b, depth + 1, rep),
                None => rep.block("EMBEDDED_ARCHIVE", name.clone()),
            },
            "pdf" => rep.review("EMBEDDED_OBJECT", name.clone()),
            _ => {}
        }
        if low.ends_with(".rels") {
            check_rels(&name, &xml_text(b), rep);
        } else if low.ends_with(".xml") {
            let x = xml_text(b);
            let head = &x.as_bytes()[..x.len().min(4096)];
            if find(head, b"<!DOCTYPE").is_some() || find(head, b"<!ENTITY").is_some() {
                rep.block("XML_DOCTYPE", format!("DTD in {name}"));
            }
            if low == "[content_types].xml" && x.to_ascii_lowercase().contains("macroenabled") {
                rep.block("OFFICE_MACRO", "document is declared as macro-enabled");
            }
            if low.starts_with("word/") && (x.contains("instrText") || x.contains("fldSimple")) {
                check_word_fields(&name, &x, rep);
            }
            if low.starts_with("xl/externallinks/") && find_from(x.as_bytes(), b"ddeLink", 0).is_some() {
                rep.block("OFFICE_DDE", "workbook can start a program through DDE");
            }
        }
    }
}
