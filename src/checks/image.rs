use super::{check_trailer, Limits, Report};

fn dims(rep: &mut Report, l: &Limits, w: u64, h: u64) {
    if w == 0 || h == 0 {
        rep.block("MALFORMED_IMAGE", "zero width or height");
    } else if w.saturating_mul(h) > l.max_pixels {
        rep.block("IMAGE_TOO_LARGE", format!("{w}x{h} pixels"));
    }
}

pub fn check_png(l: &Limits, d: &[u8], rep: &mut Report) {
    let mut p = 8usize;
    let (mut first, mut idat) = (true, false);
    loop {
        let Some(head) = d.get(p..p + 8) else {
            return rep.block("MALFORMED_IMAGE", "PNG ends early");
        };
        let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let ty = &head[4..8];
        let Some(end) = p.checked_add(12).and_then(|x| x.checked_add(len)).filter(|&e| e <= d.len()) else {
            return rep.block("MALFORMED_IMAGE", "PNG chunk runs past the end");
        };
        let body = &d[p + 8..p + 8 + len];
        if first {
            if ty != b"IHDR" || len != 13 {
                return rep.block("MALFORMED_IMAGE", "PNG header missing");
            }
            let n = |i: usize| u32::from_be_bytes([body[i], body[i + 1], body[i + 2], body[i + 3]]) as u64;
            dims(rep, l, n(0), n(4));
            first = false;
        }
        idat |= ty == b"IDAT";
        p = end;
        if ty == b"IEND" {
            break;
        }
    }
    if !idat {
        rep.block("MALFORMED_IMAGE", "PNG has no image data");
    }
    check_trailer(rep, &d[p..]);
}

pub fn check_jpeg(l: &Limits, d: &[u8], rep: &mut Report) {
    let mut p = 2usize;
    let (mut sof, mut sos) = (false, false);
    loop {
        // Skip entropy-coded data / fill bytes up to the next marker.
        while p < d.len() && d[p] != 0xFF {
            if !sos {
                return rep.block("MALFORMED_IMAGE", "JPEG marker expected");
            }
            p += 1;
        }
        while p < d.len() && d[p] == 0xFF {
            p += 1;
        }
        let Some(&m) = d.get(p) else {
            return rep.block("MALFORMED_IMAGE", "JPEG ends early");
        };
        p += 1;
        match m {
            0x00 | 0xD0..=0xD7 if sos => continue,
            0xD9 => break,
            0x01 => continue,
            _ => {}
        }
        let Some(b) = d.get(p..p + 2) else {
            return rep.block("MALFORMED_IMAGE", "JPEG ends early");
        };
        let len = u16::from_be_bytes([b[0], b[1]]) as usize;
        if len < 2 || p + len > d.len() {
            return rep.block("MALFORMED_IMAGE", "JPEG segment runs past the end");
        }
        let seg = &d[p + 2..p + len];
        if matches!(m, 0xC0..=0xCF) && !matches!(m, 0xC4 | 0xC8 | 0xCC) {
            if seg.len() < 5 {
                return rep.block("MALFORMED_IMAGE", "JPEG frame header too short");
            }
            let h = u16::from_be_bytes([seg[1], seg[2]]) as u64;
            let w = u16::from_be_bytes([seg[3], seg[4]]) as u64;
            dims(rep, l, w, h);
            sof = true;
        }
        sos |= m == 0xDA;
        p += len;
    }
    if !sof || !sos {
        rep.block("MALFORMED_IMAGE", "JPEG has no image data");
    }
    check_trailer(rep, &d[p..]);
}
