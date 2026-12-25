//! Linear-time pure-`std` secret redaction for MCP read outputs and fenced hook
//! payloads (`C2-RT-10`).
//!
//! Scans an invisible-character-stripped projection (Unicode 15.1.0 invisible
//! ranges via [`crate::fence::is_invisible`]) and maps every matched span back
//! to exact original UTF-8 byte offsets, neutralizing ZWSP/BOM/bidi splitting
//! attacks while preserving benign Unicode text.

use crate::fence::is_invisible;
use crate::redact_tokens::scan_tokens;

#[derive(Clone, Copy)]
pub(crate) struct Span {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) rule: &'static str,
}

enum CleanView<'a> {
    Borrowed(&'a str),
    Stripped {
        text: String,
        orig_byte_of: Vec<usize>,
    },
}

impl<'a> CleanView<'a> {
    fn build(input: &'a str) -> Self {
        let has_inv = if input.is_ascii() {
            input
                .bytes()
                .any(|b| (b < 0x20 && b != b'\t' && b != b'\n' && b != b'\r') || b == 0x7F)
        } else {
            input.chars().any(is_invisible)
        };
        if !has_inv {
            return CleanView::Borrowed(input);
        }
        let mut text = String::with_capacity(input.len());
        let mut orig_byte_of = Vec::with_capacity(input.len());
        for (byte_idx, ch) in input.char_indices() {
            if !is_invisible(ch) {
                text.push(ch);
                for k in 0..ch.len_utf8() {
                    orig_byte_of.push(byte_idx + k);
                }
            }
        }
        CleanView::Stripped { text, orig_byte_of }
    }

    fn as_str(&self) -> &str {
        match self {
            CleanView::Borrowed(s) => s,
            CleanView::Stripped { text, .. } => text.as_str(),
        }
    }

    fn map_span(&self, start: usize, end: usize) -> Option<(usize, usize)> {
        match self {
            CleanView::Borrowed(s) => (start < end
                && end <= s.len()
                && s.is_char_boundary(start)
                && s.is_char_boundary(end))
            .then_some((start, end)),
            CleanView::Stripped { orig_byte_of, .. } => {
                if start >= end || end > orig_byte_of.len() {
                    return None;
                }
                Some((orig_byte_of[start], orig_byte_of[end - 1] + 1))
            }
        }
    }
}

/// Redact high-confidence secrets (PEM private keys, AWS keys, GitHub/GitLab/
/// Slack/Stripe/OpenAI/Anthropic/Google/HF/npm/PyPI tokens, and embedded URL
/// credentials including `\u0040`/`\x40`/`\@` escapes and Unicode 15.1.0
/// invisible-character splits) into `[REDACTED:<rule>]`.
pub fn redact_secrets(input: &str) -> String {
    if input.len() < 8 {
        return input.to_string();
    }
    let mut current = input.to_string();
    for _ in 0..4 {
        let next = redact_once(&current);
        if next == current {
            break;
        }
        current = next;
    }
    current
}

fn redact_once(input: &str) -> String {
    let view = CleanView::build(input);
    let clean = view.as_str();
    let mut spans = scan_pem(clean);
    let p2 = scan_tokens(clean, &spans);
    spans.extend(p2);
    if spans.is_empty() {
        return input.to_string();
    }
    spans.sort_by_key(|s| (s.start, s.end));
    let mut out = String::with_capacity(input.len() + spans.len() * 24);
    let mut cursor = 0usize;
    for sp in spans {
        let Some((orig_start, orig_end)) = view.map_span(sp.start, sp.end) else {
            continue;
        };
        if orig_start < cursor
            || orig_end > input.len()
            || !input.is_char_boundary(orig_start)
            || !input.is_char_boundary(orig_end)
        {
            continue;
        }
        out.push_str(&input[cursor..orig_start]);
        out.push_str("[REDACTED:");
        out.push_str(sp.rule);
        out.push(']');
        cursor = orig_end;
    }
    if cursor == 0 {
        return input.to_string();
    }
    out.push_str(&input[cursor..]);
    out
}

const PEM_BEGIN: &[u8] = b"-----BEGIN ";
const PEM_END: &[u8] = b"-----END ";
const PEM_DASHES: &[u8] = b"-----";
const ARMOR_HEADERS: &[&[u8]] = &[
    b"Proc-Type:",
    b"DEK-Info:",
    b"Version:",
    b"Comment:",
    b"Charset:",
    b"Hash:",
];

fn scan_pem(input: &str) -> Vec<Span> {
    let b = input.as_bytes();
    let len = b.len();
    let mut spans = Vec::new();
    let mut i = 0usize;
    while i < len {
        let Some(rel) = b[i..].iter().position(|&c| c == b'-') else {
            break;
        };
        i += rel;
        if let Some((label, hdr_end)) = parse_pem_header(b, i) {
            let mut j = hdr_end;
            let mut body_end = hdr_end;
            let mut in_body = true;
            let mut end_pos = None;
            let mut next_begin = None;
            while j < len {
                if b[j] == b'-' {
                    if let Some(after_end) = match_pem_end(b, j, label) {
                        end_pos = Some(after_end);
                        break;
                    }
                    if in_body {
                        if let Some(partial_end) = match_truncated_pem_end(b, j, label) {
                            body_end = partial_end;
                            in_body = false;
                            j = partial_end;
                            continue;
                        }
                    }
                    if parse_pem_header(b, j).is_some() {
                        next_begin = Some(j);
                        break;
                    }
                }
                if in_body {
                    match scan_pem_body_line(b, j, j > hdr_end) {
                        PemLine::Continue(line_end) => {
                            body_end = body_end.max(trim_trailing_crlf(b, line_end));
                            j = line_end;
                            continue;
                        }
                        PemLine::Terminal(end_p, resume_at) => {
                            body_end = body_end.max(end_p);
                            if let Some(at_end) = resume_at {
                                j = at_end;
                                continue;
                            }
                            in_body = false;
                            j = end_p;
                            continue;
                        }
                        PemLine::NotBody => {
                            in_body = false;
                        }
                    }
                }
                j += 1;
            }
            if let Some(ep) = end_pos {
                spans.push(Span {
                    start: i,
                    end: ep,
                    rule: "pem_private_key",
                });
                i = ep;
                continue;
            }
            let stop = body_end.max(hdr_end);
            spans.push(Span {
                start: i,
                end: stop,
                rule: "pem_private_key",
            });
            i = next_begin.unwrap_or(stop);
            continue;
        }
        i += 1;
    }
    spans
}

fn starts_with_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.len() >= needle.len() && hay[..needle.len()].eq_ignore_ascii_case(needle)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_u16_hex(b: &[u8], pos: usize) -> Option<u16> {
    if pos + 4 > b.len() {
        return None;
    }
    let mut val = 0u16;
    for &c in &b[pos..pos + 4] {
        val = (val << 4) | u16::from(hex_nibble(c)?);
    }
    Some(val)
}

fn parse_pem_header(b: &[u8], i: usize) -> Option<(&[u8], usize)> {
    if !starts_with_ci(&b[i..], PEM_BEGIN) {
        return None;
    }
    let start = i + PEM_BEGIN.len();
    let max_end = b.len().min(start + 64);
    let mut k = start;
    while k < max_end {
        let c = b[k];
        if c == b'-' {
            if b[k..].starts_with(PEM_DASHES) {
                let label = &b[start..k];
                return label_contains_private_key(label).then_some((label, k + PEM_DASHES.len()));
            }
            if k > start
                && k + 1 < max_end
                && b[k - 1].is_ascii_alphanumeric()
                && b[k + 1].is_ascii_alphanumeric()
            {
                k += 1;
                continue;
            }
            return None;
        }
        if !(c.is_ascii_alphanumeric() || c == b' ') {
            return None;
        }
        k += 1;
    }
    None
}

fn match_pem_end(b: &[u8], j: usize, label: &[u8]) -> Option<usize> {
    let need = PEM_END.len() + label.len() + PEM_DASHES.len();
    if j + need > b.len() {
        return None;
    }
    if starts_with_ci(&b[j..], PEM_END)
        && b[j + PEM_END.len()..j + PEM_END.len() + label.len()].eq_ignore_ascii_case(label)
        && &b[j + PEM_END.len() + label.len()..j + need] == PEM_DASHES
    {
        Some(j + need)
    } else {
        None
    }
}

fn match_truncated_pem_end(b: &[u8], j: usize, label: &[u8]) -> Option<usize> {
    if !starts_with_ci(&b[j..], PEM_END) {
        return None;
    }
    let rest_start = j + PEM_END.len();
    let max_end = b.len().min(rest_start + label.len() + PEM_DASHES.len());
    let mut k = rest_start;
    while k < max_end && (b[k].is_ascii_alphanumeric() || matches!(b[k], b' ' | b'-')) {
        k += 1;
    }
    let frag = &b[rest_start..k];
    if frag.is_empty() {
        return None;
    }
    let mut full = Vec::with_capacity(label.len() + PEM_DASHES.len());
    full.extend_from_slice(label);
    full.extend_from_slice(PEM_DASHES);
    (frag.len() <= full.len() && full[..frag.len()].eq_ignore_ascii_case(frag)).then_some(k)
}

fn label_contains_private_key(label: &[u8]) -> bool {
    const NEEDLE: &[u8] = b"PRIVATE KEY";
    label.len() >= NEEDLE.len()
        && label
            .windows(NEEDLE.len())
            .any(|w| w.eq_ignore_ascii_case(NEEDLE))
}

fn trim_trailing_crlf(b: &[u8], mut end: usize) -> usize {
    while end > 0 && matches!(b[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    end
}

enum PemLine {
    Continue(usize),
    Terminal(usize, Option<usize>),
    NotBody,
}

fn starts_with_escaped_quote(rest: &[u8]) -> bool {
    let mut p = 0usize;
    while p < rest.len() && rest[p] == b'\\' {
        p += 1;
    }
    p > 0 && p < rest.len() && matches!(rest[p], b'"' | b'\'')
}

fn is_pem_terminal(b: &[u8], pos: usize) -> bool {
    let rest = &b[pos..];
    rest.is_empty()
        || matches!(
            rest[0],
            b'"' | b'\'' | b'`' | b'}' | b']' | b')' | b',' | b';' | b'<'
        )
        || starts_with_escaped_quote(rest)
        || starts_with_ci(rest, PEM_END)
        || starts_with_ci(rest, PEM_BEGIN)
}

fn escaped_pem_seq(b: &[u8], pos: usize) -> Option<(usize, bool, bool)> {
    if pos >= b.len() || b[pos] != b'\\' {
        return None;
    }
    let mut p = pos;
    while p < b.len() && b[p] == b'\\' {
        p += 1;
    }
    if p >= b.len() {
        return None;
    }
    match b[p] {
        b'n' | b'r' => Some((p + 1 - pos, true, false)),
        b't' => Some((p + 1 - pos, false, false)),
        b'/' => Some((p + 1 - pos, false, true)),
        b'u' => match parse_u16_hex(b, p + 1)? {
            0x000a | 0x000d => Some((p + 5 - pos, true, false)),
            0x0009 | 0x0020 => Some((p + 5 - pos, false, false)),
            _ => None,
        },
        _ => None,
    }
}

fn scan_pem_body_line(b: &[u8], start: usize, after_nl: bool) -> PemLine {
    let len = b.len();
    let mut k = start;
    while k < len && matches!(b[k], b' ' | b'\t') {
        k += 1;
    }
    let had_indent = k > start;
    if k >= len {
        return PemLine::Continue(len);
    }
    if matches!(b[k], b'\r' | b'\n') {
        if b[k] == b'\r' && k + 1 < len && b[k + 1] == b'\n' {
            k += 1;
        }
        return PemLine::Continue(k + 1);
    }
    if ARMOR_HEADERS.iter().any(|h| starts_with_ci(&b[k..], h)) {
        while k < len && b[k] != b'\n' {
            if b[k] == b'-'
                && (starts_with_ci(&b[k..], PEM_BEGIN) || starts_with_ci(&b[k..], PEM_END))
            {
                return PemLine::NotBody;
            }
            k += 1;
        }
        return PemLine::Continue((k + 1).min(len));
    }

    let mut has_b64 = false;
    let mut saw_esc_nl = false;
    let mut at_line_start = true;
    let mut last_end = k;
    while k < len {
        let c = b[k];
        if c == b'\\' {
            if let Some((esc_len, is_nl, is_slash)) = escaped_pem_seq(b, k) {
                if is_nl {
                    saw_esc_nl = true;
                    at_line_start = true;
                } else if is_slash {
                    has_b64 = true;
                    at_line_start = false;
                    last_end = k + esc_len;
                } else if !saw_esc_nl && !at_line_start {
                    break;
                }
                k += esc_len;
                continue;
            }
            break;
        }
        if matches!(c, b' ' | b'\t') && saw_esc_nl && at_line_start {
            k += 1;
            continue;
        }
        if saw_esc_nl && at_line_start && ARMOR_HEADERS.iter().any(|h| starts_with_ci(&b[k..], h)) {
            while k < len && !matches!(b[k], b'\n' | b'\r' | b'"' | b'\'' | b'`') {
                if b[k] == b'\\'
                    && (escaped_pem_seq(b, k).is_some_and(|(_, nl, _)| nl)
                        || starts_with_escaped_quote(&b[k..]))
                {
                    break;
                }
                if b[k] == b'-'
                    && (starts_with_ci(&b[k..], PEM_BEGIN) || starts_with_ci(&b[k..], PEM_END))
                {
                    break;
                }
                k += 1;
            }
            last_end = k;
            at_line_start = false;
            continue;
        }
        if c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=') {
            has_b64 = true;
            at_line_start = false;
            k += 1;
            last_end = k;
            continue;
        }
        break;
    }

    let mut trail = k;
    while trail < len && matches!(b[trail], b' ' | b'\t') {
        trail += 1;
    }
    if !has_b64 || (!after_nl && !saw_esc_nl && had_indent) {
        return PemLine::NotBody;
    }
    if trail >= len {
        return PemLine::Continue(len);
    }
    if matches!(b[trail], b'\r' | b'\n') {
        if b[trail] == b'\r' && trail + 1 < len && b[trail + 1] == b'\n' {
            trail += 1;
        }
        return PemLine::Continue(trail + 1);
    }
    if is_pem_terminal(b, trail) {
        let resume = starts_with_ci(&b[trail..], PEM_END).then_some(trail);
        return PemLine::Terminal(last_end, resume);
    }
    if saw_esc_nl {
        return PemLine::Terminal(last_end, None);
    }
    PemLine::NotBody
}
