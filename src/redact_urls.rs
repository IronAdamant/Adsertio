//! Embedded URL credential matcher (including `\u0040`/`\x40`/`\@` and
//! `\u003a`/`\x3a`/`\:` escapes) split out of `src/redact.rs` so every module
//! stays strictly under 500 executable LOC.

use crate::redact::Span;
use crate::redact_tokens::is_repeated;

pub(crate) fn match_url_creds(b: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if i > 0 && b[i - 1].is_ascii_alphanumeric() {
        return None;
    }
    let scheme_len = url_scheme_len(&b[i..limit]);
    if scheme_len == 0 {
        return None;
    }
    let auth_start = i + scheme_len;
    let mut k = auth_start;
    let mut last_at: Option<(usize, usize)> = None;
    let mut best_at: Option<(usize, usize)> = None;
    let mut saw_colon = false;
    while k < limit {
        let c = b[k];
        if c == b'\\' {
            if let Some((code, esc_len)) = parse_escaped_unit(b, k, limit) {
                if code <= 0x0020 || code == 0x007f {
                    break;
                }
                if code == 0x003a {
                    saw_colon = true;
                    k += esc_len;
                    continue;
                }
                if code == 0x0040 {
                    record_at(b, k, k + esc_len, &mut last_at, &mut best_at);
                    k += esc_len;
                    continue;
                }
                let ends = matches!(code, 0x002f | 0x003f | 0x0023 | 0x0022 | 0x0027 | 0x0060);
                if ends && (!saw_colon || last_at.is_some_and(|(_, hs)| valid_host(&b[hs..k]))) {
                    break;
                }
                k += esc_len;
                continue;
            }
            if last_at.is_some_and(|(_, hs)| valid_host(&b[hs..k])) {
                break;
            }
            if k + 1 < limit {
                let next = b[k + 1];
                if next == b':' {
                    saw_colon = true;
                    k += 2;
                    continue;
                }
                if next == b'@' {
                    record_at(b, k, k + 2, &mut last_at, &mut best_at);
                    k += 2;
                    continue;
                }
                if matches!(next, b'\\' | b'"' | b'/') || (saw_colon && next.is_ascii_punctuation())
                {
                    k += 2;
                    continue;
                }
            }
            break;
        }
        if matches!(c, b'/' | b'?' | b'#' | b'"' | b'\'' | b'`') || c.is_ascii_whitespace() {
            break;
        }
        if matches!(c, b'<' | b'>' | b'{' | b'}' | b'(' | b')' | b',' | b';') {
            if !saw_colon || last_at.is_some_and(|(_, hs)| valid_host(&b[hs..k])) {
                break;
            }
            k += 1;
            continue;
        }
        if c == b':' {
            saw_colon = true;
        } else if c == b'@' {
            record_at(b, k, k + 1, &mut last_at, &mut best_at);
        }
        k += 1;
    }
    let (at_pos, auth_end) = last_at
        .and_then(|(at, hs)| valid_host_end(b, hs, k).map(|e| (at, e)))
        .or(best_at)?;
    let userinfo = &b[auth_start..at_pos];
    let (colon_rel, pass_rel) = find_userinfo_colon(userinfo)?;
    let (user, pass) = (&userinfo[..colon_rel], &userinfo[pass_rel..]);
    if user.is_empty()
        || pass.is_empty()
        || userinfo == b"[REDACTED:url_credentials]"
        || (is_repeated(pass) && pass[0] == b'*')
        || pass.starts_with(b"[REDACTED:") && pass.ends_with(b"]")
        || is_env_placeholder(pass)
    {
        return None;
    }
    Some((
        Span {
            start: auth_start,
            end: at_pos,
            rule: "url_credentials",
        },
        auth_end,
    ))
}

fn url_scheme_len(s: &[u8]) -> usize {
    if s.len() < 5 {
        return 0;
    }
    let list: &[&[u8]] = match s[0].to_ascii_lowercase() {
        b'h' => &[b"https://", b"http://"],
        b'p' => &[b"postgresql://", b"postgres://"],
        b'm' => &[b"mongodb+srv://", b"mongodb://", b"mysql://"],
        b'r' => &[b"rediss://", b"redis://"],
        b'a' => &[b"amqps://", b"amqp://"],
        b'f' => &[b"ftps://", b"ftp://"],
        b's' => &[b"smtps://", b"sftp://", b"smtp://"],
        b'w' => &[b"wss://", b"ws://"],
        b'l' => &[b"ldaps://", b"ldap://"],
        _ => return 0,
    };
    for &p in list {
        if s.len() >= p.len() && s[..p.len()].eq_ignore_ascii_case(p) {
            return p.len();
        }
    }
    0
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_escaped_unit(b: &[u8], k: usize, limit: usize) -> Option<(u16, usize)> {
    if k + 4 <= limit && b[k] == b'\\' && matches!(b[k + 1], b'x' | b'X') {
        let v = (u16::from(hex_nibble(b[k + 2])?) << 4) | u16::from(hex_nibble(b[k + 3])?);
        return Some((v, 4));
    }
    if k + 6 <= limit && b[k] == b'\\' && matches!(b[k + 1], b'u' | b'U') {
        let mut v = 0u16;
        for &c in &b[k + 2..k + 6] {
            v = (v << 4) | u16::from(hex_nibble(c)?);
        }
        return Some((v, 6));
    }
    None
}

fn find_userinfo_colon(u: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    while i < u.len() {
        if u[i] == b':' {
            return Some((i, i + 1));
        }
        if u[i] == b'\\' {
            if let Some((0x003a, n)) = parse_escaped_unit(u, i, u.len()) {
                return Some((i, i + n));
            }
            if i + 1 < u.len() && u[i + 1] == b':' {
                return Some((i, i + 2));
            }
        }
        i += 1;
    }
    None
}

fn record_at(
    b: &[u8],
    at: usize,
    hs: usize,
    last_at: &mut Option<(usize, usize)>,
    best_at: &mut Option<(usize, usize)>,
) {
    if let Some((prev_at, prev_hs)) = *last_at {
        if let Some(end) = valid_host_end(b, prev_hs, at) {
            *best_at = Some((prev_at, end));
        }
    }
    *last_at = Some((at, hs));
}

fn valid_host(host: &[u8]) -> bool {
    !host.is_empty()
        && host.iter().any(|&c| c.is_ascii_alphanumeric() || c == b'[')
        && host.iter().all(|&c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b':' | b'[' | b']' | b'_' | b'%')
        })
}

fn valid_host_end(b: &[u8], hs: usize, scan_end: usize) -> Option<usize> {
    let raw = &b[hs..scan_end];
    let len = raw
        .iter()
        .position(|&c| {
            matches!(
                c,
                b'<' | b'>' | b'{' | b'}' | b'\\' | b'(' | b')' | b',' | b';'
            )
        })
        .unwrap_or(raw.len());
    valid_host(&raw[..len]).then_some(hs + len)
}

fn is_env_placeholder(pass: &[u8]) -> bool {
    if let Some(rest) = pass.strip_prefix(b"${").and_then(|r| r.strip_suffix(b"}")) {
        return !rest.is_empty()
            && rest
                .iter()
                .all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_');
    }
    if let Some(rest) = pass.strip_prefix(b"$") {
        return !rest.is_empty()
            && rest
                .iter()
                .all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_');
    }
    if let Some(rest) = pass.strip_prefix(b"<").and_then(|r| r.strip_suffix(b">")) {
        return !rest.is_empty()
            && rest
                .iter()
                .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'));
    }
    false
}
