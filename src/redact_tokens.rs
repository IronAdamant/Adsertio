//! Prefix-based whole-secret token matchers split out of `src/redact.rs` so
//! every module stays strictly under 500 executable LOC.

use crate::redact::Span;
use crate::redact_urls::match_url_creds;

pub(crate) fn scan_tokens(input: &str, covered: &[Span]) -> Vec<Span> {
    let b = input.as_bytes();
    let len = b.len();
    let mut spans = Vec::new();
    let mut cov = 0usize;
    let mut i = 0usize;
    while i < len {
        while cov < covered.len() && covered[cov].end <= i {
            cov += 1;
        }
        if cov < covered.len() && i >= covered[cov].start {
            i = covered[cov].end;
            continue;
        }
        let limit = if cov < covered.len() {
            covered[cov].start
        } else {
            len
        };
        if let Some((sp, next_i)) = try_match_token(b, i, limit) {
            if sp.start < sp.end && sp.end <= limit {
                spans.push(sp);
                i = next_i.max(i + 1);
                continue;
            }
        }
        i += 1;
    }
    spans
}

fn try_match_token(b: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    match b[i] {
        b'A' => match_aws(b, i, limit)
            .or_else(|| match_google(b, i, limit))
            .or_else(|| match_url_creds(b, i, limit)),
        b'g' => match_github(b, i, limit).or_else(|| match_gitlab(b, i, limit)),
        b's' => match_stripe(b, i, limit)
            .or_else(|| match_anthropic(b, i, limit))
            .or_else(|| match_openai(b, i, limit))
            .or_else(|| match_url_creds(b, i, limit)),
        b'r' => match_stripe(b, i, limit).or_else(|| match_url_creds(b, i, limit)),
        b'p' => match_stripe(b, i, limit)
            .or_else(|| match_pypi(b, i, limit))
            .or_else(|| match_url_creds(b, i, limit)),
        b'w' => match_stripe(b, i, limit).or_else(|| match_url_creds(b, i, limit)),
        b'x' => match_slack(b, i, limit),
        b'h' => match_hf(b, i, limit).or_else(|| match_url_creds(b, i, limit)),
        b'n' => match_npm(b, i, limit),
        b'a' | b'f' | b'F' | b'H' | b'l' | b'L' | b'm' | b'M' | b'P' | b'R' | b'S' | b'W' => {
            match_url_creds(b, i, limit)
        }
        _ => None,
    }
}

const AWS_PREFIXES: &[&[u8; 4]] = &[
    b"AKIA", b"ASIA", b"ABIA", b"ACCA", b"AGPA", b"AIDA", b"AIPA", b"ANPA", b"ANVA", b"APKA",
    b"AROA", b"ASCA",
];

fn match_aws(b: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !left_ident_boundary(b, i) || i + 20 > limit {
        return None;
    }
    if !AWS_PREFIXES.iter().any(|p| p.as_slice() == &b[i..i + 4]) {
        return None;
    }
    if !b[i + 4..i + 20]
        .iter()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return None;
    }
    let end = i + 20;
    if !right_ident_boundary(b, end, limit) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "aws_access_key",
        },
        end,
    ))
}

fn match_github(b: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !left_ident_boundary(b, i) {
        return None;
    }
    let s = &b[i..limit];
    let pfx = if s.starts_with(b"github_pat_") {
        11
    } else if s.starts_with(b"ghp_")
        || s.starts_with(b"gho_")
        || s.starts_with(b"ghu_")
        || s.starts_with(b"ghs_")
        || s.starts_with(b"ghr_")
    {
        4
    } else {
        return None;
    };
    let end = scan_while(b, i + pfx, limit, |c| {
        c.is_ascii_alphanumeric() || c == b'_'
    });
    let body = &b[i + pfx..end];
    if body.len() < 20 || is_repeated(body) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "github_token",
        },
        end,
    ))
}

fn match_gitlab(b: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !left_boundary_no_dash(b, i) || !b[i..limit].starts_with(b"glpat-") {
        return None;
    }
    let end = scan_while(b, i + 6, limit, is_b64url);
    let body = &b[i + 6..end];
    if body.len() < 20 || is_repeated(body) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "gitlab_pat",
        },
        end,
    ))
}

fn match_slack(b: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !left_boundary_no_dash(b, i) {
        return None;
    }
    let s = &b[i..limit];
    if !(s.starts_with(b"xoxb-")
        || s.starts_with(b"xoxp-")
        || s.starts_with(b"xoxa-")
        || s.starts_with(b"xoxr-")
        || s.starts_with(b"xoxs-")
        || s.starts_with(b"xapp-"))
    {
        return None;
    }
    let end = scan_while(b, i + 5, limit, |c| c.is_ascii_alphanumeric() || c == b'-');
    let body = &b[i + 5..end];
    if body.len() < 16 || is_repeated(body) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "slack_token",
        },
        end,
    ))
}

fn match_stripe(b: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !left_ident_boundary(b, i) {
        return None;
    }
    let s = &b[i..limit];
    let pfx =
        if s.starts_with(b"sk_live_") || s.starts_with(b"rk_live_") || s.starts_with(b"pk_live_") {
            8
        } else if s.starts_with(b"whsec_") {
            6
        } else {
            return None;
        };
    let end = scan_while(b, i + pfx, limit, |c| c.is_ascii_alphanumeric());
    let body = &b[i + pfx..end];
    if body.len() < 16 || is_repeated(body) || !right_ident_boundary(b, end, limit) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "stripe_key",
        },
        end,
    ))
}

fn match_anthropic(b: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !left_boundary_no_dash(b, i) || !b[i..limit].starts_with(b"sk-ant-") {
        return None;
    }
    let end = scan_while(b, i + 7, limit, is_b64url);
    let body = &b[i + 7..end];
    if body.len() < 20 || is_repeated(body) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "anthropic_key",
        },
        end,
    ))
}

fn match_openai(b: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    const SUBS: &[&[u8]] = &[b"sk-proj-", b"sk-svcacct-", b"sk-admin-", b"sk-None-"];
    if !left_boundary_no_dash(b, i) {
        return None;
    }
    let s = &b[i..limit];
    if s.starts_with(b"sk-ant-") {
        return None;
    }
    for &pfx in SUBS {
        if s.starts_with(pfx) {
            let end = scan_while(b, i + pfx.len(), limit, is_b64url);
            let body = &b[i + pfx.len()..end];
            if body.len() >= 20 && !is_repeated(body) {
                return Some((
                    Span {
                        start: i,
                        end,
                        rule: "openai_key",
                    },
                    end,
                ));
            }
            return None;
        }
    }
    if s.starts_with(b"sk-") {
        let end = scan_while(b, i + 3, limit, |c| c.is_ascii_alphanumeric());
        let body = &b[i + 3..end];
        if body.len() >= 20 && !is_repeated(body) && (end >= limit || !is_b64url(b[end])) {
            return Some((
                Span {
                    start: i,
                    end,
                    rule: "openai_key",
                },
                end,
            ));
        }
    }
    None
}

fn match_google(b: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !left_ident_boundary(b, i) || i + 39 > limit || !b[i..limit].starts_with(b"AIza") {
        return None;
    }
    if !b[i + 4..i + 39].iter().all(|&c| is_b64url(c)) {
        return None;
    }
    let end = i + 39;
    if end < limit && is_b64url(b[end]) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "google_api_key",
        },
        end,
    ))
}

fn match_hf(b: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !left_ident_boundary(b, i) || !b[i..limit].starts_with(b"hf_") {
        return None;
    }
    let end = scan_while(b, i + 3, limit, |c| c.is_ascii_alphanumeric());
    let body = &b[i + 3..end];
    if body.len() < 20 || is_repeated(body) || !right_ident_boundary(b, end, limit) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "huggingface_token",
        },
        end,
    ))
}

fn match_npm(b: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !left_ident_boundary(b, i) || !b[i..limit].starts_with(b"npm_") {
        return None;
    }
    let end = scan_while(b, i + 4, limit, |c| c.is_ascii_alphanumeric());
    let body = &b[i + 4..end];
    if body.len() < 20 || is_repeated(body) || !right_ident_boundary(b, end, limit) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "npm_token",
        },
        end,
    ))
}

fn match_pypi(b: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !left_boundary_no_dash(b, i) || !b[i..limit].starts_with(b"pypi-") {
        return None;
    }
    let end = scan_while(b, i + 5, limit, is_b64url);
    let body = &b[i + 5..end];
    if body.len() < 24 || is_repeated(body) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "pypi_token",
        },
        end,
    ))
}

fn left_ident_boundary(b: &[u8], i: usize) -> bool {
    i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_')
}

fn left_boundary_no_dash(b: &[u8], i: usize) -> bool {
    i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_' || b[i - 1] == b'-')
}

fn right_ident_boundary(b: &[u8], end: usize, limit: usize) -> bool {
    end >= limit || !(b[end].is_ascii_alphanumeric() || b[end] == b'_')
}

fn is_b64url(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

fn scan_while(b: &[u8], mut i: usize, limit: usize, pred: impl Fn(u8) -> bool) -> usize {
    while i < limit && pred(b[i]) {
        i += 1;
    }
    i
}

pub(crate) fn is_repeated(bytes: &[u8]) -> bool {
    bytes.len() > 1 && bytes.iter().all(|&c| c == bytes[0])
}
