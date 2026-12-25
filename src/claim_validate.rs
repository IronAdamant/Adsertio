//! Frontmatter field validators, pointer validation, and `sha256-c1` claim
//! stamping split out of `src/claim.rs` so every module stays under 500 LOC.

use crate::claim::{
    Claim, DEFERRAL_AUTHORITIES, EVIDENCE_TOOLS, FINDING_STATES, MAX_SUMMARY, SEVERITIES,
};
use crate::fsx;
use crate::path_guard;
use crate::velum::stamp::{hash, Scheme, Stamp};

/// The `sha256-c1` stamp of UTF-8 text via embedded `velum::stamp`.
pub fn c1_stamp(text: &str) -> String {
    match hash(text.as_bytes(), Scheme::C1) {
        Ok(s) => s.to_string(),
        Err(_) => unreachable!("a str is valid UTF-8"),
    }
}

/// Warnings for unknown frontmatter keys preserved on `claim`.
pub fn extra_warnings(claim: &Claim) -> Vec<String> {
    claim
        .extra
        .iter()
        .map(|x| format!("claim {}: unknown key {}, kept", claim.id, x.key))
        .collect()
}

pub(crate) fn parse_stamp(v: &str) -> Result<String, String> {
    let s = Stamp::parse(v).map_err(|e| {
        format!(
            "stamp \"{}\" is not a Sigillum stamp: {}",
            fsx::clip(v, 80),
            e.0
        )
    })?;
    if s.scheme != Scheme::C1 {
        return Err(format!("stamp \"{}\" must be sha256-c1", fsx::clip(v, 80)));
    }
    Ok(s.to_string())
}

pub fn validate_severity(s: &str) -> Result<(), String> {
    if SEVERITIES.contains(&s) {
        Ok(())
    } else {
        Err(format!(
            "severity \"{}\" must be one of: {}",
            fsx::clip(s, 40),
            SEVERITIES.join(", ")
        ))
    }
}

pub fn validate_finding_state(s: &str) -> Result<(), String> {
    if FINDING_STATES.contains(&s) {
        Ok(())
    } else {
        Err(format!(
            "finding_state \"{}\" must be one of: {}",
            fsx::clip(s, 40),
            FINDING_STATES.join(", ")
        ))
    }
}

/// Validate a finding origin `source` tag (e.g. `"smuggled_coordinator_prompt"`).
pub fn validate_source(s: &str) -> Result<(), String> {
    let b = s.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "source \"{}\" must be lowercase letters, digits, '_' or '-' (<= 64 chars)",
            fsx::clip(s, 40)
        ))
    }
}

/// Validate `deferral_authority`: strictly `"interactive_tty"` or `"sigillum_sig"`.
pub fn validate_deferral_authority(s: &str) -> Result<(), String> {
    if DEFERRAL_AUTHORITIES.contains(&s) {
        Ok(())
    } else {
        Err(format!(
            "deferral_authority \"{}\" must be one of: {}",
            fsx::clip(s, 40),
            DEFERRAL_AUTHORITIES.join(", ")
        ))
    }
}

/// Validate `deferral_proof`: `<payload>#sig:<sig>` with project-relative paths.
pub fn validate_deferral_proof(s: &str) -> Result<String, String> {
    let trimmed = s.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > 300
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ',' | '[' | ']'))
    {
        return Err("deferral_proof must be `<payload>#sig:<sig>` (<= 300 chars)".into());
    }
    let Some((payload, sig)) = trimmed.split_once("#sig:") else {
        return Err("deferral_proof must have shape `<payload>#sig:<sig>`".into());
    };
    if payload.is_empty() || sig.is_empty() {
        return Err("deferral_proof payload and signature paths must be non-empty".into());
    }
    if let Some(why) = pointer_path_problem(payload) {
        return Err(format!("deferral_proof payload {why}"));
    }
    if let Some(why) = pointer_path_problem(sig) {
        return Err(format!("deferral_proof signature {why}"));
    }
    Ok(trimmed.to_string())
}

/// `<tool>:<path>[#selector]`, the tool one of `EVIDENCE_TOOLS`, the path
/// relative to the project. No spaces, commas or brackets.
pub fn valid_pointer(p: &str) -> Result<(), String> {
    if !p.contains(':') {
        return Err(format!(
            "evidence \"{}\" must look like tool:path",
            fsx::clip(p, 60)
        ));
    }
    let (tool, path, _) = crate::selector::split(p);
    if !EVIDENCE_TOOLS.contains(&tool) {
        return Err(format!(
            "evidence tool \"{tool}\" is not one of: {}",
            EVIDENCE_TOOLS.join(", ")
        ));
    }
    if path.is_empty()
        || p.chars().count() > 300
        || p.chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ',' | '[' | ']'))
    {
        return Err(format!(
            "evidence \"{}\" is longer than 300 characters, or has an empty path, or a space, comma or bracket",
            fsx::clip(p, 60)
        ));
    }
    let check_path = if tool == "proof-cite" {
        path.rsplit_once('@').map_or(path, |(_, receipt)| receipt)
    } else if tool == "sigillum" {
        let inner = path.strip_prefix("file:").unwrap_or(path);
        inner.rsplit_once('@').map_or(inner, |(p, _)| p)
    } else {
        path
    };
    if let Some(why) = pointer_path_problem(check_path) {
        return Err(format!(
            "evidence \"{}\" {why} Use a relative path with forward slashes inside the project, such as trammel:.trammel/store#plan-1/step-1",
            fsx::clip(p, 60)
        ));
    }
    Ok(())
}

/// Backslashes, drive letters, NTFS ADS (`:stream`), absolute paths, `..`,
/// reserved Windows DOS devices (`CON`, `CONIN$`, `NUL`, etc.), and NTFS
/// trailing dots/spaces (`.sigillum.`) never resolve cleanly.
pub fn pointer_path_problem(path: &str) -> Option<&'static str> {
    let bytes = path.as_bytes();
    if path.contains('\\') {
        return Some("uses backslashes.");
    }
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Some("uses a drive letter.");
    }
    if path.contains(':') || crate::velum::root::has_ntfs_ads(std::path::Path::new(path)) {
        return Some("contains ':' (NTFS alternate data stream not allowed).");
    }
    if path.starts_with('/') {
        return Some("is absolute.");
    }
    for part in path.split('/') {
        if part == ".." {
            return Some("leaves the project with '..'.");
        }
        if path_guard::has_ntfs_trailing_dot_or_space(part) {
            return Some("uses an NTFS trailing dot or space.");
        }
        if !part.is_empty() && part != "." && path_guard::is_reserved_dos_device_name(part) {
            return Some("uses a reserved Windows device name.");
        }
    }
    None
}

pub fn validate_summary(s: &str) -> Result<(), String> {
    if s.trim().is_empty() {
        return Err("summary is empty".into());
    }
    if s.contains('\n') || s.contains('\r') {
        return Err("summary must be one line".into());
    }
    if s.chars().count() > MAX_SUMMARY {
        return Err(format!(
            "summary is longer than {MAX_SUMMARY} characters; put the detail in the body"
        ));
    }
    if s != s.trim() {
        return Err("summary has leading or trailing spaces".into());
    }
    Ok(())
}
