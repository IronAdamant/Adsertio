//! Ingest `verified:` lines from a hand-back or status report into claims.
//!
//! Each line starting with `verified:` (any case, after optional whitespace
//! and an optional list marker `-`, `*`, `+`, or `1.` / `1)`) has the form:
//!
//!   verified: <statement> | evidence: <pointer>
//!
//! where `| evidence: ...` is optional. A valid Adsertio pointer (or comma-
//! separated list of valid pointers) is attached to the claim and checked
//! immediately against disk; missing or non-pointer evidence leaves the claim
//! unverified (recording the raw evidence text in the body so nothing is lost).
//!
//! Claim ids are derived deterministically from `(author, summary, raw_evidence)`
//! so re-running on the same report is idempotent and race-safe under atomic
//! non-overwriting writes.

use crate::claim::{self, Claim};
use crate::fsx;
use crate::json::Value;
use crate::store::Store;
use crate::verdict::{self, Verdict};
use std::fs;
use std::path::{Path, PathBuf};

/// Maximum report file size accepted by `ingest-report` (4 MiB).
const MAX_REPORT_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLine {
    pub statement: String,
    pub raw_evidence: Option<String>,
    pub raw_line: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestedClaim {
    pub id: String,
    pub summary: String,
    pub verdict: &'static str,
}

#[derive(Debug, Clone)]
pub struct IngestResult {
    pub created: Vec<String>,
    pub skipped: u64,
    pub verified: u64,
    pub unverified: u64,
    pub refuted: u64,
    pub claims: Vec<IngestedClaim>,
    pub store_created: Option<String>,
}

impl IngestResult {
    pub fn to_value(&self) -> Value {
        let mut fields = vec![
            (
                "created",
                Value::Array(self.created.iter().map(Value::str).collect()),
            ),
            ("skipped", Value::uint(self.skipped)),
            ("unverified", Value::uint(self.unverified)),
            ("verified", Value::uint(self.verified)),
            ("refuted", Value::uint(self.refuted)),
            (
                "claims",
                Value::Array(
                    self.claims
                        .iter()
                        .map(|c| {
                            Value::obj(vec![
                                ("id", Value::str(&c.id)),
                                ("summary", Value::str(&c.summary)),
                                ("verdict", Value::str(c.verdict)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ];
        if let Some(note) = &self.store_created {
            fields.push(("store", Value::str(note)));
        }
        Value::obj(fields)
    }

    /// Plain-text summary for a person: one line per created claim plus totals.
    pub fn to_human(&self) -> String {
        let mut out = String::new();
        for c in &self.claims {
            out.push_str(&format!("{:<10}  {}  {}\n", c.verdict, c.id, c.summary));
        }
        if self.created.is_empty() && self.skipped == 0 {
            out.push_str("no verified: lines found\n");
        } else {
            out.push_str(&format!(
                "created {}, skipped {} ({} verified, {} unverified, {} refuted)\n",
                self.created.len(),
                self.skipped,
                self.verified,
                self.unverified,
                self.refuted
            ));
        }
        out
    }
}

/// Parse all `verified:` lines from report text, skipping fenced code blocks
/// (` ``` ` or `~~~`, CommonMark section 4.5).
pub fn parse_report(text: &str) -> Vec<ParsedLine> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut out = Vec::new();
    let mut fence: Option<(u8, usize)> = None;
    for raw in text.lines() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some((fch, flen)) = fence {
            if is_closing_fence(line, fch, flen) {
                fence = None;
            }
            continue;
        }
        if let Some(opened) = opening_fence(line) {
            fence = Some(opened);
            continue;
        }
        let trimmed = line.trim();
        let after_marker = strip_list_marker(trimmed);
        if !starts_with_ci(after_marker, "verified:") {
            continue;
        }
        let rest = after_marker["verified:".len()..].trim();
        if rest.is_empty() {
            continue;
        }
        let (statement, raw_evidence) = split_evidence(rest);
        if statement.is_empty() {
            continue;
        }
        out.push(ParsedLine {
            statement,
            raw_evidence,
            raw_line: trimmed.to_string(),
        });
    }
    out
}

fn leading_spaces_up_to_3(line: &str) -> Option<&str> {
    let spaces = line.bytes().take_while(|&b| b == b' ').count();
    if spaces <= 3 {
        Some(&line[spaces..])
    } else {
        None
    }
}

fn opening_fence(line: &str) -> Option<(u8, usize)> {
    let rest = leading_spaces_up_to_3(line)?;
    let first = *rest.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let count = rest.bytes().take_while(|&b| b == first).count();
    if count < 3 {
        return None;
    }
    let info = &rest[count..];
    if first == b'`' && info.as_bytes().contains(&b'`') {
        return None;
    }
    Some((first, count))
}

fn is_closing_fence(line: &str, ch: u8, min_len: usize) -> bool {
    let Some(rest) = leading_spaces_up_to_3(line) else {
        return false;
    };
    let count = rest.bytes().take_while(|&b| b == ch).count();
    count >= min_len && rest[count..].bytes().all(|b| b == b' ' || b == b'\t')
}

fn strip_list_marker(line: &str) -> &str {
    let bytes = line.as_bytes();
    if bytes.len() >= 2
        && matches!(bytes[0], b'-' | b'*' | b'+')
        && matches!(bytes[1], b' ' | b'\t')
    {
        return line[2..].trim_start();
    }
    let digits = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits > 0
        && bytes.get(digits).is_some_and(|b| *b == b'.' || *b == b')')
        && bytes
            .get(digits + 1)
            .is_some_and(|b| *b == b' ' || *b == b'\t')
    {
        return line[digits + 2..].trim_start();
    }
    line
}

fn starts_with_ci(text: &str, prefix: &str) -> bool {
    text.len() >= prefix.len()
        && text
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Split `<statement> | evidence: <evidence>` at the rightmost `|` whose
/// right-hand side begins with `evidence:` (any case).
fn split_evidence(rest: &str) -> (String, Option<String>) {
    for (idx, ch) in rest.rmatch_indices('|') {
        let _ = ch;
        let right = rest[idx + 1..].trim_start();
        if starts_with_ci(right, "evidence:") {
            let stmt = rest[..idx].trim().to_string();
            let ev = right["evidence:".len()..].trim();
            let ev_opt = if ev.is_empty() {
                None
            } else {
                Some(ev.to_string())
            };
            return (stmt, ev_opt);
        }
    }
    (rest.trim().to_string(), None)
}

/// Normalise an agent/author name into a valid Adsertio slug.
pub fn normalise_author(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("author is empty".into());
    }
    if fsx::valid_slug(trimmed) {
        return Ok(trimmed.to_string());
    }
    let mut slug: String = trimmed
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    slug.truncate(64);
    let slug = slug.trim_matches('-').to_string();
    if slug.is_empty() || !fsx::valid_slug(&slug) {
        return Err(format!(
            "invalid author \"{}\": use letters, digits, or hyphens",
            fsx::clip(trimmed, 40)
        ));
    }
    Ok(slug)
}

/// Extract valid Adsertio pointers from the `evidence:` clause, or `Vec::new()`
/// when the clause is prose/command output rather than valid pointers.
fn extract_pointers(raw: Option<&str>) -> Vec<String> {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    if crate::selector::check(text).is_ok() {
        return vec![text.to_string()];
    }
    if text.contains(',') {
        let mut out = Vec::new();
        for part in text.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if crate::selector::check(part).is_err() {
                return Vec::new();
            }
            if !out.iter().any(|seen: &String| seen == part) {
                out.push(part.to_string());
            }
        }
        if !out.is_empty() && out.len() <= claim::MAX_POINTERS {
            return out;
        }
    }
    Vec::new()
}

fn fit_summary(statement: &str) -> (String, bool) {
    let single_line = statement.replace(['\r', '\n'], " ");
    let trimmed = single_line.trim();
    if trimmed.chars().count() <= claim::MAX_SUMMARY {
        return (trimmed.to_string(), false);
    }
    let keep = claim::MAX_SUMMARY.saturating_sub(3);
    let prefix: String = trimmed.chars().take(keep).collect();
    let prefix = prefix.trim_end();
    (format!("{prefix}..."), true)
}

fn deterministic_id(author: &str, summary: &str, raw_evidence: Option<&str>) -> String {
    let key = format!("{author}\n{summary}\n{}", raw_evidence.unwrap_or(""));
    let stamp = claim::c1_stamp(&key);
    let hex = stamp.strip_prefix("sha256-c1:").unwrap_or(&stamp);
    let suffix = &hex[..8.min(hex.len())];
    let mut base: String = summary
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    base.truncate(48);
    let base = base.trim_matches('-');
    let base = if base.is_empty() { "claim" } else { base };
    format!("{base}-{suffix}")
}

fn read_report_contained(project: &Path, rel: &str) -> Result<(PathBuf, String), String> {
    let trimmed = rel.trim();
    let canon = crate::sigillum_ev::resolve_no_symlinks(project, trimmed)
        .map_err(|(_, msg)| format!("report path refused: {msg}"))?;
    let meta = fs::metadata(&canon)
        .map_err(|e| format!("cannot stat report {}: {e}", fsx::clip(trimmed, 80)))?;
    if meta.len() > MAX_REPORT_BYTES {
        return Err(format!(
            "report {} is larger than {MAX_REPORT_BYTES} bytes",
            fsx::clip(trimmed, 80)
        ));
    }
    let text = fsx::read_strict(&canon)?;
    Ok((canon, text))
}

fn read_report_cli(project: &Path, file: &str) -> Result<(PathBuf, String), String> {
    let trimmed = file.trim();
    crate::path_guard::validate_external_path(trimmed, "report")?;
    let direct = PathBuf::from(trimmed);
    let path = if direct.is_absolute() || direct.exists() {
        direct
    } else {
        let under_project = project.join(trimmed);
        if under_project.exists() {
            under_project
        } else {
            direct
        }
    };
    let meta =
        fs::metadata(&path).map_err(|e| format!("cannot read report {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("report {} is not a regular file", path.display()));
    }
    if meta.len() > MAX_REPORT_BYTES {
        return Err(format!(
            "report {} is larger than {MAX_REPORT_BYTES} bytes",
            path.display()
        ));
    }
    let text = fsx::read_strict(&path)?;
    Ok((path, text))
}

/// CLI `adsertio ingest-report`: reads a report path (may be outside the
/// project, e.g. a harness hand-back file), validates and parses it before
/// creating the store, then writes claims idempotently.
pub fn ingest_file(file: &str, author: Option<&str>) -> Result<IngestResult, String> {
    ingest_file_with(file, author, true, None, false)
}

/// MCP `adsertio_ingest_report`: strictly contained inside the project root
/// (refuses `..`, absolute paths, drive letters, `:` segments, and symlinks).
pub fn ingest_file_mcp(file: &str, author: Option<&str>) -> Result<IngestResult, String> {
    ingest_file_with(file, author, false, None, false)
}

pub fn ingest_file_with(
    file: &str,
    author: Option<&str>,
    allow_external: bool,
    project_root: Option<&str>,
    allow_home_root: bool,
) -> Result<IngestResult, String> {
    let author = normalise_author(author.unwrap_or("agent"))?;
    let probe_project = match Store::open_if_any_at(project_root, allow_home_root)? {
        Some(s) => s.project,
        None => crate::store::resolve_root(project_root, allow_home_root)?,
    };
    let (path, text) = if allow_external {
        read_report_cli(&probe_project, file)?
    } else {
        read_report_contained(&probe_project, file)?
    };
    let (store, made) = Store::open_or_init_at(project_root, allow_home_root)?;
    crate::store::claims_ready(&store, true)?;
    let source_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("report");
    let lines = parse_report(&text);
    let claims_dir = store.claims_dir();

    let (mut created, mut evaluated) = (Vec::new(), Vec::new());
    let (mut skipped, mut verified, mut unverified, mut refuted) = (0u64, 0u64, 0u64, 0u64);

    crate::cache::with_cache(|| -> Result<(), String> {
        for item in &lines {
            let (summary, truncated) = fit_summary(&item.statement);
            let id = deterministic_id(&author, &summary, item.raw_evidence.as_deref());
            let dest = fsx::join_id(&claims_dir, &id, 1)?.with_extension("md");
            if fs::symlink_metadata(&dest).is_ok() {
                skipped += 1;
                continue;
            }
            let pointers = extract_pointers(item.raw_evidence.as_deref());
            let mut body_parts = vec![format!("Ingested from {source_name}.")];
            if truncated {
                body_parts.push(format!("Full line: {}", item.raw_line));
            }
            if pointers.is_empty() {
                if let Some(raw_ev) = &item.raw_evidence {
                    body_parts.push(format!(
                        "Reported evidence (not a verifiable pointer): {raw_ev}"
                    ));
                }
            }
            let mut body = body_parts.join("\n");
            if body.len() > claim::MAX_BODY_BYTES {
                body = fsx::clip(&body, claim::MAX_BODY_BYTES.saturating_sub(16));
            }
            let mut claim = Claim {
                id: id.clone(),
                summary: summary.clone(),
                author: author.clone(),
                created: fsx::now_iso(),
                evidence: pointers,
                tags: Vec::new(),
                severity: None,
                finding_state: None,
                source: None,
                deferral_ref: None,
                deferral_authority: None,
                deferral_proof: None,
                body,
                stamp: None,
                drifted: false,
                extra: Vec::new(),
            };
            let bytes = claim.seal().into_bytes();
            if bytes.len() as u64 > claim::MAX_CLAIM_BYTES {
                return Err(format!(
                    "ingested claim \"{id}\" would be larger than {} bytes",
                    claim::MAX_CLAIM_BYTES
                ));
            }
            match fsx::write_atomic(&dest, &bytes, false) {
                Ok(()) => {
                    let view = verdict::view(&store.project, &claim);
                    match view.verdict {
                        Verdict::Verified => verified += 1,
                        Verdict::Unverified => unverified += 1,
                        Verdict::Refuted => refuted += 1,
                    }
                    created.push(id.clone());
                    evaluated.push(IngestedClaim {
                        id,
                        summary,
                        verdict: view.verdict.name(),
                    });
                }
                Err(e) if e.contains("already exists") => {
                    skipped += 1;
                }
                Err(e) => return Err(format!("claim \"{id}\" not written: {e}")),
            }
        }
        Ok(())
    })?;

    let store_created = made.then(|| {
        format!(
            "created {} (first claim in this project; nothing else to set up)",
            store.dir.display()
        )
    });

    Ok(IngestResult {
        created,
        skipped,
        verified,
        unverified,
        refuted,
        claims: evaluated,
        store_created,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_verified_lines_with_markers_and_case() {
        let report = "\
Done: something
- verified: unit tests pass | evidence: chisel:.chisel/store#test:tests/a.rs:t1
  * VERIFIED: binary size under 2 MB | evidence: ls -l target/release/adsertio
    Verified: no stray processes left
1. verified: a | b | evidence: trammel:.trammel/store#plan-1/step-1
2) verified:   
not verified: ignored line
";
        let got = parse_report(report);
        assert_eq!(got.len(), 4, "{got:?}");
        assert_eq!(got[0].statement, "unit tests pass");
        assert_eq!(
            got[0].raw_evidence.as_deref(),
            Some("chisel:.chisel/store#test:tests/a.rs:t1")
        );
        assert_eq!(got[1].statement, "binary size under 2 MB");
        assert_eq!(
            got[1].raw_evidence.as_deref(),
            Some("ls -l target/release/adsertio")
        );
        assert_eq!(got[2].statement, "no stray processes left");
        assert_eq!(got[2].raw_evidence, None);
        assert_eq!(got[3].statement, "a | b");
        assert_eq!(
            got[3].raw_evidence.as_deref(),
            Some("trammel:.trammel/store#plan-1/step-1")
        );
    }

    #[test]
    fn extracts_only_valid_pointers() {
        assert_eq!(
            extract_pointers(Some("trammel:.trammel/store#plan-1/step-1")),
            vec!["trammel:.trammel/store#plan-1/step-1"]
        );
        assert_eq!(
            extract_pointers(Some(
                "trammel:.trammel/store#plan-1/step-1, chisel:.chisel/store#test:t1"
            )),
            vec![
                "trammel:.trammel/store#plan-1/step-1",
                "chisel:.chisel/store#test:t1"
            ]
        );
        assert!(extract_pointers(Some("cargo test -> 42 passed")).is_empty());
        assert!(extract_pointers(Some("src/lib.rs:10")).is_empty());
        assert!(extract_pointers(None).is_empty());
    }
}
