//! The Sigillum evidence adapter.
//!
//! Evaluates three pointer shapes inside the project:
//! - `sigillum:file:<manifest>@<stamp>[#strict]`: checks the manifest's own
//!   stamp via embedded `velum::stamp`, parses format-1 `<stamp>  <path>`
//!   lines, verifies every listed file on disk, and with `#strict` fails closed
//!   when unlisted regular files exist under the project root.
//! - `sigillum:<file>@<stamp>`: verifies one file against `<stamp>`.
//! - `sigillum:<target>#sig:<sig>`: verifies a detached OpenSSH signature over
//!   `sha256-c1` canonical bytes against the account's shared signers file
//!   (`<os-home>/.config/sigillum/allowed_signers`) using the system's
//!   `ssh-keygen` binary by absolute path with a cleared environment. Always
//!   fails closed when verification fails, the signers file is missing or
//!   unusable, or `ssh-keygen` is unavailable.

use crate::claim;
use crate::fsx;
use crate::path_guard::is_symlink_or_reparse;
use crate::read::MAX_EVIDENCE_BYTES;
use crate::selector::{self, Sigillum as Sel};
use crate::velum::stamp::{canonicalise, hash, sha256, verify, CanonError, Scheme, Stamp};
use crate::verdict::{Evidence, State};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

const MAX_MANIFEST_LINES: usize = 100_000;

pub fn evaluate(project: &Path, pointer: &str) -> Evidence {
    evaluate_with(project, pointer, None, None)
}

/// Evaluate a `sigillum:` pointer, optionally supplying an explicit signers
/// file and `ssh-keygen` verifier (for library tests; the CLI and MCP server
/// never supply overrides).
pub fn evaluate_with(
    project: &Path,
    pointer: &str,
    signers_override: Option<&Path>,
    verifier_override: Option<&Path>,
) -> Evidence {
    if let Err(text) = claim::valid_pointer(pointer) {
        return evidence(pointer, State::Unreadable, text, None);
    }
    let (_, path, sel) = selector::split(pointer);
    let parsed = match selector::sigillum(path, sel) {
        Ok(parsed) => parsed,
        Err(text) => return evidence(pointer, State::Unreadable, text, None),
    };
    match parsed {
        Sel::File { path, stamp } => verify_file(project, pointer, &path, &stamp),
        Sel::Manifest {
            manifest,
            stamp,
            strict,
        } => verify_manifest(project, pointer, &manifest, &stamp, strict),
        Sel::DetachedSig {
            target,
            sig,
            signers,
        } => crate::sigillum_sig::verify_detached(
            project,
            pointer,
            &target,
            &sig,
            signers.as_deref(),
            signers_override,
            verifier_override,
        ),
        Sel::SpecLock { require_sig } => crate::sigillum_policy::verify_spec_lock(
            project,
            pointer,
            require_sig,
            signers_override,
            verifier_override,
        ),
        Sel::Allowlist => crate::sigillum_policy::verify_allowlist(
            project,
            pointer,
            signers_override,
            verifier_override,
        ),
    }
}

pub(crate) fn evidence(
    pointer: &str,
    state: State,
    detail: impl Into<String>,
    principal: Option<String>,
) -> Evidence {
    Evidence {
        pointer: pointer.to_string(),
        state,
        detail: detail.into(),
        at: None,
        provenance: Vec::new(),
        untracked_provenance: false,
        malformed: false,
        principal,
        canonical_signers: false,
        receipt_signed: false,
    }
}

/// Resolve a project-relative regular file, refusing any symlink along the path.
pub(crate) fn resolve_no_symlinks(project: &Path, rel: &str) -> Result<PathBuf, (State, String)> {
    if rel.is_empty() || rel.contains('\0') {
        return Err((State::Unreadable, "path is empty or contains NUL".into()));
    }
    if let Some(why) = claim::pointer_path_problem(rel) {
        return Err((State::Unreadable, format!("{rel} {why}")));
    }
    let mut cur = project.to_path_buf();
    let mut shown = String::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains(':') {
            return Err((State::Unreadable, format!("{rel} leaves the project")));
        }
        cur.push(seg);
        if !shown.is_empty() {
            shown.push('/');
        }
        shown.push_str(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if is_symlink_or_reparse(&meta) => {
                return Err((
                    State::Unreadable,
                    format!("{shown} is a symbolic link; refusing to follow it"),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err((State::Missing, format!("{rel} does not exist")));
            }
            Err(e) => {
                return Err((State::Unreadable, format!("cannot stat {shown}: {e}")));
            }
        }
    }
    let meta = fs::symlink_metadata(&cur)
        .map_err(|e| (State::Unreadable, format!("cannot stat {rel}: {e}")))?;
    if is_symlink_or_reparse(&meta) {
        return Err((
            State::Unreadable,
            format!("{rel} is a symbolic link; refusing to follow it"),
        ));
    }
    if !meta.is_file() {
        return Err((
            State::Unreadable,
            format!("{rel} {}", fsx::not_a_file(&meta)),
        ));
    }
    let root = project.canonicalize().map_err(|e| {
        (
            State::Unreadable,
            format!("cannot resolve project folder: {e}"),
        )
    })?;
    let canon = cur
        .canonicalize()
        .map_err(|e| (State::Unreadable, format!("cannot resolve {rel}: {e}")))?;
    if !canon.starts_with(&root) {
        return Err((
            State::Unreadable,
            format!("{rel} resolves outside the project"),
        ));
    }
    Ok(canon)
}

pub(crate) fn read_capped(path: &Path, label: &str) -> Result<Vec<u8>, (State, String)> {
    let meta =
        fs::metadata(path).map_err(|e| (State::Unreadable, format!("cannot stat {label}: {e}")))?;
    if meta.len() > MAX_EVIDENCE_BYTES {
        return Err((
            State::Unreadable,
            crate::read::size_detail(label, meta.len(), MAX_EVIDENCE_BYTES),
        ));
    }
    let bytes =
        fs::read(path).map_err(|e| (State::Unreadable, format!("cannot read {label}: {e}")))?;
    if bytes.len() as u64 > MAX_EVIDENCE_BYTES {
        return Err((
            State::Unreadable,
            crate::read::size_detail(label, bytes.len() as u64, MAX_EVIDENCE_BYTES),
        ));
    }
    Ok(bytes)
}

fn stream_raw_stamp(path: &Path, label: &str) -> Result<Stamp, (State, String)> {
    let mut f = fs::File::open(path)
        .map_err(|e| (State::Unreadable, format!("cannot read {label}: {e}")))?;
    let mut hasher = sha256::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| (State::Unreadable, format!("cannot read {label}: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(Stamp {
        scheme: Scheme::Raw,
        digest: hasher.finish(),
    })
}

fn stamp_file(path: &Path, label: &str, scheme: Scheme) -> Result<Stamp, (State, String)> {
    match scheme {
        Scheme::Raw => stream_raw_stamp(path, label),
        Scheme::C1 => {
            let bytes = read_capped(path, label)?;
            match hash(&bytes, Scheme::C1) {
                Ok(s) => Ok(s),
                Err(CanonError::NotUtf8 { .. }) => Err((
                    State::Fail,
                    format!("{label} is not valid UTF-8, cannot match sha256-c1"),
                )),
            }
        }
    }
}

fn verify_file(project: &Path, pointer: &str, rel: &str, expected: &Stamp) -> Evidence {
    let path = match resolve_no_symlinks(project, rel) {
        Ok(p) => p,
        Err((state, msg)) => return evidence(pointer, state, msg, None),
    };
    let actual = match stamp_file(&path, rel, expected.scheme) {
        Ok(s) => s,
        Err((state, msg)) => return evidence(pointer, state, msg, None),
    };
    if actual == *expected {
        evidence(
            pointer,
            State::Pass,
            format!("file {rel} matches {expected}"),
            None,
        )
    } else {
        evidence(
            pointer,
            State::Fail,
            format!("file {rel} mismatch: expected {expected}, got {actual}"),
            None,
        )
    }
}

struct ManifestLine {
    stamp: Stamp,
    path: String,
}

fn parse_manifest(bytes: &[u8]) -> Result<Vec<ManifestLine>, String> {
    let canon = canonicalise(bytes, Scheme::C1).map_err(|e| format!("manifest: {e}"))?;
    let text = String::from_utf8(canon).map_err(|_| "manifest is not valid UTF-8".to_string())?;
    let mut seen = BTreeSet::new();
    let mut lines = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let n = idx + 1;
        let Some((stamp_str, path)) = line.split_once("  ") else {
            return Err(format!(
                "manifest line {n}: expected `<stamp>  <path>` (two spaces)"
            ));
        };
        if stamp_str.is_empty() || stamp_str.contains(char::is_whitespace) {
            return Err(format!("manifest line {n}: malformed stamp"));
        }
        let stamp = Stamp::parse(stamp_str).map_err(|e| format!("manifest line {n}: {e}"))?;
        validate_manifest_path(path, n)?;
        if !seen.insert(path.to_string()) {
            return Err(format!("manifest line {n}: duplicate path {path}"));
        }
        lines.push(ManifestLine {
            stamp,
            path: path.to_string(),
        });
        if lines.len() > MAX_MANIFEST_LINES {
            return Err(format!(
                "manifest lists more than {MAX_MANIFEST_LINES} files"
            ));
        }
    }
    if lines.is_empty() {
        return Err("manifest lists no files".into());
    }
    Ok(lines)
}

fn validate_manifest_path(path: &str, line_no: usize) -> Result<(), String> {
    if path.is_empty()
        || path.ends_with(' ')
        || path.chars().any(|c| c.is_ascii_control())
        || claim::pointer_path_problem(path).is_some()
        || path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(format!(
            "manifest line {line_no}: path {:?} is not in canonical manifest form",
            fsx::clip(path, 60)
        ));
    }
    Ok(())
}

fn verify_manifest(
    project: &Path,
    pointer: &str,
    manifest_rel: &str,
    expected: &Stamp,
    strict: bool,
) -> Evidence {
    let manifest_path = match resolve_no_symlinks(project, manifest_rel) {
        Ok(p) => p,
        Err((state, msg)) => return evidence(pointer, state, msg, None),
    };
    let bytes = match read_capped(&manifest_path, manifest_rel) {
        Ok(b) => b,
        Err((state, msg)) => return evidence(pointer, state, msg, None),
    };
    match verify(&bytes, expected) {
        Ok(v) if v.matches => {}
        Ok(v) => {
            return evidence(
                pointer,
                State::Fail,
                format!(
                    "manifest {manifest_rel} stamp mismatch: expected {expected}, got {}",
                    v.actual
                ),
                None,
            );
        }
        Err(e) => {
            return evidence(
                pointer,
                State::Unreadable,
                format!("manifest {manifest_rel}: {e}"),
                None,
            );
        }
    }
    let lines = match parse_manifest(&bytes) {
        Ok(lines) => lines,
        Err(e) => return evidence(pointer, State::Unreadable, e, None),
    };
    let mut failures = Vec::new();
    for line in &lines {
        match resolve_no_symlinks(project, &line.path) {
            Err((State::Missing, _)) => {
                failures.push(format!("missing {}", line.path));
            }
            Err((State::Unreadable, msg)) => {
                return evidence(pointer, State::Unreadable, msg, None);
            }
            Err((_, msg)) => failures.push(msg),
            Ok(full) => match stamp_file(&full, &line.path, line.stamp.scheme) {
                Ok(actual) if actual == line.stamp => {}
                Ok(actual) => failures.push(format!(
                    "mismatch {} (expected {}, got {actual})",
                    line.path, line.stamp
                )),
                Err((State::Fail, msg)) => failures.push(msg),
                Err((state, msg)) => return evidence(pointer, state, msg, None),
            },
        }
    }
    if !failures.is_empty() {
        let shown: Vec<&str> = failures.iter().take(5).map(String::as_str).collect();
        let more = failures.len().saturating_sub(shown.len());
        let tail = if more > 0 {
            format!(" (and {more} more)")
        } else {
            String::new()
        };
        return evidence(
            pointer,
            State::Fail,
            format!(
                "manifest {manifest_rel} failed ({} file(s)): {}{tail}",
                failures.len(),
                shown.join("; ")
            ),
            None,
        );
    }
    if strict {
        let listed: BTreeSet<&str> = lines.iter().map(|l| l.path.as_str()).collect();
        let norm_manifest = normalise_rel(manifest_rel);
        let skip_adsertio = !listed.iter().any(|p| p.starts_with(".adsertio/"));
        let mut unlisted = Vec::new();
        if let Err(e) = walk_strict(
            project,
            "",
            &listed,
            &norm_manifest,
            skip_adsertio,
            &mut unlisted,
        ) {
            return evidence(pointer, State::Unreadable, e, None);
        }
        if !unlisted.is_empty() {
            unlisted.sort();
            let shown: Vec<&str> = unlisted.iter().take(5).map(String::as_str).collect();
            let more = unlisted.len().saturating_sub(shown.len());
            let tail = if more > 0 {
                format!(" (and {more} more)")
            } else {
                String::new()
            };
            return evidence(
                pointer,
                State::Fail,
                format!(
                    "strict manifest {manifest_rel} failed: {} unlisted file(s): {}{tail}",
                    unlisted.len(),
                    shown.join(", ")
                ),
                None,
            );
        }
    }
    let mode = if strict { " (strict)" } else { "" };
    evidence(
        pointer,
        State::Pass,
        format!(
            "manifest {manifest_rel} matches {expected} ({} file(s) verified{mode})",
            lines.len()
        ),
        None,
    )
}

fn normalise_rel(rel: &str) -> String {
    rel.split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn walk_strict(
    dir: &Path,
    rel: &str,
    listed: &BTreeSet<&str>,
    manifest_rel: &str,
    skip_adsertio: bool,
    unlisted: &mut Vec<String>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|n| format!("non-UTF-8 file name {}", n.to_string_lossy()))?;
        if name == ".git" || (rel.is_empty() && skip_adsertio && name == ".adsertio") {
            continue;
        }
        let child = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        let meta =
            fs::symlink_metadata(entry.path()).map_err(|e| format!("cannot stat {child}: {e}"))?;
        if is_symlink_or_reparse(&meta) {
            return Err(format!(
                "{child} is a symbolic link; strict manifest refuses symlinks"
            ));
        }
        if meta.is_dir() {
            walk_strict(
                &entry.path(),
                &child,
                listed,
                manifest_rel,
                skip_adsertio,
                unlisted,
            )?;
        } else if meta.is_file() && child != manifest_rel && !listed.contains(child.as_str()) {
            unlisted.push(child);
        }
    }
    Ok(())
}
