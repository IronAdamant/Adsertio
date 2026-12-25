//! Passive read-only adapters for `sigillum:spec-lock` (Idea 1.1) and
//! `sigillum:allowlist` (Idea 1.4 / Law G2).
//!
//! Preserves Adsertio's strict read-only invariant: never spawns `sigillum` or
//! any other backend binary. Hashes files with embedded `velum::stamp` and
//! delegates detached OpenSSH signature verification strictly to existing
//! `sigillum_sig::verify_detached_in_namespace` (system `ssh-keygen` against
//! `<os-home>/.config/sigillum/allowed_signers` under dedicated namespaces
//! `sigillum-spec-lock` and `sigillum-allowlist`).

use crate::fsx;
use crate::json::{self, Value};
use crate::sigillum_ev::{evidence, read_capped, resolve_no_symlinks};
use crate::sigillum_sig;
use crate::velum::stamp::{canonicalise, hash, Scheme, Stamp};
use crate::verdict::{Evidence, State};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

pub const SPEC_LOCK_REL: &str = ".sigillum/spec-lock.manifest";
pub const SPEC_LOCK_SIG_REL: &str = ".sigillum/spec-lock.manifest.sig";
pub const SPEC_LOCK_NAMESPACE: &str = "sigillum-spec-lock";

pub const ALLOWLIST_REL: &str = ".sigillum/allowlist.json";
pub const ALLOWLIST_SIG_REL: &str = ".sigillum/allowlist.json.sig";
pub const ALLOWLIST_NAMESPACE: &str = "sigillum-allowlist";

const ALLOWED_TOP_KEYS: &[&str] = &["schema_version", "entries"];
const ALLOWED_ENTRY_KEYS: &[&str] = &[
    "id",
    "ruleId",
    "path",
    "symbol",
    "line",
    "lineSha256",
    "reason",
];

fn ev_none(pointer: &str, state: State, detail: impl Into<String>) -> Evidence {
    evidence(pointer, state, detail, None)
}

fn check_sigillum_dir(project: &Path, pointer: &str) -> Option<Evidence> {
    is_symlink_path(&project.join(".sigillum")).then(|| {
        ev_none(
            pointer,
            State::Fail,
            "symlink_rejected: .sigillum is a symbolic link; refusing to follow it",
        )
    })
}

fn fail_list(
    pointer: &str,
    label: &str,
    failures: &[String],
    principal: Option<String>,
) -> Evidence {
    let head = failures.iter().take(5).cloned().collect::<Vec<_>>();
    evidence(
        pointer,
        State::Fail,
        format!(
            "{label} ({} violation(s)): {}",
            failures.len(),
            head.join("; ")
        ),
        principal,
    )
}

/// Evaluate `sigillum:spec-lock` (or `sigillum:spec-lock#require-sig`).
pub(crate) fn verify_spec_lock(
    project: &Path,
    pointer: &str,
    require_sig: bool,
    signers_override: Option<&Path>,
    verifier_override: Option<&Path>,
) -> Evidence {
    if let Some(err) = check_sigillum_dir(project, pointer) {
        return err;
    }
    let manifest_path = match resolve_no_symlinks(project, SPEC_LOCK_REL) {
        Ok(p) => p,
        Err((State::Missing, msg)) => {
            let st = if require_sig {
                State::Fail
            } else {
                State::Missing
            };
            return ev_none(pointer, st, msg);
        }
        Err((state, msg)) => return ev_none(pointer, state, msg),
    };
    let bytes = match read_capped(&manifest_path, SPEC_LOCK_REL) {
        Ok(b) => b,
        Err((state, msg)) => return ev_none(pointer, state, msg),
    };
    let (entries, manifest_repo_id) = match parse_spec_lock(&bytes) {
        Ok(parsed) => parsed,
        Err(msg) => return ev_none(pointer, State::Unreadable, msg),
    };
    let sig_exists = fs::symlink_metadata(project.join(SPEC_LOCK_SIG_REL)).is_ok();
    if let Some(m_id) = manifest_repo_id.as_deref() {
        let live_id = crate::repo_id::repo_identity(project);
        if m_id != live_id {
            let msg = format!(
                "spec-lock repo_id mismatch: manifest bound to {m_id}, repository is {live_id}"
            );
            return ev_none(pointer, State::Fail, msg);
        }
    } else if (require_sig || sig_exists) && crate::repo_id::detect_git_repo_id(project).is_some() {
        return ev_none(
            pointer,
            State::Fail,
            "signed spec-lock manifest in git repository is missing # repo-id binding",
        );
    }

    let mut principal = None;
    let mut canonical_signers = false;
    if require_sig || sig_exists {
        if !sig_exists {
            let msg = format!("spec-lock requires detached signature {SPEC_LOCK_SIG_REL}");
            return ev_none(pointer, State::Fail, msg);
        }
        let sig_ev = sigillum_sig::verify_detached_in_namespace(
            project,
            pointer,
            SPEC_LOCK_REL,
            SPEC_LOCK_SIG_REL,
            None,
            SPEC_LOCK_NAMESPACE,
            signers_override,
            verifier_override,
        );
        if sig_ev.state != State::Pass {
            return sig_ev;
        }
        principal = sig_ev.principal;
        canonical_signers = sig_ev.canonical_signers;
    }

    let mut failures = Vec::new();
    for (rel, expected) in &entries {
        match resolve_no_symlinks(project, rel) {
            Err((State::Missing, _)) => failures.push(format!("deleted {rel}")),
            Err((State::Unreadable, msg)) if msg.contains("symbolic link") => {
                failures.push(format!("symlink_rejected {rel}: {msg}"));
            }
            Err((State::Unreadable, msg)) => return ev_none(pointer, State::Unreadable, msg),
            Err((_, msg)) => failures.push(msg),
            Ok(full) => match read_capped(&full, rel) {
                Err((state, msg)) => return ev_none(pointer, state, msg),
                Ok(raw) => match hash(&raw, Scheme::C1) {
                    Ok(actual) if actual == *expected => {}
                    Ok(actual) => failures.push(format!(
                        "modified {rel} (expected {expected}, got {actual})"
                    )),
                    Err(e) => failures.push(format!("{rel}: {e}")),
                },
            },
        }
    }
    if !failures.is_empty() {
        return fail_list(pointer, "spec-lock failed", &failures, principal);
    }
    let tag = if canonical_signers { ", signed" } else { "" };
    let msg = format!("spec-lock verified ({} locked file(s){tag})", entries.len());
    let mut ev = evidence(pointer, State::Pass, msg, principal);
    ev.canonical_signers = canonical_signers;
    ev
}

/// Evaluate `sigillum:allowlist` against hardcoded `.sigillum/allowlist.json` (+ `.sig`).
pub(crate) fn verify_allowlist(
    project: &Path,
    pointer: &str,
    signers_override: Option<&Path>,
    verifier_override: Option<&Path>,
) -> Evidence {
    verify_allowlist_inner(project, pointer, false, signers_override, verifier_override)
}

/// Strict Law G2 verifier requiring a real, non-empty, OpenSSH-signed
/// `.sigillum/allowlist.json` + `.sigillum/allowlist.json.sig` (never accepting
/// the zero-entry fast path when a receipt/attestation claims `"verified"` or
/// non-empty allowlist entries).
pub(crate) fn verify_allowlist_non_empty(
    project: &Path,
    pointer: &str,
    signers_override: Option<&Path>,
    verifier_override: Option<&Path>,
) -> Evidence {
    verify_allowlist_inner(project, pointer, true, signers_override, verifier_override)
}

fn verify_allowlist_inner(
    project: &Path,
    pointer: &str,
    require_non_empty: bool,
    signers_override: Option<&Path>,
    verifier_override: Option<&Path>,
) -> Evidence {
    if let Some(err) = check_sigillum_dir(project, pointer) {
        return err;
    }
    let file_path = match resolve_no_symlinks(project, ALLOWLIST_REL) {
        Ok(p) => p,
        Err((State::Missing, _)) if !require_non_empty => {
            return ev_none(
                pointer,
                State::Pass,
                "zero-entry allowlist (.sigillum/allowlist.json not present; zero exceptions)",
            );
        }
        Err((State::Missing, _)) => {
            let msg = format!("{ALLOWLIST_REL} is missing; cannot verify claimed non-empty/signed allowlist (Law G2)");
            return ev_none(pointer, State::Fail, msg);
        }
        Err((state, msg)) => return ev_none(pointer, state, msg),
    };
    let bytes = match read_capped(&file_path, ALLOWLIST_REL) {
        Ok(b) => b,
        Err((state, msg)) => return ev_none(pointer, state, msg),
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return ev_none(
            pointer,
            State::Unreadable,
            format!("{ALLOWLIST_REL} is not valid UTF-8"),
        );
    };
    let entries = match parse_allowlist(text) {
        Ok(e) => e,
        Err(msg) => return ev_none(pointer, State::Fail, msg),
    };
    if entries.is_empty() {
        let (st, msg) = if require_non_empty {
            (
                State::Fail,
                format!("{ALLOWLIST_REL} has 0 entries; cannot justify claimed non-empty/verified allowlist (Law G2)"),
            )
        } else {
            (
                State::Pass,
                "zero-entry allowlist (entries: []; zero exceptions)".into(),
            )
        };
        return ev_none(pointer, st, msg);
    }

    // Non-empty allowlist: detached OpenSSH signature under `-n sigillum-allowlist` is mandatory.
    if fs::symlink_metadata(project.join(ALLOWLIST_SIG_REL)).is_err() {
        let msg =
            format!("non-empty {ALLOWLIST_REL} is missing detached signature {ALLOWLIST_SIG_REL}");
        return ev_none(pointer, State::Fail, msg);
    }
    let sig_ev = sigillum_sig::verify_detached_in_namespace(
        project,
        pointer,
        ALLOWLIST_REL,
        ALLOWLIST_SIG_REL,
        None,
        ALLOWLIST_NAMESPACE,
        signers_override,
        verifier_override,
    );
    if sig_ev.state != State::Pass {
        return sig_ev;
    }

    let mut failures = Vec::new();
    for entry in &entries {
        match resolve_no_symlinks(project, &entry.path) {
            Err((State::Missing, _)) => {
                failures.push(format!("{} missing file {}", entry.id, entry.path));
            }
            Err((State::Unreadable, msg)) if msg.contains("symbolic link") => {
                failures.push(format!("symlink_rejected {}: {msg}", entry.path));
            }
            Err((State::Unreadable, msg)) => return ev_none(pointer, State::Unreadable, msg),
            Err((_, msg)) => failures.push(msg),
            Ok(full) => match read_capped(&full, &entry.path) {
                Err((state, msg)) => return ev_none(pointer, state, msg),
                Ok(raw) => match hash_line_c1(&raw, entry.line) {
                    Ok(Some(actual)) if actual == entry.line_sha256 => {}
                    Ok(Some(actual)) => failures.push(format!(
                        "{} lineSha256 drifted at {}:{} (expected {}, got {actual})",
                        entry.id, entry.path, entry.line, entry.line_sha256
                    )),
                    Ok(None) => failures.push(format!(
                        "{} line {} out of range in {}",
                        entry.id, entry.line, entry.path
                    )),
                    Err(msg) => failures.push(format!("{} {}: {msg}", entry.id, entry.path)),
                },
            },
        }
    }
    if !failures.is_empty() {
        return fail_list(
            pointer,
            "allowlist check failed",
            &failures,
            sig_ev.principal,
        );
    }
    let who = sig_ev.principal.as_deref().unwrap_or("unknown");
    let msg = format!(
        "signed allowlist verified ({} entry/entries, principal {who})",
        entries.len()
    );
    let mut ev = evidence(pointer, State::Pass, msg, sig_ev.principal);
    ev.canonical_signers = sig_ev.canonical_signers;
    ev
}

fn is_symlink_path(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Ok(m) if crate::path_guard::is_symlink_or_reparse(&m))
}

fn parse_spec_lock(bytes: &[u8]) -> Result<(BTreeMap<String, Stamp>, Option<String>), String> {
    let canon = canonicalise(bytes, Scheme::C1).map_err(|e| format!("spec-lock manifest: {e}"))?;
    let text =
        String::from_utf8(canon).map_err(|_| "spec-lock manifest is not UTF-8".to_string())?;
    let mut entries = BTreeMap::new();
    let mut repo_id: Option<String> = None;
    for (idx, line) in text.lines().enumerate() {
        let n = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(comment) = trimmed.strip_prefix('#') {
            let body = comment.trim();
            if let Some(ns) = body.strip_prefix("signers-namespace:") {
                if ns.trim() != SPEC_LOCK_NAMESPACE {
                    return Err(format!(
                        "spec-lock manifest line {n}: unexpected signers-namespace {:?}",
                        ns.trim()
                    ));
                }
            } else if let Some(rid) = body.strip_prefix("repo-id:") {
                let rid = rid.trim();
                if rid.is_empty() || rid.chars().any(char::is_whitespace) {
                    return Err(format!(
                        "spec-lock manifest line {n}: invalid repo-id {rid:?}"
                    ));
                }
                if repo_id.replace(rid.to_string()).is_some() {
                    return Err(format!(
                        "spec-lock manifest line {n}: duplicate repo-id header"
                    ));
                }
            }
            continue;
        }
        let Some((stamp_str, path)) = line.split_once("  ") else {
            return Err(format!(
                "spec-lock manifest line {n}: expected `<stamp>  <path>`"
            ));
        };
        let stamp = Stamp::parse(stamp_str).map_err(|e| format!("spec-lock line {n}: {e}"))?;
        if stamp.scheme != Scheme::C1 {
            return Err(format!("spec-lock line {n}: requires sha256-c1 stamp"));
        }
        if path.is_empty()
            || crate::claim::pointer_path_problem(path).is_some()
            || path
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == "..")
        {
            return Err(format!(
                "spec-lock line {n}: invalid relative path {:?}",
                fsx::clip(path, 60)
            ));
        }
        if entries.insert(path.to_string(), stamp).is_some() {
            return Err(format!("spec-lock line {n}: duplicate path {path}"));
        }
    }
    if entries.is_empty() {
        return Err("spec-lock manifest lists no files".into());
    }
    Ok((entries, repo_id))
}

struct AllowEntry {
    id: String,
    path: String,
    line: usize,
    line_sha256: Stamp,
}

fn parse_allowlist(text: &str) -> Result<Vec<AllowEntry>, String> {
    let doc = json::parse(text).map_err(|e| format!("{ALLOWLIST_REL} is not valid JSON: {e}"))?;
    let Value::Object(top) = &doc else {
        return Err(format!("{ALLOWLIST_REL} must be a JSON object"));
    };
    for (k, _) in top {
        if !ALLOWED_TOP_KEYS.contains(&k.as_str()) {
            return Err(format!(
                "{ALLOWLIST_REL}: unknown/forbidden field {k:?} rejected"
            ));
        }
    }
    if doc.get("schema_version").and_then(Value::as_u64) != Some(1) {
        return Err(format!("{ALLOWLIST_REL}: schema_version must be 1"));
    }
    let Some(items) = doc.get("entries").and_then(Value::as_array) else {
        return Err(format!("{ALLOWLIST_REL}: entries must be an array"));
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let Value::Object(pairs) = item else {
            return Err(format!("{ALLOWLIST_REL}: entries[{idx}] must be an object"));
        };
        for (k, _) in pairs {
            if !ALLOWED_ENTRY_KEYS.contains(&k.as_str()) {
                return Err(format!(
                    "{ALLOWLIST_REL}: entries[{idx}] contains forbidden/unknown field {k:?} (self-asserted fields like approvedBy are rejected)"
                ));
            }
        }
        let req = |k: &str| -> Result<&str, String> {
            item.get(k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    format!("{ALLOWLIST_REL}: entries[{idx}].{k} must be non-empty string")
                })
        };
        let id = req("id")?.to_string();
        if !seen.insert(id.clone()) {
            return Err(format!("{ALLOWLIST_REL}: duplicate entry id {id:?}"));
        }
        let _rule_id = req("ruleId")?;
        let _symbol = req("symbol")?;
        let _reason = req("reason")?;
        let path = req("path")?.to_string();
        if crate::claim::pointer_path_problem(&path).is_some()
            || path
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == "..")
        {
            return Err(format!("{ALLOWLIST_REL}: entries[{idx}].path invalid"));
        }
        let line = item
            .get("line")
            .and_then(Value::as_u64)
            .filter(|&n| n >= 1)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| format!("{ALLOWLIST_REL}: entries[{idx}].line must be integer >= 1"))?;
        let line_sha256 = Stamp::parse(req("lineSha256")?)
            .map_err(|e| format!("{ALLOWLIST_REL}: entries[{idx}].lineSha256: {e}"))?;
        if line_sha256.scheme != Scheme::C1 {
            return Err(format!(
                "{ALLOWLIST_REL}: entries[{idx}].lineSha256 must be sha256-c1"
            ));
        }
        out.push(AllowEntry {
            id,
            path,
            line,
            line_sha256,
        });
    }
    Ok(out)
}

fn hash_line_c1(bytes: &[u8], line_no: usize) -> Result<Option<Stamp>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "not valid UTF-8".to_string())?;
    let Some(raw) = text.split('\n').nth(line_no.saturating_sub(1)) else {
        return Ok(None);
    };
    let clean = raw.strip_suffix('\r').unwrap_or(raw);
    hash(clean.as_bytes(), Scheme::C1)
        .map(Some)
        .map_err(|e| e.to_string())
}

/// Verify `.sigillum/allowlist.json` (allowing zero-entry fast path).
pub(crate) fn allowlist_is_valid(
    project: &Path,
    signers_override: Option<&Path>,
    verifier_override: Option<&Path>,
) -> Result<(), String> {
    let ev = verify_allowlist(
        project,
        "sigillum:allowlist",
        signers_override,
        verifier_override,
    );
    if ev.state == State::Pass {
        Ok(())
    } else {
        Err(ev.detail)
    }
}

/// Verify that `.sigillum/allowlist.json` exists, is non-empty, has a valid
/// detached OpenSSH signature (`-n sigillum-allowlist`), and matches disk lines.
pub(crate) fn allowlist_entries_verified(
    project: &Path,
    signers_override: Option<&Path>,
    verifier_override: Option<&Path>,
) -> Result<(), String> {
    let ev = verify_allowlist_non_empty(
        project,
        "sigillum:allowlist",
        signers_override,
        verifier_override,
    );
    if ev.state == State::Pass && ev.canonical_signers {
        Ok(())
    } else {
        Err(ev.detail)
    }
}
