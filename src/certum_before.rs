//! `before`-stamp anti-replay binding for `certum:` `spec-unlock-v1`/`v2` payloads.
//!
//! Split out of `src/certum_unlock.rs` to keep every module under 500 exec LOC.
//! Verifies `unlock.before` against receipt-declared base stamps, git
//! `HEAD`/`HEAD~1` base blobs, and `.sigillum/spec-lock.manifest` (accepting
//! both pre-apply and git-backed post-apply manifest states after
//! `sigillum spec-lock apply-unlock`).

use crate::certum_unlock::{norm_rel, ParsedSpecUnlock, UnlockAction};
use crate::json::Value;
use crate::sigillum_ev;
use crate::sigillum_policy;
use crate::velum::stamp::{canonicalise, hash, Scheme, Stamp};
use std::path::Path;

/// Observed state of `.sigillum/spec-lock.manifest` relative to an unlock token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ManifestLockState {
    Absent,
    PreApply,
    PostApply,
}

/// Verify the `before` stamp in `spec-unlock-v1`/`v2` against any receipt-declared
/// base stamp, git `HEAD`/`HEAD~1` base blobs, and `.sigillum/spec-lock.manifest`
/// so stale or forged `before` tokens cannot be replayed while genuine post-apply
/// receipts verify cleanly.
pub(crate) fn verify_unlock_before_binding(
    project: &Path,
    doc: &Value,
    unlock: &ParsedSpecUnlock,
) -> Result<(bool, ManifestLockState), String> {
    check_declared_before(doc, unlock)?;
    let git_backed = check_git_before(project, unlock)?;
    let manifest_state = check_manifest_before(project, unlock, git_backed)?;
    Ok((git_backed, manifest_state))
}

fn check_declared_before(doc: &Value, unlock: &ParsedSpecUnlock) -> Result<(), String> {
    let mut declared: Vec<&str> = Vec::new();
    for key in ["before_stamp", "base_stamp"] {
        if let Some(v) = doc.get(key) {
            let s = v
                .as_str()
                .ok_or_else(|| format!("certum {key} must be a string"))?;
            declared.push(s.trim());
        }
    }
    if let Some(obj) = doc.get("sigillum_unlock") {
        if let Some(v) = obj.get("before") {
            let s = v
                .as_str()
                .ok_or("certum sigillum_unlock.before must be a string")?;
            declared.push(s.trim());
        }
    }
    if let Some(arr) = doc.get("violations").and_then(Value::as_array) {
        for v in arr {
            if let Some(bs) = v.get("before_stamp") {
                let s = bs
                    .as_str()
                    .ok_or("certum violation before_stamp must be a string")?;
                declared.push(s.trim());
            }
        }
    }
    for raw in declared {
        let parsed = if raw == "NONE" {
            None
        } else {
            let st = Stamp::parse(raw)
                .map_err(|e| format!("certum receipt before stamp {raw:?}: {e}"))?;
            if st.scheme != Scheme::C1 {
                return Err("certum receipt before stamp must use sha256-c1".into());
            }
            Some(st)
        };
        if parsed != unlock.before {
            return Err(format!(
                "spec-unlock-v1 before stamp mismatch against receipt base stamp for {}",
                unlock.path
            ));
        }
    }
    Ok(())
}

fn check_manifest_before(
    project: &Path,
    unlock: &ParsedSpecUnlock,
    git_backed: bool,
) -> Result<ManifestLockState, String> {
    let manifest_path =
        match sigillum_ev::resolve_no_symlinks(project, sigillum_policy::SPEC_LOCK_REL) {
            Ok(p) => p,
            Err((crate::verdict::State::Missing, _)) => return Ok(ManifestLockState::Absent),
            Err((_, msg)) => {
                return Err(format!(
                    "spec-unlock rejected: cannot read {}: {msg}",
                    sigillum_policy::SPEC_LOCK_REL
                ));
            }
        };
    let raw = sigillum_ev::read_capped(&manifest_path, sigillum_policy::SPEC_LOCK_REL).map_err(
        |(_, msg)| {
            format!(
                "spec-unlock rejected: cannot read {}: {msg}",
                sigillum_policy::SPEC_LOCK_REL
            )
        },
    )?;
    let actual_mb = hash(&raw, Scheme::C1)
        .map_err(|e| format!("spec-unlock {}: {e}", sigillum_policy::SPEC_LOCK_REL))?;
    let Ok(text) = std::str::from_utf8(&raw) else {
        return Err(format!(
            "spec-unlock rejected: {} is not valid UTF-8",
            sigillum_policy::SPEC_LOCK_REL
        ));
    };
    let locked = find_manifest_stamp(text, &unlock.path);
    let state = match unlock.action {
        UnlockAction::Modify => match locked {
            Some(st) if unlock.before == Some(st) => ManifestLockState::PreApply,
            Some(st) if git_backed && unlock.after == Some(st) => ManifestLockState::PostApply,
            Some(_) => {
                return Err(format!(
                    "spec-unlock-v1 before stamp mismatch against {} for {}",
                    sigillum_policy::SPEC_LOCK_REL,
                    unlock.path
                ));
            }
            None => ManifestLockState::PreApply,
        },
        UnlockAction::Add => match locked {
            None => ManifestLockState::PreApply,
            Some(st) if git_backed && unlock.after == Some(st) => ManifestLockState::PostApply,
            Some(_) => {
                return Err(format!(
                    "spec-unlock-v1 add rejected: {} is already locked in {}",
                    unlock.path,
                    sigillum_policy::SPEC_LOCK_REL
                ));
            }
        },
        UnlockAction::Delete => match locked {
            Some(st) if unlock.before == Some(st) => ManifestLockState::PreApply,
            Some(_) => {
                return Err(format!(
                    "spec-unlock-v1 before stamp mismatch against {} for {}",
                    sigillum_policy::SPEC_LOCK_REL,
                    unlock.path
                ));
            }
            None => {
                if let Some(expected_mb) = unlock.manifest_before {
                    if actual_mb == expected_mb {
                        ManifestLockState::PreApply
                    } else if git_backed
                        && verify_post_apply_manifest_before(project, text, unlock, expected_mb)
                    {
                        ManifestLockState::PostApply
                    } else {
                        return Err(format!(
                            "spec-unlock-v2 rejected (manifest_before mismatch): {} has {actual_mb}, payload expects {expected_mb}",
                            sigillum_policy::SPEC_LOCK_REL
                        ));
                    }
                } else if git_backed {
                    ManifestLockState::PostApply
                } else {
                    ManifestLockState::PreApply
                }
            }
        },
    };
    if let Some(expected_mb) = unlock.manifest_before {
        let ok = match state {
            ManifestLockState::PreApply | ManifestLockState::Absent => actual_mb == expected_mb,
            ManifestLockState::PostApply => {
                actual_mb == expected_mb
                    || verify_post_apply_manifest_before(project, text, unlock, expected_mb)
            }
        };
        if !ok {
            return Err(format!(
                "spec-unlock-v2 rejected (manifest_before mismatch): {} has {actual_mb}, payload expects {expected_mb}",
                sigillum_policy::SPEC_LOCK_REL
            ));
        }
    }
    Ok(state)
}

/// Confirm `manifest_before` when `.sigillum/spec-lock.manifest` is already in
/// post-apply state: either git `HEAD`/`HEAD~1` holds the exact pre-apply
/// manifest blob, OR reversing only `unlock`'s single entry mutation on the
/// live manifest reproduces `expected_mb`.
fn verify_post_apply_manifest_before(
    project: &Path,
    live_text: &str,
    unlock: &ParsedSpecUnlock,
    expected_mb: Stamp,
) -> bool {
    for rev in ["HEAD", "HEAD~1"] {
        if let Ok(Some(blob)) =
            crate::git_exec::show_blob(project, rev, sigillum_policy::SPEC_LOCK_REL)
        {
            if hash(&blob, Scheme::C1).ok() == Some(expected_mb) {
                return true;
            }
        }
    }
    let Ok(canon_bytes) = canonicalise(live_text.as_bytes(), Scheme::C1) else {
        return false;
    };
    let Ok(canon_text) = std::str::from_utf8(&canon_bytes) else {
        return false;
    };
    let mut headers: Vec<String> = Vec::new();
    let mut entries: std::collections::BTreeMap<String, Stamp> = std::collections::BTreeMap::new();
    for line in canon_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            headers.push(line.to_string());
            continue;
        }
        let Some((raw_stamp, raw_path)) = line.split_once("  ") else {
            return false;
        };
        let Ok(st) = Stamp::parse(raw_stamp.trim()) else {
            return false;
        };
        entries.insert(norm_rel(raw_path), st);
    }
    match unlock.action {
        UnlockAction::Modify => {
            let Some(before) = unlock.before else {
                return false;
            };
            entries.insert(unlock.path.clone(), before);
        }
        UnlockAction::Add => {
            entries.remove(&unlock.path);
        }
        UnlockAction::Delete => {
            let Some(before) = unlock.before else {
                return false;
            };
            entries.insert(unlock.path.clone(), before);
        }
    }
    let mut reconstructed = String::new();
    for h in headers {
        reconstructed.push_str(&h);
        reconstructed.push('\n');
    }
    for (p, st) in entries {
        reconstructed.push_str(&format!("{st}  {p}\n"));
    }
    hash(reconstructed.as_bytes(), Scheme::C1).ok() == Some(expected_mb)
}

fn check_git_before(project: &Path, unlock: &ParsedSpecUnlock) -> Result<bool, String> {
    if crate::fresh::head_commit_uncached(project).is_err() {
        return Ok(false);
    }
    let head_blob = crate::git_exec::show_blob(project, "HEAD", &unlock.path)?;
    let head_stamp = head_blob
        .as_deref()
        .map(|b| hash(b, Scheme::C1).map_err(|e| format!("git HEAD blob: {e}")))
        .transpose()?;
    match unlock.action {
        UnlockAction::Modify => {
            let want_before = unlock.before.expect("validated");
            let want_after = unlock.after.expect("validated");
            match head_stamp {
                Some(st) if st == want_before => {}
                Some(st) if st == want_after => {
                    let prev = crate::git_exec::show_blob(project, "HEAD~1", &unlock.path)?;
                    let prev_stamp = prev
                        .as_deref()
                        .map(|b| hash(b, Scheme::C1).map_err(|e| format!("git HEAD~1 blob: {e}")))
                        .transpose()?;
                    if prev_stamp != Some(want_before) {
                        return Err(format!(
                            "spec-unlock-v1 before stamp mismatch against git HEAD~1 for {}",
                            unlock.path
                        ));
                    }
                }
                Some(st) => {
                    return Err(format!(
                        "spec-unlock-v1 before stamp mismatch against git HEAD for {} (expected {want_before}, git HEAD has {st})",
                        unlock.path
                    ));
                }
                None => {
                    return Err(format!(
                        "spec-unlock-v1 modify rejected: {} has no committed base in git HEAD",
                        unlock.path
                    ));
                }
            }
        }
        UnlockAction::Delete => {
            let want_before = unlock.before.expect("validated");
            match head_stamp {
                Some(st) if st == want_before => {}
                Some(st) => {
                    return Err(format!(
                        "spec-unlock-v1 delete before stamp mismatch against git HEAD for {} (expected {want_before}, git HEAD has {st})",
                        unlock.path
                    ));
                }
                None => {
                    let prev = crate::git_exec::show_blob(project, "HEAD~1", &unlock.path)?;
                    let prev_stamp = prev
                        .as_deref()
                        .map(|b| hash(b, Scheme::C1).map_err(|e| format!("git HEAD~1 blob: {e}")))
                        .transpose()?;
                    if prev_stamp != Some(want_before) {
                        return Err(format!(
                            "spec-unlock-v1 delete before stamp mismatch against git HEAD~1 for {}",
                            unlock.path
                        ));
                    }
                }
            }
        }
        UnlockAction::Add => {
            if let Some(st) = head_stamp {
                if Some(st) != unlock.after {
                    return Err(format!(
                        "spec-unlock-v1 add rejected: {} already exists with different content in git HEAD",
                        unlock.path
                    ));
                }
            }
        }
    }
    Ok(true)
}

fn find_manifest_stamp(text: &str, target_rel: &str) -> Option<Stamp> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (raw_stamp, raw_path) = trimmed.split_once("  ")?;
        if norm_rel(raw_path) == target_rel {
            let st = Stamp::parse(raw_stamp.trim()).ok()?;
            if st.scheme == Scheme::C1 {
                return Some(st);
            }
        }
    }
    None
}
