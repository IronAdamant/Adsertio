//! Passive read-only `spec-unlock-v1` cryptographic verification for `certum:`
//! receipts claiming `"contract_guard": "unlocked_by_sigillum"`.
//!
//! Matches `Certum/src/sigillum_unlock.rs` and `Sigillum/src/spec_lock_unlock.rs`:
//! parses strict `spec-unlock-v1` payloads (`action`, `path`, `before`, `after`,
//! `reason`), verifies detached OpenSSH signatures under `-n sigillum-spec-lock`
//! against `<os-home>/.config/sigillum/allowed_signers`, and binds the unlocked
//! path to both the receipt's target contract/goal file(s) and live disk `sha256-c1`.

use crate::certum_before::ManifestLockState;
use crate::json::{self, Value};
use crate::path_guard::is_symlink_or_reparse;
use crate::sigillum_ev;
use crate::sigillum_policy;
use crate::sigillum_sig;
use crate::velum::crypto;
use crate::velum::stamp::{canonicalise, hash, Scheme, Stamp};
use crate::verdict::State;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;

const APPLIED_UNLOCKS_REL: &str = ".sigillum/applied-unlocks.jsonl";
const MAX_UNLOCK_LEDGER_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnlockAction {
    Modify,
    Add,
    Delete,
}

pub(crate) struct ParsedSpecUnlock {
    pub(crate) action: UnlockAction,
    pub(crate) path: String,
    pub(crate) before: Option<Stamp>,
    pub(crate) after: Option<Stamp>,
    pub(crate) repo_id: Option<String>,
    pub(crate) manifest_before: Option<Stamp>,
}

/// Cryptographically verify a `spec-unlock-v2` (or non-git legacy `spec-unlock-v1`)
/// payload + detached OpenSSH signature referenced by a `certum:` receipt claiming
/// `"contract_guard": "unlocked_by_sigillum"`, returning the verified signer principal.
pub(crate) fn verify_certum_sigillum_unlock(
    project: &Path,
    pointer: &str,
    doc: &Value,
    filter: Option<&str>,
    signers: Option<&Path>,
    verifier: Option<&Path>,
) -> Result<String, String> {
    let (payload_rel, sig_rel) = extract_unlock_refs(doc)?;
    let payload_full = sigillum_ev::resolve_no_symlinks(project, payload_rel)
        .map_err(|(_, msg)| format!("certum unlock_payload rejected: {msg}"))?;
    let payload_bytes = sigillum_ev::read_capped(&payload_full, payload_rel)
        .map_err(|(_, msg)| format!("certum unlock_payload rejected: {msg}"))?;
    let token_digest = hash(&payload_bytes, Scheme::C1)
        .map_err(|e| format!("certum unlock_payload: {e}"))?
        .to_string();
    let unlock = parse_spec_unlock(&payload_bytes)?;
    let live_repo_id =
        crate::repo_id::verify_repo_binding(project, unlock.repo_id.as_deref(), "spec-unlock")?;

    let sig_ev = sigillum_sig::verify_detached_in_namespace(
        project,
        pointer,
        payload_rel,
        sig_rel,
        None,
        sigillum_policy::SPEC_LOCK_NAMESPACE,
        signers,
        verifier,
    );
    if sig_ev.state != State::Pass || !sig_ev.canonical_signers {
        return Err(format!(
            "certum contract_guard=\"unlocked_by_sigillum\" failed spec-unlock signature check: {}",
            sig_ev.detail
        ));
    }
    let principal = sig_ev
        .principal
        .filter(|p| !p.is_empty())
        .ok_or("certum spec-unlock signature verified without a principal")?;

    verify_unlock_receipt_binding(doc, filter, &unlock)?;
    let (git_backed, manifest_state) =
        crate::certum_before::verify_unlock_before_binding(project, doc, &unlock)?;
    verify_applied_unlocks_ledgers(
        project,
        &live_repo_id,
        &token_digest,
        &unlock.path,
        git_backed,
        manifest_state,
    )?;
    verify_unlock_disk_binding(project, &unlock)?;
    Ok(principal)
}

fn scan_unlock_ledger(
    path: &Path,
    label: &str,
    token_digest: &str,
    target_path: &str,
) -> Result<(usize, bool), String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((0, false)),
        Err(e) => return Err(format!("cannot stat {label}: {e}")),
        Ok(m) if is_symlink_or_reparse(&m) => {
            return Err(format!("{label} is a symbolic link; refusing to follow it"));
        }
        Ok(m) if !m.is_file() => return Err(format!("{label} is not a regular file")),
        Ok(m) if m.len() > MAX_UNLOCK_LEDGER_BYTES => {
            return Err(format!("{label} exceeds maximum size"));
        }
        Ok(_) => {}
    }
    let bytes = fs::read(path).map_err(|e| format!("cannot read {label}: {e}"))?;
    if bytes.len() as u64 > MAX_UNLOCK_LEDGER_BYTES {
        return Err(format!("{label} exceeds maximum size"));
    }
    let text = String::from_utf8(bytes).map_err(|_| format!("{label} is not valid UTF-8"))?;
    let mut matches = 0usize;
    let mut superseded = false;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let parsed = json::parse(line).map_err(|e| format!("corrupt {label} entry: {e}"))?;
        let digest = parsed.get("digest").and_then(Value::as_str);
        let entry_path = parsed.get("path").and_then(Value::as_str).map(norm_rel);
        if digest == Some(token_digest) {
            matches += 1;
        } else if matches > 0 && entry_path.as_deref() == Some(target_path) {
            superseded = true;
        }
    }
    Ok((matches, superseded))
}

fn verify_applied_unlocks_ledgers(
    project: &Path,
    live_repo_id: &str,
    token_digest: &str,
    target_path: &str,
    git_backed: bool,
    manifest_state: ManifestLockState,
) -> Result<(), String> {
    let sig_dir = project.join(".sigillum");
    if fs::symlink_metadata(&sig_dir).is_ok_and(|m| is_symlink_or_reparse(&m)) {
        return Err(".sigillum is a symbolic link; refusing to follow it".into());
    }
    let local_ledger = project.join(APPLIED_UNLOCKS_REL);
    let (local_cnt, local_sup) = scan_unlock_ledger(
        &local_ledger,
        APPLIED_UNLOCKS_REL,
        token_digest,
        target_path,
    )?;

    let ext_dir = crate::defer_ledger::os_home_state_dir("sigillum", "applied-unlocks")?;
    let ext_key = crypto::sha256_hex(live_repo_id.as_bytes());
    let ext_ledger = ext_dir.join(format!("{ext_key}.jsonl"));
    let ext_label = format!("external sigillum unlock ledger ({})", ext_ledger.display());
    let (ext_cnt, ext_sup) =
        scan_unlock_ledger(&ext_ledger, &ext_label, token_digest, target_path)?;

    if local_sup || ext_sup || local_cnt > 1 || ext_cnt > 1 {
        return Err(format!(
            "spec-unlock rejected (replay): token {token_digest} was already applied and superseded"
        ));
    }
    if local_cnt > 0 || ext_cnt > 0 {
        // Legitimate post-apply state after `sigillum spec-lock apply-unlock` has
        // both ledgers recording the token once AND live `.sigillum/spec-lock.manifest`
        // in git-backed post-apply state. Deleting `.sigillum/` or reverting the
        // manifest fails closed.
        if !(git_backed && manifest_state == ManifestLockState::PostApply && local_cnt > 0) {
            return Err(format!(
                "spec-unlock rejected (replay): token {token_digest} was already applied"
            ));
        }
    }
    Ok(())
}

fn extract_unlock_refs(doc: &Value) -> Result<(&str, &str), String> {
    fn non_empty(v: Option<&Value>) -> Option<&str> {
        v.and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
    if let Some(obj) = doc.get("sigillum_unlock") {
        if !matches!(obj, Value::Object(_)) {
            return Err("certum sigillum_unlock must be a JSON object".into());
        }
        let p = non_empty(obj.get("payload").or_else(|| obj.get("unlock_payload")));
        let s = non_empty(obj.get("sig").or_else(|| obj.get("unlock_sig")));
        return match (p, s) {
            (Some(p), Some(s)) => Ok((p, s)),
            _ => Err(
                "certum sigillum_unlock requires non-empty string \"payload\" and \"sig\" fields"
                    .into(),
            ),
        };
    }
    match (
        non_empty(doc.get("unlock_payload")),
        non_empty(doc.get("unlock_sig")),
    ) {
        (Some(p), Some(s)) => Ok((p, s)),
        _ => Err(
            "certum contract_guard=\"unlocked_by_sigillum\" requires signed spec-unlock-v1 unlock_payload and unlock_sig fields in receipt"
                .into(),
        ),
    }
}

fn parse_spec_unlock(bytes: &[u8]) -> Result<ParsedSpecUnlock, String> {
    let canon = canonicalise(bytes, Scheme::C1).map_err(|e| format!("spec-unlock: {e}"))?;
    let text = String::from_utf8(canon).map_err(|_| "spec-unlock payload is not UTF-8")?;
    let mut lines = text.lines();
    let is_v2 = match lines.next() {
        Some("spec-unlock-v1") => false,
        Some("spec-unlock-v2") => true,
        _ => {
            return Err(
                "unlock payload must start with `spec-unlock-v1` or `spec-unlock-v2`".into(),
            );
        }
    };
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    for (idx, line) in lines.enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(format!(
                "spec-unlock line {}: expected `key: value`",
                idx + 2
            ));
        };
        let (k, v) = (k.trim(), v.trim());
        if !matches!(
            k,
            "action"
                | "path"
                | "before"
                | "after"
                | "reason"
                | "repo_id"
                | "manifest_before"
                | "nonce"
        ) {
            return Err(format!("spec-unlock line {}: unknown field {k:?}", idx + 2));
        }
        if fields.insert(k.to_string(), v.to_string()).is_some() {
            return Err(format!(
                "spec-unlock line {}: duplicate field {k:?}",
                idx + 2
            ));
        }
    }
    let need = |k: &str| {
        fields
            .get(k)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("spec-unlock missing required field {k:?}"))
    };
    let action = match need("action")?.as_str() {
        "modify" => UnlockAction::Modify,
        "add" => UnlockAction::Add,
        "delete" => UnlockAction::Delete,
        other => return Err(format!("spec-unlock: invalid action {other:?}")),
    };
    let path = need("path")?.replace('\\', "/");
    if path.starts_with('/')
        || path.contains(':')
        || path
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(format!("spec-unlock: invalid repo-relative path {path:?}"));
    }
    let parse_opt = |field: &str, raw: &str| -> Result<Option<Stamp>, String> {
        if raw == "NONE" {
            return Ok(None);
        }
        let st = Stamp::parse(raw).map_err(|e| format!("spec-unlock `{field}`: {e}"))?;
        if st.scheme != Scheme::C1 {
            return Err(format!("spec-unlock `{field}` must use sha256-c1"));
        }
        Ok(Some(st))
    };
    let before = parse_opt("before", need("before")?)?;
    let after = parse_opt("after", need("after")?)?;
    let raw_reason = need("reason")?;
    let reason = raw_reason
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(raw_reason)
        .trim();
    if reason.is_empty() {
        return Err("spec-unlock: reason must not be empty".into());
    }
    let repo_id = match fields.get("repo_id").map(|s| s.trim()) {
        Some(v) if !v.is_empty() && !v.chars().any(char::is_whitespace) => Some(v.to_string()),
        Some(v) => return Err(format!("spec-unlock: invalid repo_id {v:?}")),
        None if is_v2 => return Err("spec-unlock-v2 requires `repo_id`".into()),
        None => None,
    };
    let manifest_before = match fields.get("manifest_before") {
        Some(mb_raw) => {
            let st = Stamp::parse(mb_raw.trim())
                .map_err(|e| format!("spec-unlock `manifest_before`: {e}"))?;
            if st.scheme != Scheme::C1 {
                return Err("spec-unlock `manifest_before` must use sha256-c1".into());
            }
            Some(st)
        }
        None => None,
    };
    match action {
        UnlockAction::Modify if before.is_none() || after.is_none() => {
            return Err("spec-unlock modify requires both `before` and `after` stamps".into());
        }
        UnlockAction::Modify if before == after => {
            return Err("spec-unlock modify `before` and `after` stamps must differ".into());
        }
        UnlockAction::Add if before.is_some() || after.is_none() => {
            return Err("spec-unlock add requires `before: NONE` and an `after` stamp".into());
        }
        UnlockAction::Delete if before.is_none() || after.is_some() => {
            return Err("spec-unlock delete requires a `before` stamp and `after: NONE`".into());
        }
        _ => {}
    }
    Ok(ParsedSpecUnlock {
        action,
        path,
        before,
        after,
        repo_id,
        manifest_before,
    })
}

pub(crate) fn norm_rel(raw: &str) -> String {
    raw.trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .into()
}

fn verify_unlock_receipt_binding(
    doc: &Value,
    filter: Option<&str>,
    unlock: &ParsedSpecUnlock,
) -> Result<(), String> {
    if let Some(raw_tree) = doc.get("git_tree").or_else(|| doc.get("tree")) {
        let valid_hex = raw_tree.as_str().is_some_and(|s| {
            (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
        });
        if !valid_hex {
            return Err("certum unlocked_by_sigillum receipt has invalid git_tree".into());
        }
    }
    let mut all_goal_files = BTreeSet::new();
    let mut selected_goal_files = BTreeSet::new();
    let mut selected_missing_file = false;
    if let Some(goals) = doc.get("goals").and_then(Value::as_array) {
        for g in goals {
            let file_opt = g
                .get("file")
                .and_then(Value::as_str)
                .map(norm_rel)
                .filter(|s| !s.is_empty());
            if let Some(ref f) = file_opt {
                all_goal_files.insert(f.clone());
            }
            let matches_filter = match filter {
                None => true,
                Some(want) => {
                    g.get("goal_id").and_then(Value::as_str) == Some(want)
                        || g.get("function").and_then(Value::as_str) == Some(want)
                }
            };
            if matches_filter {
                match file_opt {
                    Some(f) => {
                        selected_goal_files.insert(f);
                    }
                    None => selected_missing_file = true,
                }
            }
        }
    }
    let mut violation_files = BTreeSet::new();
    if let Some(raw_v) = doc.get("violations") {
        let Some(arr) = raw_v.as_array() else {
            return Err("certum receipt violations must be an array".into());
        };
        for v in arr {
            let f = v
                .get("file")
                .and_then(Value::as_str)
                .map(norm_rel)
                .filter(|s| !s.is_empty())
                .ok_or("certum violation missing file path")?;
            violation_files.insert(f);
        }
        if !violation_files.is_empty()
            && (violation_files.len() != 1 || !violation_files.contains(&unlock.path))
        {
            return Err(format!(
                "spec-unlock-v1 path {:?} does not uniquely match receipt violations {:?}",
                unlock.path, violation_files
            ));
        }
    }
    let explicit_file = match doc
        .get("unlocked_file")
        .or_else(|| doc.get("contract_file"))
    {
        Some(Value::String(s)) if !s.trim().is_empty() => {
            let n = norm_rel(s);
            if n != unlock.path {
                return Err(format!(
                    "spec-unlock-v1 path {:?} does not match receipt unlocked_file {:?}",
                    unlock.path, n
                ));
            }
            Some(n)
        }
        Some(_) => {
            return Err("certum unlocked_file/contract_file must be a non-empty string".into());
        }
        None => None,
    };
    match unlock.action {
        UnlockAction::Modify | UnlockAction::Add => {
            if violation_files.is_empty() {
                if selected_missing_file {
                    return Err(
                        "certum unlocked_by_sigillum requires every selected goal to declare a file when violations is omitted"
                            .into(),
                    );
                }
                if selected_goal_files.len() != 1 || !selected_goal_files.contains(&unlock.path) {
                    return Err(format!(
                        "spec-unlock-v1 path {:?} does not uniquely cover selected goal file(s) {:?}",
                        unlock.path, selected_goal_files
                    ));
                }
            } else {
                if !all_goal_files.contains(&unlock.path) {
                    return Err(format!(
                        "spec-unlock-v1 path {:?} is not bound to any receipt goal file ({:?})",
                        unlock.path, all_goal_files
                    ));
                }
                if filter.is_some()
                    && (selected_missing_file
                        || selected_goal_files.len() != 1
                        || !selected_goal_files.contains(&unlock.path))
                {
                    return Err(format!(
                        "spec-unlock-v1 path {:?} does not match selected goal file(s) {:?}",
                        unlock.path, selected_goal_files
                    ));
                }
            }
        }
        UnlockAction::Delete => {
            let bound = selected_goal_files.contains(&unlock.path)
                || violation_files.contains(&unlock.path)
                || explicit_file.as_deref() == Some(unlock.path.as_str());
            if !bound {
                return Err(format!(
                    "spec-unlock-v1 delete path {:?} is not bound to receipt goals/violations/unlocked_file",
                    unlock.path
                ));
            }
        }
    }
    Ok(())
}

fn verify_unlock_disk_binding(project: &Path, unlock: &ParsedSpecUnlock) -> Result<(), String> {
    match unlock.action {
        UnlockAction::Modify | UnlockAction::Add => {
            let expected = unlock.after.expect("validated");
            let full = sigillum_ev::resolve_no_symlinks(project, &unlock.path)
                .map_err(|(_, msg)| format!("spec-unlock-v1 target {}: {msg}", unlock.path))?;
            let raw = sigillum_ev::read_capped(&full, &unlock.path)
                .map_err(|(_, msg)| format!("spec-unlock-v1 target {}: {msg}", unlock.path))?;
            let actual = hash(&raw, Scheme::C1)
                .map_err(|e| format!("spec-unlock-v1 target {}: {e}", unlock.path))?;
            if actual != expected {
                return Err(format!(
                    "spec-unlock-v1 after stamp mismatch for {} (expected {expected}, got {actual})",
                    unlock.path
                ));
            }
        }
        UnlockAction::Delete => {
            if fs::symlink_metadata(project.join(&unlock.path)).is_ok() {
                return Err(format!(
                    "spec-unlock-v1 delete rejected: {} still exists on disk",
                    unlock.path
                ));
            }
        }
    }
    Ok(())
}
