//! Repository identity binding (`git-root:` / `git-unborn:` / `dir:`) matching
//! `Sigillum/src/spec_lock_repo.rs` byte-for-byte.
//!
//! Used by `src/certum_unlock.rs` (`spec-unlock-v2`), `src/defer.rs`
//! (`adsertio-defer-v2`), and `src/sigillum_policy.rs` (`# repo-id:`) so signed
//! unlock and deferral tokens cannot be replayed across different repositories.

use crate::velum::{crypto, root as velum_root};
use std::fs;
use std::path::{Path, PathBuf};

fn canonical_dir_digest(root: &Path) -> String {
    let canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut norm = velum_root::normalize_separators(&canon);
    if cfg!(windows) {
        norm.make_ascii_lowercase();
    }
    crypto::sha256_hex(norm.as_bytes())
}

fn git_root_for(root: &Path) -> Option<PathBuf> {
    if velum_root::has_git_marker(root) {
        return Some(root.to_path_buf());
    }
    velum_root::discover_git_root(root, true).ok()
}

/// Detect the git repository identity (`git-root:<sorted-root-commit-oids>`, or
/// `git-unborn:<canonical-dir-sha256>` when HEAD has no commits yet), or `None`
/// if `root` is not inside a git repository.
pub(crate) fn detect_git_repo_id(root: &Path) -> Option<String> {
    let git_root = git_root_for(root)?;
    let out = crate::git_exec::git_cmd(&git_root)
        .ok()
        .and_then(|mut cmd| {
            cmd.args(["rev-list", "--max-parents=0", "HEAD"])
                .output()
                .ok()
        });
    if let Some(o) = out.filter(|o| o.status.success()) {
        if let Ok(text) = std::str::from_utf8(&o.stdout) {
            let mut oids: Vec<&str> = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            if !oids.is_empty() {
                oids.sort();
                oids.dedup();
                return Some(format!("git-root:{}", oids.join(",")));
            }
        }
    }
    Some(format!("git-unborn:{}", canonical_dir_digest(&git_root)))
}

/// Stable repository identity matching `Sigillum`'s `spec_lock_repo::repo_identity`.
pub fn repo_identity(root: &Path) -> String {
    detect_git_repo_id(root).unwrap_or_else(|| format!("dir:{}", canonical_dir_digest(root)))
}

/// Enforce repository identity binding on a signed unlock or deferral payload.
///
/// - When `token_repo_id` is `Some`, it MUST match the live repository's
///   [`repo_identity`] (rejecting cross-repo replay on both git and non-git roots).
/// - When `token_repo_id` is `None` (legacy v1 payload), git repositories fail
///   closed so signed v1 tokens cannot be replayed across git repositories.
pub(crate) fn verify_repo_binding(
    root: &Path,
    token_repo_id: Option<&str>,
    kind: &str,
) -> Result<String, String> {
    let live = repo_identity(root);
    match token_repo_id {
        Some(bound) if bound == live => Ok(live),
        Some(bound) => Err(format!(
            "{kind} rejected (cross-repo replay): token bound to {bound}, repository is {live}"
        )),
        None if detect_git_repo_id(root).is_some() => Err(format!(
            "{kind} rejected (cross-repo replay guard): git repository requires `{kind}-v2` with `repo_id: {live}`"
        )),
        None => Ok(live),
    }
}
