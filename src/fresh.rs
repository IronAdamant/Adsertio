//! A pass is not proof when it is older than the claim, or when it names a
//! commit that is not the project's HEAD, unless the tree it ran against
//! (Chisel's `tree`) is HEAD's tree: then the tested code is exactly the
//! committed code.
//!
//! Only a pass is downgraded. A failure stays a failure: old evidence that
//! the claim does not hold still refutes it. Evidence with no timestamp and
//! no commit can still pass, and the detail says `no timestamp`.
//!
//! `git` is the only external program. `git rev-parse HEAD HEAD^{tree}` runs
//! once per project per view. Only when a recorded tree is not HEAD's tree,
//! `git diff-tree` runs once per such tree, to see whether the two differ
//! only in tool state. The evidence's commit is compared here and never
//! passed to git; a tree id is passed only once it is checked to be hex.

use crate::fresh_git::{dirty_tracked_paths, head_commit, staged_tree_cached, tool_state_only};
use crate::verdict::{Evidence, State};
use std::path::Path;

pub use crate::fresh_git::{
    dirty_tracked_paths_uncached, head_and_tree_uncached, head_commit_uncached,
    staged_tree_uncached,
};

pub fn apply(project: &Path, created: &str, evidence: &mut Evidence) {
    apply_with_mode(project, created, evidence, false);
}

/// Apply freshness checks to a passing evidence item. With `staged` true
/// (`--staged`), every pass must carry a recorded git tree matching
/// `git --no-optional-locks write-tree` (allowing [`TOOL_STATE`]-only diffs).
pub fn apply_with_mode(project: &Path, created: &str, evidence: &mut Evidence, staged: bool) {
    if evidence.state != State::Pass {
        return;
    }
    if evidence.malformed {
        evidence.state = State::Stale;
        evidence.detail = format!("stale: malformed timestamp or commit; {}", evidence.detail);
        return;
    }
    if staged {
        check_staged(project, evidence);
        return;
    }
    if is_vnext_passive_receipt(&evidence.pointer)
        && (evidence.provenance.is_empty()
            || evidence.untracked_provenance
            || evidence.provenance.iter().any(|p| p.tree.is_none()))
    {
        if let Ok((_, head_tree)) = head_commit(project) {
            evidence.state = State::Stale;
            evidence.detail = format!(
                "stale: receipt missing required git_tree matching HEAD's tree {head_tree}; {}",
                evidence.detail
            );
            return;
        }
    }
    if evidence.pointer.starts_with("chisel:") && evidence.untracked_provenance {
        if let Ok((head, _)) = head_commit(project) {
            evidence.state = State::Stale;
            evidence.detail = format!(
                "stale: Chisel recorded empty commit while git HEAD is {head}; {}",
                evidence.detail
            );
            return;
        }
    }
    if evidence.pointer.starts_with("probatio:") && evidence.provenance.is_empty() {
        if let Ok(dirty) = dirty_tracked_paths(project) {
            if !dirty.is_empty() {
                mark_dirty_stale(evidence, &dirty);
                return;
            }
        }
    }
    if evidence.at.is_none() && evidence.provenance.is_empty() {
        note_no_time(evidence);
        return;
    }
    let mut older = false;
    if let Some(at) = evidence.at {
        match created_unix(created) {
            Some(created_at) if at + 1.0 < created_at as f64 => older = true,
            Some(_) => {}
            None => {
                evidence.state = State::Stale;
                evidence.detail = format!(
                    "stale: could not read the claim created time; {}",
                    evidence.detail
                );
                return;
            }
        }
    }
    if evidence.provenance.is_empty() {
        if older {
            stale_by_time(evidence);
        }
        return;
    }
    if !older {
        check_provenance(project, evidence);
        return;
    }
    if evidence.untracked_provenance {
        stale_by_time(evidence);
        return;
    }
    // Run before the claim (a hand-back: test first, claim after). A pass
    // tied to HEAD's commit, or to a tested tree that is HEAD's, tested the
    // code the project has now, so when it ran does not matter.
    let before = evidence.clone();
    check_provenance(project, evidence);
    if evidence.state == State::Pass {
        evidence
            .detail
            .push_str("; ran before the claim, on the code HEAD has now, so it still holds");
    } else {
        *evidence = before;
        stale_by_time(evidence);
    }
}

/// `--staged`: compare every recorded evidence tree against `git write-tree`.
fn check_staged(project: &Path, evidence: &mut Evidence) {
    let staged_tree = match staged_tree_cached(project) {
        Ok(tree) => tree,
        Err(error) => {
            evidence.state = State::Stale;
            evidence.detail = format!(
                "stale: could not read the staged git tree ({error}); {}",
                evidence.detail
            );
            return;
        }
    };
    if evidence.provenance.is_empty()
        || evidence.untracked_provenance
        || evidence.provenance.iter().any(|p| p.tree.is_none())
    {
        evidence.state = State::Stale;
        evidence.detail = format!(
            "stale: --staged requires a recorded git tree matching staged tree {staged_tree}, but evidence recorded no tree; {}",
            evidence.detail
        );
        return;
    }
    let mut by_tree: Option<bool> = None;
    for entry in &evidence.provenance {
        let tree = entry.tree.as_deref().expect("checked above");
        if same_tree(&staged_tree, tree) {
            by_tree = by_tree.or(Some(true));
            continue;
        }
        match tool_state_only(project, tree, &staged_tree) {
            Ok(true) => {
                by_tree = Some(false);
                continue;
            }
            Ok(false) => {
                evidence.state = State::Stale;
                evidence.detail = format!(
                    "stale: tested tree {tree} is not staged tree {staged_tree}; {}",
                    evidence.detail
                );
                return;
            }
            Err(error) => {
                evidence.state = State::Stale;
                evidence.detail = format!(
                    "stale: tested tree {tree} could not be compared with staged tree {staged_tree} ({error}); {}",
                    evidence.detail
                );
                return;
            }
        }
    }
    match by_tree {
        Some(true) => evidence
            .detail
            .push_str(&format!("; matches staged tree {staged_tree}")),
        Some(false) => evidence.detail.push_str(&format!(
            "; differs from staged tree {staged_tree} only under .adsertio, .chisel, .trammel, .probatio, .libellus or .swarmnotes"
        )),
        None => {}
    }
}

fn stale_by_time(evidence: &mut Evidence) {
    evidence.state = State::Stale;
    evidence.detail = format!(
        "stale: evidence is older than the claim; {}",
        evidence.detail
    );
}

fn mark_dirty_stale(evidence: &mut Evidence, dirty: &[String]) {
    let shown: Vec<&str> = dirty.iter().take(4).map(String::as_str).collect();
    let more = dirty.len().saturating_sub(shown.len());
    let tail = if more > 0 {
        format!(" (and {more} more)")
    } else {
        String::new()
    };
    evidence.state = State::Stale;
    evidence.detail = format!(
        "stale: working tree has uncommitted changes (tracked or untracked source/test file(s)): {}{tail}; {}{}",
        shown.join(", "),
        evidence.detail,
        rerun_hint(&evidence.pointer, true)
    );
}

/// Check every paired `(commit, tree)` provenance record against HEAD.
/// When a record carries `tree`, that tree MUST match `HEAD^{tree}` (modulo
/// `TOOL_STATE`) even if `commit` also equals `HEAD`, so a dirty run on `HEAD`
/// with changed code never passes as fresh.
fn check_provenance(project: &Path, evidence: &mut Evidence) {
    let (head, head_tree) = match head_commit(project) {
        Ok(pair) => pair,
        Err(error) => {
            evidence.state = State::Stale;
            evidence.detail = format!(
                "stale: could not check the evidence commit ({error}); {}",
                evidence.detail
            );
            return;
        }
    };
    // Some(true): a tested tree equals HEAD's tree; Some(false): differs only in tool state.
    let mut by_tree: Option<bool> = None;
    let mut tree_with_other_commit = false;
    for entry in &evidence.provenance {
        match (&entry.commit, &entry.tree) {
            (commit_opt, Some(tree)) => {
                let commit_matches = commit_opt.as_deref().is_some_and(|c| same_commit(&head, c));
                if same_tree(&head_tree, tree) {
                    if !commit_matches {
                        tree_with_other_commit = true;
                    }
                    by_tree = by_tree.or(Some(true));
                    continue;
                }
                match tool_state_only(project, tree, &head_tree) {
                    Ok(true) => {
                        if !commit_matches {
                            tree_with_other_commit = true;
                        }
                        by_tree = Some(false);
                        continue;
                    }
                    Ok(false) => {
                        let why = match commit_opt {
                            Some(commit) if !commit_matches => format!(
                                "stale: evidence commit {commit} is not HEAD {head}, and the tested tree {tree} is not HEAD's tree {head_tree}"
                            ),
                            _ => format!(
                                "stale: tested tree {tree} is not HEAD's tree {head_tree}"
                            ),
                        };
                        evidence.state = State::Stale;
                        evidence.detail = format!(
                            "{why}; {}{}",
                            evidence.detail,
                            rerun_hint(&evidence.pointer, true)
                        );
                        return;
                    }
                    Err(error) => {
                        let why = match commit_opt {
                            Some(commit) if !commit_matches => format!(
                                "stale: evidence commit {commit} is not HEAD {head}, and the tested tree {tree} could not be compared with HEAD's ({error})"
                            ),
                            _ => format!(
                                "stale: tested tree {tree} could not be compared with HEAD's ({error})"
                            ),
                        };
                        evidence.state = State::Stale;
                        evidence.detail = format!(
                            "{why}; {}{}",
                            evidence.detail,
                            rerun_hint(&evidence.pointer, true)
                        );
                        return;
                    }
                }
            }
            (Some(commit), None) => {
                if same_commit(&head, commit) {
                    continue;
                }
                evidence.state = State::Stale;
                evidence.detail = format!(
                    "stale: evidence commit {commit} is not HEAD {head}; {}{}",
                    evidence.detail,
                    rerun_hint(&evidence.pointer, false)
                );
                return;
            }
            (None, None) => {}
        }
    }
    match dirty_tracked_paths(project) {
        Ok(dirty) if dirty.is_empty() => {}
        Ok(dirty) => {
            mark_dirty_stale(evidence, &dirty);
            return;
        }
        Err(error) => {
            evidence.state = State::Stale;
            evidence.detail = format!(
                "stale: could not check working-tree status ({error}); {}",
                evidence.detail
            );
            return;
        }
    }
    if tree_with_other_commit {
        match by_tree {
            Some(true) => evidence.detail.push_str(&format!(
                "; tested before the commit on a tree equal to HEAD's tree {head_tree}, so it tested the committed code"
            )),
            Some(false) => evidence.detail.push_str(&format!(
                "; tested before the commit on a tree that differs from HEAD's tree {head_tree} only under .adsertio, .chisel, .trammel, .probatio, .libellus or .swarmnotes, so it tested the committed code"
            )),
            None => {}
        }
    }
    if evidence.at.is_none() {
        note_no_time(evidence);
    }
}

/// What to do when a pass is stale because its commit/tree does not match clean
/// HEAD. Emits tool-appropriate rerun hints for every supported adapter (`C1-E2E-13`).
fn rerun_hint(pointer: &str, tree_recorded: bool) -> &'static str {
    let (tool, path, sel) = crate::selector::split(pointer);
    match tool {
        "trammel" => "; fix: rerun the tests at HEAD (for example verify_step again for that step)",
        "probatio" => "; fix: rerun Probatio at HEAD",
        "limes" => "; fix: rerun Limes at HEAD (for example limes scan --json or limes diff --json)",
        "bilanx" => "; fix: rerun Bilanx at HEAD (for example bilanx run --json)",
        "certum" => "; fix: rerun Certum at HEAD (for example certum check-contracts --json)",
        "praxis" => "; fix: rerun Praxis at HEAD (for example praxis --json oracle run --id <oracle_id>)",
        "sigillum" => "; fix: re-verify or re-sign Sigillum artifacts at HEAD (for example sigillum spec-lock verify --json)",
        "proof-cite" => "; fix: rerun Chisel citation verification at HEAD (for example chisel verify-citation --json)",
        "attestation" => "; fix: regenerate the attestation at HEAD",
        "chisel" if path == "runner-gate" || sel == Some("runner-gate") => {
            "; fix: rerun Chisel runner-gate at HEAD (for example chisel runner-gate --json)"
        }
        "chisel" if tree_recorded => {
            "; fix: rerun the tests at HEAD (for example chisel run -- <test command>)"
        }
        "chisel" => {
            "; fix: rerun the tests at HEAD (for example chisel run -- <test command>). Chisel 0.25.0 or later records the tested tree, so a pass on uncommitted work stays fresh when exactly that work is committed, with no rerun"
        }
        _ => "; fix: regenerate this evidence receipt at HEAD",
    }
}

fn note_no_time(evidence: &mut Evidence) {
    if !evidence.detail.contains("no timestamp") {
        evidence.detail.push_str("; no timestamp");
    }
}

/// A timestamp field. The bool is true when the field is present but not a finite number.
pub fn read_time(value: Option<&crate::json::Value>) -> (Option<f64>, bool) {
    match value {
        None => (None, false),
        Some(v) => match v.as_f64() {
            Some(n) => (Some(n), false),
            None => (None, true),
        },
    }
}

/// A commit field. The bool is true when the field is present but empty or not text.
pub fn read_commit(value: Option<&crate::json::Value>) -> (Option<String>, bool) {
    match value {
        None => (None, false),
        Some(crate::json::Value::String(text)) => {
            let text = text.trim();
            if text.is_empty() {
                (None, true)
            } else {
                (Some(text.to_string()), false)
            }
        }
        Some(_) => (None, true),
    }
}

/// A git tree OID field (full 40-char SHA-1 or 64-char SHA-256 hex).
/// The bool is true when the field is present but malformed.
pub fn read_tree(value: Option<&crate::json::Value>) -> (Option<String>, bool) {
    match value {
        None => (None, false),
        Some(crate::json::Value::String(text)) => {
            let text = text.trim();
            if (text.len() == 40 || text.len() == 64)
                && text.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                (Some(text.to_ascii_lowercase()), false)
            } else {
                (None, true)
            }
        }
        Some(_) => (None, true),
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ`.
pub fn valid_created(text: &str) -> bool {
    created_unix(text).is_some()
}

/// `YYYY-MM-DDTHH:MM:SSZ` as unix seconds. Anything else is `None`.
fn created_unix(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return None;
    }
    let year = number(text, 0, 4)?;
    let month = number(text, 5, 7)?;
    let day = number(text, 8, 10)?;
    let hour = number(text, 11, 13)?;
    let minute = number(text, 14, 16)?;
    let second = number(text, 17, 19)?;
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Only ASCII digits: `i64::from_str` would also take a leading `+`.
fn number(text: &str, start: usize, end: usize) -> Option<i64> {
    let part = text.get(start..end)?;
    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    part.parse().ok()
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

/// Howard Hinnant's civil-from-days inverse. Days since 1970-01-01.
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    if !(1..=12).contains(&month) {
        return None;
    }
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let month_prime = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * month_prime + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// True when `pointer` is a vNext passive or Phase 5 suite receipt that must
/// carry a valid `git_tree` matching `HEAD^{tree}` inside a git repository.
fn is_vnext_passive_receipt(pointer: &str) -> bool {
    let (tool, path, sel) = crate::selector::split(pointer);
    matches!(
        tool,
        "certum" | "limes" | "bilanx" | "praxis" | "proof-cite"
    ) || (tool == "trammel" && sel == Some("host-oracle"))
        || (tool == "chisel" && (path == "runner-gate" || sel == Some("runner-gate")))
}

/// A recorded tree matches only as a full id: a tree is never abbreviated.
fn same_tree(head_tree: &str, evidence: &str) -> bool {
    head_tree.trim().eq_ignore_ascii_case(evidence.trim())
}

fn same_commit(head: &str, evidence: &str) -> bool {
    let head = head.trim().to_ascii_lowercase();
    let evidence = evidence.trim().to_ascii_lowercase();
    if evidence.len() < 7 || !evidence.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return false;
    }
    head == evidence || head.starts_with(&evidence)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn created_times_match_known_days() {
        assert_eq!(created_unix("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(created_unix("2026-11-25T00:00:00Z"), Some(20_782 * 86_400));
        assert!(created_unix("2024-02-29T00:00:00Z").is_some());
        assert!(created_unix("2023-02-29T00:00:00Z").is_none());
        assert!(created_unix("2026-11-25T00:00:00+00:00").is_none());
        assert!(created_unix("not-a-date").is_none());
        assert!(created_unix("+026-11-25T00:00:00Z").is_none());
        assert!(created_unix("2026-+1-25T00:00:00Z").is_none());
        assert!(created_unix("2026-11-25T+1:00:00Z").is_none());
    }
}
