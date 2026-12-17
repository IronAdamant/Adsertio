//! The generic `attestation:` JSON evidence adapter.
//!
//! Reads a JSON attestation file inside the project (`<= MAX_EVIDENCE_BYTES`)
//! and checks:
//! - Optional `#<gate>` selector match against top-level `"gate"`.
//! - File and test counts (`exit_code`, `scanned_file_count`,
//!   `skipped_file_count`, `skipped_rule_count`, `skipped_test_count`,
//!   `executed_test_count`, `expected_test_count`).
//! - 5-state `tool_ledger` validation (`PASS`, `FAIL`, `NOT_INSTALLED`,
//!   `UNSUPPORTED_ENV`, `NOT_RUN`), surfacing non-PASS entries in
//!   `Evidence.detail`.
//! - Optional provenance (`git_commit`, `git_tree`, `timestamp`).
//!
//! An unsigned JSON file written by a caller proves nothing on its own:
//! failures still refute a claim (`State::Fail`), while passing counts never
//! produce `State::Pass` (they return `State::Inconclusive` so the claim stays
//! `unverified` unless backed by an independent Trammel, Chisel, or Probatio
//! receipt or a detached OpenSSH signature).

use crate::claim;
use crate::fsx;
use crate::json::Value;
use crate::read::{self, ReadError};
use crate::selector;
use crate::verdict::{Evidence, State};
use std::path::Path;

pub const TOOL_LEDGER_STATUSES: &[&str] = &[
    "PASS",
    "FAIL",
    "NOT_INSTALLED",
    "UNSUPPORTED_ENV",
    "NOT_RUN",
];

const MAX_TOOL_LEN: usize = 120;
const MAX_EVIDENCE_LEN: usize = 300;

pub fn evaluate(project: &Path, pointer: &str) -> Evidence {
    if let Err(text) = claim::valid_pointer(pointer) {
        return evidence(pointer, State::Unreadable, text);
    }
    let (_, rel, sel) = selector::split(pointer);
    let want_gate = match selector::attestation(sel) {
        Ok(gate) => gate,
        Err(text) => return evidence(pointer, State::Unreadable, text),
    };
    let doc = match read::read_json(project, rel, "attestation") {
        Ok(doc) => doc,
        Err(ReadError::Missing(text)) => return evidence(pointer, State::Missing, text),
        Err(ReadError::Unreadable(text)) => return evidence(pointer, State::Unreadable, text),
    };
    if !matches!(doc, Value::Object(_)) {
        return evidence(
            pointer,
            State::Unreadable,
            format!("{rel} must be a JSON object"),
        );
    }
    evaluate_doc(pointer, rel, want_gate.as_deref(), &doc)
}

fn evidence(pointer: &str, state: State, detail: impl Into<String>) -> Evidence {
    Evidence {
        pointer: pointer.to_string(),
        state,
        detail: detail.into(),
        at: None,
        commits: Vec::new(),
        trees: Vec::new(),
        malformed: false,
        principal: None,
        canonical_signers: false,
    }
}

fn opt_u64(doc: &Value, rel: &str, key: &str) -> Result<Option<u64>, String> {
    match doc.get(key) {
        None => Ok(None),
        Some(v) => match v.as_u64() {
            Some(n) => Ok(Some(n)),
            None => Err(format!("{rel}: \"{key}\" must be a non-negative integer")),
        },
    }
}

fn opt_i64(doc: &Value, rel: &str, key: &str) -> Result<Option<i64>, String> {
    match doc.get(key) {
        None => Ok(None),
        Some(v) => match v.as_i64() {
            Some(n) => Ok(Some(n)),
            None => Err(format!("{rel}: \"{key}\" must be an integer")),
        },
    }
}

fn single_line_str<'a>(
    item: &'a Value,
    rel: &str,
    idx: usize,
    key: &str,
    max_chars: usize,
) -> Result<&'a str, String> {
    let Some(s) = item.get(key).and_then(Value::as_str) else {
        return Err(format!(
            "{rel}: tool_ledger[{idx}].{key} must be a non-empty string"
        ));
    };
    let trimmed = s.trim();
    if trimmed.is_empty() || s.contains('\n') || s.contains('\r') || s.chars().count() > max_chars {
        return Err(format!(
            "{rel}: tool_ledger[{idx}].{key} must be a non-empty single-line string (<= {max_chars} chars)"
        ));
    }
    Ok(trimmed)
}

struct LedgerSummary {
    total: usize,
    pass: usize,
    fails: Vec<String>,
    non_pass: Vec<String>,
}

fn parse_tool_ledger(doc: &Value, rel: &str) -> Result<LedgerSummary, String> {
    let mut summary = LedgerSummary {
        total: 0,
        pass: 0,
        fails: Vec::new(),
        non_pass: Vec::new(),
    };
    let Some(raw) = doc.get("tool_ledger") else {
        return Ok(summary);
    };
    let Some(items) = raw.as_array() else {
        return Err(format!("{rel}: \"tool_ledger\" must be an array"));
    };
    for (idx, item) in items.iter().enumerate() {
        if !matches!(item, Value::Object(_)) {
            return Err(format!("{rel}: tool_ledger[{idx}] must be an object"));
        }
        let tool = single_line_str(item, rel, idx, "tool", MAX_TOOL_LEN)?;
        let Some(status) = item.get("status").and_then(Value::as_str) else {
            return Err(format!("{rel}: tool_ledger[{idx}].status must be a string"));
        };
        if !TOOL_LEDGER_STATUSES.contains(&status) {
            return Err(format!(
                "{rel}: tool_ledger[{idx}].status \"{}\" is not one of: {}",
                fsx::clip(status, 40),
                TOOL_LEDGER_STATUSES.join(", ")
            ));
        }
        let ev_text = single_line_str(item, rel, idx, "evidence", MAX_EVIDENCE_LEN)?;
        summary.total += 1;
        match status {
            "PASS" => summary.pass += 1,
            "FAIL" => summary.fails.push(format!("{tool} failed ({ev_text})")),
            _ => summary
                .non_pass
                .push(format!("{tool}={status} ({ev_text})")),
        }
    }
    Ok(summary)
}

fn attach_provenance(doc: &Value, ev: &mut Evidence) {
    let (at, at_bad) = crate::fresh::read_time(doc.get("timestamp"));
    let (commit_raw, mut commit_bad) = crate::fresh::read_commit(doc.get("git_commit"));
    let commit = match commit_raw {
        Some(c) if c.len() >= 7 && c.bytes().all(|b| b.is_ascii_hexdigit()) => Some(c),
        Some(_) => {
            commit_bad = true;
            None
        }
        None => None,
    };
    let (tree, tree_bad) = crate::fresh::read_tree(doc.get("git_tree"));
    ev.at = at;
    if at_bad || commit_bad || tree_bad {
        ev.malformed = true;
    }
    match (commit, tree) {
        (Some(c), t) => {
            ev.commits.push(c);
            ev.trees.push(t);
        }
        (None, Some(t)) => {
            ev.trees.push(Some(t));
        }
        (None, None) => {}
    }
}

fn evaluate_doc(pointer: &str, rel: &str, want_gate: Option<&str>, doc: &Value) -> Evidence {
    let actual_gate = match doc.get("gate") {
        None => None,
        Some(v) => match v.as_str() {
            Some(s) => Some(s),
            None => {
                return evidence(
                    pointer,
                    State::Unreadable,
                    format!("{rel}: \"gate\" must be a string"),
                )
            }
        },
    };
    let exit_code = match opt_i64(doc, rel, "exit_code") {
        Ok(v) => v,
        Err(e) => return evidence(pointer, State::Unreadable, e),
    };
    let scanned_files = match opt_u64(doc, rel, "scanned_file_count") {
        Ok(v) => v,
        Err(e) => return evidence(pointer, State::Unreadable, e),
    };
    let skipped_files = match opt_u64(doc, rel, "skipped_file_count") {
        Ok(v) => v,
        Err(e) => return evidence(pointer, State::Unreadable, e),
    };
    let skipped_rules = match opt_u64(doc, rel, "skipped_rule_count") {
        Ok(v) => v,
        Err(e) => return evidence(pointer, State::Unreadable, e),
    };
    let skipped_tests = match opt_u64(doc, rel, "skipped_test_count") {
        Ok(v) => v,
        Err(e) => return evidence(pointer, State::Unreadable, e),
    };
    let executed_tests = match opt_u64(doc, rel, "executed_test_count") {
        Ok(v) => v,
        Err(e) => return evidence(pointer, State::Unreadable, e),
    };
    let expected_tests = match opt_u64(doc, rel, "expected_test_count") {
        Ok(v) => v,
        Err(e) => return evidence(pointer, State::Unreadable, e),
    };
    let ledger = match parse_tool_ledger(doc, rel) {
        Ok(l) => l,
        Err(e) => return evidence(pointer, State::Unreadable, e),
    };

    if scanned_files.is_none() && executed_tests.is_none() && ledger.total == 0 {
        return evidence(
            pointer,
            State::Unreadable,
            format!(
                "{rel}: attestation must include scanned_file_count, executed_test_count, or a non-empty tool_ledger"
            ),
        );
    }

    let mut failures = Vec::new();
    if let Some(expected) = want_gate {
        match actual_gate {
            Some(actual) if actual == expected => {}
            Some(actual) => failures.push(format!(
                "gate mismatch: expected {expected}, got {}",
                fsx::clip(actual, 60)
            )),
            None => failures.push(format!("gate mismatch: expected {expected}, none in file")),
        }
    }
    if let Some(code) = exit_code.filter(|&c| c != 0) {
        failures.push(format!("exit_code {code} != 0"));
    }
    if scanned_files == Some(0) {
        failures.push("scanned_file_count is 0".into());
    }
    if let Some(n) = skipped_files.filter(|&n| n > 0) {
        failures.push(format!("skipped_file_count is {n}"));
    }
    if let Some(n) = skipped_rules.filter(|&n| n > 0) {
        failures.push(format!("skipped_rule_count is {n}"));
    }
    if let Some(n) = skipped_tests.filter(|&n| n > 0) {
        failures.push(format!("skipped_test_count is {n}"));
    }
    if executed_tests == Some(0) {
        failures.push("executed_test_count is 0".into());
    }
    if let (Some(exec), Some(exp)) = (executed_tests, expected_tests) {
        if exec < exp {
            failures.push(format!(
                "executed_test_count {exec} < expected_test_count {exp}"
            ));
        }
    }
    failures.extend(ledger.fails);

    let non_pass_tail = if ledger.non_pass.is_empty() {
        String::new()
    } else {
        format!("; non-PASS tools: {}", ledger.non_pass.join(", "))
    };

    let mut ev = if !failures.is_empty() {
        evidence(
            pointer,
            State::Fail,
            format!("{}{non_pass_tail}", failures.join("; ")),
        )
    } else {
        let positive_work = scanned_files.is_some_and(|n| n > 0)
            || executed_tests.is_some_and(|n| n > 0)
            || ledger.pass > 0;
        if !positive_work {
            evidence(
                pointer,
                State::Inconclusive,
                format!("no positive work proved{non_pass_tail}"),
            )
        } else {
            let mut parts = Vec::new();
            if let Some(gate) = actual_gate {
                parts.push(format!("gate {gate}"));
            }
            if let Some(n) = scanned_files {
                parts.push(format!("scanned {n} file(s)"));
            }
            if let Some(n) = executed_tests {
                parts.push(format!("executed {n} test(s)"));
            }
            if ledger.total > 0 {
                parts.push(format!("tool_ledger {}/{} PASS", ledger.pass, ledger.total));
            }
            evidence(
                pointer,
                State::Inconclusive,
                format!(
                    "{}{non_pass_tail}; self-authored attestation is not independent proof (attach a Trammel, Chisel, or Probatio receipt or a detached OpenSSH signature)",
                    parts.join(", ")
                ),
            )
        }
    };
    attach_provenance(doc, &mut ev);
    ev
}
