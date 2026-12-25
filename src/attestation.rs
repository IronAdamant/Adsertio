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
use crate::verdict::{Evidence, Provenance, State};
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
    evaluate_with(project, pointer, None, None)
}

pub fn evaluate_with(
    project: &Path,
    pointer: &str,
    signers: Option<&Path>,
    verifier: Option<&Path>,
) -> Evidence {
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
    evaluate_doc(
        project,
        pointer,
        rel,
        want_gate.as_deref(),
        &doc,
        signers,
        verifier,
    )
}

fn evidence(pointer: &str, state: State, detail: impl Into<String>) -> Evidence {
    Evidence {
        pointer: pointer.to_string(),
        state,
        detail: detail.into(),
        at: None,
        provenance: Vec::new(),
        untracked_provenance: false,
        malformed: false,
        principal: None,
        canonical_signers: false,
        receipt_signed: false,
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
    if commit.is_some() || tree.is_some() {
        ev.provenance.push(Provenance { commit, tree });
    }
}

fn has_forbidden_self_approval(val: &Value) -> bool {
    match val {
        Value::Object(pairs) => pairs.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("approvedby")
                || k.eq_ignore_ascii_case("approved_by")
                || has_forbidden_self_approval(v)
        }),
        Value::Array(items) => items.iter().any(has_forbidden_self_approval),
        _ => false,
    }
}

fn check_allowlist_fields(
    project: &Path,
    doc: &Value,
    signers: Option<&Path>,
    verifier: Option<&Path>,
    failures: &mut Vec<String>,
) {
    if has_forbidden_self_approval(doc) {
        failures.push(
            "self-asserted approvedBy/approved_by allowlist metadata is forbidden (Law G2)".into(),
        );
    }
    crate::host_oracle::check_zero_or_empty_array(
        doc,
        "unused_allowlist_entries",
        "attestation",
        failures,
    );
    match doc.get("allowlist_status") {
        None => {}
        Some(Value::String(s)) if matches!(s.as_str(), "zero_entries" | "ok") => {}
        Some(Value::String(s)) if s == "verified" => {
            if let Err(msg) =
                crate::sigillum_policy::allowlist_entries_verified(project, signers, verifier)
            {
                failures.push(format!(
                    "attestation claims allowlist_status=\"verified\" but allowlist verification failed: {msg}"
                ));
            }
        }
        Some(Value::String(status)) => {
            failures.push(format!("allowlist_status is {status:?} (Law G2)"));
        }
        Some(_) => failures.push("allowlist_status must be a string (Law G2)".into()),
    }
    if let Some(alw) = doc.get("allowlist") {
        match alw {
            Value::Object(_) => {
                let entries_non_empty = match alw.get("entries") {
                    None => false,
                    Some(Value::Array(a)) => !a.is_empty(),
                    Some(_) => {
                        failures.push("allowlist.entries must be an array (Law G2)".into());
                        true
                    }
                };
                let signed = match alw.get("signature_verified").or_else(|| alw.get("signed")) {
                    None => None,
                    Some(Value::Bool(b)) => Some(*b),
                    Some(_) => {
                        failures
                            .push("allowlist.signature_verified must be a boolean (Law G2)".into());
                        Some(false)
                    }
                };
                let ref_path = match alw.get("path") {
                    None => None,
                    Some(Value::String(s)) => Some(s.trim()),
                    Some(_) => {
                        failures.push("allowlist.path must be a string (Law G2)".into());
                        None
                    }
                };
                if let Some(p) = ref_path {
                    if !p.is_empty() && p != crate::sigillum_policy::ALLOWLIST_REL {
                        failures.push(format!(
                            "attestation references non-hardcoded allowlist {:?} (Law G2)",
                            fsx::clip(p, 60)
                        ));
                    }
                }
                if signed == Some(false) || (entries_non_empty && signed != Some(true)) {
                    failures.push("attestation references an unsigned allowlist (Law G2)".into());
                } else if entries_non_empty {
                    // Law G2: claiming non-empty allowlist entries MUST verify a
                    // real non-empty signed `.sigillum/allowlist.json` + `.sig`
                    // (never falling through to the zero-entry fast path).
                    if let Err(msg) = crate::sigillum_policy::allowlist_entries_verified(
                        project, signers, verifier,
                    ) {
                        failures.push(format!("referenced allowlist failed verification: {msg}"));
                    }
                } else if ref_path == Some(crate::sigillum_policy::ALLOWLIST_REL) {
                    if let Err(msg) =
                        crate::sigillum_policy::allowlist_is_valid(project, signers, verifier)
                    {
                        failures.push(format!("referenced allowlist failed verification: {msg}"));
                    }
                }
            }
            Value::String(s) if !s.trim().is_empty() => {
                if s.trim() != crate::sigillum_policy::ALLOWLIST_REL {
                    failures.push(format!(
                        "attestation references non-hardcoded allowlist {:?} (Law G2)",
                        fsx::clip(s, 60)
                    ));
                } else if let Err(msg) =
                    crate::sigillum_policy::allowlist_is_valid(project, signers, verifier)
                {
                    failures.push(format!("referenced allowlist failed verification: {msg}"));
                }
            }
            Value::Null => {}
            _ => failures
                .push("allowlist must be an object or hardcoded path string (Law G2)".into()),
        }
    }
}

fn evaluate_doc(
    project: &Path,
    pointer: &str,
    rel: &str,
    want_gate: Option<&str>,
    doc: &Value,
    signers: Option<&Path>,
    verifier: Option<&Path>,
) -> Evidence {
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
        Ok(Some(v)) => Some(v),
        Ok(None) => match opt_i64(doc, rel, "subprocess_exit_code") {
            Ok(v) => v,
            Err(e) => return evidence(pointer, State::Unreadable, e),
        },
        Err(e) => return evidence(pointer, State::Unreadable, e),
    };
    let denom = match doc.get("denominator") {
        None => None,
        Some(v @ Value::Object(_)) => Some(v),
        Some(_) => {
            return evidence(
                pointer,
                State::Unreadable,
                format!("{rel}: \"denominator\" must be a JSON object"),
            );
        }
    };
    let scanned_files = match opt_u64(doc, rel, "scanned_file_count") {
        Ok(Some(v)) => Some(v),
        Ok(None) => match denom
            .map(|d| opt_u64(d, rel, "scanned_file_count"))
            .transpose()
        {
            Ok(v) => v.flatten(),
            Err(e) => return evidence(pointer, State::Unreadable, e),
        },
        Err(e) => return evidence(pointer, State::Unreadable, e),
    };
    let skipped_files = match opt_u64(doc, rel, "skipped_file_count") {
        Ok(Some(v)) => Some(v),
        Ok(None) => match denom
            .map(|d| opt_u64(d, rel, "skipped_file_count"))
            .transpose()
        {
            Ok(v) => v.flatten(),
            Err(e) => return evidence(pointer, State::Unreadable, e),
        },
        Err(e) => return evidence(pointer, State::Unreadable, e),
    };
    let skipped_rules = match opt_u64(doc, rel, "skipped_rule_count") {
        Ok(Some(v)) => Some(v),
        Ok(None) => match denom
            .map(|d| opt_u64(d, rel, "skipped_rule_count"))
            .transpose()
        {
            Ok(v) => v.flatten(),
            Err(e) => return evidence(pointer, State::Unreadable, e),
        },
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
    check_allowlist_fields(project, doc, signers, verifier, &mut failures);
    let schema_v2 = match doc.get("schema_version") {
        None => false,
        Some(v) if v.as_i64() == Some(2) => true,
        Some(v) if v.as_i64() == Some(1) => false,
        Some(_) => {
            failures.push("schema_version must be integer 1 or 2 (Law G7)".into());
            true
        }
    };
    let host_oracle_kind = match doc.get("receipt_kind") {
        None => false,
        Some(Value::String(s)) => s == "host_oracle",
        Some(_) => {
            failures.push("receipt_kind must be a string (Law G7)".into());
            true
        }
    };
    if schema_v2
        || host_oracle_kind
        || doc.get("host_checks").is_some()
        || doc.get("guest_summary_trusted_alone").is_some()
    {
        failures.extend(crate::host_oracle::validate_host_checks(doc, true));
    }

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
