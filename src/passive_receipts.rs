//! Passive read-only disk receipt adapters for Chisel receipts:
//! - `chisel:runner-gate` / `chisel:<path>#runner-gate` (Idea 1.3 / Law G1)
//! - `proof-cite:` (Idea 1.6 / Law G5)
//!
//! Strictly preserves Adsertio's read-only invariant: reads git-tree-stamped
//! JSON receipts from disk and NEVER spawns `chisel` or any other binary.

use crate::claim;
use crate::fsx;
use crate::host_oracle::{
    attach_optional_receipt_sig, attach_provenance, check_passed_not_false,
    check_required_tool_field, check_zero_i64, check_zero_or_empty_array, check_zero_u64,
    mk_evidence, tool_ledger_failures,
};
use crate::json::Value;
use crate::read::{self, ReadError};
use crate::selector;
use crate::verdict::{Evidence, State};
use std::path::Path;

/// Evaluate `chisel:runner-gate` (reading `.chisel/runner-gate.json` via
/// `home::chisel`) or `chisel:<receipt_path>#runner-gate`.
pub(crate) fn evaluate_runner_gate_with(
    project: &Path,
    pointer: &str,
    rel: &str,
    signers: Option<&Path>,
    verifier: Option<&Path>,
) -> Evidence {
    let target_rel = if rel == "runner-gate" {
        ".chisel/runner-gate.json"
    } else {
        rel
    };
    let at = crate::home::chisel(project, target_rel);
    if let Err(err) = at.validate() {
        return mk_evidence(pointer, State::Unreadable, at.explain(err));
    }
    let doc = match read::read_json(&at.root, &at.rel, "chisel runner-gate") {
        Ok(doc) => doc,
        Err(ReadError::Missing(msg)) => {
            return mk_evidence(pointer, State::Missing, at.explain(msg))
        }
        Err(ReadError::Unreadable(msg)) => {
            return mk_evidence(pointer, State::Unreadable, at.explain(msg));
        }
    };
    if !matches!(doc, Value::Object(_)) {
        return mk_evidence(
            pointer,
            State::Unreadable,
            format!("{target_rel} must be a JSON object"),
        );
    }
    let mut failures = Vec::new();
    check_required_tool_field(&doc, "chisel", target_rel, &mut failures);
    match doc.get("kind") {
        Some(Value::String(k)) if k == "runner_gate" => {}
        Some(Value::String(other)) => failures.push(format!(
            "runner-gate kind is {:?}, expected \"runner_gate\"",
            fsx::clip(other, 40)
        )),
        Some(_) => failures.push("runner-gate kind must be \"runner_gate\"".into()),
        None => failures.push("runner-gate missing required kind \"runner_gate\"".into()),
    }
    check_passed_not_false(&doc, "runner-gate", &mut failures);
    match doc.get("status") {
        Some(Value::String(s)) if s == "pass" => {}
        Some(Value::String(other)) => failures.push(format!("runner-gate status is {other:?}")),
        Some(_) => failures.push("runner-gate status must be a string".into()),
        None => failures.push("runner-gate missing status field".into()),
    }
    let denom = match doc.get("denominator") {
        None => None,
        Some(d @ Value::Object(_)) => Some(d),
        Some(_) => {
            failures.push("runner-gate denominator must be a JSON object".into());
            None
        }
    };
    let mut scanned_ok: Option<u64> = None;
    for (obj, key) in [
        (Some(&doc), "scanned_files"),
        (Some(&doc), "scanned_file_count"),
        (denom, "scanned_file_count"),
    ] {
        if let Some(raw) = obj.and_then(|o| o.get(key)) {
            match raw.as_u64() {
                Some(0) => failures.push(format!("runner-gate {key} is 0 (Law G4)")),
                Some(n) => scanned_ok = Some(n),
                None => failures.push(format!("runner-gate {key} must be a non-negative integer")),
            }
        }
    }
    if scanned_ok.is_none()
        && !failures
            .iter()
            .any(|f| f.contains("scanned_files") || f.contains("scanned_file_count"))
    {
        failures.push("runner-gate missing scanned_files count (Law G4)".into());
    }
    for (obj, key) in [
        (Some(&doc), "skipped_files"),
        (Some(&doc), "skipped_file_count"),
        (denom, "skipped_file_count"),
        (Some(&doc), "skipped_rule_count"),
        (denom, "skipped_rule_count"),
    ] {
        if let Some(o) = obj {
            check_zero_u64(o, key, "runner-gate", &mut failures);
        }
    }
    check_zero_or_empty_array(
        &doc,
        "unused_allowlist_entries",
        "runner-gate",
        &mut failures,
    );
    if let Some(d) = denom {
        check_zero_or_empty_array(d, "unused_allowlist_entries", "runner-gate", &mut failures);
    }
    for (obj, key) in [
        (Some(&doc), "subprocess_exit_code"),
        (Some(&doc), "exit_code"),
        (denom, "subprocess_exit_code"),
        (denom, "exit_code"),
    ] {
        if let Some(o) = obj {
            check_zero_i64(o, key, "runner-gate", &mut failures);
        }
    }
    match doc.get("allowlist_status") {
        None => {}
        Some(Value::String(s)) if s == "zero_entries" => {}
        Some(Value::String(s)) if s == "verified" => {
            if let Err(msg) =
                crate::sigillum_policy::allowlist_entries_verified(project, signers, verifier)
            {
                failures.push(format!(
                    "runner-gate claims allowlist_status=\"verified\" but allowlist verification failed: {msg}"
                ));
            }
        }
        Some(Value::String(other)) => failures.push(format!(
            "runner-gate allowlist_status is {:?}",
            fsx::clip(other, 40)
        )),
        Some(_) => failures.push("runner-gate allowlist_status must be a string".into()),
    }
    match doc.get("violations") {
        None => {}
        Some(Value::Array(viols)) if viols.is_empty() => {}
        Some(Value::Array(viols)) => {
            let sample: Vec<String> = viols
                .iter()
                .take(4)
                .map(|v| {
                    let rule = v.get("rule_id").and_then(Value::as_str).unwrap_or("rule");
                    let file = v.get("file").and_then(Value::as_str).unwrap_or("?");
                    let line = v.get("line").and_then(Value::as_u64).unwrap_or(0);
                    format!("{rule}@{file}:{line}")
                })
                .collect();
            failures.push(format!(
                "{} runner-gate violation(s): {}",
                viols.len(),
                sample.join(", ")
            ));
        }
        Some(_) => failures.push("runner-gate violations must be an array".into()),
    }
    match tool_ledger_failures(&doc, target_rel) {
        Ok(f) => failures.extend(f),
        Err(msg) => failures.push(msg),
    }
    let mut ev = if !failures.is_empty() {
        mk_evidence(pointer, State::Fail, failures.join("; "))
    } else {
        mk_evidence(
            pointer,
            State::Pass,
            format!(
                "chisel runner-gate passed ({} file(s) scanned, 0 violations)",
                scanned_ok.unwrap_or(0)
            ),
        )
    };
    attach_provenance(&doc, &mut ev);
    attach_optional_receipt_sig(&at.root, pointer, &at.rel, &mut ev, signers, verifier);
    ev
}

/// True only when `chisel:runner-gate` (`.chisel/runner-gate.json`) is located
/// inside an external `CHISEL_STORAGE_DIR` strictly outside `project` (refusing
/// symlinks/reparse points) that also holds a valid Chisel `store`.
pub(crate) fn is_external_runner_gate_store_backed(project: &Path) -> bool {
    let at = crate::home::chisel(project, ".chisel/runner-gate.json");
    if at.var != Some("CHISEL_STORAGE_DIR") || at.validate().is_err() {
        return false;
    }
    let Ok(root_meta) = std::fs::symlink_metadata(&at.root) else {
        return false;
    };
    if crate::path_guard::is_symlink_or_reparse(&root_meta) || !root_meta.is_dir() {
        return false;
    }
    let (Ok(proj_canon), Ok(store_canon)) = (project.canonicalize(), at.root.canonicalize()) else {
        return false;
    };
    if store_canon.starts_with(&proj_canon) {
        return false;
    }
    let store_file = at.root.join("store");
    let Ok(file_meta) = std::fs::symlink_metadata(&store_file) else {
        return false;
    };
    if crate::path_guard::is_symlink_or_reparse(&file_meta) || !file_meta.is_file() {
        return false;
    }
    crate::chisel_idx::parse_file(&at.root, "store").is_ok()
}

fn check_failure_reason(obj: &Value, label: &str, failures: &mut Vec<String>) {
    match obj.get("failure_reason") {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) if s.trim().is_empty() => {}
        Some(Value::String(s)) => {
            failures.push(format!("{label} failure_reason: {}", fsx::clip(s, 100)));
        }
        Some(_) => {
            failures.push(format!(
                "{label} failure_reason must be null or empty string"
            ));
        }
    }
}

/// Evaluate `proof-cite:<test_file>::<test_symbol>->target:<prod_file>::<prod_symbol>@<receipt>`
/// or `proof-cite:<receipt>[#<citation>]`.
pub fn evaluate_proof_cite(project: &Path, pointer: &str) -> Evidence {
    evaluate_proof_cite_with(project, pointer, None, None)
}

pub fn evaluate_proof_cite_with(
    project: &Path,
    pointer: &str,
    signers: Option<&Path>,
    verifier: Option<&Path>,
) -> Evidence {
    if let Err(msg) = claim::valid_pointer(pointer) {
        return mk_evidence(pointer, State::Unreadable, msg);
    }
    let (_, raw_path, sel) = selector::split(pointer);
    let parsed = match selector::proof_cite(raw_path, sel) {
        Ok(p) => p,
        Err(msg) => return mk_evidence(pointer, State::Unreadable, msg),
    };
    let doc = match read::read_json(project, &parsed.receipt_path, "proof-cite") {
        Ok(doc) => doc,
        Err(ReadError::Missing(msg)) => return mk_evidence(pointer, State::Missing, msg),
        Err(ReadError::Unreadable(msg)) => return mk_evidence(pointer, State::Unreadable, msg),
    };
    if !matches!(doc, Value::Object(_)) {
        return mk_evidence(
            pointer,
            State::Unreadable,
            format!("{} must be a JSON object", parsed.receipt_path),
        );
    }

    let mut failures = Vec::new();
    check_required_tool_field(&doc, "chisel", &parsed.receipt_path, &mut failures);
    match doc.get("kind") {
        Some(Value::String(k)) if k == "proof_citation" => {}
        Some(Value::String(other)) => failures.push(format!(
            "proof-cite kind is {:?}, expected \"proof_citation\"",
            fsx::clip(other, 40)
        )),
        Some(_) => failures.push("proof-cite kind must be \"proof_citation\"".into()),
        None => failures.push("proof-cite missing required kind \"proof_citation\"".into()),
    }
    check_passed_not_false(&doc, "proof-cite", &mut failures);
    match tool_ledger_failures(&doc, &parsed.receipt_path) {
        Ok(f) => failures.extend(f),
        Err(msg) => failures.push(msg),
    }

    let entry = match doc.get("citations") {
        Some(Value::Array(items)) => {
            if let Some(top_status) = doc.get("status") {
                if top_status.as_str() != Some("pass") {
                    failures.push(format!(
                        "proof-cite top-level status is {:?} (expected \"pass\")",
                        top_status.as_str().unwrap_or("non-string")
                    ));
                }
            }
            check_failure_reason(&doc, "top-level", &mut failures);
            let Some(want) = parsed.expected_citation.as_deref() else {
                return mk_evidence(
                    pointer,
                    State::Unreadable,
                    "multi-citation receipt requires citation selector",
                );
            };
            let want_norm = normalize_citation(want);
            let matches: Vec<&Value> = items
                .iter()
                .filter(|it| {
                    it.get("citation")
                        .and_then(Value::as_str)
                        .is_some_and(|c| normalize_citation(c) == want_norm)
                })
                .collect();
            if matches.is_empty() {
                return mk_evidence(
                    pointer,
                    State::Missing,
                    format!("citation {want:?} not found in {}", parsed.receipt_path),
                );
            }
            if matches.len() > 1 {
                failures.push(format!(
                    "duplicate citation entries ({}) for {want:?} in {}",
                    matches.len(),
                    parsed.receipt_path
                ));
            }
            matches[0]
        }
        Some(_) => {
            return mk_evidence(
                pointer,
                State::Fail,
                format!("{}: citations must be an array", parsed.receipt_path),
            );
        }
        None => &doc,
    };

    if !matches!(entry, Value::Object(_)) {
        failures.push("proof-cite citation entry must be a JSON object".into());
    } else {
        let got_cite = match entry.get("citation") {
            Some(Value::String(s)) if !s.trim().is_empty() && s.contains("->") => Some(s.as_str()),
            Some(Value::String(s)) => {
                failures.push(format!(
                    "proof-cite citation {:?} missing '->' target binding",
                    fsx::clip(s, 80)
                ));
                Some(s.as_str())
            }
            Some(_) => {
                failures.push("proof-cite citation must be a string".into());
                None
            }
            None => {
                failures.push("proof-cite receipt missing required citation field".into());
                None
            }
        };
        if let Some(want) = parsed.expected_citation.as_deref() {
            let got = got_cite.unwrap_or("");
            if normalize_citation(got) != normalize_citation(want) {
                failures.push(format!(
                    "citation mismatch: expected {want:?}, receipt has {:?}",
                    fsx::clip(got, 80)
                ));
            }
        }
        if entry.get("status").and_then(Value::as_str) != Some("pass") {
            failures.push(format!(
                "proof-cite status is {:?}",
                entry
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("missing")
            ));
        }
        check_passed_not_false(entry, "proof-cite", &mut failures);
        check_failure_reason(entry, "proof-cite", &mut failures);
        match entry.get("checks") {
            Some(checks @ Value::Object(_)) => {
                if checks.get("test_node_exists").and_then(Value::as_bool) != Some(true) {
                    failures.push("checks.test_node_exists is not true".into());
                }
                if checks.get("test_not_skipped").and_then(Value::as_bool) != Some(true) {
                    failures.push("checks.test_not_skipped is not true".into());
                }
                if checks.get("invokes_target_symbol").and_then(Value::as_bool) != Some(true) {
                    failures.push("checks.invokes_target_symbol is not true".into());
                }
                match checks.get("live_executed_count").and_then(Value::as_u64) {
                    Some(n) if n >= 1 => {}
                    Some(0) => failures.push("checks.live_executed_count is 0".into()),
                    None => failures.push("checks.live_executed_count is missing".into()),
                    _ => {}
                }
            }
            _ => failures.push("proof-cite receipt missing checks object".into()),
        }
    }

    let mut ev = if !failures.is_empty() {
        mk_evidence(pointer, State::Fail, failures.join("; "))
    } else {
        mk_evidence(
            pointer,
            State::Pass,
            format!(
                "proof-cite verified all 3 links ({})",
                entry
                    .get("citation")
                    .and_then(Value::as_str)
                    .unwrap_or(&parsed.receipt_path)
            ),
        )
    };
    attach_provenance(&doc, &mut ev);
    if !std::ptr::eq(entry, &doc) && ev.provenance.is_empty() && !ev.malformed {
        attach_provenance(entry, &mut ev);
    }
    attach_optional_receipt_sig(
        project,
        pointer,
        &parsed.receipt_path,
        &mut ev,
        signers,
        verifier,
    );
    ev
}

fn normalize_citation(raw: &str) -> String {
    raw.replace("->target:", "->")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("")
}
