//! Idea 1.8 (Law G7): Host-side ground-truth oracle receipt validation
//! (`schema_version == 2` / `host_checks` / `guest_summary_trusted_alone`) and
//! passive `praxis:` + Schema v2 `trammel:` oracle receipt adapters.
//!
//! Never trusts guest `{ "passed": true }` JSON alone: refutes (`State::Fail`)
//! whenever `guest_summary_trusted_alone` is true or any independent host check
//! fails (`DOWN`, `loopback_impostor_detected`, `stderr_clean: false`,
//! `executed_target_count != expected_target_count`, `executed_target_count == 0`,
//! `skipped_target_count > 0`, or `raw_artifact_entropy_ok: false`).

use crate::claim;
use crate::fsx;
use crate::json::Value;
use crate::read::{self, ReadError};
use crate::selector;
use crate::verdict::{Evidence, Provenance, State};
use std::path::Path;

/// Construct a blank [`Evidence`] value with default metadata.
pub(crate) fn mk_evidence(pointer: &str, state: State, detail: impl Into<String>) -> Evidence {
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

/// If a sibling detached OpenSSH signature `<rel>.sig` exists beside a passing
/// passive receipt JSON file, verify it against canonical `allowed_signers`.
///
/// - Absent `<rel>.sig`: leaves `ev` unchanged (`receipt_signed == false`), so
///   normal `adsertio view` passes on clean HEAD while `--gate-keep` blocks
///   unsigned loose working-tree JSON forgery (`C1-RT-2`).
/// - Present valid `<rel>.sig`: sets `receipt_signed = true`, `canonical_signers = true`,
///   and records the verified `principal`.
/// - Present invalid/tampered/symlinked `<rel>.sig`: fails closed to `State::Fail`.
pub(crate) fn attach_optional_receipt_sig(
    project: &Path,
    pointer: &str,
    rel: &str,
    ev: &mut Evidence,
    signers: Option<&Path>,
    verifier: Option<&Path>,
) {
    if ev.state != State::Pass {
        return;
    }
    let sig_rel = format!("{rel}.sig");
    match std::fs::symlink_metadata(project.join(&sig_rel)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        _ => {}
    }
    let sig_ev = crate::sigillum_sig::verify_detached(
        project, pointer, rel, &sig_rel, None, signers, verifier,
    );
    if sig_ev.state == State::Pass && sig_ev.canonical_signers {
        ev.receipt_signed = true;
        ev.canonical_signers = true;
        ev.principal = sig_ev.principal;
    } else {
        ev.state = State::Fail;
        ev.receipt_signed = false;
        ev.detail = format!(
            "detached receipt signature {sig_rel} failed: {}",
            sig_ev.detail
        );
    }
}

/// Attach optional `timestamp` / `at`, `git_commit` / `commit`, and `git_tree` / `tree`
/// provenance fields from a passive receipt JSON object onto `ev`.
pub(crate) fn attach_provenance(doc: &Value, ev: &mut Evidence) {
    let time_val = doc.get("timestamp").or_else(|| doc.get("at"));
    let (at, at_bad) = crate::fresh::read_time(time_val);
    let commit_val = doc.get("git_commit").or_else(|| doc.get("commit"));
    let (commit_raw, mut commit_bad) = crate::fresh::read_commit(commit_val);
    let commit = match commit_raw {
        Some(c) if c.len() >= 7 && c.bytes().all(|b| b.is_ascii_hexdigit()) => Some(c),
        Some(_) => {
            commit_bad = true;
            None
        }
        None => None,
    };
    let tree_val = doc.get("git_tree").or_else(|| doc.get("tree"));
    let (tree, tree_bad) = crate::fresh::read_tree(tree_val);
    ev.at = at;
    if at_bad || commit_bad || tree_bad {
        ev.malformed = true;
    }
    if commit.is_some() || tree.is_some() {
        ev.provenance.push(Provenance { commit, tree });
    }
}

/// Strictly require `"tool"` to be present and equal to `expected`.
pub(crate) fn check_required_tool_field(
    doc: &Value,
    expected: &str,
    rel: &str,
    failures: &mut Vec<String>,
) {
    match doc.get("tool") {
        Some(raw) => match raw.as_str() {
            Some(s) if s == expected => {}
            Some(other) => failures.push(format!(
                "{rel}: tool is {:?}, expected {expected:?}",
                fsx::clip(other, 40)
            )),
            None => failures.push(format!("{rel}: tool must be string {expected:?}")),
        },
        None => failures.push(format!("{rel}: missing required tool field {expected:?}")),
    }
}

/// Strictly require an optional `"passed"` field not to be `false` or non-boolean.
pub(crate) fn check_passed_not_false(obj: &Value, label: &str, failures: &mut Vec<String>) {
    match obj.get("passed") {
        None | Some(Value::Bool(true)) => {}
        Some(Value::Bool(false)) => failures.push(format!("{label}: passed is false")),
        Some(_) => failures.push(format!("{label}: passed must be a boolean")),
    }
}

/// Strictly require an optional field (such as `unused_allowlist_entries`) to
/// be either an empty JSON array `[]` or the non-negative integer `0`.
pub(crate) fn check_zero_or_empty_array(
    obj: &Value,
    key: &str,
    label: &str,
    failures: &mut Vec<String>,
) {
    let Some(raw) = obj.get(key) else {
        return;
    };
    match raw {
        Value::Array(items) if items.is_empty() => {}
        Value::Array(items) => {
            failures.push(format!("{label}: {key} has {} entry(ies)", items.len()));
        }
        v => match v.as_u64() {
            Some(0) => {}
            Some(n) => failures.push(format!("{label}: {key} is {n} > 0")),
            None => failures.push(format!(
                "{label}: {key} must be an empty array or non-negative integer 0"
            )),
        },
    }
}

/// Strictly require an optional non-negative integer field to be `0` when present.
pub(crate) fn check_zero_u64(obj: &Value, key: &str, label: &str, failures: &mut Vec<String>) {
    let Some(raw) = obj.get(key) else {
        return;
    };
    match raw.as_u64() {
        Some(0) => {}
        Some(n) => failures.push(format!("{label}: {key} is {n} > 0")),
        None => failures.push(format!("{label}: {key} must be a non-negative integer")),
    }
}

/// Strictly require an optional signed integer field to be `0` when present.
pub(crate) fn check_zero_i64(obj: &Value, key: &str, label: &str, failures: &mut Vec<String>) {
    let Some(raw) = obj.get(key) else {
        return;
    };
    match raw.as_i64() {
        Some(0) => {}
        Some(code) => failures.push(format!("{label}: {key} is {code} != 0")),
        None => failures.push(format!("{label}: {key} must be an integer")),
    }
}

/// Strictly require an optional array field to be an empty array when present.
pub(crate) fn check_empty_array(doc: &Value, key: &str, label: &str, failures: &mut Vec<String>) {
    let Some(raw) = doc.get(key) else {
        return;
    };
    match raw.as_array() {
        Some([]) => {}
        Some(items) => failures.push(format!("{label}: recorded {} {key}", items.len())),
        None => failures.push(format!("{label}: {key} must be an array")),
    }
}

/// Inspect an optional `tool_ledger` array and return any `FAIL` descriptions.
pub(crate) fn tool_ledger_failures(doc: &Value, label: &str) -> Result<Vec<String>, String> {
    let Some(raw) = doc.get("tool_ledger") else {
        return Ok(Vec::new());
    };
    let Some(items) = raw.as_array() else {
        return Err(format!("{label}: tool_ledger must be an array"));
    };
    let mut fails = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let Some(status) = item.get("status").and_then(Value::as_str) else {
            return Err(format!(
                "{label}: tool_ledger[{idx}].status must be a string"
            ));
        };
        if !crate::attestation::TOOL_LEDGER_STATUSES.contains(&status) {
            return Err(format!(
                "{label}: tool_ledger[{idx}].status {:?} is invalid",
                fsx::clip(status, 40)
            ));
        }
        if status == "FAIL" {
            let tool = item
                .get("tool")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let ev = item.get("evidence").and_then(Value::as_str).unwrap_or("");
            fails.push(format!("tool_ledger {tool}=FAIL ({})", fsx::clip(ev, 80)));
        }
    }
    Ok(fails)
}

/// Validate Law G7 `host_checks` & `guest_summary_trusted_alone` on any receipt
/// or verification object.
///
/// When `require_host_checks` is true (Schema v2 / `receipt_kind == "host_oracle"`),
/// missing `host_checks` fails closed. When false (optional on v1 objects),
/// validates strictly whenever `host_checks` or `guest_summary_trusted_alone`
/// appears.
pub(crate) fn validate_host_checks(doc: &Value, require_host_checks: bool) -> Vec<String> {
    let mut failures = Vec::new();
    match doc.get("guest_summary_trusted_alone") {
        Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => {
            failures.push("guest_summary_trusted_alone is true (Law G7)".into());
        }
        Some(_) => {
            failures.push("guest_summary_trusted_alone must be boolean false (Law G7)".into());
        }
        None if require_host_checks => {
            failures.push("missing guest_summary_trusted_alone: false (Law G7)".into());
        }
        None => {}
    }

    let Some(hc) = doc.get("host_checks") else {
        if require_host_checks {
            failures.push("missing host_checks object on Schema v2 oracle receipt (Law G7)".into());
        }
        return failures;
    };
    if !matches!(hc, Value::Object(_)) {
        failures.push("host_checks must be a JSON object (Law G7)".into());
        return failures;
    }

    for field in ["service_health_before", "service_health_after"] {
        match hc.get(field).and_then(Value::as_str) {
            Some("RUNNING" | "NOT_APPLICABLE") => {}
            Some("DOWN") => failures.push(format!("host_checks.{field} is DOWN")),
            Some(other) => failures.push(format!(
                "host_checks.{field} has invalid value {:?}",
                fsx::clip(other, 40)
            )),
            None => failures.push(format!("host_checks.{field} is missing")),
        }
    }
    match hc.get("wire_provenance").and_then(Value::as_str) {
        Some("verified_upstream" | "not_applicable") => {}
        Some("loopback_impostor_detected") => {
            failures.push("host_checks.wire_provenance is loopback_impostor_detected".into());
        }
        Some(other) => failures.push(format!(
            "host_checks.wire_provenance has invalid value {:?}",
            fsx::clip(other, 40)
        )),
        None => failures.push("host_checks.wire_provenance is missing".into()),
    }
    match hc.get("stderr_clean").and_then(Value::as_bool) {
        Some(true) => {}
        Some(false) => failures.push("host_checks.stderr_clean is false".into()),
        None => failures.push("host_checks.stderr_clean is missing or non-boolean".into()),
    }
    let executed = hc.get("executed_target_count").and_then(Value::as_u64);
    let expected = hc.get("expected_target_count").and_then(Value::as_u64);
    match (executed, expected) {
        (Some(0), _) => failures.push("host_checks.executed_target_count is 0".into()),
        (Some(ex), Some(ep)) if ex != ep => failures.push(format!(
            "host_checks.executed_target_count ({ex}) != expected_target_count ({ep})"
        )),
        (Some(_), Some(_)) => {}
        _ => failures.push(
            "host_checks.executed_target_count and expected_target_count must be non-negative integers"
                .into(),
        ),
    }
    match hc.get("skipped_target_count").and_then(Value::as_u64) {
        Some(0) => {}
        Some(n) => failures.push(format!("host_checks.skipped_target_count is {n} > 0")),
        None => failures.push("host_checks.skipped_target_count is missing or invalid".into()),
    }
    match hc.get("raw_artifact_entropy_ok").and_then(Value::as_bool) {
        Some(true) => {}
        Some(false) => failures.push("host_checks.raw_artifact_entropy_ok is false".into()),
        None => {
            failures.push("host_checks.raw_artifact_entropy_ok is missing or non-boolean".into())
        }
    }
    check_zero_i64(hc, "exit_code", "host_checks", &mut failures);
    if let Some(raw_forbid) = hc.get("forbid_skips") {
        match raw_forbid.as_bool() {
            Some(true) => {}
            Some(false) => failures.push("host_checks.forbid_skips is false".into()),
            None => failures.push("host_checks.forbid_skips must be a boolean".into()),
        }
    }
    failures
}

/// True when `doc` without an explicit `"tool"` key matches the real Trammel v2
/// `verify_step`/`verify_fix` host-oracle JSON receipt shape (`C1-E2E-3`).
fn is_trammel_v2_oracle_shape(doc: &Value) -> bool {
    let has_kind = doc.get("receipt_kind").and_then(Value::as_str) == Some("host_oracle");
    let has_hc = matches!(doc.get("host_checks"), Some(Value::Object(_)));
    let has_success = doc.get("success").and_then(Value::as_bool).is_some();
    let has_trammel_marker = doc.get("status").and_then(Value::as_str) == Some("completed")
        || doc.get("receipt_id").is_some()
        || doc.get("verify_fix").is_some()
        || doc
            .get("evidence")
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with("trammel:"));
    has_kind && has_hc && has_success && has_trammel_marker
}

/// Evaluate a standalone Schema v2 host-oracle receipt (for `praxis:<receipt>`
/// or `trammel:<receipt>#host-oracle`).
pub(crate) fn evaluate_host_oracle_file_with(
    project: &Path,
    pointer: &str,
    rel: &str,
    tool_label: &str,
    want_id: Option<&str>,
    signers: Option<&Path>,
    verifier: Option<&Path>,
) -> Evidence {
    let doc = match read::read_json(project, rel, tool_label) {
        Ok(doc) => doc,
        Err(ReadError::Missing(msg)) => return mk_evidence(pointer, State::Missing, msg),
        Err(ReadError::Unreadable(msg)) => return mk_evidence(pointer, State::Unreadable, msg),
    };
    let mut ev = evaluate_host_oracle_doc(pointer, rel, tool_label, want_id, &doc);
    attach_optional_receipt_sig(project, pointer, rel, &mut ev, signers, verifier);
    ev
}

pub(crate) fn evaluate_host_oracle_doc(
    pointer: &str,
    rel: &str,
    tool_label: &str,
    want_id: Option<&str>,
    doc: &Value,
) -> Evidence {
    if !matches!(doc, Value::Object(_)) {
        return mk_evidence(
            pointer,
            State::Unreadable,
            format!("{rel} must be a JSON object"),
        );
    }
    let mut failures = Vec::new();
    if !(tool_label == "trammel" && doc.get("tool").is_none() && is_trammel_v2_oracle_shape(doc)) {
        check_required_tool_field(doc, tool_label, rel, &mut failures);
    }
    if doc.get("gate").is_some() {
        failures.push(format!(
            "{rel}: host-oracle receipt must not contain self-authored attestation \"gate\" field"
        ));
    }
    match doc.get("receipt_kind") {
        Some(Value::String(k)) if k == "host_oracle" => {}
        Some(Value::String(other)) => failures.push(format!(
            "{rel}: receipt_kind is {:?}, expected \"host_oracle\"",
            fsx::clip(other, 40)
        )),
        Some(_) => failures.push(format!("{rel}: receipt_kind must be \"host_oracle\"")),
        None => failures.push(format!(
            "{rel}: missing required receipt_kind \"host_oracle\""
        )),
    }
    if let Some(raw_ver) = doc.get("schema_version") {
        match raw_ver.as_i64() {
            Some(1 | 2) => {}
            Some(v) => failures.push(format!("{rel} has unsupported schema_version {v}")),
            None => failures.push(format!("{rel}: schema_version must be integer 1 or 2")),
        }
    }
    if let Some(want) = want_id {
        let actual = doc
            .get("oracle_id")
            .or_else(|| doc.get("id"))
            .and_then(Value::as_str);
        if actual != Some(want) {
            failures.push(format!(
                "oracle_id mismatch: expected {want}, got {}",
                actual.unwrap_or("none")
            ));
        }
    }
    if let Some(raw_role) = doc.get("role") {
        match raw_role.as_str() {
            Some("receipt") => {}
            Some(role) => failures.push(format!("unexpected receipt role {role:?}")),
            None => failures.push("receipt role must be a string".into()),
        }
    }
    let mut positive_confirm = false;
    let mut passed_true = false;
    let mut success_true = false;
    match doc.get("passed") {
        Some(Value::Bool(true)) => {
            positive_confirm = true;
            passed_true = true;
        }
        Some(Value::Bool(false)) => failures.push("receipt passed is false".into()),
        Some(_) => failures.push("receipt passed must be boolean".into()),
        None => {}
    }
    match doc.get("success") {
        Some(Value::Bool(true)) => {
            success_true = true;
            if tool_label == "trammel" {
                positive_confirm = true;
            }
        }
        Some(Value::Bool(false)) => failures.push("receipt success is false".into()),
        Some(_) => failures.push("receipt success must be boolean".into()),
        None => {}
    }
    match doc.get("status") {
        Some(Value::String(status)) => {
            if matches!(status.as_str(), "pass" | "ok" | "active" | "verified")
                || (tool_label == "trammel"
                    && status == "completed"
                    && (passed_true || success_true))
            {
                positive_confirm = true;
            } else {
                failures.push(format!("receipt status is {status:?}"));
            }
        }
        Some(_) => failures.push("receipt status must be a string".into()),
        None => {}
    }
    if !positive_confirm {
        failures.push(
            "receipt missing explicit positive confirmation (passed: true or passing status)"
                .into(),
        );
    }
    for (key, bad_val) in [
        ("host_oracle_failed", true),
        ("timed_out", true),
        ("spec_lock_verified", false),
    ] {
        if let Some(raw) = doc.get(key) {
            match raw.as_bool() {
                Some(b) if b == bad_val => failures.push(format!("receipt {key} is {bad_val}")),
                Some(_) => {}
                None => failures.push(format!("receipt {key} must be boolean")),
            }
        }
    }
    if tool_label == "praxis" {
        for key in ["caught_defect", "fixture_defect", "quarantined"] {
            if let Some(raw) = doc.get(key) {
                match raw.as_bool() {
                    Some(false) => {}
                    Some(true) => failures.push(format!("praxis oracle {key} is true")),
                    None => failures.push(format!("praxis oracle {key} must be boolean")),
                }
            }
        }
        check_empty_array(doc, "findings", "praxis oracle", &mut failures);
    }
    if let Some(raw_rate) = doc.get("evasion_rate") {
        match raw_rate.as_f64() {
            Some(rate) if rate == 0.0 => {}
            Some(rate) => failures.push(format!("oracle self-test evasion_rate is {rate} != 0")),
            None => failures.push("oracle self-test evasion_rate must be a number".into()),
        }
    }
    // Both `praxis:` and `trammel:#host-oracle` are Law G7 host-oracle receipts
    // and MUST enforce independent `host_checks` + `guest_summary_trusted_alone: false`.
    failures.extend(validate_host_checks(doc, true));
    match tool_ledger_failures(doc, rel) {
        Ok(f) => failures.extend(f),
        Err(msg) => failures.push(msg),
    }

    let mut ev = if !failures.is_empty() {
        mk_evidence(pointer, State::Fail, failures.join("; "))
    } else {
        mk_evidence(
            pointer,
            State::Pass,
            format!("{tool_label} host-oracle receipt {rel} passed all Law G7 host_checks"),
        )
    };
    attach_provenance(doc, &mut ev);
    ev
}

/// Evaluate `praxis:<receipt.json>[#<oracle_id>]`.
pub fn evaluate_praxis(project: &Path, pointer: &str) -> Evidence {
    evaluate_praxis_with(project, pointer, None, None)
}

pub fn evaluate_praxis_with(
    project: &Path,
    pointer: &str,
    signers: Option<&Path>,
    verifier: Option<&Path>,
) -> Evidence {
    if let Err(msg) = claim::valid_pointer(pointer) {
        return mk_evidence(pointer, State::Unreadable, msg);
    }
    let (_, rel, sel) = selector::split(pointer);
    let want_id = match selector::simple_opt_id(sel, "praxis oracle id") {
        Ok(id) => id,
        Err(msg) => return mk_evidence(pointer, State::Unreadable, msg),
    };
    evaluate_host_oracle_file_with(
        project,
        pointer,
        rel,
        "praxis",
        want_id.as_deref(),
        signers,
        verifier,
    )
}
