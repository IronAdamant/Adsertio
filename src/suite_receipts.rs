//! Phase 5 passive read-only receipt adapters for the three new standalone
//! verification engines (`Certum`, `Limes`, `Bilanx`), matching their Phase 0.0
//! receipt specifications in `{Certum,Limes,Bilanx}/wiki-local/spec-project.md`.
//!
//! Strictly preserves Adsertio's read-only invariant: reads git-tree-stamped
//! JSON receipts from disk and NEVER spawns external binaries.

use crate::certum_unlock;
use crate::claim;
use crate::fsx;
use crate::host_oracle::{
    attach_optional_receipt_sig, attach_provenance, check_empty_array, check_passed_not_false,
    check_required_tool_field, check_zero_i64, check_zero_u64, mk_evidence, tool_ledger_failures,
};
use crate::json::Value;
use crate::read::{self, ReadError};
use crate::selector;
use crate::sigillum_policy;
use crate::verdict::{Evidence, State};
use std::path::Path;

/// Evaluate `certum:<receipt.json>[#<function_or_goal>]` (Certum spec §7.2).
pub fn evaluate_certum(project: &Path, pointer: &str) -> Evidence {
    evaluate_certum_with(project, pointer, None, None)
}

pub fn evaluate_certum_with(
    project: &Path,
    pointer: &str,
    signers: Option<&Path>,
    verifier: Option<&Path>,
) -> Evidence {
    if let Err(msg) = claim::valid_pointer(pointer) {
        return mk_evidence(pointer, State::Unreadable, msg);
    }
    let (_, rel, sel) = selector::split(pointer);
    let filter = match selector::simple_opt_id(sel, "certum goal/function") {
        Ok(f) => f,
        Err(msg) => return mk_evidence(pointer, State::Unreadable, msg),
    };
    let at = crate::home::certum(project, rel);
    if let Err(msg) = at.validate() {
        return mk_evidence(pointer, State::Unreadable, msg);
    }
    let doc = match read::read_json(&at.root, &at.rel, "certum") {
        Ok(doc) => doc,
        Err(ReadError::Missing(msg)) => {
            return mk_evidence(pointer, State::Missing, at.explain(msg))
        }
        Err(ReadError::Unreadable(msg)) => {
            return mk_evidence(pointer, State::Unreadable, at.explain(msg))
        }
    };
    if !matches!(doc, Value::Object(_)) {
        return mk_evidence(
            pointer,
            State::Unreadable,
            format!("{rel} must be a JSON object"),
        );
    }
    let mut failures = Vec::new();
    let mut unlock_principal: Option<String> = None;
    check_required_tool_field(&doc, "certum", rel, &mut failures);
    check_passed_not_false(&doc, "certum", &mut failures);
    match doc.get("contract_guard") {
        Some(Value::String(s)) if s == "clean" => {
            check_empty_array(&doc, "violations", "certum", &mut failures);
        }
        Some(Value::String(s)) if s == "unlocked_by_sigillum" => {
            match certum_unlock::verify_certum_sigillum_unlock(
                project,
                pointer,
                &doc,
                filter.as_deref(),
                signers,
                verifier,
            ) {
                Ok(who) => unlock_principal = Some(who),
                Err(msg) => failures.push(msg),
            }
        }
        Some(Value::String(other)) => failures.push(format!("certum contract_guard is {other:?}")),
        Some(_) => failures.push("certum contract_guard must be a string".into()),
        None => failures.push("certum receipt missing contract_guard".into()),
    }
    let Some(goals) = doc.get("goals").and_then(Value::as_array) else {
        return mk_evidence(
            pointer,
            State::Unreadable,
            format!("{rel} missing goals array"),
        );
    };
    let matching: Vec<&Value> = goals
        .iter()
        .filter(|g| match filter.as_deref() {
            None => true,
            Some(want) => {
                g.get("goal_id").and_then(Value::as_str) == Some(want)
                    || g.get("function").and_then(Value::as_str) == Some(want)
            }
        })
        .collect();
    if matching.is_empty() {
        failures.push(match &filter {
            Some(f) => format!("no certum goal matched {f:?}"),
            None => "certum receipt contains 0 goals".into(),
        });
    }
    for g in &matching {
        let gid = g
            .get("goal_id")
            .or_else(|| g.get("function"))
            .and_then(Value::as_str)
            .unwrap_or("goal");
        match g.get("status").and_then(Value::as_str) {
            Some("proved" | "cached") => {}
            Some(other) => failures.push(format!("goal {gid} status is {other:?}")),
            None => failures.push(format!("goal {gid} missing status")),
        }
    }
    check_empty_array(&doc, "assumed_sites", "certum", &mut failures);
    match tool_ledger_failures(&doc, rel) {
        Ok(f) => failures.extend(f),
        Err(msg) => failures.push(msg),
    }

    let mut ev = if !failures.is_empty() {
        mk_evidence(pointer, State::Fail, failures.join("; "))
    } else if let Some(who) = unlock_principal {
        let mut ok = mk_evidence(
            pointer,
            State::Pass,
            format!(
                "certum verified {} goal(s) (unlocked_by_sigillum, principal {who})",
                matching.len()
            ),
        );
        ok.principal = Some(who);
        ok.canonical_signers = true;
        ok
    } else {
        mk_evidence(
            pointer,
            State::Pass,
            format!(
                "certum verified {} goal(s) (contract_guard clean)",
                matching.len()
            ),
        )
    };
    attach_provenance(&doc, &mut ev);
    attach_optional_receipt_sig(project, pointer, rel, &mut ev, signers, verifier);
    ev
}

/// Evaluate `limes:<receipt.json>[#strict]` (Limes spec §9.2).
pub fn evaluate_limes(project: &Path, pointer: &str) -> Evidence {
    evaluate_limes_with(project, pointer, None, None)
}

pub fn evaluate_limes_with(
    project: &Path,
    pointer: &str,
    signers: Option<&Path>,
    verifier: Option<&Path>,
) -> Evidence {
    if let Err(msg) = claim::valid_pointer(pointer) {
        return mk_evidence(pointer, State::Unreadable, msg);
    }
    let (_, rel, sel) = selector::split(pointer);
    let strict = match sel {
        None => false,
        Some("strict") => true,
        Some(other) => {
            return mk_evidence(
                pointer,
                State::Unreadable,
                format!("unknown limes selector {:?}", fsx::clip(other, 40)),
            );
        }
    };
    let at = crate::home::limes(project, rel);
    if let Err(msg) = at.validate() {
        return mk_evidence(pointer, State::Unreadable, msg);
    }
    let doc = match read::read_json(&at.root, &at.rel, "limes") {
        Ok(doc) => doc,
        Err(ReadError::Missing(msg)) => {
            return mk_evidence(pointer, State::Missing, at.explain(msg))
        }
        Err(ReadError::Unreadable(msg)) => {
            return mk_evidence(pointer, State::Unreadable, at.explain(msg))
        }
    };
    if !matches!(doc, Value::Object(_)) {
        return mk_evidence(
            pointer,
            State::Unreadable,
            format!("{rel} must be a JSON object"),
        );
    }
    let mut failures = Vec::new();
    check_required_tool_field(&doc, "limes", rel, &mut failures);
    check_passed_not_false(&doc, "limes", &mut failures);
    match doc.get("ratchet_passed") {
        None | Some(Value::Bool(true)) => {}
        Some(Value::Bool(false)) => failures.push("limes ratchet_passed is false".into()),
        Some(_) => failures.push("limes ratchet_passed must be a boolean".into()),
    }
    match doc.get("denominator") {
        Some(den @ Value::Object(_)) => {
            match den.get("scanned_file_count").and_then(Value::as_u64) {
                Some(0) => failures.push("limes denominator scanned_file_count is 0".into()),
                None => failures.push("limes denominator missing scanned_file_count".into()),
                Some(_) => {}
            }
            check_zero_u64(
                den,
                "skipped_file_count",
                "limes denominator",
                &mut failures,
            );
            check_zero_u64(
                den,
                "skipped_rule_count",
                "limes denominator",
                &mut failures,
            );
            check_zero_i64(
                den,
                "subprocess_exit_code",
                "limes denominator",
                &mut failures,
            );
            check_zero_i64(den, "exit_code", "limes denominator", &mut failures);
        }
        _ => failures.push("limes receipt missing denominator object".into()),
    }
    let mut verified_allowlist_on_disk = false;
    let allowlist_status = match doc.get("allowlist_status") {
        None => None,
        Some(Value::String(s)) if s == "zero_entries" => Some(s.as_str()),
        Some(Value::String(s)) if s == "verified" => {
            match sigillum_policy::allowlist_entries_verified(project, signers, verifier) {
                Ok(()) => verified_allowlist_on_disk = true,
                Err(msg) => failures.push(format!(
                    "limes claims allowlist_status=\"verified\" without verified signed .sigillum/allowlist.json: {msg}"
                )),
            }
            Some(s.as_str())
        }
        Some(Value::String(other)) => {
            failures.push(format!(
                "limes allowlist_status is {:?} (expected zero_entries or verified)",
                fsx::clip(other, 40)
            ));
            None
        }
        Some(_) => {
            failures.push("limes allowlist_status must be a string".into());
            None
        }
    };
    match doc.get("summary") {
        Some(sum @ Value::Object(_)) => {
            match sum.get("undocumented_unsafe").and_then(Value::as_u64) {
                Some(0) => {}
                Some(n) => failures.push(format!("limes found {n} undocumented unsafe site(s)")),
                None => failures
                    .push("limes summary missing/invalid undocumented_unsafe integer".into()),
            }
            match sum.get("added_in_diff") {
                Some(v) => match v.as_u64() {
                    Some(0) => {}
                    Some(added) => {
                        if strict
                            || allowlist_status != Some("verified")
                            || !verified_allowlist_on_disk
                        {
                            failures.push(format!(
                                "limes unapproved TCB growth: added_in_diff={added}"
                            ));
                        }
                    }
                    None => {
                        failures.push("limes summary missing/invalid added_in_diff integer".into())
                    }
                },
                None => {
                    // `limes scan --json` receipts omit `ratchet_passed` and `allowlist_status`
                    // (and older scan receipts omit `summary.added_in_diff`). Diff receipts
                    // carry `ratchet_passed` or `allowlist_status` and must specify `added_in_diff`.
                    if doc.get("ratchet_passed").is_some() || doc.get("allowlist_status").is_some()
                    {
                        failures.push("limes summary missing/invalid added_in_diff integer".into());
                    }
                }
            }
        }
        _ => failures.push("limes receipt missing summary object".into()),
    }
    match tool_ledger_failures(&doc, rel) {
        Ok(f) => failures.extend(f),
        Err(msg) => failures.push(msg),
    }

    let mut ev = if !failures.is_empty() {
        mk_evidence(pointer, State::Fail, failures.join("; "))
    } else {
        mk_evidence(
            pointer,
            State::Pass,
            format!("limes TCB ledger receipt {rel} passed (0 undocumented unsafe)"),
        )
    };
    attach_provenance(&doc, &mut ev);
    attach_optional_receipt_sig(project, pointer, rel, &mut ev, signers, verifier);
    ev
}

/// Evaluate `bilanx:<receipt.json>[#min:<N>]` (Bilanx spec §8.2).
pub fn evaluate_bilanx(project: &Path, pointer: &str) -> Evidence {
    evaluate_bilanx_with(project, pointer, None, None)
}

pub fn evaluate_bilanx_with(
    project: &Path,
    pointer: &str,
    signers: Option<&Path>,
    verifier: Option<&Path>,
) -> Evidence {
    if let Err(msg) = claim::valid_pointer(pointer) {
        return mk_evidence(pointer, State::Unreadable, msg);
    }
    let (_, rel, sel) = selector::split(pointer);
    let min_cases = match selector::bilanx(sel) {
        Ok(n) => n,
        Err(msg) => return mk_evidence(pointer, State::Unreadable, msg),
    };
    let at = crate::home::bilanx(project, rel);
    if let Err(msg) = at.validate() {
        return mk_evidence(pointer, State::Unreadable, msg);
    }
    let doc = match read::read_json(&at.root, &at.rel, "bilanx") {
        Ok(doc) => doc,
        Err(ReadError::Missing(msg)) => {
            return mk_evidence(pointer, State::Missing, at.explain(msg))
        }
        Err(ReadError::Unreadable(msg)) => {
            return mk_evidence(pointer, State::Unreadable, at.explain(msg))
        }
    };
    if !matches!(doc, Value::Object(_)) {
        return mk_evidence(
            pointer,
            State::Unreadable,
            format!("{rel} must be a JSON object"),
        );
    }
    let mut failures = Vec::new();
    check_required_tool_field(&doc, "bilanx", rel, &mut failures);
    check_passed_not_false(&doc, "bilanx", &mut failures);
    match doc.get("status").and_then(Value::as_str) {
        Some("pass") => {}
        Some(other) => failures.push(format!("bilanx status is {other:?}")),
        None => failures.push("bilanx receipt missing status".into()),
    }
    let cases = doc.get("cases_executed").and_then(Value::as_u64);
    match cases {
        None => failures.push("bilanx receipt missing cases_executed".into()),
        Some(0) => failures.push("bilanx cases_executed is 0 (fail-closed)".into()),
        Some(n) if n < min_cases => {
            failures.push(format!("bilanx cases_executed {n} < required {min_cases}"));
        }
        Some(_) => {}
    }
    match doc.get("divergences_found").and_then(Value::as_u64) {
        Some(0) => {}
        Some(n) => failures.push(format!("bilanx found {n} divergence(s)")),
        None => failures.push("bilanx receipt missing divergences_found".into()),
    }
    check_empty_array(&doc, "reproducers", "bilanx", &mut failures);
    match tool_ledger_failures(&doc, rel) {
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
                "bilanx differential receipt {rel} passed ({} cases, 0 divergences)",
                cases.unwrap_or(0)
            ),
        )
    };
    attach_provenance(&doc, &mut ev);
    attach_optional_receipt_sig(project, pointer, rel, &mut ev, signers, verifier);
    ev
}
