//! `--gate-keep` finding evaluation split out of `src/defer.rs` so every
//! module stays under 500 executable LOC.
//!
//! Enforces Idea 1.13: blocks unless every finding is independently verified
//! `resolved` (excluding self-authored `relatum:` notes), authorized
//! `disproven`, or cryptographically deferred `p2` (`sigillum_sig`).

use crate::claim::Claim;
use crate::json::Value;
use crate::verdict::{self, Evidence, State, Verdict};
use std::path::Path;

/// Result of `adsertio view --gate-keep`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateKeepResult {
    pub passed: bool,
    pub blocking_ids: Vec<String>,
    pub detail: String,
}

impl GateKeepResult {
    pub fn to_value(&self) -> Value {
        Value::obj(vec![
            ("passed", Value::Bool(self.passed)),
            (
                "blocking_ids",
                Value::Array(
                    self.blocking_ids
                        .iter()
                        .map(|id| Value::str(id.as_str()))
                        .collect(),
                ),
            ),
            ("detail", Value::str(self.detail.as_str())),
        ])
    }
}

/// Evaluate the Idea 1.13 `--gate-keep` rule across `claims`:
/// fails if ANY finding (`p0`, `p1`, `p2`, `smuggled_coordinator_prompt`, or
/// unsevered `--tags finding`) is drifted, refuted, lacks independent
/// verification for `resolved`/`disproven`, holds a non-cryptographic
/// `deferred_approved`, or stays `open`/`partial`/`regressed`/unset.
pub fn evaluate_gate_keep(
    project: &Path,
    claims: &[Claim],
    staged: bool,
    signers: Option<&Path>,
    verifier: Option<&Path>,
) -> GateKeepResult {
    let mut blocking = Vec::new();
    for c in claims {
        if !c.is_finding() {
            continue;
        }
        let v = verdict::view_with_trust(project, c, staged, signers, verifier);
        let state = v.finding_state.as_deref();
        let blocks = if c.drifted || v.verdict == Verdict::Refuted {
            true
        } else {
            match state {
                Some("resolved") => {
                    v.verdict != Verdict::Verified
                        || !has_independent_verification(project, c, &v.evidence)
                }
                Some("disproven") => {
                    if c.is_blocking_finding() {
                        !verdict::has_disproof_authority(c, &v.evidence)
                    } else {
                        v.verdict != Verdict::Verified
                            || !has_independent_verification(project, c, &v.evidence)
                    }
                }
                Some("deferred_approved") => {
                    !(c.is_p2_finding()
                        && !c.is_blocking_finding()
                        && c.source.as_deref() != Some("smuggled_coordinator_prompt")
                        && c.deferral_authority.as_deref() == Some("sigillum_sig"))
                }
                _ => true,
            }
        };
        if blocks {
            blocking.push(c.id.clone());
        }
    }
    let passed = blocking.is_empty();
    let detail = if passed {
        "gate-keep passed: all findings verified-resolved, authorized-disproven, or cryptographically deferred p2".into()
    } else {
        format!(
            "gate-keep blocked by {} finding(s): {}",
            blocking.len(),
            blocking.join(", ")
        )
    };
    GateKeepResult {
        passed,
        blocking_ids: blocking,
        detail,
    }
}

/// True when `evidence` contains at least one fresh passing independent
/// verification receipt:
/// - Real tool-managed stores: `trammel:.trammel/store#plan-...`,
///   `chisel:.chisel/store#test:...|file:...`, `chisel:runner-gate`, or a
///   structured `probatio:` run directory (`run` / `mutant`).
/// - Cryptographically signed Sigillum policies verified against canonical
///   `allowed_signers`: signed `sigillum:spec-lock`, present non-empty signed
///   `sigillum:allowlist`, or `sigillum:<target>#sig:<sig>` (`principal != author`).
/// - Passive JSON receipts (`praxis:`, `certum:`, `limes:`, `bilanx:`,
///   `proof-cite:`, `trammel:<json>#host-oracle`, custom `chisel:<json>#runner-gate`)
///   ONLY when cryptographically signed via a verified detached `<receipt>.sig`
///   against canonical `allowed_signers` with `principal != claim.author`.
///
/// Excludes self-authored `relatum:` notes, `attestation:` JSON, absent/zero-entry/
/// unsigned `sigillum:allowlist`, unsigned `sigillum:spec-lock`, Trammel
/// constraint/failure metadata, bare `sigillum:` hashes, and unsigned loose
/// working-tree JSON files (`C1-RT-1`, `C1-RT-2`).
fn has_independent_verification(project: &Path, claim: &Claim, evidence: &[Evidence]) -> bool {
    if evidence.iter().any(|ev| ev.state == State::Fail) {
        return false;
    }
    evidence.iter().any(|ev| {
        if ev.state != State::Pass {
            return false;
        }
        let (tool, path, sel) = crate::selector::split(&ev.pointer);
        match tool {
            "trammel" => match crate::selector::trammel(sel.unwrap_or("")) {
                Ok(crate::selector::Trammel::Step { .. } | crate::selector::Trammel::Plan(_)) => {
                    is_canonical_store(path, ".trammel/store")
                }
                Ok(crate::selector::Trammel::HostOracle) => is_signed_receipt(claim, ev),
                _ => false,
            },
            "probatio" => {
                matches!(
                    crate::selector::probatio(sel.unwrap_or("")),
                    Ok(crate::selector::Probatio::Run | crate::selector::Probatio::Mutant(_))
                ) && has_full_git_provenance(ev)
            }
            "chisel" => {
                if path == "runner-gate" && sel.is_none() {
                    return is_signed_receipt(claim, ev)
                        || (has_full_git_provenance(ev)
                            && crate::passive_receipts::is_external_runner_gate_store_backed(
                                project,
                            ));
                }
                match crate::selector::chisel(sel.unwrap_or("")) {
                    Ok(crate::selector::Chisel::Test(_) | crate::selector::Chisel::File(_)) => {
                        is_canonical_store(path, ".chisel/store")
                    }
                    Ok(crate::selector::Chisel::RunnerGate) => {
                        is_signed_receipt(claim, ev)
                            || (is_canonical_store(path, ".chisel/runner-gate.json")
                                && has_full_git_provenance(ev)
                                && crate::passive_receipts::is_external_runner_gate_store_backed(
                                    project,
                                ))
                    }
                    _ => false,
                }
            }
            "proof-cite" | "praxis" | "certum" | "limes" | "bilanx" => is_signed_receipt(claim, ev),
            "sigillum" => match crate::selector::sigillum(path, sel) {
                Ok(
                    crate::selector::Sigillum::SpecLock { .. }
                    | crate::selector::Sigillum::Allowlist,
                ) => {
                    ev.canonical_signers
                        && ev.principal.as_deref().is_some_and(|who| !who.is_empty())
                }
                Ok(crate::selector::Sigillum::DetachedSig { signers: None, .. }) => {
                    ev.canonical_signers
                        && ev
                            .principal
                            .as_deref()
                            .is_some_and(|who| !who.is_empty() && who != claim.author)
                }
                _ => false,
            },
            _ => false,
        }
    })
}

fn has_full_git_provenance(ev: &Evidence) -> bool {
    !ev.provenance.is_empty()
        && !ev.untracked_provenance
        && !ev.malformed
        && ev
            .provenance
            .iter()
            .all(|p| p.commit.is_some() && p.tree.is_some())
}

fn is_signed_receipt(claim: &Claim, ev: &Evidence) -> bool {
    ev.receipt_signed
        && ev.canonical_signers
        && ev
            .principal
            .as_deref()
            .is_some_and(|who| !who.is_empty() && who != claim.author)
}

fn is_canonical_store(path: &str, canonical: &str) -> bool {
    let norm = path.replace('\\', "/");
    let mut s = norm.as_str();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s == canonical
}
