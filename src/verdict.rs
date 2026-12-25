//! Turning evidence pointers into a verdict.
//!
//! Each pointer is resolved inside the project. A readable file this version
//! does not interpret yet is `NoAdapter`, which never counts as proof.

use crate::claim::{self, Claim};
use crate::fsx;
use crate::json::Value;
use crate::read;
use std::path::Path;

pub use read::MAX_EVIDENCE_BYTES;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum State {
    /// The evidence says the claim holds.
    Pass,
    /// The evidence says the claim does not hold.
    Fail,
    /// The file the pointer names is not there.
    Missing,
    /// The file is outside the project, a folder, too big, not UTF-8, or damaged.
    Unreadable,
    /// The file reads fine but no adapter for its tool exists yet.
    NoAdapter,
    /// The file was read and it is neither a pass nor a fail: a mutation
    /// timeout, a run with no kill and no survivor, or an unchecked ledger.
    Inconclusive,
    /// A pass that is too old, tied to a commit that is not HEAD, or stamped
    /// with a timestamp or commit this version cannot read.
    /// Only a pass is downgraded; a failure stays a failure.
    Stale,
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            State::Pass => "pass",
            State::Fail => "fail",
            State::Missing => "missing",
            State::Unreadable => "unreadable",
            State::NoAdapter => "no_adapter",
            State::Inconclusive => "inconclusive",
            State::Stale => "stale",
        }
    }
}

/// One recorded git provenance entry `(commit, tree)` from a single receipt
/// or verification step. Keeping both paired per record prevents one step's
/// tree from satisfying another step's commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    pub commit: Option<String>,
    pub tree: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Evidence {
    pub pointer: String,
    pub state: State,
    pub detail: String,
    /// Unix seconds on the evidence, when it names a time. The oldest one.
    pub at: Option<f64>,
    /// Paired `(commit, tree)` provenance entries recorded by the tool.
    pub provenance: Vec<Provenance>,
    /// True when a multi-step receipt included at least one step carrying
    /// neither a commit nor a tree.
    pub untracked_provenance: bool,
    /// The evidence named a timestamp or commit that is not a usable value.
    pub malformed: bool,
    /// Verified signer principal for a detached `sigillum:` signature.
    pub principal: Option<String>,
    /// True only when a detached `sigillum:` signature verified against the
    /// user's shared signers file (no per-project `@<signers>` override and no
    /// symlinks).
    pub canonical_signers: bool,
    /// True only when a passive JSON receipt file itself was cryptographically
    /// signed via a sibling detached `<receipt>.sig` verified against the
    /// account's canonical `allowed_signers` file.
    pub receipt_signed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Verdict {
    Verified,
    Refuted,
    Unverified,
}

impl Verdict {
    pub fn name(self) -> &'static str {
        match self {
            Verdict::Verified => "verified",
            Verdict::Refuted => "refuted",
            Verdict::Unverified => "unverified",
        }
    }
}

/// Verified only when there is evidence and all of it passes. Refuted when
/// any of it fails. Everything else, including no evidence, is unverified.
pub fn combine(states: &[State]) -> Verdict {
    if states.contains(&State::Fail) {
        Verdict::Refuted
    } else if !states.is_empty() && states.iter().all(|s| *s == State::Pass) {
        Verdict::Verified
    } else {
        Verdict::Unverified
    }
}

pub fn read_evidence(project: &Path, pointer: &str) -> Evidence {
    read_evidence_with(project, pointer, None, None)
}

/// Evaluate one evidence pointer, optionally passing a test signers file and
/// `ssh-keygen` verifier for detached `sigillum:` pointers.
pub fn read_evidence_with(
    project: &Path,
    pointer: &str,
    signers: Option<&Path>,
    verifier: Option<&Path>,
) -> Evidence {
    let mk = |state, detail: String| Evidence {
        pointer: pointer.to_string(),
        state,
        detail,
        at: None,
        provenance: Vec::new(),
        untracked_provenance: false,
        malformed: false,
        principal: None,
        canonical_signers: false,
        receipt_signed: false,
    };
    if let Err(e) = claim::valid_pointer(pointer) {
        return mk(State::Unreadable, e);
    }
    let (tool, path, _) = crate::selector::split(pointer);
    if tool == "trammel" {
        return crate::trammel::evaluate_with(project, pointer, signers, verifier);
    }
    if tool == "chisel" {
        return crate::chisel::evaluate_with(project, pointer, signers, verifier);
    }
    if tool == "probatio" {
        return crate::probatio::evaluate(project, pointer);
    }
    if tool == "relatum" {
        return crate::relatum::evaluate(project, pointer);
    }
    if tool == "sigillum" {
        return crate::sigillum_ev::evaluate_with(project, pointer, signers, verifier);
    }
    if tool == "attestation" {
        return crate::attestation::evaluate_with(project, pointer, signers, verifier);
    }
    if tool == "proof-cite" {
        return crate::passive_receipts::evaluate_proof_cite_with(
            project, pointer, signers, verifier,
        );
    }
    if tool == "praxis" {
        return crate::host_oracle::evaluate_praxis_with(project, pointer, signers, verifier);
    }
    if tool == "certum" {
        return crate::suite_receipts::evaluate_certum_with(project, pointer, signers, verifier);
    }
    if tool == "limes" {
        return crate::suite_receipts::evaluate_limes_with(project, pointer, signers, verifier);
    }
    if tool == "bilanx" {
        return crate::suite_receipts::evaluate_bilanx_with(project, pointer, signers, verifier);
    }
    let file = match fsx::project_file(project, path) {
        Ok(f) => f,
        Err(e) if e.ends_with("does not exist") => return mk(State::Missing, e),
        Err(e) => return mk(State::Unreadable, e),
    };
    let meta = match std::fs::metadata(&file) {
        Ok(m) => m,
        Err(e) => return mk(State::Unreadable, format!("cannot stat {path}: {e}")),
    };
    if !meta.is_file() {
        return mk(
            State::Unreadable,
            format!("{path} {}", fsx::not_a_file(&meta)),
        );
    }
    if meta.len() > MAX_EVIDENCE_BYTES {
        return mk(
            State::Unreadable,
            read::size_detail(path, meta.len(), MAX_EVIDENCE_BYTES),
        );
    }
    let bytes = match std::fs::read(&file) {
        Ok(b) => b,
        Err(e) => return mk(State::Unreadable, format!("cannot read {path}: {e}")),
    };
    if bytes.len() as u64 > MAX_EVIDENCE_BYTES {
        return mk(
            State::Unreadable,
            read::size_detail(path, bytes.len() as u64, MAX_EVIDENCE_BYTES),
        );
    }
    if std::str::from_utf8(&bytes).is_err() {
        return mk(State::Unreadable, format!("{path} is not valid UTF-8"));
    }
    mk(
        State::NoAdapter,
        format!(
            "read {} bytes, but the {tool} adapter is not built yet, so this is not proof",
            bytes.len()
        ),
    )
}

pub const DISPROOF_REASON: &str = "blocking p0/p1 finding cannot be marked disproven without a fresh passing receipt (trammel or probatio tied to HEAD, with no failing evidence) or an independent detached OpenSSH signature verified against your signers file (principal != author)";

/// True when `evidence` (already evaluated and freshness-checked against HEAD)
/// carries independent disproof authority for a blocking (`p0`/`p1`) finding:
/// - No evidence item may be `State::Fail`, AND at least one item is:
///   1. A fresh `State::Pass` receipt from `trammel:` (`plan`/`step`) or
///      `probatio:` carrying verified git provenance on every step/record that
///      matched HEAD during freshness checking, OR
///   2. A fresh `State::Pass` detached `sigillum:` signature verified against
///      the account's signers file (no `@<signers>` override, no symlinks)
///      whose verified signer `principal` differs from `claim.author`.
///
/// Chisel pointers are not accepted here because Chisel's `record_result`
/// writes caller-asserted passes in the same format as `chisel run`.
/// Self-authored `attestation:` JSON files, `relatum:` notes, and file hashes
/// never unlock `disproven`.
pub fn has_disproof_authority(claim: &Claim, evidence: &[Evidence]) -> bool {
    if evidence.iter().any(|ev| ev.state == State::Fail) {
        return false;
    }
    evidence.iter().any(|ev| {
        if ev.state != State::Pass {
            return false;
        }
        let (tool, path, sel) = crate::selector::split(&ev.pointer);
        match tool {
            "trammel" => {
                !ev.provenance.is_empty()
                    && !ev.untracked_provenance
                    && matches!(
                        crate::selector::trammel(sel.unwrap_or("")),
                        Ok(crate::selector::Trammel::Step { .. }
                            | crate::selector::Trammel::Plan(_))
                    )
            }
            "probatio" => {
                !ev.provenance.is_empty()
                    && !ev.untracked_provenance
                    && !ev.malformed
                    && ev
                        .provenance
                        .iter()
                        .all(|p| p.commit.is_some() && p.tree.is_some())
            }
            "sigillum" => {
                ev.canonical_signers
                    && matches!(
                        crate::selector::sigillum(path, sel),
                        Ok(crate::selector::Sigillum::DetachedSig { signers: None, .. })
                    )
                    && ev
                        .principal
                        .as_deref()
                        .is_some_and(|who| !who.is_empty() && who != claim.author)
            }
            _ => false,
        }
    })
}

/// Write-time gate for `adsertio_claim` and `adsertio_attach`: blocking
/// `p0`/`p1` findings require independent evidence before entering `disproven`.
pub fn check_disproof_authority(project: &Path, claim: &Claim) -> Result<(), String> {
    check_disproof_authority_with(project, claim, None, None)
}

/// Library helper for [`check_disproof_authority`] accepting an explicit
/// signers file and verifier (used by tests).
pub fn check_disproof_authority_with(
    project: &Path,
    claim: &Claim,
    signers: Option<&Path>,
    verifier: Option<&Path>,
) -> Result<(), String> {
    if !claim.is_blocking_finding() || claim.finding_state.as_deref() != Some("disproven") {
        return Ok(());
    }
    let ok = crate::cache::with_cache(|| {
        let mut evidence: Vec<Evidence> = claim
            .evidence
            .iter()
            .map(|p| read_evidence_with(project, p, signers, verifier))
            .collect();
        for item in &mut evidence {
            crate::fresh::apply(project, &claim.created, item);
        }
        has_disproof_authority(claim, &evidence)
    });
    if ok {
        Ok(())
    } else {
        Err(DISPROOF_REASON.to_string())
    }
}

pub struct View {
    pub verdict: Verdict,
    pub evidence: Vec<Evidence>,
    pub finding_state: Option<String>,
    pub reason: Option<String>,
}

pub fn view(project: &Path, claim: &Claim) -> View {
    view_with_trust(project, claim, false, None, None)
}

pub fn view_with_mode(project: &Path, claim: &Claim, staged: bool) -> View {
    view_with_trust(project, claim, staged, None, None)
}

/// Library helper for [`view_with_mode`] accepting an explicit signers file
/// and verifier (used by tests).
pub fn view_with_trust(
    project: &Path,
    claim: &Claim,
    staged: bool,
    signers: Option<&Path>,
    verifier: Option<&Path>,
) -> View {
    let mut evidence: Vec<Evidence> = claim
        .evidence
        .iter()
        .map(|p| read_evidence_with(project, p, signers, verifier))
        .collect();
    for item in &mut evidence {
        crate::fresh::apply_with_mode(project, &claim.created, item, staged);
    }
    let states: Vec<State> = evidence.iter().map(|e| e.state).collect();
    let mut verdict = combine(&states);
    let mut finding_state = claim.finding_state.clone();
    let mut reason = None;
    if claim.is_blocking_finding() && claim.finding_state.as_deref() == Some("disproven") {
        if !has_disproof_authority(claim, &evidence) {
            verdict = Verdict::Refuted;
            finding_state = Some("open".to_string());
            reason = Some(DISPROOF_REASON.to_string());
        }
    } else if claim.finding_state.as_deref() == Some("deferred_approved") {
        let base_ok = !claim.drifted
            && !claim.is_blocking_finding()
            && claim.source.as_deref() != Some("smuggled_coordinator_prompt")
            && claim.is_p2_finding()
            && claim
                .deferral_ref
                .as_deref()
                .is_some_and(|r| !r.trim().is_empty());
        if !base_ok {
            verdict = Verdict::Refuted;
            finding_state = Some("open".to_string());
            reason = Some(
                "deferred_approved requires an undrifted p2 finding with deferral_ref and verified deferral_authority set via CLI `adsertio defer`"
                    .to_string(),
            );
        } else {
            match claim.deferral_authority.as_deref() {
                Some("sigillum_sig") => {
                    if let Err(err) =
                        crate::defer::verify_sigillum_deferral(project, claim, signers, verifier)
                    {
                        verdict = Verdict::Refuted;
                        finding_state = Some("open".to_string());
                        reason = Some(err);
                    }
                }
                Some("interactive_tty") => {
                    if verdict == Verdict::Verified {
                        verdict = Verdict::Unverified;
                    }
                    reason = Some(
                        "interactive_tty deferral has no cryptographic signature on disk; use `adsertio defer --sig --payload` to clear --gate-keep"
                            .to_string(),
                    );
                }
                _ => {
                    verdict = Verdict::Refuted;
                    finding_state = Some("open".to_string());
                    reason = Some("deferred_approved requires deferral_authority".to_string());
                }
            }
        }
    } else if claim.is_finding() {
        match claim.finding_state.as_deref() {
            Some("regressed") => {
                verdict = Verdict::Refuted;
                reason = Some("finding regressed".to_string());
            }
            Some("open" | "partial") => {
                if verdict == Verdict::Verified {
                    verdict = Verdict::Unverified;
                }
            }
            _ => {}
        }
    }
    View {
        verdict,
        evidence,
        finding_state,
        reason,
    }
}

impl View {
    pub fn to_value(&self, claim: &Claim, compact: bool) -> Value {
        let mut fields = vec![
            ("id", Value::str(&claim.id)),
            ("summary", Value::str(&claim.summary)),
            ("verdict", Value::str(self.verdict.name())),
        ];
        if let Some(sev) = &claim.severity {
            fields.push(("severity", Value::str(sev)));
        }
        if let Some(fs) = &self.finding_state {
            fields.push(("finding_state", Value::str(fs)));
        }
        if let Some(src) = &claim.source {
            fields.push(("source", Value::str(src)));
        }
        if let Some(dref) = &claim.deferral_ref {
            fields.push(("deferral_ref", Value::str(dref)));
        }
        if let Some(dauth) = &claim.deferral_authority {
            fields.push(("deferral_authority", Value::str(dauth)));
        }
        if let Some(dproof) = &claim.deferral_proof {
            fields.push(("deferral_proof", Value::str(dproof)));
        }
        if let Some(reason) = &self.reason {
            fields.push(("reason", Value::str(reason)));
        }
        if let Some(stamp) = &claim.stamp {
            fields.push(("stamp", Value::str(stamp)));
        }
        if claim.drifted {
            fields.push(("drifted", Value::Bool(true)));
        }
        fields.push((
            "evidence",
            Value::Array(
                self.evidence
                    .iter()
                    .map(|e| {
                        let mut item = vec![
                            ("pointer", Value::str(&e.pointer)),
                            ("state", Value::str(e.state.name())),
                        ];
                        if let Some(who) = &e.principal {
                            item.push(("principal", Value::str(who)));
                        }
                        if !compact {
                            item.push(("detail", Value::str(&e.detail)));
                        }
                        Value::obj(item)
                    })
                    .collect(),
            ),
        ));
        Value::obj(fields)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn combining_states() {
        assert_eq!(combine(&[]), Verdict::Unverified);
        assert_eq!(combine(&[State::Pass]), Verdict::Verified);
        assert_eq!(combine(&[State::Pass, State::Pass]), Verdict::Verified);
        assert_eq!(combine(&[State::Pass, State::Missing]), Verdict::Unverified);
        assert_eq!(
            combine(&[State::Pass, State::NoAdapter]),
            Verdict::Unverified
        );
        assert_eq!(
            combine(&[State::Pass, State::Fail, State::Missing]),
            Verdict::Refuted
        );
        assert_eq!(combine(&[State::Unreadable]), Verdict::Unverified);
        assert_eq!(combine(&[State::Inconclusive]), Verdict::Unverified);
        assert_eq!(
            combine(&[State::Pass, State::Inconclusive]),
            Verdict::Unverified
        );
        assert_eq!(
            combine(&[State::Fail, State::Inconclusive]),
            Verdict::Refuted
        );
        assert_eq!(combine(&[State::Stale]), Verdict::Unverified);
        assert_eq!(combine(&[State::Fail, State::Stale]), Verdict::Refuted);
    }

    #[test]
    fn evidence_states_without_adapters() {
        let d = std::env::temp_dir().join(format!("adsertio-verdict-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("sub")).unwrap();
        fs::write(d.join("ok.json"), "{}").unwrap();
        fs::write(d.join("bad.bin"), [0xffu8, 0xfe]).unwrap();
        assert_eq!(read_evidence(&d, "chisel:ok.json").state, State::Unreadable);
        assert_eq!(
            read_evidence(&d, "probatio:ok.json").state,
            State::Unreadable
        );
        assert_eq!(read_evidence(&d, "chisel:nope.json").state, State::Missing);
        assert_eq!(read_evidence(&d, "chisel:../x").state, State::Unreadable);
        assert_eq!(read_evidence(&d, "chisel:sub").state, State::Unreadable);
        assert_eq!(read_evidence(&d, "chisel:bad.bin").state, State::Unreadable);
        assert_eq!(read_evidence(&d, "jest:ok.json").state, State::Unreadable);
        fs::write(d.join("binary.dat"), [0xffu8, 0xfe, 0x00, 0x01]).unwrap();
        let trammel = read_evidence(&d, "trammel:binary.dat#plan-1");
        assert_eq!(trammel.state, State::Unreadable);
        let chisel = read_evidence(&d, "chisel:binary.dat#test:t1");
        assert_eq!(chisel.state, State::Unreadable);
    }
}
