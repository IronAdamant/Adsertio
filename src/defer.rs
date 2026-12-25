//! Idea 1.13 (Zero Ignored P2s & Human-Authorized Deferral) and Shared
//! Standalone Conventions (`velum::root` & `velum::compact`) for Adsertio.
//!
//! `adsertio defer` is strictly CLI-only (NEVER exposed over MCP):
//! - Transitions a `p2` finding into `deferred_approved` with mandatory
//!   `deferral_ref` and `deferral_authority: "interactive_tty" | "sigillum_sig"`.
//! - Refuses blocking `p0`/`p1` findings and refuses `smuggled_coordinator_prompt`.
//! - Without `--sig`: requires an interactive human TTY (`stdin` + `stdout`)
//!   and refuses agent session env vars (`CLAUDECODE`, `CLAUDE_CODE_*`,
//!   `ANTIGRAVITY_*`, `MEM_HARNESS=1`, `LEGATUS_SUBAGENT`,
//!   `MEM_HARNESS_SUBAGENT`, matched case-insensitively).
//! - With `--sig`: verifies detached OpenSSH signature against
//!   `<os-home>/.config/sigillum/allowed_signers` via system `ssh-keygen` and
//!   enforces `principal != claim.author`.

use crate::claim::{self, Claim};
use crate::fsx;
use crate::json::{self, Value};
use crate::path_guard::is_symlink_or_reparse;
use crate::sigillum_ev;
use crate::sigillum_sig;
use crate::store::Store;
use crate::verdict::State;
use std::io::IsTerminal;
use std::path::Path;

pub use crate::compact_shape::{shape_compact, COMPACT_MAX_BYTES};
pub use crate::gate_keep::{evaluate_gate_keep, GateKeepResult};

/// Dedicated OpenSSH signing namespace (`-n adsertio-defer`) for human P2 deferrals.
pub const DEFER_NAMESPACE: &str = "adsertio-defer";

pub(crate) struct ParsedDeferPayload {
    pub(crate) payload_sha256: String,
    pub(crate) nonce: Option<String>,
    pub(crate) repo_id: String,
}

/// Cryptographically re-verify a `sigillum_sig` P2 deferral at read time:
/// binds `deferral_proof` (`<payload>#sig:<sig>`) to `claim.id` and
/// `claim.deferral_ref`, verifies detached OpenSSH signature under
/// [`DEFER_NAMESPACE`] against canonical user signers, checks the anti-replay
/// ledger, and enforces `principal != claim.author`.
pub(crate) fn verify_sigillum_deferral(
    project: &Path,
    claim: &Claim,
    signers: Option<&Path>,
    verifier: Option<&Path>,
) -> Result<String, String> {
    let dref = claim
        .deferral_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("deferred_approved missing deferral_ref")?;
    let proof = claim.deferral_proof.as_deref().ok_or(
        "sigillum_sig deferral missing cryptographic deferral_proof (<payload>#sig:<sig>)",
    )?;
    let (target, sig) = proof
        .split_once("#sig:")
        .ok_or("deferral_proof must have shape <payload>#sig:<sig>")?;
    let payload_full = sigillum_ev::resolve_no_symlinks(project, target)
        .map_err(|(_, msg)| format!("deferral payload rejected: {msg}"))?;
    let payload_bytes = sigillum_ev::read_capped(&payload_full, target)
        .map_err(|(_, msg)| format!("deferral payload rejected: {msg}"))?;
    let parsed = validate_defer_payload(project, &payload_bytes, &claim.id, dref)?;
    let ptr = format!("sigillum:{target}#sig:{sig}");
    let ev = sigillum_sig::verify_detached_in_namespace(
        project,
        &ptr,
        target,
        sig,
        None,
        DEFER_NAMESPACE,
        signers,
        verifier,
    );
    if ev.state != State::Pass || !ev.canonical_signers {
        return Err(format!("deferral signature rejected: {}", ev.detail));
    }
    let who = ev
        .principal
        .ok_or("deferral signature verified without a principal")?;
    if who.is_empty() || who == claim.author {
        return Err(format!(
            "deferral signature principal {:?} must differ from claim author {:?}",
            who, claim.author
        ));
    }
    crate::defer_ledger::verify_active_in_ledger(project, &claim.id, &parsed.payload_sha256)?;
    Ok(who)
}

/// Enforce interactive human TTY and refuse agent session env vars.
pub fn require_interactive_human(action: &str) -> Result<(), String> {
    let is_tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let envs: Vec<(String, String)> = std::env::vars().collect();
    check_human_gate_with(action, is_tty, &envs)
}

/// Deterministic testable core for [`require_interactive_human`].
pub fn check_human_gate_with(
    action: &str,
    is_tty: bool,
    envs: &[(String, String)],
) -> Result<(), String> {
    for (k, v) in envs {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            continue;
        }
        let upper = k.to_ascii_uppercase();
        let blocked = upper == "CLAUDECODE"
            || upper.starts_with("CLAUDE_CODE_")
            || upper.starts_with("ANTIGRAVITY_")
            || (upper == "MEM_HARNESS" && (trimmed == "1" || trimmed.eq_ignore_ascii_case("true")))
            || (matches!(upper.as_str(), "LEGATUS_SUBAGENT" | "MEM_HARNESS_SUBAGENT")
                && trimmed != "0"
                && !trimmed.eq_ignore_ascii_case("false"));
        if blocked {
            return Err(format!(
                "{action} refused: agent session environment variable {k} is set (must be run directly by a human operator or verified via detached Sigillum signature)"
            ));
        }
    }
    if !is_tty {
        return Err(format!(
            "{action} refused: requires an interactive terminal (TTY on stdin and stdout) or a detached Sigillum signature (--sig)"
        ));
    }
    Ok(())
}

/// Validate a tracked issue/bead deferral reference string.
pub fn validate_deferral_ref(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 120
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(
            "deferral_ref must be a non-empty single token (<= 120 chars, e.g. libellus:board/item-42)"
                .into(),
        );
    }
    Ok(trimmed.to_string())
}

/// Core library implementation of `adsertio defer` (callable from CLI and tests).
#[allow(clippy::too_many_arguments)]
pub fn defer_claim_with(
    store: &Store,
    id: &str,
    deferral_ref: &str,
    sig_rel: Option<&str>,
    payload_rel: Option<&str>,
    interactive_tty_allowed: bool,
    signers_override: Option<&Path>,
    verifier_override: Option<&Path>,
) -> Result<Value, String> {
    crate::store::claims_ready(store, false)?;
    let clean_ref = validate_deferral_ref(deferral_ref)?;
    let path = fsx::join_id(&store.claims_dir(), id, 1)?.with_extension("md");
    if std::fs::symlink_metadata(&path).is_err() {
        return Err(format!("no claim with id \"{}\"", fsx::clip(id, 60)));
    }
    fsx::with_claim_lock(&store.attach_lock(id)?, || {
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            return Err(format!("{} is not a claim file", path.display()));
        }
        let text = fsx::read_strict(&path)?;
        let mut c = Claim::parse(id, &text)
            .map_err(|e| format!("corrupt claim {id} ({}): {e}", path.display()))?;
        if c.drifted {
            return Err(format!(
                "claim \"{id}\" is drifted; refusing to defer an externally edited claim"
            ));
        }
        if c.source.as_deref() == Some("smuggled_coordinator_prompt") {
            return Err(format!(
                "claim \"{id}\" has source smuggled_coordinator_prompt and cannot be deferred"
            ));
        }
        if c.is_blocking_finding() {
            return Err(format!(
                "claim \"{id}\" is a blocking p0/p1 finding; only p2 findings may enter deferred_approved"
            ));
        }
        if !c.is_p2_finding() {
            return Err(format!(
                "claim \"{id}\" is not a p2 finding (set severity: p2 first)"
            ));
        }

        let (authority, principal, proof, parsed_sig) = match sig_rel {
            Some(sig) => {
                let target = payload_rel.ok_or(
                    "adsertio defer --sig requires --payload FILE containing an adsertio-defer-v2 record bound to claim_id, deferral_ref, and repo_id",
                )?;
                let payload_full = sigillum_ev::resolve_no_symlinks(&store.project, target)
                    .map_err(|(_, msg)| format!("deferral payload rejected: {msg}"))?;
                let payload_bytes = sigillum_ev::read_capped(&payload_full, target)
                    .map_err(|(_, msg)| format!("deferral payload rejected: {msg}"))?;
                let parsed =
                    validate_defer_payload(&store.project, &payload_bytes, id, &clean_ref)?;
                let ptr = format!("sigillum:{target}#sig:{sig}");
                let ev = sigillum_sig::verify_detached_in_namespace(
                    &store.project,
                    &ptr,
                    target,
                    sig,
                    None,
                    DEFER_NAMESPACE,
                    signers_override,
                    verifier_override,
                );
                if ev.state != State::Pass || !ev.canonical_signers {
                    return Err(format!("deferral signature rejected: {}", ev.detail));
                }
                let who = ev
                    .principal
                    .ok_or("signature verified without a principal")?;
                if who.is_empty() || who == c.author {
                    return Err(format!(
                        "deferral signature principal {:?} must differ from claim author {:?}",
                        who, c.author
                    ));
                }
                let raw_proof = format!("{target}#sig:{sig}");
                let checked = claim::validate_deferral_proof(&raw_proof)?;
                ("sigillum_sig", Some(who), Some(checked), Some(parsed))
            }
            None => {
                if !interactive_tty_allowed {
                    require_interactive_human("adsertio defer")?;
                }
                ("interactive_tty", None, None, None)
            }
        };

        c.finding_state = Some("deferred_approved".to_string());
        c.deferral_ref = Some(clean_ref.clone());
        c.deferral_authority = Some(authority.to_string());
        c.deferral_proof = proof.clone();
        let bytes = c.seal().into_bytes();
        if bytes.len() as u64 > claim::MAX_CLAIM_BYTES {
            return Err(format!("claim \"{id}\" exceeds maximum size"));
        }
        if let Some(parsed) = parsed_sig {
            crate::defer_ledger::record_applied(
                store,
                id,
                &parsed.repo_id,
                &clean_ref,
                &parsed.payload_sha256,
                parsed.nonce.as_deref(),
            )?;
        }
        fsx::write_atomic(&path, &bytes, true)
            .map_err(|e| format!("claim \"{id}\" not updated: {e}"))?;

        let mut out = vec![
            ("id", Value::str(&c.id)),
            ("finding_state", Value::str("deferred_approved")),
            ("deferral_ref", Value::str(clean_ref)),
            ("deferral_authority", Value::str(authority)),
        ];
        if let Some(p) = proof {
            out.push(("deferral_proof", Value::str(p)));
        }
        if let Some(who) = principal {
            out.push(("principal", Value::str(who)));
        }
        if let Some(stamp) = &c.stamp {
            out.push(("stamp", Value::str(stamp)));
        }
        Ok(Value::obj(out))
    })
}

/// CLI entrypoint for `adsertio defer --id <claim> --ref <issue> [--sig FILE] [--payload FILE] [--project-root DIR] [--allow-home-root]`.
pub fn cli_defer(argv: &[String]) -> i32 {
    let mut id: Option<String> = None;
    let mut deferral_ref: Option<String> = None;
    let mut sig: Option<String> = None;
    let mut payload: Option<String> = None;
    let mut project_root: Option<String> = None;
    let mut allow_home_root = false;
    let mut i = 0;
    while i < argv.len() {
        let word = &argv[i];
        let Some(rest) = word.strip_prefix("--") else {
            eprintln!("unexpected argument \"{word}\"; usage: adsertio defer --id ID --ref ISSUE [--sig FILE] [--payload FILE] [--project-root DIR]");
            return 2;
        };
        let (name, inline) = match rest.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (rest, None),
        };
        if name == "allow-home-root" {
            allow_home_root = inline.as_deref() != Some("false");
            i += 1;
            continue;
        }
        let target = match name {
            "id" => &mut id,
            "ref" => &mut deferral_ref,
            "sig" => &mut sig,
            "payload" => &mut payload,
            "project-root" => &mut project_root,
            _ => {
                eprintln!(
                    "unknown flag --{name} for defer; flags: --id, --ref, --sig, --payload, --project-root, --allow-home-root"
                );
                return 2;
            }
        };
        if target.is_some() {
            eprintln!("--{name} given twice");
            return 2;
        }
        let (val, used) = match inline {
            Some(v) => (Some(v), 1),
            None => match argv.get(i + 1) {
                Some(v) if !v.starts_with("--") => (Some(v.clone()), 2),
                _ => (None, 1),
            },
        };
        let Some(v) = val else {
            eprintln!("--{name} needs a value");
            return 2;
        };
        *target = Some(v);
        i += used;
    }
    let (Some(id), Some(dref)) = (id, deferral_ref) else {
        eprintln!(
            "usage: adsertio defer --id <claim> --ref <issue> [--sig FILE] [--payload FILE] [--project-root DIR]"
        );
        return 2;
    };
    let store = match Store::open_at(project_root.as_deref(), allow_home_root) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    match defer_claim_with(
        &store,
        &id,
        &dref,
        sig.as_deref(),
        payload.as_deref(),
        false,
        None,
        None,
    ) {
        Ok(v) => {
            println!("{}", v.to_json());
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn validate_nonce(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("deferral payload `nonce` must be a non-empty token (<= 128 chars)".into());
    }
    Ok(trimmed.to_string())
}

/// Validate that a signed `adsertio-defer-v2` (or non-git legacy `v1`) payload
/// explicitly binds `claim_id`, `deferral_ref`, `repo_id`, and optional `nonce`
/// (preventing unrelated-file replay, cross-repository replay under `C1-RT-13`,
/// and post-regression replay under `C2-RT-5`).
pub(crate) fn validate_defer_payload(
    project: &Path,
    bytes: &[u8],
    expected_id: &str,
    expected_ref: &str,
) -> Result<ParsedDeferPayload, String> {
    let canon = crate::velum::stamp::canonicalise(bytes, crate::velum::stamp::Scheme::C1)
        .map_err(|e| format!("deferral payload canonicalization failed: {e}"))?;
    let payload_sha256 = crate::velum::crypto::sha256_hex(&canon);
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "deferral payload must be valid UTF-8".to_string())?;
    let trimmed = text.trim();
    if trimmed.starts_with('{') {
        let doc =
            json::parse(trimmed).map_err(|e| format!("deferral payload JSON parse error: {e}"))?;
        let is_v2 = match doc.get("schema").and_then(Value::as_str) {
            Some("adsertio-defer-v2") => true,
            Some("adsertio-defer-v1") => false,
            _ => {
                return Err(
                    "deferral payload JSON requires schema \"adsertio-defer-v2\" or \"adsertio-defer-v1\""
                        .into(),
                );
            }
        };
        let cid = doc.get("claim_id").and_then(Value::as_str);
        let dref = doc.get("deferral_ref").and_then(Value::as_str);
        if cid != Some(expected_id) || dref != Some(expected_ref) {
            return Err(format!(
                "deferral payload mismatch: expected claim_id={expected_id:?}, deferral_ref={expected_ref:?}"
            ));
        }
        let repo_id = match doc.get("repo_id") {
            None if is_v2 => return Err("adsertio-defer-v2 JSON requires \"repo_id\"".into()),
            None => None,
            Some(Value::String(s))
                if !s.trim().is_empty() && !s.chars().any(char::is_whitespace) =>
            {
                Some(s.trim())
            }
            Some(_) => return Err("deferral payload \"repo_id\" must be a non-empty token".into()),
        };
        let nonce = match doc.get("nonce") {
            None => None,
            Some(Value::String(s)) => Some(validate_nonce(s)?),
            Some(_) => return Err("deferral payload \"nonce\" must be a non-empty string".into()),
        };
        let live_repo = crate::repo_id::verify_repo_binding(project, repo_id, "adsertio-defer")?;
        return Ok(ParsedDeferPayload {
            payload_sha256,
            nonce,
            repo_id: live_repo,
        });
    }
    let mut lines = trimmed.lines().map(str::trim).filter(|l| !l.is_empty());
    let is_v2 = match lines.next() {
        Some("adsertio-defer-v2") => true,
        Some("adsertio-defer-v1") => false,
        _ => {
            return Err(
                "deferral payload must start with header \"adsertio-defer-v2\" or \"adsertio-defer-v1\" (or be a matching JSON object)"
                    .into(),
            );
        }
    };
    let (mut cid, mut dref, mut repo_id, mut nonce) = (None, None, None, None);
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            return Err(format!(
                "invalid deferral payload line {:?}",
                fsx::clip(line, 40)
            ));
        };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "claim_id" if cid.replace(v).is_some() => {
                return Err("duplicate field \"claim_id\" in deferral payload".into());
            }
            "deferral_ref" if dref.replace(v).is_some() => {
                return Err("duplicate field \"deferral_ref\" in deferral payload".into());
            }
            "repo_id" => {
                if v.is_empty() || v.chars().any(char::is_whitespace) {
                    return Err("deferral payload `repo_id` must be a non-empty token".into());
                }
                if repo_id.replace(v).is_some() {
                    return Err("duplicate field \"repo_id\" in deferral payload".into());
                }
            }
            "nonce" => {
                let checked = validate_nonce(v)?;
                if nonce.replace(checked).is_some() {
                    return Err("duplicate field \"nonce\" in deferral payload".into());
                }
            }
            "claim_id" | "deferral_ref" | "reason" => {}
            other => {
                return Err(format!(
                    "unknown field {:?} in deferral payload",
                    fsx::clip(other, 40)
                ));
            }
        }
    }
    if cid != Some(expected_id) || dref != Some(expected_ref) {
        return Err(format!(
            "deferral payload mismatch: expected claim_id={expected_id:?}, deferral_ref={expected_ref:?}"
        ));
    }
    if is_v2 && repo_id.is_none() {
        return Err("adsertio-defer-v2 payload requires `repo_id`".into());
    }
    let live_repo = crate::repo_id::verify_repo_binding(project, repo_id, "adsertio-defer")?;
    Ok(ParsedDeferPayload {
        payload_sha256,
        nonce,
        repo_id: live_repo,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_gate_blocks_agent_env_vars_and_non_tty() {
        assert!(check_human_gate_with("defer", true, &[]).is_ok());
        assert!(check_human_gate_with("defer", false, &[]).is_err());
        for (k, v) in [
            ("CLAUDECODE", "1"),
            ("CLAUDE_CODE_ENTRYPOINT", "cli"),
            ("ANTIGRAVITY_AGENT", "1"),
            ("MEM_HARNESS", "1"),
        ] {
            assert!(check_human_gate_with("defer", true, &[(k.into(), v.into())]).is_err());
        }
    }
}
