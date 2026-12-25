//! Store check (`adsertio check`), `adsertio_ingest_report`,
//! `adsertio_doctor`, and `adsertio_guide` handlers split out of `src/tools.rs`.

use crate::claim;
use crate::fsx;
use crate::json::Value;
use crate::path_guard::is_symlink_or_reparse;
use crate::store::Store;
use crate::tool::Args;
use crate::verdict;

pub(crate) fn ingest_report(a: &Args) -> Result<Value, String> {
    let file = a.str("file").ok_or("missing required argument: file")?;
    let res = crate::ingest::ingest_file_with(
        file,
        a.str("author"),
        false,
        a.str("project_root"),
        a.bool("allow_home_root") == Some(true),
    )?;
    Ok(res.to_value())
}

pub(crate) fn doctor(a: &Args) -> Result<Value, String> {
    let out = crate::doctor::run_at(
        a.bool("fix") == Some(true),
        a.str("project_root"),
        a.bool("allow_home_root") == Some(true),
    );
    Ok(crate::defer::shape_compact(
        out,
        a.bool("verbose") == Some(true),
    ))
}

pub fn store_check() -> Result<Value, String> {
    store_check_at(None, false)
}

pub fn store_check_at(project_root: Option<&str>, allow_home_root: bool) -> Result<Value, String> {
    let store = Store::open_at(project_root, allow_home_root)?;
    crate::store::claims_ready(&store, false)?;
    let found = claim_problems(&store, true, true)?;
    if !found.problems.is_empty() {
        return Err(found.problems.join("\n"));
    }
    Ok(Value::obj(vec![
        ("ok", Value::Bool(true)),
        ("claims", Value::uint(found.claims as u64)),
        (
            "stray_temp_files",
            Value::Array(found.strays.into_iter().map(Value::String).collect()),
        ),
        (
            "warnings",
            Value::Array(found.warnings.into_iter().map(Value::String).collect()),
        ),
        (
            "drifted",
            Value::Array(found.drifted.into_iter().map(Value::String).collect()),
        ),
    ]))
}

/// What `check` finds in the claims folder.
pub struct Findings {
    pub claims: usize,
    pub problems: Vec<String>,
    /// Non-fatal warnings: preserved unknown keys and drifted stamps.
    pub warnings: Vec<String>,
    /// Claim ids whose file content no longer matches their stored `stamp`.
    pub drifted: Vec<String>,
    /// Temp files still there after the sweep (younger than an hour, or all
    /// of them when `clean` is false).
    pub strays: Vec<String>,
}

/// The claim checks `check` and `doctor` share.
pub fn claim_problems(store: &Store, clean: bool, evidence: bool) -> Result<Findings, String> {
    let mut problems = Vec::new();
    let mut warnings = Vec::new();
    let mut drifted = Vec::new();
    let mut strays = Vec::new();
    let dir = store.claims_dir();
    if clean {
        fsx::clear_abandoned(&dir);
    }
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if fsx::is_old_lock(&name) || fsx::is_os_file(&name) {
                continue;
            }
            if fsx::is_work_file(&name) {
                strays.push(name);
                continue;
            }
            let slug = name.strip_suffix(".md");
            let meta = std::fs::symlink_metadata(entry.path()).ok();
            if meta.as_ref().is_some_and(is_symlink_or_reparse) {
                problems.push(format!(
                    ".adsertio/claims/{name} is a symlink, which is not followed. Make it a real <id>.md file. It is left out of adsertio_view and adsertio_ls."
                ));
                continue;
            }
            let file = meta.is_some_and(|m| m.is_file());
            if !file || slug.is_none_or(|id| !fsx::valid_slug(id)) {
                problems.push(format!(
                    ".adsertio/claims/{name} is not a claim file. Use a slug id ending in .md. It is left out of adsertio_ls."
                ));
            }
        }
    }
    strays.sort();
    let claims = claim::load_all_with(store, clean)?;
    for claim in &claims {
        if !crate::fresh::valid_created(&claim.created) {
            problems.push(format!(
                "claim \"{}\" created time \"{}\" must be YYYY-MM-DDTHH:MM:SSZ",
                claim.id, claim.created
            ));
        }
        warnings.extend(claim::extra_warnings(claim));
        if claim.drifted {
            drifted.push(claim.id.clone());
            let why = if claim.stamp.is_none() {
                "missing stamp"
            } else {
                "stamp mismatch"
            };
            warnings.push(format!(
                "claim {}: drifted (edited outside adsertio; {why})",
                claim.id
            ));
        }
    }
    if crate::trust::legacy_project_signers_exists(&store.project) {
        let signers = crate::trust::signers_file();
        warnings.push(crate::trust::legacy_project_signers_note(
            signers.as_deref(),
        ));
    }
    if evidence {
        let project = store.project.clone();
        crate::cache::with_cache(|| {
            for claim in &claims {
                for pointer in &claim.evidence {
                    let evidence = verdict::read_evidence(&project, pointer);
                    if evidence.malformed {
                        problems.push(format!(
                            "claim \"{}\" pointer {} has a malformed timestamp or commit",
                            claim.id, evidence.pointer
                        ));
                    }
                }
            }
        });
    }
    Ok(Findings {
        claims: claims.len(),
        problems,
        warnings,
        drifted,
        strays,
    })
}

pub(crate) fn guide(a: &Args) -> Result<Value, String> {
    let out = Value::obj(vec![
        (
            "verdict",
            Value::str(
                "verified: every pointer passed (>=1). refuted: any pointer failed. unverified: anything else. Computed by adsertio_view, never stored.",
            ),
        ),
        (
            "writes",
            Value::str(
                "Record all claims in one call with claims:[{summary,evidence,...}]; attach in one call with items:[{id,evidence,finding_state}].",
            ),
        ),
        (
            "after_compaction",
            Value::str(
                "Call adsertio_view with states [\"unverified\", \"refuted\"] and compact true for open claims, then inspect specific ids. Never repeat verdicts from memory.",
            ),
        ),
        (
            "stale_after_commit",
            Value::str(
                "Passes tied to HEAD's commit or tree stay fresh; commit drift turns passes stale unless tested tree matches HEAD.",
            ),
        ),
        (
            "findings",
            Value::str(
                "severity: p0/p1/p2; finding_state: open/resolved/partial/regressed/disproven. p0/p1 disproven needs HEAD receipt or independent sig (principal != author). p2 deferred_approved is CLI-only (`adsertio defer --id <claim> --ref <issue>`) and checked by `adsertio view --gate-keep`. source: smuggled_coordinator_prompt tags coordinator shortcuts.",
            ),
        ),
        (
            "adapters",
            Value::str(
                "Passive disk-only adapters (never spawning tools except OS ssh-keygen/git): trammel (incl. Schema v2 host_checks), chisel (incl. runner-gate), probatio, relatum, sigillum (incl. spec-lock, allowlist), attestation (Law G2/G4/G7), proof-cite, praxis (Law G7), certum, limes, bilanx. Use adsertio_attach to add pointers.",
            ),
        ),
        (
            "selectors",
            Value::Array(crate::selector::SHAPES.iter().map(|s| Value::str(*s)).collect()),
        ),
    ]);
    Ok(crate::defer::shape_compact(
        out,
        a.bool("verbose") == Some(true),
    ))
}
