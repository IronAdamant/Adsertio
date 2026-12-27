//! `adsertio doctor`: read-only diagnostics for the store, git, and the
//! evidence stores, each check with a `fix` sentence when it fails.
//!
//! Environment and sibling-store probes live in `src/doctor_probes.rs` so
//! every module stays under 500 executable LOC.

use crate::doctor_probes::{
    binaries_check, git_check, probatio_check, relatum_check, signers_check, store_file_check,
};
use crate::fsx;
use crate::json::Value;
use crate::store::Store;
use std::path::{Path, PathBuf};

/// One line of the report.
pub(crate) struct Check {
    name: &'static str,
    ok: bool,
    detail: String,
    fix: Option<String>,
}

impl Check {
    pub(crate) fn pass(name: &'static str, detail: impl Into<String>) -> Check {
        Check {
            name,
            ok: true,
            detail: detail.into(),
            fix: None,
        }
    }

    pub(crate) fn fail(
        name: &'static str,
        detail: impl Into<String>,
        fix: impl Into<String>,
    ) -> Check {
        Check {
            name,
            ok: false,
            detail: detail.into(),
            fix: Some(fix.into()),
        }
    }

    fn to_value(&self) -> Value {
        Value::obj(vec![
            ("name", Value::str(self.name)),
            ("ok", Value::Bool(self.ok)),
            ("detail", Value::str(self.detail.as_str())),
            (
                "fix",
                match &self.fix {
                    Some(fix) => Value::str(fix.as_str()),
                    None => Value::Null,
                },
            ),
        ])
    }
}

/// The longest name Adsertio writes in the claims folder: a temp file for a
/// 64-byte id, `.<id>.md.tmp-<pid>-<n>`, with a 10-digit pid and a 20-digit
/// counter.
pub const LONGEST_NAME: usize = 1 + 64 + 3 + 5 + 10 + 1 + 20;

/// Windows `MAX_PATH` is 260 UTF-16 units, the last one the terminating NUL.
pub const MAX_PATH: usize = 260;

/// A path this close to `MAX_PATH` gets a warning in the detail.
const PATH_MARGIN: usize = 40;

pub fn run(fix: bool) -> Value {
    run_at(fix, None, false)
}

pub fn run_at(fix: bool, project_root: Option<&str>, allow_home_root: bool) -> Value {
    let mut checks = Vec::new();
    let mut fixed: Vec<String> = Vec::new();
    checks.push(Check::pass(
        "version",
        format!(
            "adsertio {} on {}-{} ({})",
            crate::VERSION,
            std::env::consts::OS,
            std::env::consts::ARCH,
            std::env::consts::FAMILY
        ),
    ));
    let store = store_check(&mut checks, project_root, allow_home_root);
    let project = match &store {
        Some(store) => Some(store.project.clone()),
        None => validated_fallback_project(project_root, allow_home_root),
    };
    let mut drifted: Vec<String> = Vec::new();
    if let Some(store) = &store {
        let dir = store.claims_dir();
        if fix {
            fixed = fsx::clear_abandoned(&dir);
        }
        checks.push(writable_check(&dir));
        let (claims_res, claim_drifted) = claims_check(store);
        drifted = claim_drifted;
        checks.push(claims_res);
        checks.push(leftovers_check(&dir, fix));
        if cfg!(windows) {
            checks.push(path_length_check(&absolute(&dir)));
        }
        checks.push(file_system_check(&absolute(&store.dir)));
    }
    if let Some(project) = project {
        checks.push(git_check(&project));
        crate::cache::with_cache(|| {
            checks.push(store_file_check(&project, "trammel", ".trammel/store"));
            checks.push(store_file_check(&project, "chisel", ".chisel/store"));
        });
        checks.push(probatio_check(&project));
        checks.push(relatum_check(&project));
        checks.push(signers_check(&project));
    }
    checks.push(binaries_check());
    let ok = checks.iter().all(|c| c.ok);
    let mut out = vec![("ok", Value::Bool(ok))];
    if !drifted.is_empty() {
        out.push((
            "drifted",
            Value::Array(drifted.into_iter().map(Value::String).collect()),
        ));
    }
    out.push((
        "checks",
        Value::Array(checks.iter().map(Check::to_value).collect()),
    ));
    if fix {
        out.push((
            "fixed",
            Value::Array(fixed.into_iter().map(Value::String).collect()),
        ));
    }
    Value::obj(out)
}

/// Only allow fallback project probes when the candidate root passes
/// `velum::root::validate_root_path` and is a real directory; short-circuit
/// probes on Windows device paths (`\\?\CON`), `$HOME`, or filesystem roots.
fn validated_fallback_project(
    project_root: Option<&str>,
    allow_home_root: bool,
) -> Option<PathBuf> {
    crate::store::resolve_root(project_root, allow_home_root).ok()
}

pub(crate) fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

fn store_check(
    checks: &mut Vec<Check>,
    project_root: Option<&str>,
    allow_home_root: bool,
) -> Option<Store> {
    let from_env = project_root
        .is_none()
        .then(|| std::env::var_os("ADSERTIO_DIR"))
        .flatten();
    let source = match (&from_env, project_root) {
        (_, Some(pr)) => format!("project_root is {pr}"),
        (Some(dir), None) => format!("ADSERTIO_DIR is {}", Path::new(dir).display()),
        (None, None) => {
            "ADSERTIO_DIR is not set; found by walking up from the working folder".into()
        }
    };
    let store = match Store::open_at(project_root, allow_home_root) {
        Ok(store) => store,
        Err(e) => {
            let fix = if from_env.is_some() {
                "Set ADSERTIO_DIR to the project's .adsertio folder (an absolute path), or unset it and run adsertio from inside the project. Run adsertio init in the project folder if there is no store yet."
            } else {
                "Run adsertio init in the project folder, or set ADSERTIO_DIR to the absolute path of the project's .adsertio folder (the MCP server needs this when the host starts it elsewhere)."
            };
            checks.push(Check::fail("store", format!("{e}. {source}"), fix));
            return None;
        }
    };
    if let Err(e) = crate::store::claims_ready(&store, false) {
        checks.push(Check::fail(
            "store",
            format!("{}: {e}. {source}", store.dir.display()),
            "Run adsertio init in the project folder so .adsertio/claims is a real folder.",
        ));
        return None;
    }
    checks.push(Check::pass(
        "store",
        format!(
            "{} (project {}). {source}",
            absolute(&store.dir).display(),
            absolute(&store.project).display()
        ),
    ));
    Some(store)
}

fn writable_check(dir: &Path) -> Check {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or_default();
    let probe = dir.join(format!(".doctor.tmp-{}-{nanos}", std::process::id()));
    match fsx::write_atomic(&probe, b"adsertio doctor probe\n", false) {
        Ok(()) => match std::fs::remove_file(&probe) {
            Ok(()) => Check::pass(
                "store_writable",
                format!(
                    "wrote and removed a probe file in {} the way a new claim is written",
                    dir.display()
                ),
            ),
            Err(e) => Check::fail(
                "store_writable",
                format!("wrote {} but could not remove it: {e}", probe.display()),
                "Check that nothing (an antivirus scanner, a sync client) holds files open in .adsertio/claims, then run adsertio doctor --fix.",
            ),
        },
        Err(e) => Check::fail(
            "store_writable",
            format!("cannot write a new file in {}: {e}", dir.display()),
            "Give your user write access to .adsertio/claims. New claims are hard-linked into place, so the folder must be on a disk that supports hard links (NTFS, APFS, ext4), not FAT, exFAT or some network shares.",
        ),
    }
}

fn claims_check(store: &Store) -> (Check, Vec<String>) {
    match crate::tools::claim_problems(store, false, true) {
        Ok(found)
            if found.problems.is_empty()
                && found.drifted.is_empty()
                && found.warnings.is_empty() =>
        {
            (
                Check::pass("claims", format!("{} claims, none damaged", found.claims)),
                Vec::new(),
            )
        }
        Ok(found) if found.problems.is_empty() && found.drifted.is_empty() => {
            let shown: Vec<&str> = found.warnings.iter().take(5).map(String::as_str).collect();
            let more = found.warnings.len().saturating_sub(shown.len());
            let tail = if more > 0 {
                format!(" (and {more} more)")
            } else {
                String::new()
            };
            (
                Check::pass(
                    "claims",
                    format!(
                        "{} claims, none damaged; {} warning(s): {}{tail}",
                        found.claims,
                        found.warnings.len(),
                        shown.join("; ")
                    ),
                ),
                Vec::new(),
            )
        }
        Ok(found) if found.problems.is_empty() => {
            let drifted_refs: Vec<&str> = found.drifted.iter().map(String::as_str).collect();
            let shown: Vec<&str> = found.warnings.iter().take(5).map(String::as_str).collect();
            let more = found.warnings.len().saturating_sub(shown.len());
            let tail = if more > 0 {
                format!(" (and {more} more)")
            } else {
                String::new()
            };
            (
                Check::fail(
                    "claims",
                    format!(
                        "{} claims; {} drifted ({}): {}{tail}",
                        found.claims,
                        found.drifted.len(),
                        clip_list(&drifted_refs),
                        shown.join("; ")
                    ),
                    "Inspect drifted claims with adsertio check, then repair or recreate them via adsertio claim (Adsertio refuses to launder externally edited or unstamped claims).",
                ),
                found.drifted,
            )
        }
        Ok(found) => {
            let shown: Vec<&str> = found.problems.iter().take(5).map(String::as_str).collect();
            let more = found.problems.len().saturating_sub(shown.len());
            let tail = if more > 0 {
                format!(" (and {more} more)")
            } else {
                String::new()
            };
            let drift_note = if found.drifted.is_empty() {
                String::new()
            } else {
                let refs: Vec<&str> = found.drifted.iter().map(String::as_str).collect();
                format!("; {} drifted ({})", found.drifted.len(), clip_list(&refs))
            };
            let fix = if found.drifted.is_empty() {
                "Repair each file named, or move it out of .adsertio/claims. Adsertio never skips a damaged claim; adsertio check lists every problem."
            } else {
                "Repair each damaged file named, inspect drifted claims with adsertio check, and recreate drifted claims via adsertio claim. Adsertio never skips a damaged claim or launders a drifted stamp."
            };
            (
                Check::fail(
                    "claims",
                    format!(
                        "{} claims; {} problem(s): {}{tail}{drift_note}",
                        found.claims,
                        found.problems.len(),
                        shown.join(" ")
                    ),
                    fix,
                ),
                found.drifted,
            )
        }
        Err(e) => (
            Check::fail(
                "claims",
                e,
                "Repair the claim file named (its frontmatter must have summary, author and created), or move it out of .adsertio/claims. Adsertio never skips or resets a damaged claim.",
            ),
            Vec::new(),
        ),
    }
}

fn leftovers_check(dir: &Path, fixed: bool) -> Check {
    let files = fsx::work_files(dir);
    let dead: Vec<&str> = files
        .iter()
        .filter(|(_, abandoned)| *abandoned)
        .map(|(name, _)| name.as_str())
        .collect();
    let live: Vec<&str> = files
        .iter()
        .filter(|(_, abandoned)| !*abandoned)
        .map(|(name, _)| name.as_str())
        .collect();
    let live_note = if live.is_empty() {
        String::new()
    } else {
        format!(
            "; temp files under an hour old, which a writer may still own, left alone: {}",
            clip_list(&live)
        )
    };
    if dead.is_empty() {
        let done = if fixed { " after --fix" } else { "" };
        return Check::pass(
            "leftover_files",
            format!(
                "no temp file over an hour old and no lock file from Adsertio 1.3{done}{live_note}"
            ),
        );
    }
    Check::fail(
        "leftover_files",
        format!(
            "{} file(s) to remove, temp files over an hour old or lock files from Adsertio 1.3 (which block nothing): {}{live_note}",
            dead.len(),
            clip_list(&dead)
        ),
        "Run adsertio doctor --fix (or adsertio check) to remove them. The lock files in .adsertio/locks are kept, and a temp file under an hour old is never removed.",
    )
}

fn clip_list(names: &[&str]) -> String {
    let shown: Vec<&str> = names.iter().take(10).copied().collect();
    if names.len() > shown.len() {
        format!(
            "{} (and {} more)",
            shown.join(", "),
            names.len() - shown.len()
        )
    } else {
        shown.join(", ")
    }
}

/// The claims folder path length against Windows `MAX_PATH`, counting the
/// longest file name Adsertio writes there. `chars` is the folder path in
/// UTF-16 units.
pub fn path_length(chars: usize) -> (bool, String) {
    let longest = chars + 1 + LONGEST_NAME;
    if longest >= MAX_PATH {
        (
            false,
            format!(
                "the claims folder path is {chars} characters, so the longest file Adsertio writes there is {longest}, over the Windows limit of {} (MAX_PATH)",
                MAX_PATH - 1
            ),
        )
    } else if longest + PATH_MARGIN >= MAX_PATH {
        (
            true,
            format!(
                "the claims folder path is {chars} characters; the longest file Adsertio writes there is {longest}, close to the Windows limit of {}",
                MAX_PATH - 1
            ),
        )
    } else {
        (
            true,
            format!(
                "the claims folder path is {chars} characters; the longest file Adsertio writes there is {longest}, under the Windows limit of {}",
                MAX_PATH - 1
            ),
        )
    }
}

fn path_length_check(dir: &Path) -> Check {
    let text = dir.as_os_str().to_string_lossy();
    if text.starts_with(r"\\?\") {
        return Check::pass(
            "path_length",
            "the store path uses the \\\\?\\ prefix, which has no MAX_PATH limit",
        );
    }
    let (ok, detail) = path_length(text.encode_utf16().count());
    if ok {
        Check::pass("path_length", detail)
    } else {
        Check::fail(
            "path_length",
            detail,
            "Move the project to a shorter path (for example C:\\src\\name), or turn on Windows long paths (LongPathsEnabled in the registry, or the group policy Enable Win32 long paths).",
        )
    }
}

fn file_system_check(dir: &Path) -> Check {
    match crate::oslock::network_fs(dir) {
        Some(kind) => Check {
            name: "file_system",
            ok: true,
            detail: format!(
                "{} is on a network file system ({kind}); file locks there may be emulated or not shared between machines, so two attaches on different machines could both get the lock",
                dir.display()
            ),
            fix: Some("Keep the project on a local disk, or let only one machine write claims to it.".into()),
        },
        None => Check::pass(
            "file_system",
            "the store is on a local file system, or this platform cannot tell: attach locks are reliable",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_length_flags_long_store_paths() {
        assert!(path_length(40).0);
        assert!(path_length(40).1.contains("under"));
        assert!(path_length(MAX_PATH - LONGEST_NAME - 20)
            .1
            .contains("close to"));
        assert!(!path_length(MAX_PATH - LONGEST_NAME).0);
        assert!(!path_length(300).0);
    }
}
