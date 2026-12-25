//! Environment and sibling-store probes for `adsertio doctor`.
//!
//! Split out of `src/doctor.rs` to keep every module under 500 executable LOC.

use crate::doctor::{absolute, Check};
use crate::fsx;
use crate::read;
use crate::verdict::{self, State};
use std::path::Path;

pub(crate) fn git_check(project: &Path) -> Check {
    match crate::fresh::head_commit_uncached(project) {
        Ok(head) => Check::pass(
            "git",
            format!("git rev-parse HEAD in {} is {head}", absolute(project).display()),
        ),
        Err(e) if e.starts_with("git is not available") => Check::fail(
            "git",
            e,
            "Install git and put it on PATH (on Windows, Git for Windows adds it). Without git, every pass that names a commit is stale.",
        ),
        Err(e) => Check::fail(
            "git",
            format!("git rev-parse HEAD in {}: {e}", absolute(project).display()),
            "Run Adsertio in a git repository with at least one commit. Without a HEAD, every Trammel or Chisel pass that names a commit is stale.",
        ),
    }
}

pub(crate) fn store_file_check(project: &Path, tool: &'static str, rel: &str) -> Check {
    let name = if tool == "trammel" {
        "trammel_store"
    } else {
        "chisel_store"
    };
    let at = if tool == "trammel" {
        crate::home::trammel(project, rel)
    } else {
        crate::home::chisel(project, rel)
    };
    if let Err(err) = at.validate() {
        return Check::fail(
            name,
            at.explain(err),
            format!(
                "Set {} to a valid local folder path (not a Windows device or trailing-dot path).",
                at.var.unwrap_or("the store path")
            ),
        );
    }
    let path = at.path.clone();
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(_) => {
            return Check::pass(
                name,
                format!(
                    "{rel} is not present: looked at {}{}",
                    path.display(),
                    match at.var {
                        Some(var) => format!(" ({var} is set)"),
                        None => String::new(),
                    }
                ),
            )
        }
    };
    let size = std::fs::metadata(&path)
        .map(|m| m.len())
        .unwrap_or(meta.len());
    if size > read::MAX_STORE_BYTES {
        return Check::fail(
            name,
            read::size_detail(rel, size, read::MAX_STORE_BYTES),
            format!("Ask {tool} to compact or prune its store until it is under 1 GiB; Adsertio reads the whole file."),
        );
    }
    let near = if size > read::MAX_STORE_BYTES / 10 * 9 {
        format!(
            ", close to the {} MiB limit",
            read::MAX_STORE_BYTES / (1024 * 1024)
        )
    } else {
        String::new()
    };
    let probe = if tool == "trammel" {
        format!("trammel:{rel}#plan-0")
    } else {
        format!("chisel:{rel}#test:adsertio-doctor-probe")
    };
    let evidence = verdict::read_evidence(project, &probe);
    let size_text = format!(
        "{rel} is {size} bytes{near}; read at {}{}",
        path.display(),
        match at.var {
            Some(var) => format!(" ({var} is set)"),
            None => String::new(),
        }
    );
    match evidence.state {
        State::Unreadable => {
            let detail = evidence.detail;
            let fix = if detail.contains("lock") {
                format!("{tool} is writing its store; retry once it has finished.")
            } else {
                format!("Let {tool} rewrite {rel} (run any {tool} command that saves it), or restore it from a backup. Adsertio never repairs another tool's store.")
            };
            Check::fail(
                name,
                format!("{size_text}; Adsertio cannot read it: {detail}"),
                fix,
            )
        }
        _ => Check::pass(name, format!("{size_text}; Adsertio can read it")),
    }
}

/// `.probatio` and the run folders in it, up to two levels down. A run
/// folder holds `results/`, `run.json`, `tally.json` or `ledger.json`.
pub(crate) fn probatio_check(project: &Path) -> Check {
    let root = project.join(".probatio");
    match std::fs::symlink_metadata(&root) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Check::fail(
                "probatio",
                ".probatio is not a folder",
                "Point Probatio's --out at a folder inside the project, and point at that folder in probatio: pointers.",
            )
        }
        Err(_) => return Check::pass("probatio", ".probatio is not present"),
    }
    let mut runs = Vec::new();
    find_runs(&root, ".probatio", 0, &mut runs);
    if runs.is_empty() {
        return Check::pass(
            "probatio",
            ".probatio is present and holds no run folder (results/, run.json, tally.json or ledger.json)",
        );
    }
    let mut bad = Vec::new();
    crate::cache::with_cache(|| {
        for run in &runs {
            let evidence = verdict::read_evidence(project, &format!("probatio:{run}"));
            if evidence.state == State::Unreadable {
                bad.push(format!("{run}: {}", evidence.detail));
            }
        }
    });
    if bad.is_empty() {
        Check::pass(
            "probatio",
            format!(
                "{} run folder(s) under .probatio, each readable: {}",
                runs.len(),
                runs.join(", ")
            ),
        )
    } else {
        Check::fail(
            "probatio",
            format!(
                "{} of {} run folder(s) cannot be read: {}",
                bad.len(),
                runs.len(),
                bad.join("; ")
            ),
            "Rerun Probatio into that folder, or delete the damaged result file it names (each result must be JSON with an outcome, and at most 64 MiB).",
        )
    }
}

const MAX_RUNS: usize = 50;

fn find_runs(dir: &Path, rel: &str, depth: usize, out: &mut Vec<String>) {
    if out.len() >= MAX_RUNS {
        return;
    }
    let is_run = ["results", "run.json", "tally.json", "ledger.json"]
        .iter()
        .any(|name| dir.join(name).exists());
    if is_run {
        out.push(rel.to_string());
        return;
    }
    if depth >= 2 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut subdirs: Vec<String> = rd
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|name| !name.starts_with('.'))
        .collect();
    subdirs.sort();
    for name in subdirs {
        find_runs(&dir.join(&name), &format!("{rel}/{name}"), depth + 1, out);
    }
}

const MAX_NOTES: usize = 2_000;

/// `.swarmnotes`, the Relatum store a `relatum:` pointer normally names, and
/// every note in it (up to [`MAX_NOTES`]), each read the way a pointer reads it.
pub(crate) fn relatum_check(project: &Path) -> Check {
    let root = project.join(".swarmnotes");
    if std::fs::symlink_metadata(&root).is_err() {
        return Check::pass("relatum", ".swarmnotes is not present");
    }
    let resolved = match fsx::project_file(project, ".swarmnotes") {
        Ok(resolved) => resolved,
        Err(e) => {
            return Check::fail(
                "relatum",
                format!(".swarmnotes cannot be read: {e}"),
                "Keep the Relatum store as a real folder inside the project; a symlink out of the project is refused.",
            )
        }
    };
    if !resolved.is_dir() {
        return Check::fail(
            "relatum",
            ".swarmnotes is not a folder",
            "Run relatum init in the project folder so .swarmnotes is the Relatum store.",
        );
    }
    let mut ids = Vec::new();
    find_notes(&resolved, "", &mut ids);
    let capped = if ids.len() >= MAX_NOTES {
        format!(" (the first {MAX_NOTES} checked)")
    } else {
        String::new()
    };
    let mut bad = Vec::new();
    let (mut active, mut draft, mut superseded) = (0, 0, 0);
    for id in &ids {
        let evidence = verdict::read_evidence(project, &format!("relatum:.swarmnotes#{id}"));
        match evidence.state {
            State::Pass => active += 1,
            State::Inconclusive => draft += 1,
            State::Fail => superseded += 1,
            _ => bad.push(format!("{id}: {}", evidence.detail)),
        }
    }
    if bad.is_empty() {
        return Check::pass(
            "relatum",
            format!(
                ".swarmnotes is present and Adsertio can read its {} note(s){capped}: {active} active, {draft} draft, {superseded} superseded",
                ids.len()
            ),
        );
    }
    let shown: Vec<&str> = bad.iter().take(5).map(String::as_str).collect();
    let more = bad.len() - shown.len();
    let tail = if more > 0 {
        format!(" (and {more} more)")
    } else {
        String::new()
    };
    Check::fail(
        "relatum",
        format!(
            "{} of {} note(s) under .swarmnotes cannot be read{capped}: {}{tail}",
            bad.len(),
            ids.len(),
            shown.join("; ")
        ),
        "Repair the frontmatter of each note named (relatum check lists the problems), or move it out of .swarmnotes. Adsertio never edits a Relatum note.",
    )
}

fn find_notes(dir: &Path, prefix: &str, out: &mut Vec<String>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<(String, bool)> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_str()?.to_string();
            let is_dir = e.file_type().ok()?.is_dir();
            (!name.starts_with('.')).then_some((name, is_dir))
        })
        .collect();
    entries.sort();
    for (name, is_dir) in entries {
        if out.len() >= MAX_NOTES {
            return;
        }
        if is_dir {
            find_notes(&dir.join(&name), &format!("{prefix}{name}/"), out);
        } else if let Some(stem) = name.strip_suffix(".md") {
            let id = format!("{prefix}{stem}");
            if crate::selector::note_id(&id) {
                out.push(id);
            }
        }
    }
}

pub(crate) fn signers_check(project: &Path) -> Check {
    let (signers_path, state) = crate::trust::inspect_user_signers();
    let verifier = crate::trust::system_ssh_keygen();
    let legacy_note = if crate::trust::legacy_project_signers_exists(project) {
        format!(
            "; {}",
            crate::trust::legacy_project_signers_note(signers_path.as_deref())
        )
    } else {
        String::new()
    };
    let verifier_text = match &verifier {
        Some(v) => format!("verifier {}", v.display()),
        None => "system ssh-keygen not found".to_string(),
    };
    match state {
        crate::trust::SignersState::Present => {
            let path = signers_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            Check::pass(
                "signers",
                format!("signers file {path} is present ({verifier_text}){legacy_note}"),
            )
        }
        crate::trust::SignersState::Missing => {
            let path = signers_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "~/.config/sigillum/allowed_signers".to_string());
            Check::pass(
                "signers",
                format!("signers file {path} is not present yet ({verifier_text}){legacy_note}"),
            )
        }
        crate::trust::SignersState::Unusable(why) => Check::fail(
            "signers",
            format!("signers file is unusable: {why} ({verifier_text}){legacy_note}"),
            "Make ~/.config/sigillum/allowed_signers a readable regular file (not a symbolic link) in OpenSSH allowed_signers format.",
        ),
    }
}

pub(crate) fn binaries_check() -> Check {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            return Check::fail(
                "binaries",
                format!("cannot find this program's path: {e}"),
                "Run adsertio by its full path, or put the folder holding adsertio and adsertio-mcp on PATH.",
            )
        }
    };
    let dir = exe.parent().map(Path::to_path_buf).unwrap_or_default();
    let suffix = std::env::consts::EXE_SUFFIX;
    let missing: Vec<String> = ["adsertio", "adsertio-mcp"]
        .iter()
        .map(|name| format!("{name}{suffix}"))
        .filter(|name| !dir.join(name).is_file())
        .collect();
    if missing.is_empty() {
        Check::pass(
            "binaries",
            format!(
                "adsertio{suffix} and adsertio-mcp{suffix} are both in {}",
                dir.display()
            ),
        )
    } else {
        Check::fail(
            "binaries",
            format!("{} not found in {}", missing.join(" and "), dir.display()),
            "Copy both programs from the release archive into the same folder, or point the MCP config's command at the full path of adsertio-mcp (or run adsertio mcp).",
        )
    }
}
