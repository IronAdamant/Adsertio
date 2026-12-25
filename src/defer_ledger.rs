//! Anti-replay ledger for signed `adsertio-defer-v2` P2 deferral tokens
//! (`C2-RT-5`, `MR2-S-3`, `MR2-L-9`).
//!
//! Mirrors append-only JSONL records to BOTH the store ledger
//! (`.adsertio/applied-deferrals.jsonl` or `$ADSERTIO_DIR/applied-deferrals.jsonl`)
//! AND a trusted OS-home user-local external ledger
//! (`<os_home>/AppData/Local/adsertio/applied-deferrals/<sha256(repo_id)>.jsonl`
//! on Windows / `<os_home>/.local/state/adsertio/applied-deferrals/<sha256(repo_id)>.jsonl`
//! on Unix, derived strictly via Win32 `GetUserProfileDirectoryW` / Unix `getpwuid`).
//! Dropping an empty in-repo `.adsertio/applied-deferrals.jsonl` can never shadow
//! externalized ledgers, and active deferrals without a matching `applied` ledger
//! record fail closed.

use crate::fsx;
use crate::json::{self, Value};
use crate::path_guard::is_symlink_or_reparse;
use crate::store::Store;
use crate::trust;
use crate::velum::{crypto, root as velum_root};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

const LEDGER_FILE: &str = "applied-deferrals.jsonl";
const LEDGER_LOCK_ID: &str = "__applied_deferrals";
const MAX_LEDGER_BYTES: u64 = 4 * 1024 * 1024;

struct LedgerEntry {
    event: String,
    claim_id: String,
    payload_sha256: Option<String>,
    nonce: Option<String>,
    generation: u64,
}

struct LedgerCheck {
    applied_gen: Option<u64>,
    max_reopened_gen: u64,
}

/// Resolve a trusted user-local state subdirectory strictly from the OS account
/// home directory (`<os_home>/AppData/Local/<tool>/<subdir>` on Windows,
/// `<os_home>/.local/state/<tool>/<subdir>` on Unix), ignoring caller env vars
/// and refusing symlinks/reparse points on every directory segment.
pub(crate) fn os_home_state_dir(tool: &str, subdir: &str) -> Result<PathBuf, String> {
    let home = trust::os_home_dir().ok_or_else(|| {
        format!("cannot resolve OS account home directory for {tool} external ledger")
    })?;
    #[cfg(windows)]
    let dir = trust::plain_path(&home)
        .join("AppData")
        .join("Local")
        .join(tool)
        .join(subdir);
    #[cfg(not(windows))]
    let dir = home.join(".local").join("state").join(tool).join(subdir);
    check_safe_dir_chain(&dir, false)?;
    Ok(dir)
}

/// Resolve the OS-home externalized deferral anti-replay ledger path for `project`.
pub fn external_deferral_ledger_path(project: &Path) -> Result<PathBuf, String> {
    let repo_id = crate::repo_id::repo_identity(project);
    external_deferral_ledger_for_repo(&repo_id)
}

fn external_deferral_ledger_for_repo(repo_id: &str) -> Result<PathBuf, String> {
    let dir = os_home_state_dir("adsertio", "applied-deferrals")?;
    let key = crypto::sha256_hex(repo_id.as_bytes());
    Ok(dir.join(format!("{key}.jsonl")))
}

/// Validate every segment of `dir` has no symlinks/reparse points, creating
/// missing leaf directories when `create_missing` is true.
pub(crate) fn check_safe_dir_chain(dir: &Path, create_missing: bool) -> Result<(), String> {
    let raw = dir.to_string_lossy();
    if raw.chars().any(|c| c.is_ascii_control()) || velum_root::is_windows_device_path(&raw) {
        return Err(format!(
            "unsafe external ledger directory path rejected: {}",
            dir.display()
        ));
    }
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err("unsafe external ledger directory contains `..`".into());
            }
            Component::Normal(seg) => {
                if seg.to_string_lossy().contains(':') {
                    return Err("unsafe external ledger directory contains `:`".into());
                }
                cur.push(seg);
                #[cfg(target_os = "macos")]
                if matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc")) {
                    continue;
                }
                match fs::symlink_metadata(&cur) {
                    Ok(m) if is_symlink_or_reparse(&m) => {
                        return Err(format!(
                            "external ledger path {} is a symbolic link or reparse point; refusing to follow it",
                            cur.display()
                        ));
                    }
                    Ok(m) if !m.is_dir() => {
                        return Err(format!(
                            "external ledger path {} is not a directory",
                            cur.display()
                        ));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        if !create_missing {
                            break;
                        }
                        match fs::create_dir(&cur) {
                            Ok(()) => {}
                            Err(ce) if ce.kind() == io::ErrorKind::AlreadyExists => {}
                            Err(ce) => {
                                return Err(format!(
                                    "cannot create external ledger dir {}: {ce}",
                                    cur.display()
                                ));
                            }
                        }
                        let meta = fs::symlink_metadata(&cur).map_err(|se| {
                            format!("cannot verify external ledger dir {}: {se}", cur.display())
                        })?;
                        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                            return Err(format!(
                                "external ledger path {} is a symbolic link or non-directory",
                                cur.display()
                            ));
                        }
                    }
                    Err(e) => {
                        return Err(format!(
                            "cannot stat external ledger path {}: {e}",
                            cur.display()
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn adsertio_dir_ledger_path() -> Option<PathBuf> {
    let raw = std::env::var_os("ADSERTIO_DIR")?;
    let s = raw.to_string_lossy();
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    let p = PathBuf::from(t);
    let abs = if p.is_absolute() {
        p
    } else {
        std::env::current_dir().ok()?.join(p)
    };
    Some(trust::plain_path(&abs).join(LEDGER_FILE))
}

fn same_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| {
        let mut s = velum_root::normalize_separators(&trust::plain_path(p));
        if cfg!(windows) {
            s.make_ascii_lowercase();
        }
        s
    };
    norm(a) == norm(b)
}

fn read_ledger_raw(path: &Path) -> Result<Option<String>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "cannot stat deferral ledger {}: {e}",
                path.display()
            ));
        }
        Ok(meta) if is_symlink_or_reparse(&meta) => {
            return Err(format!(
                "deferral ledger {} is a symlink or reparse point; refusing to follow it",
                path.display()
            ));
        }
        Ok(meta) if !meta.is_file() => {
            return Err(format!(
                "deferral ledger {} is not a regular file",
                path.display()
            ));
        }
        Ok(meta) if meta.len() > MAX_LEDGER_BYTES => {
            return Err(format!(
                "deferral ledger {} exceeds maximum size",
                path.display()
            ));
        }
        Ok(_) => {}
    }
    let bytes = fs::read(path)
        .map_err(|e| format!("cannot read deferral ledger {}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_LEDGER_BYTES {
        return Err(format!(
            "deferral ledger {} exceeds maximum size",
            path.display()
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("deferral ledger {} is not valid UTF-8", path.display()))?;
    Ok(Some(text))
}

fn parse_entries(raw: &str) -> Result<Vec<LedgerEntry>, String> {
    let mut entries = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let doc = json::parse(trimmed)
            .map_err(|e| format!("corrupt deferral ledger line {}: {e}", idx + 1))?;
        let event = doc
            .get("event")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("deferral ledger line {} missing event", idx + 1))?
            .to_string();
        let claim_id = doc
            .get("claim_id")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("deferral ledger line {} missing claim_id", idx + 1))?
            .to_string();
        let generation = doc
            .get("generation")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("deferral ledger line {} missing generation", idx + 1))?;
        let payload_sha256 = doc
            .get("payload_sha256")
            .and_then(Value::as_str)
            .map(String::from);
        let nonce = doc.get("nonce").and_then(Value::as_str).map(String::from);
        entries.push(LedgerEntry {
            event,
            claim_id,
            payload_sha256,
            nonce,
            generation,
        });
    }
    Ok(entries)
}

fn max_generation_for(entries: &[LedgerEntry], claim_id: &str) -> u64 {
    entries
        .iter()
        .filter(|e| e.claim_id == claim_id)
        .map(|e| e.generation)
        .max()
        .unwrap_or(0)
}

fn ensure_not_replayed(
    entries: &[LedgerEntry],
    payload_sha256: &str,
    nonce: Option<&str>,
) -> Result<(), String> {
    for entry in entries {
        if entry.event != "applied" {
            continue;
        }
        if entry.payload_sha256.as_deref() == Some(payload_sha256) {
            return Err(format!(
                "deferral token replay rejected: payload digest {payload_sha256} was already applied"
            ));
        }
        if let Some(want_nonce) = nonce {
            if entry.nonce.as_deref() == Some(want_nonce) {
                return Err(format!(
                    "deferral token replay rejected: nonce {:?} was already used",
                    fsx::clip(want_nonce, 40)
                ));
            }
        }
    }
    Ok(())
}

fn append_jsonl_atomic(path: &Path, mut existing: String, line: &str) -> Result<(), String> {
    if fs::symlink_metadata(path).is_ok_and(|m| is_symlink_or_reparse(&m)) {
        return Err(format!(
            "deferral ledger {} is a symlink or reparse point; refusing to write",
            path.display()
        ));
    }
    if !existing.is_empty() && !existing.ends_with('\n') {
        existing.push('\n');
    }
    existing.push_str(line);
    existing.push('\n');
    fsx::write_atomic(path, existing.as_bytes(), true)
        .map_err(|e| format!("cannot update deferral ledger {}: {e}", path.display()))
}

/// Atomically check and record an applied signed deferral token across BOTH
/// the OS-home externalized ledger and the store ledger. Rejects any replayed
/// payload digest or reused `nonce` even if `.adsertio/applied-deferrals.jsonl`
/// was deleted or replaced with an empty file.
pub(crate) fn record_applied(
    store: &Store,
    claim_id: &str,
    repo_id: &str,
    deferral_ref: &str,
    payload_sha256: &str,
    nonce: Option<&str>,
) -> Result<(), String> {
    let lock = store.attach_lock(LEDGER_LOCK_ID)?;
    fsx::with_claim_lock(&lock, || {
        let store_path = store.dir.join(LEDGER_FILE);
        let ext_path = external_deferral_ledger_for_repo(repo_id)?;
        let ext_dir = ext_path
            .parent()
            .ok_or("external deferral ledger missing parent dir")?;

        let ext_raw = read_ledger_raw(&ext_path)?.unwrap_or_default();
        let store_raw = read_ledger_raw(&store_path)?.unwrap_or_default();
        let ext_entries = parse_entries(&ext_raw)?;
        let store_entries = parse_entries(&store_raw)?;
        ensure_not_replayed(&ext_entries, payload_sha256, nonce)?;
        ensure_not_replayed(&store_entries, payload_sha256, nonce)?;

        let local_path = store.project.join(".adsertio").join(LEDGER_FILE);
        let mut max_gen = max_generation_for(&ext_entries, claim_id)
            .max(max_generation_for(&store_entries, claim_id));
        if !same_path(&local_path, &store_path) {
            if let Some(loc_raw) = read_ledger_raw(&local_path)? {
                let loc_entries = parse_entries(&loc_raw)?;
                ensure_not_replayed(&loc_entries, payload_sha256, nonce)?;
                max_gen = max_gen.max(max_generation_for(&loc_entries, claim_id));
            }
        }

        let generation = max_gen.saturating_add(1);
        let mut fields = vec![
            ("event", Value::str("applied")),
            ("claim_id", Value::str(claim_id)),
            ("repo_id", Value::str(repo_id)),
            ("deferral_ref", Value::str(deferral_ref)),
            ("payload_sha256", Value::str(payload_sha256)),
            ("generation", Value::uint(generation)),
            ("at", Value::str(fsx::now_iso())),
        ];
        if let Some(n) = nonce {
            fields.push(("nonce", Value::str(n)));
        }
        let line = Value::obj(fields).to_json();

        check_safe_dir_chain(ext_dir, true)?;
        append_jsonl_atomic(&ext_path, ext_raw, &line)?;
        append_jsonl_atomic(&store_path, store_raw, &line)
    })
}

/// Record that a previously `deferred_approved` finding transitioned to
/// `new_state` (e.g. `regressed` or `open`), advancing its generation in BOTH
/// the OS-home external ledger and the store ledger so neither replaying the
/// token nor reverting/deleting `.adsertio/` can re-defer it.
pub(crate) fn record_reopened(
    store: &Store,
    claim_id: &str,
    new_state: &str,
) -> Result<(), String> {
    let lock = store.attach_lock(LEDGER_LOCK_ID)?;
    fsx::with_claim_lock(&lock, || {
        let repo_id = crate::repo_id::repo_identity(&store.project);
        let store_path = store.dir.join(LEDGER_FILE);
        let ext_path = external_deferral_ledger_for_repo(&repo_id)?;
        let ext_dir = ext_path
            .parent()
            .ok_or("external deferral ledger missing parent dir")?;

        let ext_raw = read_ledger_raw(&ext_path)?.unwrap_or_default();
        let store_raw = read_ledger_raw(&store_path)?.unwrap_or_default();
        let ext_entries = parse_entries(&ext_raw)?;
        let store_entries = parse_entries(&store_raw)?;
        let generation = max_generation_for(&ext_entries, claim_id)
            .max(max_generation_for(&store_entries, claim_id))
            .saturating_add(1);
        let line = Value::obj(vec![
            ("event", Value::str("reopened")),
            ("claim_id", Value::str(claim_id)),
            ("repo_id", Value::str(repo_id)),
            ("state", Value::str(new_state)),
            ("generation", Value::uint(generation)),
            ("at", Value::str(fsx::now_iso())),
        ])
        .to_json();

        check_safe_dir_chain(ext_dir, true)?;
        append_jsonl_atomic(&ext_path, ext_raw, &line)?;
        append_jsonl_atomic(&store_path, store_raw, &line)
    })
}

fn inspect_ledger(
    entries: &[LedgerEntry],
    claim_id: &str,
    payload_sha256: &str,
) -> Result<LedgerCheck, String> {
    let mut applied_gen: Option<u64> = None;
    let mut latest_claim_gen: u64 = 0;
    let mut max_reopened_gen: u64 = 0;
    for entry in entries {
        if entry.claim_id == claim_id {
            if entry.generation > latest_claim_gen {
                latest_claim_gen = entry.generation;
            }
            if entry.event == "reopened" && entry.generation > max_reopened_gen {
                max_reopened_gen = entry.generation;
            }
        }
        if entry.event == "applied" && entry.payload_sha256.as_deref() == Some(payload_sha256) {
            if entry.claim_id != claim_id {
                return Err(format!(
                    "deferral token replay rejected: payload was applied to claim {:?}",
                    entry.claim_id
                ));
            }
            applied_gen = Some(applied_gen.map_or(entry.generation, |g| g.max(entry.generation)));
        }
    }
    if let Some(g) = applied_gen {
        if latest_claim_gen > g {
            return Err(
                "deferral token replay rejected: claim reopened or regressed after this deferral was applied"
                    .into(),
            );
        }
    }
    Ok(LedgerCheck {
        applied_gen,
        max_reopened_gen,
    })
}

/// Read-only view-time anti-replay check across the OS-home external ledger,
/// any external `ADSERTIO_DIR` ledger, and the repo-local ledger. Fails closed
/// whenever any ledger is corrupt/symlinked, any ledger records a reopen or
/// cross-claim replay, OR no authoritative external `applied` record matches
/// `(claim_id, payload_sha256)`.
pub(crate) fn verify_active_in_ledger(
    project: &Path,
    claim_id: &str,
    payload_sha256: &str,
) -> Result<(), String> {
    let ext_path = external_deferral_ledger_path(project)?;
    let local_path = project.join(".adsertio").join(LEDGER_FILE);
    let env_path = adsertio_dir_ledger_path().filter(|p| !same_path(p, &ext_path));
    let env_is_external = env_path
        .as_ref()
        .is_some_and(|p| !same_path(p, &local_path));

    let ext_raw = read_ledger_raw(&ext_path)?;
    let ext_check = match &ext_raw {
        Some(raw) => Some(inspect_ledger(
            &parse_entries(raw)?,
            claim_id,
            payload_sha256,
        )?),
        None => None,
    };

    let env_check = match &env_path {
        Some(p) => match read_ledger_raw(p)? {
            Some(raw) => Some(inspect_ledger(
                &parse_entries(&raw)?,
                claim_id,
                payload_sha256,
            )?),
            None => None,
        },
        None => None,
    };

    let local_check = if env_path.as_ref().is_some_and(|p| same_path(p, &local_path)) {
        None
    } else {
        match read_ledger_raw(&local_path)? {
            Some(raw) => Some(inspect_ledger(
                &parse_entries(&raw)?,
                claim_id,
                payload_sha256,
            )?),
            None => None,
        }
    };

    let active_gen = match &ext_check {
        Some(c) => c.applied_gen.ok_or_else(|| {
            "deferral rejected: no matching applied record in external deferral anti-replay ledger"
                .to_string()
        })?,
        None => {
            if env_is_external {
                env_check.as_ref().and_then(|c| c.applied_gen).ok_or_else(|| {
                    "deferral rejected: no matching applied record in external deferral anti-replay ledger"
                        .to_string()
                })?
            } else {
                return Err(
                    "deferral rejected: no matching applied record in external deferral anti-replay ledger"
                        .into(),
                );
            }
        }
    };

    let max_reopened = [ext_check.as_ref(), env_check.as_ref(), local_check.as_ref()]
        .into_iter()
        .flatten()
        .map(|c| c.max_reopened_gen)
        .max()
        .unwrap_or(0);
    if max_reopened >= active_gen {
        return Err(
            "deferral token replay rejected: claim reopened or regressed after this deferral was applied"
                .into(),
        );
    }
    Ok(())
}
