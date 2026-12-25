//! Where claims live: the nearest `.adsertio/` walking up from the resolved
//! project root (or `$ADSERTIO_DIR` when no per-call `project_root` is passed).
//!
//! Enforces the Shared Standalone Convention via embedded `velum::root`:
//! hard-refuses `$HOME` (`USERPROFILE`, `HOME`, `C:\Users\*`, `/Users/*`,
//! `/home/*`) and filesystem roots (`C:\`, `/`) unless `allow_home_root` is
//! explicitly true.

use crate::fsx;
use crate::path_guard::is_symlink_or_reparse;
use crate::velum::root::{self, RootError};
use std::fs;
use std::path::{Path, PathBuf};

pub struct Store {
    /// The `.adsertio` folder.
    pub dir: PathBuf,
    /// The project folder: where evidence paths are resolved, and AGENTS.md.
    pub project: PathBuf,
}

/// Resolve and validate a candidate project directory via `velum::root`,
/// hard-refusing `$HOME` and filesystem roots unless `allow_home_root` is true.
pub fn resolve_root(project_root: Option<&str>, allow_home_root: bool) -> Result<PathBuf, String> {
    let base = match project_root {
        Some(raw) => PathBuf::from(raw),
        None => {
            std::env::current_dir().map_err(|e| format!("cannot read the working folder: {e}"))?
        }
    };
    let validated = root::validate_root_path(&base, allow_home_root).map_err(|e| e.to_string())?;
    let abs = if validated.is_absolute() {
        validated
    } else {
        std::env::current_dir()
            .map(|cwd| root::strip_verbatim_prefix(&cwd.join(&validated)))
            .unwrap_or(validated)
    };
    let abs = root::validate_root_path(&abs, allow_home_root).map_err(|e| e.to_string())?;
    if !abs.is_dir() {
        return Err(format!(
            "project_root {} is not an existing directory",
            abs.display()
        ));
    }
    Ok(abs)
}

fn find_store_above(start: &Path, allow_home_root: bool) -> Result<Option<Store>, String> {
    let mut cur = start;
    loop {
        if !allow_home_root && (root::is_home_dir(cur) || root::is_filesystem_root(cur)) {
            return Ok(None);
        }
        let cand = cur.join(".adsertio");
        match fs::symlink_metadata(&cand) {
            Ok(m) if is_symlink_or_reparse(&m) => {
                return Err(format!(
                    "{} is a symlink or reparse point; refusing to follow it",
                    cand.display()
                ));
            }
            Ok(m) if m.is_dir() => return Store::at(cand).map(Some),
            Ok(_) => {
                return Err(format!("{} exists but is not a directory", cand.display()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("cannot stat {}: {e}", cand.display()));
            }
        }
        match cur.parent() {
            Some(p) => cur = p,
            None => return Ok(None),
        }
    }
}

fn resolve_adsertio_dir(raw: std::ffi::OsString, allow_home_root: bool) -> Result<PathBuf, String> {
    let dir = PathBuf::from(raw);
    let validated = root::validate_root_path(&dir, allow_home_root).map_err(|e| e.to_string())?;
    let abs = if validated.is_absolute() {
        validated
    } else {
        std::env::current_dir()
            .map(|cwd| root::strip_verbatim_prefix(&cwd.join(&validated)))
            .unwrap_or(validated)
    };
    let abs = root::validate_root_path(&abs, allow_home_root).map_err(|e| e.to_string())?;
    if let Some(parent) = abs.parent().filter(|p| !p.as_os_str().is_empty()) {
        root::validate_root_path(parent, allow_home_root).map_err(|e| e.to_string())?;
    }
    Ok(abs)
}

impl Store {
    /// `Ok(None)` when there is no store yet: nothing there, which is a fact,
    /// not a fault. Any other trouble is an error.
    pub fn open_if_any() -> Result<Option<Store>, String> {
        Store::open_if_any_at(None, false)
    }

    pub fn open_if_any_at(
        project_root: Option<&str>,
        allow_home_root: bool,
    ) -> Result<Option<Store>, String> {
        if project_root.is_none() {
            if let Some(v) = std::env::var_os("ADSERTIO_DIR") {
                let dir = resolve_adsertio_dir(v, allow_home_root)?;
                match fs::symlink_metadata(&dir) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(format!("cannot stat {}: {e}", dir.display())),
                    Ok(_) => return Store::at(dir).map(Some),
                }
            }
        }
        let start = resolve_root(project_root, allow_home_root)?;
        find_store_above(&start, allow_home_root)
    }

    /// The store, made where `adsertio init` would make it when there is none.
    /// The flag is true when this call made it.
    pub fn open_or_init() -> Result<(Store, bool), String> {
        Store::open_or_init_at(None, false)
    }

    pub fn open_or_init_at(
        project_root: Option<&str>,
        allow_home_root: bool,
    ) -> Result<(Store, bool), String> {
        let existing = Store::open_if_any_at(project_root, allow_home_root)?;
        let made = existing.as_ref().is_none_or(|s| !s.claims_dir().exists());
        let store = match existing {
            Some(s) => s,
            None => Store::init_at(project_root, allow_home_root)?,
        };
        Ok((store, made))
    }

    pub fn open() -> Result<Store, String> {
        Store::open_at(None, false)
    }

    pub fn open_at(project_root: Option<&str>, allow_home_root: bool) -> Result<Store, String> {
        if project_root.is_none() {
            if let Some(v) = std::env::var_os("ADSERTIO_DIR") {
                let dir = resolve_adsertio_dir(v, allow_home_root)?;
                return Store::at(dir);
            }
        }
        let start = resolve_root(project_root, allow_home_root)?;
        if let Some(store) = find_store_above(&start, allow_home_root)? {
            return Ok(store);
        }
        Err("no claims yet: there is no .adsertio folder here or above. The first adsertio_claim creates it (or run `adsertio init`; set ADSERTIO_DIR to put it elsewhere)".to_string())
    }

    fn at(dir: PathBuf) -> Result<Store, String> {
        match fs::symlink_metadata(&dir) {
            Ok(m) if is_symlink_or_reparse(&m) => {
                return Err(format!(
                    "{} is a symlink or reparse point; refusing to follow it",
                    dir.display()
                ))
            }
            Ok(m) if m.is_dir() => {}
            Ok(_) => {
                return Err(format!(
                    "{} is not a folder (or is a symlink)",
                    dir.display()
                ))
            }
            Err(_) => {
                return Err(format!(
                    "{} does not exist. Run `adsertio init`",
                    dir.display()
                ))
            }
        }
        let project = dir
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        Ok(Store { dir, project })
    }

    /// Create `.adsertio/` in the working directory (or resolved `project_root`).
    pub fn init() -> Result<Store, String> {
        Store::init_at(None, false)
    }

    pub fn init_at(project_root: Option<&str>, allow_home_root: bool) -> Result<Store, String> {
        let dir = if project_root.is_some() {
            let base = resolve_root(project_root, allow_home_root)?;
            let target = match root::discover_git_root(&base, allow_home_root) {
                Ok(git_root) => git_root,
                Err(RootError::NotGitRepo(_)) => base,
                Err(e) => return Err(e.to_string()),
            };
            target.join(".adsertio")
        } else if let Some(v) = std::env::var_os("ADSERTIO_DIR") {
            resolve_adsertio_dir(v, allow_home_root)?
        } else {
            resolve_root(None, allow_home_root)?.join(".adsertio")
        };
        let claims = dir.join("claims");
        if let Ok(meta) = fs::symlink_metadata(&claims) {
            if is_symlink_or_reparse(&meta) {
                return Err(".adsertio/claims is a symlink; refusing to follow it. Run `adsertio init` so claims is a real folder inside the project.".into());
            }
        }
        fsx::make_private_dir(&claims)?;
        Store::at(dir)
    }

    pub fn claims_dir(&self) -> PathBuf {
        self.dir.join("claims")
    }

    /// `.adsertio/locks/`, where the attach lock files live.
    pub fn locks_dir(&self) -> PathBuf {
        self.dir.join("locks")
    }

    /// The attach lock file for claim `id` (a slug already checked by
    /// `fsx::join_id`), with `locks/` created when missing.
    pub fn attach_lock(&self, id: &str) -> Result<PathBuf, String> {
        let dir = self.locks_dir();
        match fs::symlink_metadata(&dir) {
            Ok(meta) if is_symlink_or_reparse(&meta) => {
                return Err(".adsertio/locks is a symlink; refusing to follow it. Remove it; attach makes a real folder.".into());
            }
            Ok(meta) if !meta.is_dir() => {
                return Err(
                    ".adsertio/locks is not a folder. Remove it; attach makes a real folder."
                        .into(),
                );
            }
            Ok(_) => {}
            Err(_) => fsx::make_private_dir(&dir)?,
        }
        Ok(dir.join(format!("{id}.lock")))
    }
}

/// The claims folder must be a real directory. A symlink is refused.
pub fn claims_ready(store: &Store, create: bool) -> Result<(), String> {
    let dir = store.claims_dir();
    match fs::symlink_metadata(&dir) {
        Ok(meta) if is_symlink_or_reparse(&meta) => Err(
            ".adsertio/claims is a symlink; refusing to follow it. Run `adsertio init` so claims is a real folder inside the project.".into(),
        ),
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(".adsertio/claims is not a folder. Run `adsertio init`.".into()),
        Err(_) if create => fsx::make_private_dir(&dir),
        Err(_) => Err(format!(
            "no claims store found at {}; run init",
            store.dir.display()
        )),
    }
}

/// What a read says when there is no store: a fact, with what happens next.
pub const NO_CLAIMS_YET: &str = "no claims yet; the first adsertio_claim creates the store";

pub fn project_dir() -> Option<PathBuf> {
    Store::open().ok().map(|s| s.project)
}
