//! Where claims live: the nearest `.adsertio/` walking up from the working
//! directory, or `$ADSERTIO_DIR`. The evidence it reads belongs to the other
//! tools and sits elsewhere in the project, so the project folder is the
//! parent of `.adsertio/`.
//!
//! ```text
//! .adsertio/
//!   claims/<id>.md        one claim per file
//!   locks/<id>.lock       the attach lock for that claim, kept
//! ```

use crate::fsx;
use std::fs;
use std::path::{Path, PathBuf};

pub struct Store {
    /// The `.adsertio` folder.
    pub dir: PathBuf,
    /// The project folder: where evidence paths are resolved, and AGENTS.md.
    pub project: PathBuf,
}

impl Store {
    /// `Ok(None)` when there is no store yet: nothing there, which is a fact,
    /// not a fault. Any other trouble is an error.
    pub fn open_if_any() -> Result<Option<Store>, String> {
        if let Some(v) = std::env::var_os("ADSERTIO_DIR") {
            let dir = PathBuf::from(v);
            if fs::symlink_metadata(&dir).is_err() {
                return Ok(None);
            }
            return Store::at(dir).map(Some);
        }
        let cwd =
            std::env::current_dir().map_err(|e| format!("cannot read the working folder: {e}"))?;
        let mut cur: &Path = &cwd;
        loop {
            let cand = cur.join(".adsertio");
            if let Ok(m) = fs::symlink_metadata(&cand) {
                if m.is_dir() {
                    return Store::at(cand).map(Some);
                }
            }
            match cur.parent() {
                Some(p) => cur = p,
                None => return Ok(None),
            }
        }
    }

    /// The store, made where `adsertio init` would make it when there is none.
    /// The flag is true when this call made it.
    pub fn open_or_init() -> Result<(Store, bool), String> {
        let existing = Store::open_if_any()?;
        let made = existing.as_ref().is_none_or(|s| !s.claims_dir().exists());
        let store = match existing {
            Some(s) => s,
            None => Store::init()?,
        };
        Ok((store, made))
    }

    pub fn open() -> Result<Store, String> {
        if let Some(v) = std::env::var_os("ADSERTIO_DIR") {
            return Store::at(PathBuf::from(v));
        }
        let cwd =
            std::env::current_dir().map_err(|e| format!("cannot read the working folder: {e}"))?;
        let mut cur: &Path = &cwd;
        loop {
            let cand = cur.join(".adsertio");
            if let Ok(m) = fs::symlink_metadata(&cand) {
                if m.is_dir() {
                    return Store::at(cand);
                }
            }
            match cur.parent() {
                Some(p) => cur = p,
                None => break,
            }
        }
        Err("no claims yet: there is no .adsertio folder here or above. The first adsertio_claim creates it (or run `adsertio init`; set ADSERTIO_DIR to put it elsewhere)".to_string())
    }

    fn at(dir: PathBuf) -> Result<Store, String> {
        match fs::symlink_metadata(&dir) {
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
        // `.adsertio` has the parent "", which names no folder.
        let project = dir
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        Ok(Store { dir, project })
    }

    /// Create `.adsertio/` in the working directory. Safe to repeat.
    pub fn init() -> Result<Store, String> {
        let dir = match std::env::var_os("ADSERTIO_DIR") {
            Some(v) => PathBuf::from(v),
            None => std::env::current_dir()
                .map_err(|e| format!("cannot read the working folder: {e}"))?
                .join(".adsertio"),
        };
        let claims = dir.join("claims");
        if let Ok(meta) = fs::symlink_metadata(&claims) {
            if meta.file_type().is_symlink() {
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
    /// `fsx::join_id`), with `locks/` created when missing. A symlinked
    /// `locks` folder is refused. The file is created by the first attach to
    /// that claim and never deleted, so there is at most one per claim.
    pub fn attach_lock(&self, id: &str) -> Result<PathBuf, String> {
        let dir = self.locks_dir();
        match fs::symlink_metadata(&dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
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

/// The claims folder must be a real directory. A symlink is refused, because
/// following it would read and write outside the project. `create` is only
/// for `init`.
pub fn claims_ready(store: &Store, create: bool) -> Result<(), String> {
    let dir = store.claims_dir();
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_symlink() => Err(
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
