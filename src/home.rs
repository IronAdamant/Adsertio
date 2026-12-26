//! Where the Trammel and Chisel stores are read from.
//!
//! A pointer names the logical store, `.trammel/store` or `.chisel/store`,
//! and the pointer text never changes. When the harness (or the owner) moves
//! a store out of the project, it sets the variable that tool already reads:
//!
//! - `TRAMMEL_DB_PATH`: the folder that holds Trammel's `store`, `journal`
//!   and `lock`. A path ending in `.db` means the `.trammel` folder beside
//!   that file, as Trammel itself reads it.
//! - `CHISEL_STORAGE_DIR`: the folder that holds Chisel's `store`, `shards/`
//!   and `chisel.lock`.
//!
//! When the variable is set in Adsertio's environment and the pointer names
//! the logical store, Adsertio reads there, and only there. Without the
//! variable the store is read inside the project as before.

use std::path::{Path, PathBuf};

/// A store, found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    /// The folder the read is contained in: the project, or the store folder.
    pub root: PathBuf,
    /// The path of the store file inside `root`.
    pub rel: String,
    /// The variable that moved it, when one did.
    pub var: Option<&'static str>,
    /// Where the store file is on disk.
    pub path: PathBuf,
}

const TRAMMEL_VAR: &str = "TRAMMEL_DB_PATH";
const CHISEL_VAR: &str = "CHISEL_STORAGE_DIR";
const CERTUM_VAR: &str = "CERTUM_CACHE_DIR";
const LIMES_VAR: &str = "LIMES_CACHE_DIR";
const BILANX_VAR: &str = "BILANX_STORE_DIR";

fn env_dir(var: &str) -> Option<PathBuf> {
    match std::env::var_os(var) {
        Some(v) if !v.is_empty() => Some(PathBuf::from(v)),
        _ => None,
    }
}

/// `rel` with `\` as `/` and a leading `./` removed.
fn logical(rel: &str) -> String {
    let norm = rel.replace(char::from(92u8), "/");
    let mut s = norm.as_str();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s.to_string()
}

/// The folder Trammel keeps its store in for this value of `TRAMMEL_DB_PATH`.
pub fn trammel_folder(value: &Path) -> PathBuf {
    if crate::path_guard::validate_external_path(&value.to_string_lossy(), TRAMMEL_VAR).is_err() {
        return value.to_path_buf();
    }
    if value.extension().and_then(|e| e.to_str()) == Some("db") {
        return value.parent().unwrap_or(value).join(".trammel");
    }
    value.to_path_buf()
}

pub fn trammel(project: &Path, rel: &str) -> Located {
    trammel_with(env_dir(TRAMMEL_VAR).as_deref(), project, rel)
}

pub fn trammel_with(var: Option<&Path>, project: &Path, rel: &str) -> Located {
    match var {
        Some(value) if logical(rel) == ".trammel/store" => {
            let root = trammel_folder(value);
            Located {
                path: root.join("store"),
                root,
                rel: "store".into(),
                var: Some(TRAMMEL_VAR),
            }
        }
        _ => inside(project, rel),
    }
}

pub fn chisel(project: &Path, rel: &str) -> Located {
    chisel_with(env_dir(CHISEL_VAR).as_deref(), project, rel)
}

pub fn chisel_with(var: Option<&Path>, project: &Path, rel: &str) -> Located {
    match var {
        Some(value) if logical(rel) == ".chisel/store" => Located {
            path: value.join("store"),
            root: value.to_path_buf(),
            rel: "store".into(),
            var: Some(CHISEL_VAR),
        },
        Some(value) if logical(rel) == ".chisel/runner-gate.json" => Located {
            path: value.join("runner-gate.json"),
            root: value.to_path_buf(),
            rel: "runner-gate.json".into(),
            var: Some(CHISEL_VAR),
        },
        _ => inside(project, rel),
    }
}

pub fn certum(project: &Path, rel: &str) -> Located {
    external_dir_with(
        env_dir(CERTUM_VAR).as_deref(),
        CERTUM_VAR,
        ".certum/",
        project,
        rel,
    )
}

pub fn limes(project: &Path, rel: &str) -> Located {
    external_dir_with(
        env_dir(LIMES_VAR).as_deref(),
        LIMES_VAR,
        ".limes/",
        project,
        rel,
    )
}

pub fn bilanx(project: &Path, rel: &str) -> Located {
    external_dir_with(
        env_dir(BILANX_VAR).as_deref(),
        BILANX_VAR,
        ".bilanx/",
        project,
        rel,
    )
}

fn external_dir_with(
    var_val: Option<&Path>,
    var_name: &'static str,
    dot_prefix: &str,
    project: &Path,
    rel: &str,
) -> Located {
    let norm = logical(rel);
    if let (Some(value), Some(sub)) = (var_val, norm.strip_prefix(dot_prefix)) {
        if !sub.is_empty() {
            let ext_path = value.join(sub);
            // Prefer externalized store when present (or when no repo-local copy exists).
            if ext_path.exists() || !project.join(rel).exists() {
                return Located {
                    path: ext_path,
                    root: value.to_path_buf(),
                    rel: sub.to_string(),
                    var: Some(var_name),
                };
            }
        }
    }
    inside(project, rel)
}

fn inside(project: &Path, rel: &str) -> Located {
    Located {
        root: project.to_path_buf(),
        rel: rel.to_string(),
        var: None,
        path: project.join(rel),
    }
}

impl Located {
    /// Validate external store roots supplied via `TRAMMEL_DB_PATH` or
    /// `CHISEL_STORAGE_DIR` before touching the filesystem (rejecting Windows
    /// device paths, DOS device names, NTFS ADS, and trailing dots/spaces).
    pub fn validate(&self) -> Result<(), String> {
        if let Some(var) = self.var {
            crate::path_guard::validate_external_path(&self.root.to_string_lossy(), var)?;
        }
        Ok(())
    }

    /// `: looked in <path> (<VAR>)` for a store that is somewhere else; empty
    /// for one inside the project.
    pub fn where_text(&self) -> String {
        match self.var {
            Some(var) => format!(" (read at {} because {var} is set)", self.path.display()),
            None => String::new(),
        }
    }

    /// An error text with the place the store was looked for added.
    pub fn explain(&self, text: String) -> String {
        format!("{text}{}", self.where_text())
    }
}
