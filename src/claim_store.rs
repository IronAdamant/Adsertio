//! Store-level claim loading, cursor ordering, and strict integrity mode.
//!
//! Split out of `src/claim.rs` to keep every module under 500 executable LOC.
//! `load_all_strict` (used by `--gate-keep` and `adsertio ready`) fails closed
//! whenever `.adsertio/claims/` is missing or contains symlinks, Windows NTFS
//! reparse points, dotfiles, uppercase/mixed-case `.MD` files, or any other
//! non-canonical entry outside Adsertio's own work files and `.DS_Store`.

use crate::claim::{Claim, MAX_CLAIM_BYTES};
use crate::fsx;
use crate::path_guard::is_symlink_or_reparse;
use crate::store::Store;
use std::fs;

/// `created/id`, the cursor `view --after` passes back.
pub fn cursor(claim: &Claim) -> String {
    format!("{}/{}", claim.created, claim.id)
}

/// `true` when `claim` sorts strictly after `(created, id)`.
pub fn is_after(claim: &Claim, created: &str, id: &str) -> bool {
    match claim.created.as_str().cmp(created) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => cmp_id(&claim.id, id) == std::cmp::Ordering::Greater,
    }
}

/// Compare ids with number runs as integers, so `c2` comes before `c10`.
/// Ids that differ only in leading zeros are ordered by their bytes.
pub(crate) fn cmp_id(left: &str, right: &str) -> std::cmp::Ordering {
    let left = left.as_bytes();
    let right = right.as_bytes();
    let (mut i, mut j) = (0, 0);
    while i < left.len() && j < right.len() {
        if left[i].is_ascii_digit() && right[j].is_ascii_digit() {
            while i < left.len() && left[i] == b'0' {
                i += 1;
            }
            while j < right.len() && right[j] == b'0' {
                j += 1;
            }
            let i0 = i;
            let j0 = j;
            while i < left.len() && left[i].is_ascii_digit() {
                i += 1;
            }
            while j < right.len() && right[j].is_ascii_digit() {
                j += 1;
            }
            let order = (i - i0).cmp(&(j - j0)).then(left[i0..i].cmp(&right[j0..j]));
            if order != std::cmp::Ordering::Equal {
                return order;
            }
        } else {
            let i0 = i;
            let j0 = j;
            while i < left.len() && !left[i].is_ascii_digit() {
                i += 1;
            }
            while j < right.len() && !right[j].is_ascii_digit() {
                j += 1;
            }
            let order = left[i0..i].cmp(&right[j0..j]);
            if order != std::cmp::Ordering::Equal {
                return order;
            }
        }
    }
    let left_more = i < left.len();
    let right_more = j < right.len();
    left_more.cmp(&right_more).then_with(|| left.cmp(right))
}

/// Every claim, oldest first. A damaged claim fails the whole read.
pub fn load_all(store: &Store) -> Result<Vec<Claim>, String> {
    load_all_inner(store, true, false).map(|(claims, _)| claims)
}

/// [`load_all`], and with `sweep` false it removes nothing: `doctor` without
/// `--fix` only reads.
pub fn load_all_with(store: &Store, sweep: bool) -> Result<Vec<Claim>, String> {
    load_all_inner(store, sweep, false).map(|(claims, _)| claims)
}

/// [`load_all`], also returning structured store-integrity warnings for any
/// skipped non-canonical files, dotfiles, symlinks, or invalid ids so MCP
/// read tools (`adsertio_view`, `adsertio_ls`) never return silent empty-green
/// when `.adsertio/claims/` holds damaged/non-canonical files (`C1-CB-9`).
pub fn load_all_with_warnings(
    store: &Store,
    sweep: bool,
) -> Result<(Vec<Claim>, Vec<String>), String> {
    load_all_inner(store, sweep, false)
}

/// Strict fail-closed loader used by `--gate-keep` and `adsertio ready`:
/// fails immediately if `.adsertio/claims` is missing, is a symlink/reparse
/// point, or contains any symlink, reparse point, dotfile, uppercase `.MD`
/// file, or non-canonical entry.
pub fn load_all_strict(store: &Store, sweep: bool) -> Result<Vec<Claim>, String> {
    load_all_inner(store, sweep, true).map(|(claims, _)| claims)
}

fn load_all_inner(
    store: &Store,
    sweep: bool,
    strict: bool,
) -> Result<(Vec<Claim>, Vec<String>), String> {
    let dir = store.claims_dir();
    let mut warnings = Vec::new();
    match fs::symlink_metadata(&dir) {
        Ok(meta) if is_symlink_or_reparse(&meta) => {
            return Err(".adsertio/claims is a symlink or reparse point; refusing to follow it. Run `adsertio init` so claims is a real folder inside the project.".into());
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(".adsertio/claims is not a folder. Run `adsertio init`.".into());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if strict {
                return Err(format!(
                    "no claims folder at {}; store is incomplete",
                    dir.display()
                ));
            }
            let msg = format!("no claims store found at {}; run init", store.dir.display());
            eprintln!("{msg}");
            warnings.push(format!("store integrity warning: {msg}"));
            return Ok((Vec::new(), warnings));
        }
        Err(e) => return Err(format!("cannot read {}: {e}", dir.display())),
    }
    if sweep {
        fsx::sweep_abandoned_temps(&dir);
    }
    let rd = fs::read_dir(&dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    let mut claims = Vec::new();
    for e in rd {
        let e = e.map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
        let name = e.file_name().to_string_lossy().to_string();
        if fsx::is_work_file(&name) || fsx::is_os_file(&name) {
            continue;
        }
        if name.starts_with('.') {
            if strict {
                return Err(format!(
                    "store integrity error: unexpected dotfile .adsertio/claims/{name}"
                ));
            }
            eprintln!(
                "skipping .adsertio/claims/{name}: not a claim file. adsertio check reports it."
            );
            warnings.push(format!(
                "store integrity warning: unexpected dotfile .adsertio/claims/{name} (run adsertio doctor or check)"
            ));
            continue;
        }
        let path = e.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
        if is_symlink_or_reparse(&meta) {
            if strict {
                return Err(format!(
                    "store integrity error: .adsertio/claims/{name} is a symlink or reparse point"
                ));
            }
            eprintln!(
                "skipping .adsertio/claims/{name}: a symlink is not followed. adsertio check reports it."
            );
            warnings.push(format!(
                "store integrity warning: .adsertio/claims/{name} is a symlink or reparse point (run adsertio doctor or check)"
            ));
            continue;
        }
        let Some(id) = name.strip_suffix(".md").filter(|_| meta.is_file()) else {
            if strict {
                return Err(format!(
                    "store integrity error: .adsertio/claims/{name} is not a canonical <id>.md claim file"
                ));
            }
            eprintln!(
                "skipping .adsertio/claims/{name}: not a claim file. adsertio check reports it."
            );
            warnings.push(format!(
                "store integrity warning: .adsertio/claims/{name} is not a canonical <id>.md claim file (run adsertio doctor or check)"
            ));
            continue;
        };
        if !fsx::valid_slug(id) {
            if strict {
                return Err(format!(
                    "store integrity error: .adsertio/claims/{name} has invalid claim id \"{id}\""
                ));
            }
            eprintln!(
                "skipping .adsertio/claims/{name}: \"{id}\" is not a claim id. Use a slug. adsertio check reports it."
            );
            warnings.push(format!(
                "store integrity warning: .adsertio/claims/{name} has invalid claim id {id} (run adsertio doctor or check)"
            ));
            continue;
        }
        if meta.len() > MAX_CLAIM_BYTES {
            return Err(format!("claim {id} is larger than {MAX_CLAIM_BYTES} bytes"));
        }
        let text = fsx::read_strict(&path)?;
        claims.push(
            Claim::parse(id, &text)
                .map_err(|e| format!("corrupt claim {id} ({}): {e}", path.display()))?,
        );
    }
    claims.sort_by(|a, b| a.created.cmp(&b.created).then_with(|| cmp_id(&a.id, &b.id)));
    warnings.sort();
    Ok((claims, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claim::valid_pointer;

    fn sample() -> Claim {
        Claim {
            id: "retry-passes".into(),
            summary: "The retry change passes its plan step".into(),
            author: "main".into(),
            created: "2026-11-25T00:00:00Z".into(),
            evidence: vec![
                "trammel:.trammel/store#step-2".into(),
                "chisel:.chisel/store".into(),
            ],
            tags: vec!["net".into()],
            severity: None,
            finding_state: None,
            source: None,
            deferral_ref: None,
            deferral_authority: None,
            deferral_proof: None,
            body: "Why this matters.".into(),
            stamp: None,
            drifted: false,
            extra: Vec::new(),
        }
    }

    #[test]
    fn round_trip_and_strictness() {
        let mut c = sample();
        let ok = c.seal();
        assert_eq!(Claim::parse("retry-passes", &ok).unwrap(), c);
        assert!(c
            .stamp
            .as_deref()
            .is_some_and(|s| s.starts_with("sha256-c1:")));
        assert!(Claim::parse("x", &ok.replace("chisel:", "jest:")).is_err());
        assert!(Claim::parse("x", &ok.replace("author: main", "author: main\nauthor: x")).is_err());
        assert!(Claim::parse(
            "x",
            &ok.replace("author: main", "author: main\nverdict: verified")
        )
        .is_err());
        assert!(Claim::parse("x", "---\nsummary: s\n").is_err());

        let with_extra = ok.replace("author: main", "author: main\nreviewed_by: critic-1");
        let parsed = Claim::parse("retry-passes", &with_extra).unwrap();
        assert!(parsed.drifted);
        assert_eq!(parsed.extra.len(), 1);
        assert_eq!(parsed.extra[0].key, "reviewed_by");
        let re_rendered = parsed.render();
        assert!(re_rendered.contains("author: main\nreviewed_by: critic-1\n"));
        assert!(!Claim::parse("retry-passes", &re_rendered).unwrap().drifted);
    }

    #[test]
    fn pointers() {
        assert!(valid_pointer("probatio:out/run.json#survivors").is_ok());
        assert!(valid_pointer("probatio:").is_err());
        assert!(valid_pointer("probatio:#x").is_err());
        assert!(valid_pointer("stele:a").is_err());
        assert!(valid_pointer("chisel:a b").is_err());
        for bad in [
            r"trammel:.trammel\store",
            "trammel:C:/store",
            "trammel:/etc/passwd",
            "trammel:../secret",
        ] {
            let err = valid_pointer(bad).unwrap_err();
            assert!(err.contains("forward slashes"), "{bad}: {err}");
        }
    }

    #[test]
    fn ids_sort_numbers_ahead_of_text_order() {
        assert_eq!(cmp_id("c2", "c10"), std::cmp::Ordering::Less);
        assert_eq!(cmp_id("c10", "c100"), std::cmp::Ordering::Less);
        assert_eq!(cmp_id("c100", "c2"), std::cmp::Ordering::Greater);
        assert_eq!(cmp_id("retry", "retry-2"), std::cmp::Ordering::Less);
    }
}
