//! Probatio on-disk result loading, mutant list parsing, and tally comparison
//! split out of `src/probatio.rs` so every module stays strictly under 500
//! executable LOC.

use crate::fsx;
use crate::json::Value;
use crate::read::{self, ReadError};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

pub(crate) struct Mutant {
    pub(crate) id: String,
    pub(crate) outcome: String,
}

/// The mutant ids one `patches` entry holds, read the way Probatio's
/// `load_mutants` reads them: a file is a mutant list; a folder is its
/// `mutants.json`, or, without one, every `*.json` file in it. A relative
/// entry is taken from the project folder, where Probatio was run.
pub(crate) fn mutant_ids(project: &Path, entry: &str) -> Result<Vec<String>, String> {
    let Some(list_rel) = inside_project(project, entry) else {
        return Err(format!(
            "patches \"{}\" is outside the project, or does not exist",
            fsx::clip(entry, 80)
        ));
    };
    let path = match fsx::project_file(project, &list_rel) {
        Ok(path) => path,
        Err(text) => return Err(format!("patches {text}")),
    };
    let files: Vec<String> = if path.is_file() {
        vec![list_rel]
    } else if path.is_dir() {
        let combined = format!("{list_rel}/mutants.json");
        if path.join("mutants.json").is_file() {
            vec![combined]
        } else {
            let mut names = Vec::new();
            let read =
                fs::read_dir(&path).map_err(|error| format!("cannot read {list_rel}: {error}"))?;
            for item in read {
                let item = item.map_err(|error| format!("cannot read {list_rel}: {error}"))?;
                let Some(name) = item.file_name().to_str().map(str::to_string) else {
                    return Err(format!("a file name in {list_rel} is not UTF-8"));
                };
                if Path::new(&name).extension().and_then(|ext| ext.to_str()) == Some("json") {
                    names.push(name);
                }
            }
            names.sort();
            names
                .into_iter()
                .map(|name| format!("{list_rel}/{name}"))
                .collect()
        }
    } else {
        return Err(format!("patches {list_rel} is not a file or folder"));
    };
    let mut ids = Vec::new();
    for file in files {
        let list = read::read_json(project, &file, "probatio")
            .map_err(|error| error.text().to_string())?;
        let items = match &list {
            Value::Array(items) => items,
            Value::Object(_) => match list.get("mutants").and_then(Value::as_array) {
                Some(items) => items,
                None => return Err(format!("{file} has no mutants list")),
            },
            _ => return Err(format!("{file} is not a mutant list")),
        };
        for item in items {
            let Some(id) = item.get("id").and_then(Value::as_str) else {
                return Err(format!("{file} has a mutant with no id"));
            };
            ids.push(id.to_string());
        }
    }
    Ok(ids)
}

/// A path from `run.json` (or parent folder) as a project-relative path, when
/// it is inside the project. Probatio reads a relative path from the folder it
/// ran in; that is taken to be the project folder.
pub(crate) fn inside_project(project: &Path, path: &str) -> Option<String> {
    let p = Path::new(path);
    if !p.is_absolute() {
        let text = path.replace('\\', "/");
        let text = text.trim_start_matches("./").trim_end_matches('/');
        return if text.is_empty() || text == "." {
            None
        } else {
            Some(text.to_string())
        };
    }
    let root = project.canonicalize().ok()?;
    let canon = p.canonicalize().ok()?;
    let rel = canon.strip_prefix(&root).ok()?;
    let text = rel.to_str()?.replace('\\', "/");
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// `None` when `results/` is absent. An empty folder is `Some` of an empty list.
pub(crate) fn load_results(
    project: &Path,
    rel: &str,
    out_dir: &Path,
) -> Result<Option<Vec<Mutant>>, ReadError> {
    let results = out_dir.join("results");
    match fs::symlink_metadata(&results) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ReadError::Unreadable(format!(
                "cannot stat {rel}/results: {error}"
            )))
        }
        Ok(meta) if meta.file_type().is_symlink() || meta.is_dir() => {
            let root = project.canonicalize().map_err(|error| {
                ReadError::Unreadable(format!("cannot resolve the project folder: {error}"))
            })?;
            let canon = results.canonicalize().map_err(|error| {
                ReadError::Unreadable(format!("cannot resolve {rel}/results: {error}"))
            })?;
            if !canon.starts_with(&root) {
                return Err(ReadError::Unreadable(format!(
                    "{rel}/results resolves outside the project"
                )));
            }
            if !canon.is_dir() {
                return Err(ReadError::Unreadable(format!(
                    "{rel}/results is not a folder"
                )));
            }
        }
        Ok(_) => {
            return Err(ReadError::Unreadable(format!(
                "{rel}/results is not a folder"
            )))
        }
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(&results)
        .map_err(|error| ReadError::Unreadable(format!("cannot read {rel}/results: {error}")))?
    {
        let entry = entry.map_err(|error| {
            ReadError::Unreadable(format!("cannot read {rel}/results: {error}"))
        })?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            return Err(ReadError::Unreadable(
                "a result file name is not UTF-8".into(),
            ));
        };
        if name.ends_with(".json") {
            names.push(name);
        }
    }
    names.sort();
    let mut rows = Vec::new();
    for name in names {
        let rel_file = format!("{rel}/results/{name}");
        let path = results.join(&name);
        let meta = fs::symlink_metadata(&path)
            .map_err(|error| ReadError::Unreadable(format!("cannot stat {rel_file}: {error}")))?;
        let value = if meta.file_type().is_symlink() {
            read::read_json(project, &rel_file, "probatio")?
        } else if meta.is_file() {
            read::read_json_file(&path, &rel_file, "probatio")?
        } else {
            return Err(ReadError::Unreadable(format!(
                "{rel_file} {}",
                crate::fsx::not_a_file(&meta)
            )));
        };
        let outcome = outcome_of(&value)
            .map_err(|text| ReadError::Unreadable(format!("{rel_file} {text}")))?;
        let id = name.trim_end_matches(".json").to_string();
        rows.push(Mutant { id, outcome });
    }
    Ok(Some(rows))
}

pub(crate) fn outcome_of(value: &Value) -> Result<String, String> {
    let Some(outcome) = value.get("outcome").and_then(Value::as_str) else {
        return Err("has no outcome".into());
    };
    if outcome == "killed" && value.get("cause").and_then(Value::as_str) == Some("build") {
        Ok("unviable".into())
    } else {
        Ok(outcome.to_string())
    }
}

pub(crate) fn count(rows: &[Mutant], outcome: &str) -> usize {
    rows.iter().filter(|row| row.outcome == outcome).count()
}

pub(crate) fn survived(rows: &[Mutant]) -> usize {
    count(rows, "survived")
}

pub(crate) fn describe(rows: &[Mutant]) -> String {
    let mut counts: Vec<(String, usize)> = Vec::new();
    for row in rows {
        if let Some(slot) = counts.iter_mut().find(|(name, _)| *name == row.outcome) {
            slot.1 += 1;
        } else {
            counts.push((row.outcome.clone(), 1));
        }
    }
    counts.sort_by(|a, b| a.0.cmp(&b.0));
    counts
        .iter()
        .map(|(name, n)| format!("{n} {name}"))
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) struct TallyNote {
    pub(crate) text: String,
    pub(crate) saw_file: bool,
}

impl std::fmt::Display for TallyNote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

pub(crate) fn tally_note(project: &Path, rel: &str, result_survivors: usize) -> TallyNote {
    let rel_file = format!("{rel}/tally.json");
    let doc = match read::read_json(project, &rel_file, "probatio") {
        Err(ReadError::Missing(_)) => {
            return TallyNote {
                text: String::new(),
                saw_file: false,
            }
        }
        Err(ReadError::Unreadable(text)) if text.ends_with("does not exist") => {
            return TallyNote {
                text: String::new(),
                saw_file: false,
            }
        }
        Err(ReadError::Unreadable(text)) => {
            return TallyNote {
                text: format!("tally.json ignored ({text}); trusted results/"),
                saw_file: true,
            }
        }
        Ok(doc) => doc,
    };
    let Some(tally_survivors) = tally_survivors(&doc) else {
        return TallyNote {
            text: String::new(),
            saw_file: true,
        };
    };
    if tally_survivors == result_survivors {
        TallyNote {
            text: String::new(),
            saw_file: true,
        }
    } else {
        TallyNote {
            text: format!(
                "tally.json disagrees (tally survived {tally_survivors}, results survived {result_survivors}); trusted results/"
            ),
            saw_file: true,
        }
    }
}

fn tally_survivors(doc: &Value) -> Option<usize> {
    if let (Some(gaps), Some(rest)) = (
        doc.get("gaps").and_then(Value::as_array),
        doc.get("rest").and_then(Value::as_i64),
    ) {
        if rest >= 0 {
            return Some(gaps.len() + rest as usize);
        }
    }
    if let Some(n) = doc.get("survived").and_then(Value::as_i64) {
        if n >= 0 {
            return Some(n as usize);
        }
    }
    doc.get("summary")
        .and_then(Value::as_str)
        .and_then(survived_in_summary)
}

fn survived_in_summary(text: &str) -> Option<usize> {
    let mut number = None;
    for token in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.is_empty() {
            continue;
        }
        if token == "survived" {
            return number;
        }
        number = token.parse().ok();
    }
    None
}

/// Parse full planned mutant IDs from a Probatio v2 `plan.json`
/// (`mutantIds` / `mutants[].id`, validated against `mutantsTotal`).
/// Returns `Ok(None)` for legacy hash-only `plan.json` files.
pub(crate) fn parse_diff_plan_ids(
    doc: &Value,
    plan_rel: &str,
) -> Result<Option<Vec<String>>, String> {
    if !matches!(doc, Value::Object(_)) {
        return Err(format!("{plan_rel} must be a JSON object"));
    }
    let from_ids = match doc.get("mutantIds") {
        None => None,
        Some(Value::Array(arr)) => {
            let mut set = BTreeSet::new();
            for item in arr {
                let Some(id) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                    return Err(format!(
                        "{plan_rel}: mutantIds contains a non-string/empty id"
                    ));
                };
                set.insert(id.to_string());
            }
            Some(set)
        }
        Some(_) => return Err(format!("{plan_rel}: mutantIds must be an array")),
    };
    let from_objs = match doc.get("mutants") {
        None => None,
        Some(Value::Array(arr)) => {
            let mut set = BTreeSet::new();
            for item in arr {
                let Some(id) = item
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Err(format!("{plan_rel}: mutants entry missing string id"));
                };
                set.insert(id.to_string());
            }
            Some(set)
        }
        Some(_) => return Err(format!("{plan_rel}: mutants must be an array")),
    };
    let chosen = match (from_ids, from_objs) {
        (Some(a), Some(b)) if a != b => {
            return Err(format!("{plan_rel}: mutantIds and mutants disagree"));
        }
        (Some(a), _) => a,
        (None, Some(b)) => b,
        (None, None) => {
            if doc.get("mutantsTotal").is_some() {
                return Err(format!(
                    "{plan_rel}: mutantsTotal declared without mutantIds or mutants list"
                ));
            }
            return Ok(None);
        }
    };
    if let Some(raw_total) = doc.get("mutantsTotal") {
        match raw_total.as_u64() {
            Some(n) if n == chosen.len() as u64 => {}
            Some(n) => {
                return Err(format!(
                    "{plan_rel}: mutantsTotal ({n}) disagrees with planned mutant count ({})",
                    chosen.len()
                ));
            }
            None => {
                return Err(format!(
                    "{plan_rel}: mutantsTotal must be a non-negative integer"
                ));
            }
        }
    }
    if chosen.is_empty() {
        return Err(format!("{plan_rel} lists 0 planned mutants"));
    }
    Ok(Some(chosen.into_iter().collect()))
}

/// Cross-check a `mutate diff` run's `plan.json` IDs against generated mutants
/// under `<out>/generate` (when present) so tampering `plan.json` to drop
/// generated mutants fails closed (`C2-RT-3`).
pub(crate) fn check_diff_plan_against_generate(
    project: &Path,
    out_dir: &Path,
    rel: &str,
    plan_rel: &str,
    plan_ids: &[String],
) -> Result<(), String> {
    let Some(parent) = out_dir.parent() else {
        return Ok(());
    };
    let gen_dir = parent.join("generate");
    let has_gen_json = gen_dir.join("mutants.json").is_file()
        || gen_dir.join("mutants").join("mutants.json").is_file()
        || fs::read_dir(&gen_dir).ok().is_some_and(|rd| {
            rd.flatten().any(|e| {
                e.path()
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            })
        });
    if !has_gen_json {
        return Ok(());
    }
    let gen_rel = rel
        .rsplit_once('/')
        .map(|(dir, _)| format!("{dir}/generate"))
        .or_else(|| inside_project(project, &gen_dir.to_string_lossy()))
        .ok_or_else(|| "generate folder resolves outside the project".to_string())?;
    let mut gen_ids = mutant_ids(project, &gen_rel)?;
    if gen_ids.is_empty() && gen_dir.join("mutants").join("mutants.json").is_file() {
        gen_ids = mutant_ids(project, &format!("{gen_rel}/mutants/mutants.json"))?;
    }
    let planned: BTreeSet<&str> = plan_ids.iter().map(String::as_str).collect();
    let mut missing: Vec<String> = gen_ids
        .into_iter()
        .filter(|id| !planned.contains(id.as_str()))
        .collect();
    missing.sort();
    missing.dedup();
    if !missing.is_empty() {
        let shown: Vec<&str> = missing.iter().take(4).map(String::as_str).collect();
        return Err(format!(
            "{plan_rel} omits {} generated mutant(s) present in {gen_rel}: {}",
            missing.len(),
            shown.join(", ")
        ));
    }
    Ok(())
}

/// Fail closed when `results/*.json` contains any mutant ID not accounted for
/// by the planned mutant list (`plan.json` or `run.json` patches), catching
/// tampered plans that drop `timeout`, `unviable`, or extra results (`C2-RT-3`).
pub(crate) fn check_unexpected_results(
    plan_ids: &[String],
    rows: &[Mutant],
    source_label: &str,
) -> Result<(), String> {
    let planned: BTreeSet<&str> = plan_ids.iter().map(String::as_str).collect();
    let mut extra: Vec<String> = rows
        .iter()
        .filter(|row| !planned.contains(row.id.as_str()))
        .map(|row| format!("{} ({})", row.id, row.outcome))
        .collect();
    extra.sort();
    extra.dedup();
    if !extra.is_empty() {
        let shown: Vec<&str> = extra.iter().take(4).map(String::as_str).collect();
        return Err(format!(
            "results/ contains {} mutant(s) missing from {source_label}: {}",
            extra.len(),
            shown.join(", ")
        ));
    }
    Ok(())
}
