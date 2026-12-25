//! The Probatio adapter. It reads a run's output folder. `results/*.json` is
//! the source of truth. `tally.json` is a cache: when the two disagree, the
//! results stand and the detail says so. It never runs Probatio and never
//! writes.
//!
//! A whole run fails only when some mutant survived. It passes only when at
//! least one mutant was killed, none survived, and the run is shown to be
//! complete. `timeout` and `unviable` (including `killed` with `cause`
//! `build`) do not survive and do not kill. On their own, with no kill and no
//! survivor, the run is inconclusive. `flaky`, `error`, and `no coverage`
//! block a pass: the run is inconclusive. An outcome Probatio does not write
//! makes the run unreadable.
//!
//! Complete means every mutant in every mutant list `run.json` names (or every
//! planned mutant in `plan.json` v2 for `mutate diff` runs under `C1-E2E-5`)
//! has a result. A run still going, a capped run, or a legacy hash-only
//! `mutate diff` `plan.json` is inconclusive. One broken results file makes
//! the run unreadable; it is not dropped. `#ledger` counts entries and is
//! never a pass: an unchecked ledger is not proof.

use crate::claim;
use crate::fsx;
use crate::json::Value;
use crate::probatio_io::{
    check_diff_plan_against_generate, check_unexpected_results, count, describe, inside_project,
    load_results, mutant_ids, outcome_of, parse_diff_plan_ids, survived, tally_note, Mutant,
};
use crate::read::{self, ReadError};
use crate::selector::{self, Probatio as Sel};
use crate::verdict::{Evidence, Provenance, State};
use std::path::{Path, PathBuf};

/// Every outcome Probatio writes (`Verdict::as_str` in Probatio).
const KNOWN_OUTCOMES: &[&str] = &[
    "killed",
    "survived",
    "timeout",
    "no coverage",
    "unviable",
    "flaky",
    "error",
];

/// Outcomes that mean the run did not settle that mutant.
const BLOCKING_OUTCOMES: &[&str] = &["flaky", "error"];

pub fn evaluate(project: &Path, pointer: &str) -> Evidence {
    if let Err(text) = claim::valid_pointer(pointer) {
        return evidence(pointer, State::Unreadable, text);
    }
    let (_, rel, selector) = selector::split(pointer);
    let rel = rel.trim_end_matches(['/', '\\']);
    let sel = selector::probatio(selector.unwrap_or(""));
    if sel == Ok(Sel::Ledger) {
        return ledger(project, pointer, rel);
    }
    let out_dir = match resolve(project, rel) {
        Ok(path) => path,
        Err(ReadError::Missing(text)) => return evidence(pointer, State::Missing, text),
        Err(ReadError::Unreadable(text)) => return evidence(pointer, State::Unreadable, text),
    };
    if !out_dir.is_dir() {
        return file_instead_of_folder(project, pointer, rel);
    }
    match sel {
        Ok(Sel::Run) => whole_run(project, pointer, rel, &out_dir),
        Ok(Sel::Ledger) => ledger(project, pointer, rel),
        Ok(Sel::Mutant(id)) => one_mutant(project, pointer, rel, &id),
        Err(text) => evidence(pointer, State::Unreadable, text),
    }
}

fn evidence(pointer: &str, state: State, detail: impl Into<String>) -> Evidence {
    Evidence {
        pointer: pointer.to_string(),
        state,
        detail: detail.into(),
        at: None,
        provenance: Vec::new(),
        untracked_provenance: false,
        malformed: false,
        principal: None,
        canonical_signers: false,
        receipt_signed: false,
    }
}

/// Extract optional run provenance (`git_commit`, `git_tree`, `timestamp`)
/// from `<rel>/run.json`. Older `run.json` files omitting these keys leave
/// `provenance`/`at` empty for backwards compatibility.
fn attach_run_provenance(run: &Value, ev: &mut Evidence) {
    let (at, at_bad) = crate::fresh::read_time(run.get("timestamp"));
    let (commit_raw, mut commit_bad) = crate::fresh::read_commit(run.get("git_commit"));
    let commit = match commit_raw {
        Some(c) if c.len() >= 7 && c.bytes().all(|b| b.is_ascii_hexdigit()) => Some(c),
        Some(_) => {
            commit_bad = true;
            None
        }
        None => None,
    };
    let (tree, tree_bad) = crate::fresh::read_tree(run.get("git_tree"));
    ev.at = at;
    if at_bad || commit_bad || tree_bad {
        ev.malformed = true;
    }
    if commit.is_some() || tree.is_some() {
        ev.provenance.push(Provenance { commit, tree });
    }
}

fn resolve(project: &Path, rel: &str) -> Result<PathBuf, ReadError> {
    match fsx::project_file(project, rel) {
        Ok(path) => Ok(path),
        Err(text) if text.ends_with("does not exist") => Err(ReadError::Missing(text)),
        Err(text) => Err(ReadError::Unreadable(text)),
    }
}

fn file_instead_of_folder(_project: &Path, pointer: &str, _rel: &str) -> Evidence {
    evidence(
        pointer,
        State::Unreadable,
        "probatio pointers name the run's output folder",
    )
}

fn whole_run(project: &Path, pointer: &str, rel: &str, out_dir: &Path) -> Evidence {
    let loaded = match crate::cache::probatio(project, rel, || {
        load_results(project, rel, out_dir).map(|rows| {
            rows.map(|items| {
                items
                    .into_iter()
                    .map(|item| (item.id, item.outcome))
                    .collect()
            })
        })
    }) {
        Ok(rows) => rows.map(|arc| {
            arc.iter()
                .map(|(id, outcome)| Mutant {
                    id: id.clone(),
                    outcome: outcome.clone(),
                })
                .collect::<Vec<_>>()
        }),
        Err(ReadError::Unreadable(text)) => return evidence(pointer, State::Unreadable, text),
        Err(ReadError::Missing(text)) => return evidence(pointer, State::Missing, text),
    };
    let tally = tally_note(
        project,
        rel,
        loaded.as_ref().map(|rows| survived(rows)).unwrap_or(0),
    );
    let Some(rows) = loaded else {
        return if tally.saw_file {
            evidence(
                pointer,
                State::Inconclusive,
                format!("results were missing; tally.json is not used as proof. {tally}"),
            )
        } else {
            evidence(pointer, State::Missing, "no mutant results".to_string())
        };
    };
    if rows.is_empty() {
        return if tally.saw_file {
            evidence(
                pointer,
                State::Inconclusive,
                format!("results were missing; tally.json is not used as proof. {tally}"),
            )
        } else {
            evidence(pointer, State::Missing, "no mutant results".to_string())
        };
    }
    let killed = count(&rows, "killed");
    let survivors = survived(&rows);
    let mut detail = describe(&rows);
    if !tally.text.is_empty() {
        detail.push(' ');
        detail.push_str(&tally.text);
    }
    if survivors > 0 {
        return evidence(pointer, State::Fail, detail);
    }
    if let Some(odd) = rows
        .iter()
        .find(|row| !KNOWN_OUTCOMES.contains(&row.outcome.as_str()))
    {
        return evidence(
            pointer,
            State::Unreadable,
            format!(
                "{detail}; outcome \"{}\" is not one Probatio writes, so the run is not proof",
                fsx::clip(&odd.outcome, 40)
            ),
        );
    }
    let blocking: usize = BLOCKING_OUTCOMES.iter().map(|o| count(&rows, o)).sum();
    if blocking > 0 {
        return evidence(
            pointer,
            State::Inconclusive,
            format!("{detail}; a flaky or error result did not settle its mutant"),
        );
    }
    let uncovered = count(&rows, "no coverage");
    if uncovered > 0 {
        return evidence(
            pointer,
            State::Inconclusive,
            format!(
                "{detail}; {uncovered} mutant(s) had no coverage: no test ran that line, and Probatio's tally says that is not a pass"
            ),
        );
    }
    let run = match planned(project, rel, out_dir, &rows) {
        Plan::Waiting { done, total } => {
            return evidence(
                pointer,
                State::Inconclusive,
                format!("{detail}; {done} of {total} mutants in the run have a result, so the run may be unfinished or capped"),
            )
        }
        Plan::Unknown(why) => {
            return evidence(
                pointer,
                State::Inconclusive,
                format!("{detail}; cannot tell whether the run finished: {why}"),
            )
        }
        Plan::Complete(run) => run,
    };
    if killed > 0 {
        let mut ev = evidence(pointer, State::Pass, detail);
        attach_run_provenance(&run, &mut ev);
        ev
    } else {
        evidence(pointer, State::Inconclusive, detail)
    }
}

enum Plan {
    /// Every mutant in the run's list has a result, carrying parsed `run.json`.
    Complete(Value),
    Waiting {
        done: usize,
        total: usize,
    },
    /// The run's full mutant list cannot be found or read, so the run cannot
    /// be shown to be complete.
    Unknown(String),
}

/// Compare the results with every planned mutant: for `mutate diff` runs,
/// validates the full planned set in `<out>/plan.json` (v2 schema); otherwise
/// checks every mutant list named by `<rel>/run.json`'s `patches`.
fn planned(project: &Path, rel: &str, out_dir: &Path, rows: &[Mutant]) -> Plan {
    if let Some(plan) = diff_plan(project, rel, out_dir, rows) {
        return plan;
    }
    let run_rel = format!("{rel}/run.json");
    let run = match read_run_json(project, &run_rel) {
        Ok(value) => value,
        Err(why) => return Plan::Unknown(why),
    };
    let entries: Vec<&str> = match run.get("patches") {
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                match item.as_str() {
                    Some(text) if !text.is_empty() => out.push(text),
                    _ => {
                        return Plan::Unknown(format!(
                            "{run_rel} has a patches entry that is not a path"
                        ))
                    }
                }
            }
            out
        }
        Some(Value::String(path)) if !path.is_empty() => vec![path.as_str()],
        _ => return Plan::Unknown(format!("{run_rel} names no patches")),
    };
    if entries.is_empty() {
        return Plan::Unknown(format!("{run_rel} names no patches"));
    }
    let mut ids: Vec<String> = Vec::new();
    for entry in entries {
        match mutant_ids(project, entry) {
            Ok(found) => {
                for id in found {
                    if !ids.contains(&id) {
                        ids.push(id);
                    }
                }
            }
            Err(why) => return Plan::Unknown(why),
        }
    }
    if ids.is_empty() {
        return Plan::Unknown(format!("the patches {run_rel} names list no mutants"));
    }
    if let Err(why) = check_unexpected_results(&ids, rows, &format!("{run_rel} patches")) {
        return Plan::Unknown(why);
    }
    let total = ids.len();
    let done = ids
        .iter()
        .filter(|id| rows.iter().any(|row| &row.id == *id))
        .count();
    if done < total {
        Plan::Waiting { done, total }
    } else {
        Plan::Complete(run)
    }
}

fn read_run_json(project: &Path, run_rel: &str) -> Result<Value, String> {
    match read::read_json(project, run_rel, "probatio") {
        Ok(value) => Ok(value),
        Err(ReadError::Missing(_)) => Err(format!(
            "{run_rel} is missing, so the run's mutant list is unknown"
        )),
        Err(ReadError::Unreadable(text)) if text.ends_with("does not exist") => Err(format!(
            "{run_rel} is missing, so the run's mutant list is unknown"
        )),
        Err(ReadError::Unreadable(text)) => Err(text),
    }
}

/// Evaluate a `probatio mutate diff` run (`<out>/plan.json` + `<out>/generate`
/// beside `<out>/run`). Schema v2 `plan.json` carries full `mutantIds` /
/// `mutants` and `mutantsTotal` so completed diff runs verify cleanly while
/// capped or legacy hash-only diff runs remain `Inconclusive` (`C1-E2E-5`).
fn diff_plan(project: &Path, rel: &str, out_dir: &Path, rows: &[Mutant]) -> Option<Plan> {
    let parent = out_dir.parent()?;
    if !(parent.join("plan.json").is_file() && parent.join("generate").is_dir()) {
        return None;
    }
    let plan_rel = rel
        .rsplit_once('/')
        .map(|(dir, _)| format!("{dir}/plan.json"))
        .or_else(|| inside_project(project, &parent.join("plan.json").to_string_lossy()));
    let Some(plan_rel) = plan_rel else {
        return Some(Plan::Unknown(
            "this is a mutate diff run; plan.json resolves outside the project".into(),
        ));
    };
    let doc = match read::read_json(project, &plan_rel, "probatio") {
        Ok(v) => v,
        Err(err) => {
            return Some(Plan::Unknown(format!(
                "this is a mutate diff run; cannot read {plan_rel}: {}",
                err.text()
            )))
        }
    };
    let ids = match parse_diff_plan_ids(&doc, &plan_rel) {
        Ok(Some(ids)) => ids,
        Ok(None) => {
            return Some(Plan::Unknown(
                "this is a mutate diff run; Probatio does not write the full list of mutants a diff plans (plan.json holds only a hash, and generate/mutants.json only the batch sent to the run), so a capped call cannot be told from a whole one. Point at #mutant:<id>, or score with mutate generate and mutate run".into(),
            ));
        }
        Err(why) => return Some(Plan::Unknown(why)),
    };
    if let Err(why) = check_diff_plan_against_generate(project, out_dir, rel, &plan_rel, &ids) {
        return Some(Plan::Unknown(why));
    }
    if let Err(why) = check_unexpected_results(&ids, rows, &plan_rel) {
        return Some(Plan::Unknown(why));
    }
    let total = ids.len();
    let done = ids
        .iter()
        .filter(|id| rows.iter().any(|row| &row.id == *id))
        .count();
    if done < total {
        return Some(Plan::Waiting { done, total });
    }
    let run_rel = format!("{rel}/run.json");
    match read_run_json(project, &run_rel) {
        Ok(run) => Some(Plan::Complete(run)),
        Err(why) => Some(Plan::Unknown(why)),
    }
}

/// `id` is a single file name: `selector::probatio` checked it.
fn one_mutant(project: &Path, pointer: &str, rel: &str, id: &str) -> Evidence {
    let rel_file = format!("{rel}/results/{id}.json");
    let value = match read::read_json(project, &rel_file, "probatio") {
        Ok(value) => value,
        Err(ReadError::Missing(text)) => return evidence(pointer, State::Missing, text),
        Err(ReadError::Unreadable(text)) => return evidence(pointer, State::Unreadable, text),
    };
    let outcome = match outcome_of(&value) {
        Ok(outcome) => outcome,
        Err(text) => return evidence(pointer, State::Unreadable, format!("{rel_file} {text}")),
    };
    match outcome.as_str() {
        "killed" => {
            let mut ev = evidence(
                pointer,
                State::Pass,
                format!("mutant {id} outcome is killed"),
            );
            match read::read_json(project, &format!("{rel}/run.json"), "probatio") {
                Ok(run) => attach_run_provenance(&run, &mut ev),
                Err(ReadError::Missing(_)) => {}
                Err(ReadError::Unreadable(_)) => ev.malformed = true,
            }
            ev
        }
        "survived" => evidence(
            pointer,
            State::Fail,
            format!("mutant {id} outcome is survived"),
        ),
        other if KNOWN_OUTCOMES.contains(&other) => evidence(
            pointer,
            State::Inconclusive,
            format!("mutant {id} outcome \"{other}\" is not a kill and not a survivor"),
        ),
        other => evidence(
            pointer,
            State::Unreadable,
            format!(
                "mutant {id} outcome \"{}\" is not one Probatio writes",
                fsx::clip(other, 40)
            ),
        ),
    }
}

fn ledger(project: &Path, pointer: &str, rel: &str) -> Evidence {
    let rel_file = if rel.ends_with("ledger.json") {
        rel.to_string()
    } else {
        format!("{rel}/ledger.json")
    };
    let value = match read::read_json(project, &rel_file, "probatio") {
        Ok(value) => value,
        Err(ReadError::Missing(_)) => {
            return evidence(
                pointer,
                State::Missing,
                format!("{rel_file} does not exist"),
            )
        }
        Err(ReadError::Unreadable(text)) => return evidence(pointer, State::Unreadable, text),
    };
    let Some(entries) = value.get("entries").and_then(Value::as_array) else {
        return evidence(
            pointer,
            State::Unreadable,
            format!("{rel_file} has no entries array"),
        );
    };
    let mut counts: Vec<(String, usize)> = Vec::new();
    for entry in entries {
        let status = entry
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unlabelled")
            .to_string();
        if let Some(slot) = counts.iter_mut().find(|(name, _)| *name == status) {
            slot.1 += 1;
        } else {
            counts.push((status, 1));
        }
    }
    counts.sort_by(|a, b| a.0.cmp(&b.0));
    let breakdown = if counts.is_empty() {
        String::new()
    } else {
        format!(
            " ({})",
            counts
                .iter()
                .map(|(name, n)| format!("{n} {name}"))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    evidence(
        pointer,
        State::Inconclusive,
        format!(
            "{} ledger entries{breakdown}; an unchecked ledger is not proof",
            entries.len()
        ),
    )
}
