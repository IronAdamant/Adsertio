//! The Trammel adapter. It reads `.trammel/store` (and the journal beside it)
//! and answers one selector. It never runs Trammel and never writes.
//!
//! A step passes only when `verification.passed` is true. A missing
//! verification is not a pass and not a fail: the step has not been checked.
//! A plan passes only when it has at least one step and every step passes.
//! Any failed step refutes the plan. A constraint passes when it exists and
//! `active` is not false (`active` defaults to true, as Trammel does when it
//! lists constraints). A failure selector passes when that row exists; it
//! does not fail when the row is absent.

use crate::claim;
use crate::read::{self, ReadError};
use crate::selector::{self, Trammel as Sel};
use crate::verdict::{Evidence, State};
use std::path::Path;

pub fn evaluate(project: &Path, pointer: &str) -> Evidence {
    evaluate_with(project, pointer, None, None)
}

pub fn evaluate_with(
    project: &Path,
    pointer: &str,
    signers: Option<&Path>,
    verifier: Option<&Path>,
) -> Evidence {
    if let Err(text) = claim::valid_pointer(pointer) {
        return evidence(pointer, State::Unreadable, text);
    }
    let (_, rel, selector) = selector::split(pointer);
    if selector == Some("host-oracle") {
        return crate::host_oracle::evaluate_host_oracle_file_with(
            project, pointer, rel, "trammel", None, signers, verifier,
        );
    }
    let at = crate::home::trammel(project, rel);
    if let Err(err) = at.validate() {
        return evidence(pointer, State::Unreadable, at.explain(err));
    }
    let index = match crate::cache::trammel(&at.root, &at.rel, || {
        let loaded = read::load_trammel_text(&at.root, &at.rel)?;
        crate::trammel_idx::parse(&loaded.text, &at.rel)
    }) {
        Ok(index) => index,
        Err(ReadError::Missing(text)) => {
            return evidence(pointer, State::Missing, at.explain(text))
        }
        Err(ReadError::Unreadable(text)) => {
            return evidence(pointer, State::Unreadable, at.explain(text))
        }
    };
    let sel = match selector::trammel(selector.unwrap_or("")) {
        Ok(sel) => sel,
        Err(text) => return evidence(pointer, State::Unreadable, text),
    };
    match judge(&index, sel) {
        Ok((state, detail, stamp)) => {
            let mut found = evidence(pointer, state, detail);
            if found.state == State::Pass {
                found.at = stamp.at;
                found.provenance = stamp.provenance;
                found.untracked_provenance = stamp.untracked;
                found.malformed = stamp.malformed;
            }
            found
        }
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

fn judge(
    index: &crate::trammel_idx::Index,
    sel: Sel,
) -> Result<(State, String, crate::trammel_idx::Stamp), String> {
    let bare = crate::trammel_idx::Stamp {
        at: None,
        provenance: Vec::new(),
        untracked: false,
        malformed: false,
    };
    match sel {
        Sel::Step { plan, step } => {
            let hit = index.step(plan, step)?;
            let what = format!("plan {plan} step {step}");
            let (state, detail) = match hit.kind {
                crate::trammel_idx::StepKind::NotInStore => (
                    State::Missing,
                    format!("plan {plan} step {step} is not in the store"),
                ),
                crate::trammel_idx::StepKind::NotVerified => {
                    (State::Missing, format!("{what} is not yet verified"))
                }
                crate::trammel_idx::StepKind::Bad => (
                    State::Unreadable,
                    format!("{what} verification is not an object"),
                ),
                crate::trammel_idx::StepKind::Fail(why) => (
                    State::Fail,
                    match why {
                        Some(msg) => format!("{what} failed Law G7 host_checks: {msg}"),
                        None => format!("{what} verification.passed is not true"),
                    },
                ),
                crate::trammel_idx::StepKind::Pass => {
                    (State::Pass, format!("{what} verification.passed is true"))
                }
            };
            Ok((state, detail, hit.stamp))
        }
        Sel::Plan(plan) => {
            let hit = index.plan(plan)?;
            let (state, detail) = match hit.kind {
                crate::trammel_idx::PlanKind::Unknown => {
                    (State::Missing, format!("plan {plan} is not in the store"))
                }
                crate::trammel_idx::PlanKind::NoSteps => {
                    (State::Missing, format!("plan {plan} has no steps"))
                }
                crate::trammel_idx::PlanKind::Bad => (
                    State::Unreadable,
                    format!("plan {plan} has a verification that is not an object"),
                ),
                crate::trammel_idx::PlanKind::Fail { failed } => (
                    State::Fail,
                    format!(
                        "plan {plan} has {failed} step(s) whose verification.passed is not true"
                    ),
                ),
                crate::trammel_idx::PlanKind::Waiting { waiting } => (
                    State::Missing,
                    format!("plan {plan} has {waiting} step(s) not yet verified"),
                ),
                crate::trammel_idx::PlanKind::Pass { steps } => (
                    State::Pass,
                    format!(
                        "plan {plan} has {steps} step(s) and every verification.passed is true"
                    ),
                ),
            };
            Ok((state, detail, hit.stamp))
        }
        Sel::Constraint(id) => match index.constraint(id)? {
            crate::trammel_idx::ConstraintKind::Missing => Ok((
                State::Missing,
                format!("constraint {id} is not in the store"),
                bare,
            )),
            crate::trammel_idx::ConstraintKind::Active => {
                Ok((State::Pass, format!("constraint {id} is active"), bare))
            }
            crate::trammel_idx::ConstraintKind::Inactive => {
                Ok((State::Fail, format!("constraint {id} is inactive"), bare))
            }
            crate::trammel_idx::ConstraintKind::Bad => {
                Err(format!("constraint {id} active is not a boolean"))
            }
        },
        Sel::Failure(id) => {
            if index.failure(id)? {
                Ok((State::Pass, format!("failure {id} is recorded"), bare))
            } else {
                Ok((
                    State::Missing,
                    format!("failure {id} is not in the store"),
                    bare,
                ))
            }
        }
        Sel::HostOracle => Err("host-oracle handled before store index".into()),
    }
}
