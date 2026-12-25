//! Evidence attachment (`adsertio_attach` single and batch) split out of
//! `src/tools.rs`.

use crate::claim::{self, Claim};
use crate::fsx;
use crate::json::Value;
use crate::path_guard::is_symlink_or_reparse;
use crate::store::Store;
use crate::tool::{Args, Kind, Param};
use crate::tools_claim::nothing_written;
use crate::verdict;

/// The fields of one attach: the single-attach arguments, and each object in
/// `items`.
pub(crate) const ATTACH_FIELDS: &[Param] = &[
    Param {
        name: "id",
        kind: Kind::Str,
        required: true,
        doc: "Claim id.",
        choices: &[],
        fields: &[],
    },
    Param {
        name: "evidence",
        kind: Kind::StrList,
        required: false,
        doc: "Pointers.",
        choices: &[],
        fields: &[],
    },
    Param {
        name: "finding_state",
        kind: Kind::Str,
        required: false,
        doc: "State.",
        choices: &["open", "resolved", "partial", "regressed", "disproven"],
        fields: &[],
    },
];

fn incoming_pointers(a: &Args) -> Result<Vec<String>, String> {
    let incoming: Vec<String> = a
        .list("evidence")
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    if incoming.is_empty() {
        return Err("evidence is empty; pass one or more pointers".into());
    }
    for pointer in &incoming {
        crate::selector::check(pointer)?;
    }
    let mut seen = Vec::new();
    for pointer in &incoming {
        if seen.iter().any(|kept| kept == pointer) {
            return Err(format!(
                "evidence \"{}\" is repeated",
                fsx::clip(pointer, 60)
            ));
        }
        seen.push(pointer.clone());
    }
    Ok(incoming)
}

pub(crate) fn attach(a: &Args) -> Result<Value, String> {
    let store = Store::open_at(
        a.str("project_root"),
        a.bool("allow_home_root") == Some(true),
    )?;
    crate::store::claims_ready(&store, false)?;
    if a.has("items") {
        return attach_batch(&store, a);
    }
    if !a.has("id") {
        return Err(
            "missing required argument: id. To add pointers to several claims, pass items: [{id, evidence}, ...] in one call."
                .into(),
        );
    }
    let finding_state = match a.str("finding_state") {
        Some("deferred_approved") => {
            return Err(
                "deferred_approved is refused over MCP and claim/attach; use CLI-only `adsertio defer --id <claim> --ref <issue>`"
                    .into(),
            );
        }
        Some(s) => {
            claim::validate_finding_state(s)?;
            Some(s)
        }
        None => None,
    };
    let incoming = if a.has("evidence") {
        incoming_pointers(a)?
    } else if finding_state.is_some() {
        Vec::new()
    } else {
        return Err(
            "missing required argument: evidence (or finding_state). To add pointers to several claims, pass items: [{id, evidence}, ...] in one call."
                .into(),
        );
    };
    let id = a.str("id").unwrap_or("");
    attach_one(&store, id, &incoming, finding_state, true)
}

fn attach_batch(store: &Store, a: &Args) -> Result<Value, String> {
    if let Some(field) = ATTACH_FIELDS.iter().find(|p| a.has(p.name)) {
        return Err(format!(
            "pass items, or id and evidence, not both (got items and {}). Put {} inside each item.",
            field.name, field.name
        ));
    }
    let items = a.objects("items");
    if items.is_empty() {
        return Err("items is empty; pass one or more {id, evidence} objects".into());
    }
    let mut plan: Vec<(String, Vec<String>, Option<String>)> = Vec::new();
    for (n, item) in items.iter().enumerate() {
        let label = format!("attach item {}", n + 1);
        let args = crate::tool::validate_fields("an attach item", ATTACH_FIELDS, item)
            .map_err(|e| nothing_written(&label, &e))?;
        let id = args.str("id").unwrap_or("").to_string();
        let finding_state = match args.str("finding_state") {
            Some("deferred_approved") => {
                return Err(nothing_written(
                    &label,
                    "deferred_approved is refused over MCP; use CLI-only `adsertio defer`",
                ));
            }
            Some(s) => {
                claim::validate_finding_state(s).map_err(|e| nothing_written(&label, &e))?;
                Some(s.to_string())
            }
            None => None,
        };
        let incoming = if args.has("evidence") {
            incoming_pointers(&args).map_err(|e| nothing_written(&label, &e))?
        } else if finding_state.is_some() {
            Vec::new()
        } else {
            return Err(nothing_written(
                &label,
                "missing required argument: evidence (or finding_state)",
            ));
        };
        if let Some(first) = plan.iter().position(|(other, _, _)| *other == id) {
            return Err(format!(
                "{label}: claim \"{}\" is also attach item {}. Put all of its pointers in one item. Nothing was written.",
                fsx::clip(&id, 60),
                first + 1
            ));
        }
        attach_one(store, &id, &incoming, finding_state.as_deref(), false)
            .map_err(|e| nothing_written(&label, &e))?;
        plan.push((id, incoming, finding_state));
    }
    let mut done: Vec<Value> = Vec::new();
    let mut written: Vec<&str> = Vec::new();
    for (n, (id, incoming, finding_state)) in plan.iter().enumerate() {
        match attach_one(store, id, incoming, finding_state.as_deref(), true) {
            Ok(v) => {
                done.push(v);
                written.push(id);
            }
            Err(e) => {
                let rest: Vec<&str> = plan[n..].iter().map(|(id, _, _)| id.as_str()).collect();
                return Err(format!(
                    "attach item {} not written: {}. Updated: [{}]. Not updated: [{}]. Call adsertio_attach again with only the items not updated.",
                    n + 1,
                    e.trim_end_matches('.'),
                    written.join(", "),
                    rest.join(", ")
                ));
            }
        }
    }
    Ok(Value::obj(vec![("claims", Value::Array(done))]))
}

fn attach_one(
    store: &Store,
    id: &str,
    incoming: &[String],
    finding_state: Option<&str>,
    write: bool,
) -> Result<Value, String> {
    let path = fsx::join_id(&store.claims_dir(), id, 1)?.with_extension("md");
    let body = || {
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(_) => {
                return Err(format!(
                    "no claim with id \"{}\". Call adsertio_ls for the ids, or adsertio_claim to record one.",
                    fsx::clip(id, 60)
                ))
            }
        };
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            return Err(format!("{} is not a claim file", path.display()));
        }
        let text = fsx::read_strict(&path)?;
        let mut claim = Claim::parse(id, &text)
            .map_err(|e| format!("corrupt claim {id} ({}): {e}", path.display()))?;
        if claim.drifted {
            let why = if claim.stamp.is_none() {
                "its stamp line is missing"
            } else {
                "it was edited outside adsertio"
            };
            return Err(format!(
                "claim \"{id}\" is drifted ({why}); refusing to attach and overwrite its stamp. Repair or recreate the claim first (adsertio check lists drifted claims)."
            ));
        }
        for pointer in incoming {
            if claim.evidence.iter().any(|kept| kept == pointer) {
                return Err(format!(
                    "evidence \"{}\" is already on claim \"{id}\"",
                    fsx::clip(pointer, 60)
                ));
            }
        }
        if claim.evidence.len() + incoming.len() > claim::MAX_POINTERS {
            return Err(format!(
                "claim \"{id}\" would have more than {} pointers. A claim holds {} at most; nothing was written.",
                claim::MAX_POINTERS,
                claim::MAX_POINTERS
            ));
        }
        claim.evidence.extend(incoming.iter().cloned());
        let reopened_state = if let Some(fs) = finding_state {
            claim::validate_finding_state(fs)?;
            let was_deferred = claim.finding_state.as_deref() == Some("deferred_approved");
            claim.finding_state = Some(fs.to_string());
            if was_deferred && fs != "deferred_approved" {
                claim.deferral_ref = None;
                claim.deferral_authority = None;
                claim.deferral_proof = None;
                Some(fs)
            } else {
                None
            }
        } else {
            None
        };
        verdict::check_disproof_authority(&store.project, &claim)?;
        let bytes = claim.seal().into_bytes();
        if bytes.len() as u64 > claim::MAX_CLAIM_BYTES {
            return Err(format!(
                "claim \"{id}\" would be larger than {} bytes; nothing was written.",
                claim::MAX_CLAIM_BYTES
            ));
        }
        if write {
            if let Some(new_state) = reopened_state {
                crate::defer_ledger::record_reopened(store, id, new_state)?;
            }
            fsx::write_atomic(&path, &bytes, true)
                .map_err(|e| format!("claim \"{id}\" not updated: {e}"))?;
        }
        let mut out = vec![
            ("id", Value::str(&claim.id)),
            ("evidence", Value::uint(claim.evidence.len() as u64)),
            (
                "added",
                Value::Array(incoming.iter().map(|p| Value::str(p.as_str())).collect()),
            ),
        ];
        if let Some(fs) = &claim.finding_state {
            out.push(("finding_state", Value::str(fs)));
        }
        if let Some(stamp) = &claim.stamp {
            out.push(("stamp", Value::str(stamp)));
        }
        Ok(Value::obj(out))
    };
    if write {
        if std::fs::symlink_metadata(&path).is_err() {
            return body();
        }
        fsx::with_claim_lock(&store.attach_lock(id)?, body)
    } else {
        body()
    }
}
