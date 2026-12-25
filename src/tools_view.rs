//! Claim listing (`adsertio_ls`), verdict viewing (`adsertio_view`), and
//! single-snapshot `--gate-keep` evaluation split out of `src/tools.rs`.

use crate::claim::{self, Claim};
use crate::defer::GateKeepResult;
use crate::fsx;
use crate::json::Value;
use crate::store::Store;
use crate::tool::{Args, MAX_PAGE};
use crate::verdict;

const LARGE_LIST: u64 = 100;

pub(crate) fn ls(a: &Args) -> Result<Value, String> {
    let (limit, offset) = page_args(a)?;
    let Some(store) = Store::open_if_any_at(
        a.str("project_root"),
        a.bool("allow_home_root") == Some(true),
    )?
    else {
        return Ok(no_claims_yet(vec![
            ("claims", Value::Array(Vec::new())),
            ("count", Value::uint(0)),
        ]));
    };
    let (claims, store_warnings) = claim::load_all_with_warnings(&store, true)?;
    let rows: Vec<Value> = claims
        .iter()
        .map(|claim| {
            let mut fields = vec![
                ("id", Value::str(&claim.id)),
                ("summary", Value::str(&claim.summary)),
                ("pointers", Value::uint(claim.evidence.len() as u64)),
            ];
            if let Some(sev) = &claim.severity {
                fields.push(("severity", Value::str(sev)));
            }
            if let Some(fs) = &claim.finding_state {
                fields.push(("finding_state", Value::str(fs)));
            }
            if let Some(src) = &claim.source {
                fields.push(("source", Value::str(src)));
            }
            if let Some(dref) = &claim.deferral_ref {
                fields.push(("deferral_ref", Value::str(dref)));
            }
            if let Some(stamp) = &claim.stamp {
                fields.push(("stamp", Value::str(stamp)));
            }
            if claim.drifted {
                fields.push(("drifted", Value::Bool(true)));
            }
            Value::obj(fields)
        })
        .collect();
    let total = rows.len() as u64;
    let verbose = a.bool("verbose") == Some(true);
    let mut extra = vec![("count", Value::uint(total))];
    if !store_warnings.is_empty() {
        extra.push(("integrity_ok", Value::Bool(false)));
        extra.push(("warnings", warnings_value(&store_warnings)));
    }
    let out = finish_page("adsertio_ls", rows, limit, offset, extra, a);
    Ok(crate::defer::shape_compact(out, verbose))
}

pub(crate) fn view(a: &Args) -> Result<Value, String> {
    view_inner(a, false).map(|(val, _)| val)
}

/// Evaluate `adsertio view --gate-keep` from ONE single strict `load_all_strict`
/// snapshot so `claims` and `gate_keep` never suffer a double-load TOCTOU race.
pub fn view_with_gate_keep(a: &Args) -> Result<(Value, GateKeepResult), String> {
    let (val, gate) = view_inner(a, true)?;
    Ok((val, gate.expect("gate_keep requested")))
}

fn view_inner(a: &Args, with_gate_keep: bool) -> Result<(Value, Option<GateKeepResult>), String> {
    let (limit, offset) = page_args(a)?;
    let filter = verdict_filter(a)?;
    let after = crate::paging::parse_after(a.str("after"))?;
    let compact = a.bool("compact") == Some(true);
    let staged = a.bool("staged") == Some(true);
    let verbose = a.bool("verbose") == Some(true);
    let Some(store) = Store::open_if_any_at(
        a.str("project_root"),
        a.bool("allow_home_root") == Some(true),
    )?
    else {
        if let Some(id) = a.str("id") {
            return Err(format!(
                "no claim with id \"{}\": {}",
                fsx::clip(id, 60),
                crate::store::NO_CLAIMS_YET
            ));
        }
        let empty = no_claims_yet(vec![
            ("claims", Value::Array(Vec::new())),
            (
                "counts",
                Value::obj(vec![
                    ("verified", Value::uint(0)),
                    ("refuted", Value::uint(0)),
                    ("unverified", Value::uint(0)),
                ]),
            ),
            ("counts_complete", Value::Bool(true)),
            ("truncated", Value::Bool(false)),
        ]);
        let gate = with_gate_keep.then(|| GateKeepResult {
            passed: true,
            blocking_ids: Vec::new(),
            detail: "gate-keep passed: no claims store".into(),
        });
        return Ok((empty, gate));
    };
    let (mut claims, store_warnings) = if with_gate_keep {
        (claim::load_all_strict(&store, true)?, Vec::new())
    } else {
        claim::load_all_with_warnings(&store, true)?
    };
    if let Some(author) = a.str("author") {
        claims.retain(|c| c.author == author);
    }
    if let Some(tag) = a.str("tag") {
        claims.retain(|c| c.tags.iter().any(|t| t == tag));
    }
    let scoped = a.str("id").is_some();
    if let Some(id) = a.str("id") {
        claims.retain(|c| c.id == id);
        if claims.is_empty() {
            return Err(format!(
                "no claim with id \"{}\". Call adsertio_ls for the ids, or adsertio_claim to record one.",
                fsx::clip(id, 60)
            ));
        }
    }
    let project = store.project.clone();
    let hint = crate::paging::Hint {
        id: a.str("id"),
        verdict: a.str("verdict"),
        states: a.list("states"),
        compact,
        staged,
        author: a.str("author"),
        tag: a.str("tag"),
    };
    let score = a.bool("score") == Some(true);
    let query = crate::paging::Query {
        limit,
        offset,
        filter,
        after: after.clone(),
        compact,
        staged,
        scoped,
    };
    crate::cache::with_cache(|| {
        let gate = with_gate_keep
            .then(|| crate::defer::evaluate_gate_keep(&project, &claims, staged, None, None));
        let view_claims: Vec<&Claim> = if !scoped {
            if let Some((created, id)) = &after {
                claims
                    .iter()
                    .filter(|claim| claim::is_after(claim, created, id))
                    .collect()
            } else {
                claims.iter().collect()
            }
        } else {
            claims.iter().collect()
        };
        let owned_for_view: Option<Vec<Claim>> = if view_claims.len() != claims.len() {
            Some(view_claims.into_iter().cloned().collect())
        } else {
            None
        };
        let slice = owned_for_view.as_deref().unwrap_or(&claims);
        if score {
            let mut out = tally(&project, slice, a, staged)?;
            apply_store_warnings(&mut out, &store_warnings);
            return Ok((out, gate));
        }
        let mut out = crate::paging::assemble(&project, slice, &query, &hint);
        apply_store_warnings(&mut out, &store_warnings);
        Ok((crate::defer::shape_compact(out, verbose), gate))
    })
}

fn warnings_value(warnings: &[String]) -> Value {
    const MAX_SHOWN: usize = 10;
    let mut items: Vec<Value> = warnings
        .iter()
        .take(MAX_SHOWN)
        .map(|w| Value::str(w.as_str()))
        .collect();
    if warnings.len() > MAX_SHOWN {
        items.push(Value::str(format!(
            "and {} more store integrity warning(s); run adsertio doctor or check",
            warnings.len() - MAX_SHOWN
        )));
    }
    Value::Array(items)
}

fn apply_store_warnings(out: &mut Value, warnings: &[String]) {
    if warnings.is_empty() {
        return;
    }
    out.insert("counts_complete", Value::Bool(false));
    out.insert("integrity_ok", Value::Bool(false));
    out.insert("warnings", warnings_value(warnings));
}

fn no_claims_yet(mut fields: Vec<(&str, Value)>) -> Value {
    fields.push(("note", Value::str(crate::store::NO_CLAIMS_YET)));
    Value::obj(fields)
}

fn tally(
    project: &std::path::Path,
    claims: &[Claim],
    a: &Args,
    staged: bool,
) -> Result<Value, String> {
    let (mut verified, mut refuted, mut open) = (0u64, 0u64, 0u64);
    for claim in claims {
        match verdict::view_with_mode(project, claim, staged).verdict {
            verdict::Verdict::Verified => verified += 1,
            verdict::Verdict::Refuted => refuted += 1,
            verdict::Verdict::Unverified => open += 1,
        }
    }
    let total = claims.len() as u64;
    let mut of = String::new();
    if let Some(tag) = a.str("tag") {
        of.push_str(&format!(" tagged {tag}"));
    }
    if let Some(author) = a.str("author") {
        of.push_str(&format!(" by {author}"));
    }
    Ok(Value::obj(vec![
        (
            "score",
            Value::String(format!(
                "of {total} claims{of}: {verified} verified, {refuted} refuted, {open} still open"
            )),
        ),
        ("total", Value::uint(total)),
        ("verified", Value::uint(verified)),
        ("refuted", Value::uint(refuted)),
        ("open", Value::uint(open)),
    ]))
}

fn verdict_filter(a: &Args) -> Result<Option<Vec<&str>>, String> {
    let states = a.list("states");
    if a.str("verdict").is_some() && !states.is_empty() {
        return Err(
            "pass verdict or states, not both. states takes a list, for example [\"verified\", \"refuted\"]."
                .into(),
        );
    }
    for state in &states {
        if !matches!(*state, "verified" | "refuted" | "unverified") {
            return Err(format!(
                "states must be verified, refuted, or unverified, not \"{state}\""
            ));
        }
    }
    if let Some(verdict) = a.str("verdict") {
        return Ok(Some(vec![verdict]));
    }
    if states.is_empty() {
        Ok(None)
    } else {
        Ok(Some(states))
    }
}

fn page_args(a: &Args) -> Result<(Option<usize>, usize), String> {
    let offset = a.uint("offset").unwrap_or(0) as usize;
    let limit = match a.uint("limit") {
        None => None,
        Some(0) => return Err(crate::tool::LIMIT_RANGE.into()),
        Some(n) if n > MAX_PAGE => return Err(crate::tool::LIMIT_RANGE.into()),
        Some(n) => Some(n as usize),
    };
    Ok((limit, offset))
}

fn page(items: Vec<Value>, limit: Option<usize>, offset: usize) -> (Vec<Value>, bool, Option<u64>) {
    let take = limit.unwrap_or(usize::MAX);
    if offset >= items.len() {
        return (Vec::new(), false, None);
    }
    let end = offset.saturating_add(take).min(items.len());
    let truncated = end < items.len();
    let next = if truncated { Some(end as u64) } else { None };
    let rows = items.into_iter().skip(offset).take(take).collect();
    (rows, truncated, next)
}

fn finish_page(
    tool: &str,
    items: Vec<Value>,
    limit: Option<usize>,
    offset: usize,
    mut extra: Vec<(&str, Value)>,
    args: &Args,
) -> Value {
    let listed = items.len() as u64;
    let (rows, truncated, next) = page(items, limit, offset);
    extra.insert(0, ("claims", Value::Array(rows)));
    extra.push(("truncated", Value::Bool(truncated)));
    extra.push((
        "next_offset",
        match next {
            Some(n) => Value::uint(n),
            None => Value::Null,
        },
    ));
    if let Some(hint) = page_hint(tool, args, limit, next, listed) {
        extra.push(("hint", Value::str(hint)));
    }
    Value::obj(extra)
}

fn page_hint(
    tool: &str,
    args: &Args,
    limit: Option<usize>,
    next: Option<u64>,
    listed: u64,
) -> Option<String> {
    let (offset, lim) = if let Some(offset) = next {
        (offset, limit.unwrap_or(LARGE_LIST as usize))
    } else if limit.is_none() && listed > LARGE_LIST {
        (0, LARGE_LIST as usize)
    } else {
        return None;
    };
    let call = hint_call(tool, args, lim, offset);
    if next.is_some() {
        Some(format!("next: {call}"))
    } else {
        Some(format!(
            "{listed} claims. Pass limit and offset to page, for example {call}."
        ))
    }
}

fn hint_call(tool: &str, args: &Args, limit: usize, offset: u64) -> String {
    let mut fields = Vec::new();
    if let Some(id) = args.str("id") {
        fields.push(format!("\"id\":\"{}\"", json_escape(id)));
    }
    if let Some(verdict) = args.str("verdict") {
        fields.push(format!("\"verdict\":\"{}\"", json_escape(verdict)));
    }
    let states = args.list("states");
    if !states.is_empty() {
        let items: Vec<String> = states
            .iter()
            .map(|state| format!("\"{}\"", json_escape(state)))
            .collect();
        fields.push(format!("\"states\":[{}]", items.join(",")));
    }
    if args.bool("compact") == Some(true) {
        fields.push("\"compact\":true".to_string());
    }
    fields.push(format!("\"limit\":{limit}"));
    fields.push(format!("\"offset\":{offset}"));
    format!("{} with {{{}}}", crate::tool::seen(tool), fields.join(","))
}

fn json_escape(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}
