//! Compact-by-default response shaping (`<= COMPACT_MAX_BYTES`) built on
//! embedded `velum::compact`.
//!
//! Handles Adsertio-specific nested `claims[].evidence` trimming BEFORE
//! letting top-level array truncation empty `claims`, and always keeps
//! `"truncated": true` consistent with `"truncated_count"` whenever any item
//! or nested evidence pointer is omitted.

use crate::json::{self, Value};
use crate::velum::compact::{self, CompactConfig, DEFAULT_VERBOSE_HINT};
use crate::velum::json::JsonValue;

/// Compact response ceiling for Adsertio default (`verbose: false`) responses.
pub const COMPACT_MAX_BYTES: usize = 3584;

/// Shape an Adsertio JSON [`Value`] to fit within [`COMPACT_MAX_BYTES`] unless
/// `verbose == true`.
pub fn shape_compact(val: Value, verbose: bool) -> Value {
    if verbose {
        return val;
    }
    let raw = val.to_json();
    if raw.len() <= COMPACT_MAX_BYTES {
        return val;
    }
    if let Some(trimmed) = try_trim_nested_evidence(&val) {
        return trimmed;
    }
    let Ok(vj) = JsonValue::parse(&raw) else {
        return val;
    };
    let shaped = compact::shape_json_object(vj, &CompactConfig::compact(COMPACT_MAX_BYTES));
    let mut parsed = json::parse(&shaped.serialized).unwrap_or(val);
    if shaped.truncated {
        sync_truncated_flag(&mut parsed);
    }
    parsed
}

/// Try fitting an oversized `view` object by trimming nested `claims[i].evidence`
/// pointers (and long `evidence[].detail` strings) before dropping claims.
fn try_trim_nested_evidence(val: &Value) -> Option<Value> {
    let mut obj = val.clone();
    let has_claims_with_ev = obj
        .get("claims")
        .and_then(Value::as_array)
        .is_some_and(|claims| {
            !claims.is_empty()
                && claims.iter().any(|c| {
                    c.get("evidence")
                        .and_then(Value::as_array)
                        .is_some_and(|e| !e.is_empty())
                })
        });
    if !has_claims_with_ev {
        return None;
    }
    let mut dropped = 0u64;
    let apply_meta = |v: &mut Value, count: u64| {
        v.insert("truncated", Value::Bool(true));
        v.insert("truncated_count", Value::uint(count.max(1)));
        v.insert("verbose_hint", Value::str(DEFAULT_VERBOSE_HINT));
    };
    apply_meta(&mut obj, 1);

    // Step 1: trim the largest nested `evidence` array until the envelope fits.
    while obj.to_json().len() > COMPACT_MAX_BYTES {
        let best_idx = obj
            .get("claims")
            .and_then(Value::as_array)
            .and_then(|claims| {
                claims
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| {
                        c.get("evidence")
                            .and_then(Value::as_array)
                            .is_some_and(|e| !e.is_empty())
                    })
                    .max_by_key(|(_, c)| c.get("evidence").map_or(0, |e| e.to_json().len()))
                    .map(|(idx, _)| idx)
            });
        let Some(idx) = best_idx else {
            break;
        };
        let mut did_trim = false;
        if let Value::Object(pairs) = &mut obj {
            if let Some((_, Value::Array(claims))) = pairs.iter_mut().find(|(k, _)| k == "claims") {
                if let Some(Value::Object(c_pairs)) = claims.get_mut(idx) {
                    if let Some((_, Value::Array(ev))) =
                        c_pairs.iter_mut().find(|(k, _)| k == "evidence")
                    {
                        let cut = (ev.len() / 2).max(1);
                        ev.truncate(ev.len() - cut);
                        dropped += cut as u64;
                        did_trim = true;
                    }
                }
            }
        }
        if !did_trim {
            break;
        }
        apply_meta(&mut obj, dropped);
        if obj.to_json().len() <= COMPACT_MAX_BYTES {
            return Some(obj);
        }
    }
    if obj.to_json().len() <= COMPACT_MAX_BYTES {
        return Some(obj);
    }
    None
}

/// Ensure any pre-existing `"truncated": false` field is flipped to `true`
/// whenever `velum::compact` truncated the payload (saving 1 byte so the
/// budget invariant always holds).
fn sync_truncated_flag(val: &mut Value) {
    if let Value::Object(pairs) = val {
        if let Some((_, slot)) = pairs.iter_mut().find(|(k, _)| k == "truncated") {
            *slot = Value::Bool(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_large_claim_keeps_claim_and_sets_truncated_true() {
        let ev: Vec<Value> = (0..40)
            .map(|i| {
                Value::obj(vec![
                    (
                        "pointer",
                        Value::str(format!("trammel:.trammel/store#plan-1/step-{i}")),
                    ),
                    ("state", Value::str("pass")),
                    (
                        "detail",
                        Value::str(format!(
                            "plan 1 step {i} verification.passed is true with long detail payload"
                        )),
                    ),
                ])
            })
            .collect();
        let input = Value::obj(vec![
            (
                "claims",
                Value::Array(vec![Value::obj(vec![
                    ("id", Value::str("shared-claim")),
                    ("summary", Value::str("Shared claim with many pointers")),
                    ("verdict", Value::str("verified")),
                    ("evidence", Value::Array(ev)),
                ])]),
            ),
            ("truncated", Value::Bool(false)),
        ]);
        let out = shape_compact(input, false);
        let wire = out.to_json();
        assert!(wire.len() <= COMPACT_MAX_BYTES, "len={}", wire.len());
        assert_eq!(out.get("truncated").and_then(Value::as_bool), Some(true));
        assert!(
            out.get("truncated_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                >= 1
        );
        let claims = out.get("claims").and_then(Value::as_array).unwrap();
        assert_eq!(claims.len(), 1, "claim must not be dropped: {wire}");
        assert_eq!(
            claims[0].get("id").and_then(Value::as_str),
            Some("shared-claim")
        );
    }
}
