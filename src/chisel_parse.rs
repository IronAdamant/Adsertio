//! Streaming JSON parsers for Chisel `test_results`, `test_edges`,
//! `test_passes`, and `blame` sections.
//!
//! Split out of `src/chisel_idx.rs` to keep every module under 500 exec LOC.

use crate::chisel_idx::{
    missing, normalize_test_id, not_object, Edges, Fail, PassCommit, Rows, TestRec,
};
use crate::json::{JsonError, Kind, Number, Parser, Value};
use crate::read::{self, ReadError};
use std::collections::HashMap;

pub(crate) fn take_string(
    parser: &mut Parser<'_>,
    depth: usize,
) -> Result<Option<String>, JsonError> {
    if matches!(parser.kind()?, Kind::String) {
        Ok(Some(parser.take_string()?))
    } else {
        parser.skip_value(depth)?;
        Ok(None)
    }
}

pub(crate) fn take_i64(parser: &mut Parser<'_>, depth: usize) -> Result<Option<i64>, JsonError> {
    if matches!(parser.kind()?, Kind::Number) {
        Ok(parser.take_number()?.as_i64())
    } else {
        parser.skip_value(depth)?;
        Ok(None)
    }
}

pub(crate) fn take_results(
    parser: &mut Parser<'_>,
    depth: usize,
) -> Result<Rows<HashMap<String, TestRec>>, Fail> {
    if !matches!(parser.kind()?, Kind::Array) {
        parser.skip_value(depth)?;
        return Ok(Rows::Bad(missing("test_results")));
    }
    let mut rows = HashMap::new();
    let mut poison: Option<String> = None;
    parser.with_array(depth, |parser, index| {
        if !matches!(parser.kind()?, Kind::Object) {
            if poison.is_none() {
                poison = Some(not_object("test_results", index));
            }
            return parser.skip_value(depth + 1);
        }
        let rec = parse_result(parser, depth + 1)?;
        if poison.is_none() {
            if let Some(id) = rec.0 {
                rows.insert(id, rec.1);
            }
        }
        Ok(())
    })?;
    Ok(match poison {
        Some(message) => Rows::Bad(message),
        None => Rows::Ready(rows),
    })
}

fn parse_result(
    parser: &mut Parser<'_>,
    depth: usize,
) -> Result<(Option<String>, TestRec), JsonError> {
    let mut id = None;
    let mut passed: Option<Option<bool>> = None;
    let mut at_seen = false;
    let mut at_number: Option<Number> = None;
    let mut commit_seen = false;
    let mut commit: Option<String> = None;
    let mut commit_bad = false;
    let mut tree: Option<String> = None;
    parser.with_object(depth, |parser, key, depth| {
        match key {
            "test_id" => id = take_string(parser, depth)?,
            "tree" => tree = take_string(parser, depth)?.and_then(|text| tree_id(&text)),
            "passed" => {
                if matches!(parser.kind()?, Kind::Bool) {
                    passed = Some(Some(parser.take_bool()?));
                } else {
                    passed = Some(None);
                    parser.skip_value(depth)?;
                }
            }
            "recorded_at" => {
                at_seen = true;
                if matches!(parser.kind()?, Kind::Number) {
                    at_number = Some(parser.take_number()?);
                } else {
                    parser.skip_value(depth)?;
                }
            }
            "commit" => {
                commit_seen = true;
                if matches!(parser.kind()?, Kind::String) {
                    let text = parser.take_string()?;
                    let (parsed, bad) = crate::fresh::read_commit(Some(&Value::String(text)));
                    commit = parsed;
                    commit_bad = bad;
                } else {
                    commit_bad = true;
                    parser.skip_value(depth)?;
                }
            }
            _ => parser.skip_value(depth)?,
        }
        Ok(())
    })?;
    let (at, at_bad) = read_at(at_seen, at_number);
    let id = id.map(|text| normalize_test_id(&text));
    Ok((
        id,
        TestRec {
            passed: passed.flatten(),
            at,
            at_bad,
            commit_seen,
            commit,
            commit_bad,
            tree,
        },
    ))
}

fn read_at(seen: bool, number: Option<Number>) -> (Option<f64>, bool) {
    if !seen {
        return (None, false);
    }
    match number {
        Some(number) => {
            let value = number.as_value();
            let (at, bad) = crate::fresh::read_time(Some(&value));
            (at, bad)
        }
        None => (None, true),
    }
}

pub(crate) fn take_edges(
    parser: &mut Parser<'_>,
    depth: usize,
    rel: &str,
) -> Result<Rows<Edges>, Fail> {
    match parser.kind()? {
        Kind::Array => stream_edges(parser, depth),
        Kind::Object => {
            let value = parser.take_value(depth)?;
            let rows = read::rows_from_table(value, rel, "test_edges")?;
            Ok(edges_from_values(&rows))
        }
        _ => {
            parser.skip_value(depth)?;
            Err(Fail::Read(ReadError::Unreadable(format!(
                "{rel} test_edges is neither a list of rows nor a compact table"
            ))))
        }
    }
}

fn stream_edges(parser: &mut Parser<'_>, depth: usize) -> Result<Rows<Edges>, Fail> {
    let mut edges = Edges {
        by_code: HashMap::new(),
        codes: Vec::new(),
    };
    let mut poison: Option<String> = None;
    parser.with_array(depth, |parser, index| {
        if !matches!(parser.kind()?, Kind::Object) {
            if poison.is_none() {
                poison = Some(not_object("test_edges", index));
            }
            return parser.skip_value(depth + 1);
        }
        let parsed = parse_edge(parser, depth + 1)?;
        if poison.is_none() {
            match parsed {
                Ok((code, test)) => edges.add(code, test),
                Err(message) => poison = Some(message),
            }
        }
        Ok(())
    })?;
    Ok(match poison {
        Some(message) => Rows::Bad(message),
        None => {
            edges.finish();
            Rows::Ready(edges)
        }
    })
}

fn edges_from_values(rows: &[Value]) -> Rows<Edges> {
    let mut edges = Edges {
        by_code: HashMap::new(),
        codes: Vec::new(),
    };
    for (index, row) in rows.iter().enumerate() {
        if !matches!(row, Value::Object(_)) {
            return Rows::Bad(not_object("test_edges", index));
        }
        match edge_from_value(row) {
            Ok((code, test)) => edges.add(code, test),
            Err(message) => return Rows::Bad(message),
        }
    }
    edges.finish();
    Rows::Ready(edges)
}

fn parse_edge(
    parser: &mut Parser<'_>,
    depth: usize,
) -> Result<Result<(String, String), String>, JsonError> {
    let mut code: Option<Option<String>> = None;
    let mut test: Option<Option<String>> = None;
    parser.with_object(depth, |parser, key, depth| {
        match key {
            "code_id" => code = Some(take_string(parser, depth)?),
            "test_id" => test = Some(take_string(parser, depth)?),
            _ => parser.skip_value(depth)?,
        }
        Ok(())
    })?;
    Ok(edge_parts(code.flatten(), test.flatten()))
}

fn edge_from_value(row: &Value) -> Result<(String, String), String> {
    let code = match row.get("code_id") {
        Some(Value::String(text)) => Some(text.clone()),
        _ => None,
    };
    let test = match row.get("test_id") {
        Some(Value::String(text)) => Some(text.clone()),
        _ => None,
    };
    if row.get("code_id").is_some() && code.is_none() {
        return Err("a test edge has no code_id".into());
    }
    edge_parts(code, test)
}

fn edge_parts(code: Option<String>, test: Option<String>) -> Result<(String, String), String> {
    let Some(code) = code else {
        return Err("a test edge has no code_id".into());
    };
    let code = code.replace('\\', "/");
    let Some(test) = test else {
        return Err(format!("a test edge for {code} has no test_id"));
    };
    Ok((code, normalize_test_id(&test)))
}

pub(crate) fn take_passes(
    parser: &mut Parser<'_>,
    depth: usize,
    into: &mut HashMap<String, PassCommit>,
) -> Result<(), JsonError> {
    if !matches!(parser.kind()?, Kind::Object) {
        return parser.skip_value(depth);
    }
    parser.with_object(depth, |parser, key, depth| {
        let id = normalize_test_id(key);
        let pass = if matches!(parser.kind()?, Kind::Object) {
            parse_pass(parser, depth)?
        } else {
            parser.skip_value(depth)?;
            PassCommit {
                commit: None,
                bad: false,
                tree: None,
                empty: false,
            }
        };
        into.entry(id).or_insert(pass);
        Ok(())
    })
}

fn parse_pass(parser: &mut Parser<'_>, depth: usize) -> Result<PassCommit, JsonError> {
    let mut commit: Option<Option<String>> = None;
    let mut bad = false;
    let mut tree: Option<String> = None;
    parser.with_object(depth, |parser, key, depth| {
        if key == "tree" {
            tree = take_string(parser, depth)?.and_then(|text| tree_id(&text));
        } else if key == "commit" {
            if matches!(parser.kind()?, Kind::String) {
                commit = Some(Some(parser.take_string()?));
            } else {
                bad = true;
                parser.skip_value(depth)?;
            }
        } else {
            parser.skip_value(depth)?;
        }
        Ok(())
    })?;
    if bad {
        return Ok(PassCommit {
            commit: None,
            bad: true,
            tree: None,
            empty: false,
        });
    }
    let (commit, bad, empty) = match commit.flatten() {
        None => (None, false, false),
        Some(text) if text.trim().is_empty() => (None, false, true),
        Some(text) => {
            let (commit, bad) = crate::fresh::read_commit(Some(&Value::String(text)));
            (commit, bad, false)
        }
    };
    Ok(PassCommit {
        commit,
        bad,
        tree,
        empty,
    })
}

/// A full git tree id (40 or 64 hex digits), lower case.
fn tree_id(text: &str) -> Option<String> {
    let text = text.trim();
    ((text.len() == 40 || text.len() == 64) && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| text.to_ascii_lowercase())
}

pub(crate) fn skip_blame(parser: &mut Parser<'_>, depth: usize, rel: &str) -> Result<(), Fail> {
    match parser.kind()? {
        Kind::Array => {
            parser.skip_value(depth)?;
            Ok(())
        }
        Kind::Object => {
            let value = parser.take_value(depth)?;
            read::rows_from_table(value, rel, "blame")?;
            Ok(())
        }
        _ => {
            parser.skip_value(depth)?;
            Err(Fail::Read(ReadError::Unreadable(format!(
                "{rel} blame is neither a list of rows nor a compact table"
            ))))
        }
    }
}
