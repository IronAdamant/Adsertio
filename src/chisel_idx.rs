//! One index of a Chisel snapshot (and, for the root store, its shards).
//!
//! `test:<id>` is a map lookup. `file:<path>` reads the edges that touch that
//! path, not every edge. Streaming JSON parsers live in `src/chisel_parse.rs`
//! so every module stays under 500 executable LOC.

use crate::chisel_parse::{
    skip_blame, take_edges, take_i64, take_passes, take_results, take_string,
};
use crate::json::{JsonError, Kind, Parser};
use crate::read::{self, ReadError};
use crate::verdict::Provenance;
use std::collections::HashMap;

pub struct Stamp {
    pub at: Option<f64>,
    pub provenance: Vec<Provenance>,
    pub malformed: bool,
    /// `test_passes` has an empty `commit` (and no `tree`): Chisel could not
    /// read HEAD when it noted the pass.
    pub no_commit: bool,
}

impl Stamp {
    pub fn empty() -> Stamp {
        Stamp {
            at: None,
            provenance: Vec::new(),
            malformed: false,
            no_commit: false,
        }
    }
}

pub struct TestHit {
    /// `None` when the latest row has no boolean `passed`.
    pub passed: Option<bool>,
    pub stamp: Stamp,
}

pub(crate) enum Rows<T> {
    Absent,
    Bad(String),
    Ready(T),
}

pub(crate) struct TestRec {
    pub(crate) passed: Option<bool>,
    pub(crate) at: Option<f64>,
    pub(crate) at_bad: bool,
    pub(crate) commit_seen: bool,
    pub(crate) commit: Option<String>,
    pub(crate) commit_bad: bool,
    pub(crate) tree: Option<String>,
}

pub(crate) struct PassCommit {
    pub(crate) commit: Option<String>,
    pub(crate) bad: bool,
    pub(crate) tree: Option<String>,
    pub(crate) empty: bool,
}

pub(crate) struct Edges {
    pub(crate) by_code: HashMap<String, Vec<String>>,
    pub(crate) codes: Vec<String>,
}

impl Edges {
    pub(crate) fn add(&mut self, code: String, test: String) {
        let list = self.by_code.entry(code).or_default();
        if !list.iter().any(|known| known == &test) {
            list.push(test);
        }
    }

    pub(crate) fn finish(&mut self) {
        self.codes = self.by_code.keys().cloned().collect();
        self.codes.sort();
    }
}

pub struct Index {
    results: Rows<HashMap<String, TestRec>>,
    edges: Rows<Edges>,
    passes: HashMap<String, PassCommit>,
}

pub(crate) enum Fail {
    Json(JsonError),
    Read(ReadError),
}

impl From<JsonError> for Fail {
    fn from(error: JsonError) -> Fail {
        Fail::Json(error)
    }
}

impl From<ReadError> for Fail {
    fn from(error: ReadError) -> Fail {
        Fail::Read(error)
    }
}

pub fn parse_file(project: &std::path::Path, rel: &str) -> Result<Index, ReadError> {
    let text = read::load_chisel_text(project, rel)?;
    parse(&text, rel)
}

pub fn parse(text: &str, rel: &str) -> Result<Index, ReadError> {
    let mut parser = Parser::new(text);
    match parse_document(&mut parser, rel) {
        Ok(index) => parser
            .finish()
            .map_err(|error| json_read(rel, error))
            .map(|_| index),
        Err(Fail::Json(error)) => Err(json_read(rel, error)),
        Err(Fail::Read(error)) => Err(error),
    }
}

fn json_read(rel: &str, error: JsonError) -> ReadError {
    ReadError::Unreadable(format!("{rel} is not valid JSON: {error}"))
}

fn parse_document(parser: &mut Parser<'_>, rel: &str) -> Result<Index, Fail> {
    parser.skip_ws();
    if !matches!(parser.kind()?, Kind::Object) {
        parser.skip_value(0)?;
        return finish_header(Index::empty(), None, None, rel).map_err(Fail::Read);
    }
    let mut magic: Option<String> = None;
    let mut version: Option<i64> = None;
    let mut index = Index::empty();
    parser.with_object(0, |parser, key, depth| -> Result<(), Fail> {
        match key {
            "magic" => magic = take_string(parser, depth)?,
            "version" => version = take_i64(parser, depth)?,
            "test_results" => index.results = take_results(parser, depth)?,
            "test_edges" => index.edges = take_edges(parser, depth, rel)?,
            "test_passes" => take_passes(parser, depth, &mut index.passes)?,
            "blame" => skip_blame(parser, depth, rel)?,
            _ => parser.skip_value(depth)?,
        }
        Ok(())
    })?;
    if let Rows::Ready(edges) = &mut index.edges {
        edges.finish();
    }
    finish_header(index, magic, version, rel).map_err(Fail::Read)
}

fn finish_header(
    index: Index,
    magic: Option<String>,
    version: Option<i64>,
    rel: &str,
) -> Result<Index, ReadError> {
    match magic.as_deref() {
        Some("chisel-store") => {}
        Some(other) => {
            return Err(ReadError::Unreadable(format!(
                "{rel} has magic \"{other}\", not chisel-store"
            )))
        }
        None => {
            return Err(ReadError::Unreadable(format!(
                "{rel} has no magic; expected chisel-store (snapshot magic mismatch)"
            )))
        }
    }
    match version {
        Some(1) => Ok(index),
        Some(found) => Err(ReadError::Unreadable(format!(
            "{rel} has version {found}, not 1"
        ))),
        None => Err(ReadError::Unreadable(format!(
            "{rel} has no version; expected 1"
        ))),
    }
}

impl Index {
    fn empty() -> Index {
        Index {
            results: Rows::Absent,
            edges: Rows::Absent,
            passes: HashMap::new(),
        }
    }

    /// Add one shard's `test_edges`. Its `test_results` and `test_passes`
    /// are not read.
    pub fn merge_shard(&mut self, shard: Index) {
        merge_map(&mut self.edges, shard.edges, "test_edges", |left, right| {
            for (code, tests) in right.by_code {
                let list = left.by_code.entry(code).or_default();
                for test in tests {
                    if !list.iter().any(|known| known == &test) {
                        list.push(test);
                    }
                }
            }
            left.finish();
        });
    }

    pub fn test(&self, id: &str) -> Result<Option<TestHit>, String> {
        let rows = ready(&self.results, "test_results")?;
        let Some(rec) = rows.get(&normalize_test_id(id)) else {
            return Ok(None);
        };
        Ok(Some(TestHit {
            passed: rec.passed,
            stamp: self.stamp(id, rec),
        }))
    }

    /// Normalised test ids that touch `file`, in code-id order.
    pub fn tests_for(&self, file: &str) -> Result<Vec<String>, String> {
        let edges = ready(&self.edges, "test_edges")?;
        let file = file.trim_matches('/');
        if file.is_empty() {
            return Ok(Vec::new());
        }
        let mut ids = Vec::new();
        if let Some(list) = edges.by_code.get(file) {
            push_unique(&mut ids, list);
        }
        for prefix in [format!("{file}:"), format!("{file}/")] {
            let start = edges
                .codes
                .partition_point(|code| code.as_str() < prefix.as_str());
            for code in edges.codes[start..]
                .iter()
                .take_while(|code| code.starts_with(&prefix))
            {
                if let Some(list) = edges.by_code.get(code) {
                    push_unique(&mut ids, list);
                }
            }
        }
        Ok(ids)
    }

    fn stamp(&self, id: &str, rec: &TestRec) -> Stamp {
        let bare = |at: Option<f64>, malformed: bool| Stamp {
            at,
            provenance: Vec::new(),
            malformed,
            no_commit: false,
        };
        if rec.at_bad {
            return bare(None, true);
        }
        if rec.commit_bad {
            return bare(rec.at, true);
        }
        if rec.commit_seen {
            let provenance = if rec.commit.is_some() || rec.tree.is_some() {
                vec![Provenance {
                    commit: rec.commit.clone(),
                    tree: rec.tree.clone(),
                }]
            } else {
                Vec::new()
            };
            return Stamp {
                at: rec.at,
                provenance,
                malformed: false,
                no_commit: false,
            };
        }
        match self.passes.get(&normalize_test_id(id)) {
            Some(pass) if pass.bad => bare(rec.at, true),
            Some(pass) => {
                let provenance = if pass.commit.is_some() || pass.tree.is_some() {
                    vec![Provenance {
                        commit: pass.commit.clone(),
                        tree: pass.tree.clone(),
                    }]
                } else {
                    Vec::new()
                };
                Stamp {
                    at: rec.at,
                    provenance,
                    malformed: false,
                    no_commit: pass.empty && pass.tree.is_none(),
                }
            }
            None => bare(rec.at, false),
        }
    }
}

fn push_unique(ids: &mut Vec<String>, list: &[String]) {
    for id in list {
        if !ids.iter().any(|known| known == id) {
            ids.push(id.clone());
        }
    }
}

fn merge_map<T>(into: &mut Rows<T>, extra: Rows<T>, name: &str, join: impl FnOnce(&mut T, T)) {
    match extra {
        Rows::Bad(message) => *into = Rows::Bad(message),
        Rows::Absent => {
            if !matches!(into, Rows::Bad(_)) {
                *into = Rows::Bad(missing(name));
            }
        }
        Rows::Ready(right) => match into {
            Rows::Ready(left) => join(left, right),
            Rows::Bad(_) => {}
            Rows::Absent => *into = Rows::Bad(missing(name)),
        },
    }
}

fn ready<'a, T>(rows: &'a Rows<T>, name: &str) -> Result<&'a T, String> {
    match rows {
        Rows::Ready(value) => Ok(value),
        Rows::Absent => Err(missing(name)),
        Rows::Bad(message) => Err(message.clone()),
    }
}

pub(crate) fn missing(name: &str) -> String {
    format!("missing {name}, or it is not an array. A damaged store is not treated as empty")
}

pub(crate) fn not_object(name: &str, index: usize) -> String {
    format!("{name}[{index}] is not an object")
}

/// Same shape Chisel stores. `tests/a.rs::t1` and `tests/a.rs:t1` meet.
pub fn normalize_test_id(id: &str) -> String {
    let id = id.trim();
    let Some((path, rest)) = id.split_once("::") else {
        return id.to_string();
    };
    if path.contains('/') || path.contains('.') {
        format!("{path}:{}", rest.replace("::", "."))
    } else {
        id.replace("::", ":")
    }
}
