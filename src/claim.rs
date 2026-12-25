//! A claim: one line saying something is true ("the retry change passes its
//! plan step"), plus pointers to the evidence that would prove it. The
//! verdict is never stored. It is worked out from the evidence every time, so
//! it cannot go stale.
//!
//! Parsing is strict about known keys: a malformed line, a duplicate key, a
//! bad pointer, a forbidden `verdict` field, or a missing required field is an
//! error naming the file. A damaged claim is never skipped. A well-formed
//! unknown key written by a newer tool is kept verbatim and preserved on
//! rewrite.

use crate::fsx;

pub use crate::claim_store::{
    cursor, is_after, load_all, load_all_strict, load_all_with, load_all_with_warnings,
};
use crate::claim_validate::parse_stamp;
pub use crate::claim_validate::{
    c1_stamp, extra_warnings, pointer_path_problem, valid_pointer, validate_deferral_authority,
    validate_deferral_proof, validate_finding_state, validate_severity, validate_source,
    validate_summary,
};

pub const EVIDENCE_TOOLS: &[&str] = &[
    "trammel",
    "chisel",
    "probatio",
    "relatum",
    "sigillum",
    "attestation",
    "proof-cite",
    "praxis",
    "certum",
    "limes",
    "bilanx",
];
pub const SEVERITIES: &[&str] = &["p0", "p1", "p2"];
pub const FINDING_STATES: &[&str] = &[
    "open",
    "resolved",
    "partial",
    "regressed",
    "disproven",
    "deferred_approved",
];
pub const DEFERRAL_AUTHORITIES: &[&str] = &["interactive_tty", "sigillum_sig"];
const KNOWN_KEYS: &[&str] = &[
    "summary",
    "author",
    "created",
    "evidence",
    "tags",
    "severity",
    "finding_state",
    "source",
    "deferral_ref",
    "deferral_authority",
    "deferral_proof",
    "stamp",
];
pub const MAX_SUMMARY: usize = 200;
pub const MAX_POINTERS: usize = 50;
pub const MAX_BODY_BYTES: usize = 20_000;
pub const MAX_CLAIM_BYTES: u64 = 256 * 1024;

/// A frontmatter line whose key this version does not know, from a newer
/// writer. Kept verbatim and written back just after the known key it
/// followed (`after`, empty when it came first), so the file round-trips.
#[derive(Debug, Clone, PartialEq)]
pub struct Extra {
    pub key: String,
    pub after: String,
    pub line: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Claim {
    pub id: String,
    pub summary: String,
    pub author: String,
    pub created: String,
    pub evidence: Vec<String>,
    pub tags: Vec<String>,
    pub severity: Option<String>,
    pub finding_state: Option<String>,
    /// Origin tag for findings (e.g. `"smuggled_coordinator_prompt"`).
    pub source: Option<String>,
    /// Tracked issue/bead reference for `deferred_approved` P2 findings.
    pub deferral_ref: Option<String>,
    /// Authority that authorized deferral (`"interactive_tty"` | `"sigillum_sig"`).
    pub deferral_authority: Option<String>,
    /// Detached signature proof (`<payload>#sig:<sig>`) for `sigillum_sig` deferrals.
    pub deferral_proof: Option<String>,
    pub body: String,
    /// Stored `sha256-c1:...` stamp covering the claim minus the `stamp:` line.
    pub stamp: Option<String>,
    /// True when the file no longer matches its stored `stamp`.
    pub drifted: bool,
    /// Unknown frontmatter lines preserved verbatim in file order.
    pub extra: Vec<Extra>,
}

fn valid_extra_key(k: &str) -> bool {
    let mut b = k.bytes();
    k.len() <= 64
        && b.next().is_some_and(|c| c.is_ascii_lowercase())
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

fn extra_line(k: &str, line: &str, after: &str) -> Result<Extra, String> {
    if !valid_extra_key(k) || line.chars().any(|c| c.is_control() && c != '\t') {
        return Err(format!("bad frontmatter line \"{}\"", fsx::clip(line, 60)));
    }
    Ok(Extra {
        key: k.to_string(),
        after: after.to_string(),
        line: line.to_string(),
    })
}

/// Weave known `(key, line)` pairs with unknown `extra` lines in their
/// original relative positions. Lines carry their own trailing newline.
fn weave(known: &[(&str, String)], extra: &[Extra]) -> String {
    let mut s = String::new();
    let push = |after: &str, s: &mut String| {
        for x in extra.iter().filter(|x| x.after == after) {
            s.push_str(&x.line);
            s.push('\n');
        }
    };
    push("", &mut s);
    for (k, line) in known {
        s.push_str(line);
        push(k, &mut s);
    }
    for x in extra {
        if !x.after.is_empty() && !known.iter().any(|(k, _)| *k == x.after) {
            s.push_str(&x.line);
            s.push('\n');
        }
    }
    s
}

/// Insert `stamp: <stamp>\n` right before the closing `---` frontmatter line.
fn stamp_into(plain: &str, stamp: &str) -> String {
    match plain[3..].find("\n---\n") {
        Some(at) => {
            let cut = 3 + at + 1;
            format!("{}stamp: {stamp}\n{}", &plain[..cut], &plain[cut..])
        }
        None => unreachable!("render always closes the frontmatter"),
    }
}

impl Claim {
    /// True when this claim is a finding (carries `severity`, `finding_state`,
    /// the `finding` tag, or `source: smuggled_coordinator_prompt`).
    pub fn is_finding(&self) -> bool {
        self.severity.is_some()
            || self.finding_state.is_some()
            || self.tags.iter().any(|t| t == "finding")
            || self.source.as_deref() == Some("smuggled_coordinator_prompt")
    }

    /// True when this claim is a blocking (`p0`/`p1`) finding:
    /// `severity` is `"p0"` or `"p1"`, or `tags` contains `"finding"` AND
    /// (`"p0"` or `"p1"`), or `source` is `"smuggled_coordinator_prompt"`.
    pub fn is_blocking_finding(&self) -> bool {
        matches!(self.severity.as_deref(), Some("p0" | "p1"))
            || (self.tags.iter().any(|t| t == "finding")
                && self.tags.iter().any(|t| t == "p0" || t == "p1"))
            || self.source.as_deref() == Some("smuggled_coordinator_prompt")
    }

    /// True when this claim is a `p2` finding (`severity: p2`, or `finding` + `p2` tags).
    pub fn is_p2_finding(&self) -> bool {
        self.severity.as_deref() == Some("p2")
            || (self.tags.iter().any(|t| t == "finding") && self.tags.iter().any(|t| t == "p2"))
    }

    /// Render the claim with a fresh `sha256-c1` `stamp` as its last
    /// frontmatter line, covering the file text without the `stamp:` line.
    pub fn render(&self) -> String {
        let plain = self.render_unstamped();
        let stamp = c1_stamp(&plain);
        stamp_into(&plain, &stamp)
    }

    /// Render for writing and record the fresh stamp on this `Claim`.
    pub fn seal(&mut self) -> String {
        let plain = self.render_unstamped();
        let stamp = c1_stamp(&plain);
        let text = stamp_into(&plain, &stamp);
        self.stamp = Some(stamp);
        self.drifted = false;
        text
    }

    fn render_unstamped(&self) -> String {
        let mut fm: Vec<(&str, String)> = vec![
            ("summary", format!("summary: {}\n", self.summary)),
            ("author", format!("author: {}\n", self.author)),
            ("created", format!("created: {}\n", self.created)),
        ];
        if !self.evidence.is_empty() {
            fm.push((
                "evidence",
                format!("evidence: [{}]\n", self.evidence.join(", ")),
            ));
        }
        if !self.tags.is_empty() {
            fm.push(("tags", format!("tags: [{}]\n", self.tags.join(", "))));
        }
        if let Some(sev) = &self.severity {
            fm.push(("severity", format!("severity: {sev}\n")));
        }
        if let Some(fs) = &self.finding_state {
            fm.push(("finding_state", format!("finding_state: {fs}\n")));
        }
        if let Some(src) = &self.source {
            fm.push(("source", format!("source: {src}\n")));
        }
        if let Some(dref) = &self.deferral_ref {
            fm.push(("deferral_ref", format!("deferral_ref: {dref}\n")));
        }
        if let Some(dauth) = &self.deferral_authority {
            fm.push((
                "deferral_authority",
                format!("deferral_authority: {dauth}\n"),
            ));
        }
        if let Some(dproof) = &self.deferral_proof {
            fm.push(("deferral_proof", format!("deferral_proof: {dproof}\n")));
        }
        let mut s = String::from("---\n");
        s.push_str(&weave(&fm, &self.extra));
        s.push_str("---\n");
        if !self.body.is_empty() {
            s.push('\n');
            s.push_str(self.body.trim_end_matches('\n'));
            s.push('\n');
        }
        s
    }

    pub fn parse(id: &str, text: &str) -> Result<Claim, String> {
        let unix;
        let text = if text.contains("\r\n") {
            unix = text.replace("\r\n", "\n");
            unix.as_str()
        } else {
            text
        };
        let mut lines = text.split('\n');
        if lines.next() != Some("---") {
            return Err("does not start with a --- frontmatter line".into());
        }
        let mut fields: Vec<(String, String)> = Vec::new();
        let mut extra: Vec<Extra> = Vec::new();
        let mut closed = false;
        let mut consumed = 4;
        let mut stamp_line: Option<(usize, usize)> = None;
        let mut last_known = "";
        for line in lines.by_ref() {
            let start = consumed;
            consumed += line.len() + 1;
            if line == "---" {
                closed = true;
                break;
            }
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let (k, v) = line
                .split_once(':')
                .ok_or_else(|| format!("bad frontmatter line \"{}\"", fsx::clip(line, 60)))?;
            let (k, v) = (k.trim(), v.trim());
            if k == "verdict" {
                return Err(
                    "verdict cannot be stored in frontmatter; verdicts are computed from evidence"
                        .into(),
                );
            }
            if fields.iter().any(|(fk, _)| fk == k) || extra.iter().any(|x| x.key == k) {
                return Err(format!("duplicate frontmatter key \"{k}\""));
            }
            let Some(known) = KNOWN_KEYS.iter().find(|&&kk| kk == k) else {
                extra.push(extra_line(k, line, last_known)?);
                continue;
            };
            last_known = known;
            if k == "stamp" {
                stamp_line = Some((start, consumed.min(text.len())));
            }
            fields.push((k.to_string(), v.to_string()));
        }
        if !closed {
            return Err("frontmatter is never closed with ---".into());
        }
        let get = |k: &str| {
            fields
                .iter()
                .find(|(fk, _)| fk == k)
                .map(|(_, v)| v.clone())
        };
        let need = |k: &str| {
            get(k)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("missing frontmatter field \"{k}\""))
        };
        let summary = need("summary")?;
        validate_summary(&summary)?;
        let list = |k: &str| -> Result<Vec<String>, String> {
            match get(k) {
                None => Ok(Vec::new()),
                Some(v) => {
                    let inner = v
                        .strip_prefix('[')
                        .and_then(|r| r.strip_suffix(']'))
                        .ok_or_else(|| format!("{k} must be written as [a, b]"))?;
                    Ok(inner
                        .split(',')
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .map(String::from)
                        .collect())
                }
            }
        };
        let evidence = list("evidence")?;
        for p in &evidence {
            valid_pointer(p)?;
        }
        let tags = list("tags")?;
        if let Some(bad) = tags.iter().find(|t| !fsx::valid_slug(t)) {
            return Err(format!("bad tag \"{bad}\""));
        }
        let severity = match get("severity") {
            None => None,
            Some(v) => {
                validate_severity(&v)?;
                Some(v)
            }
        };
        let finding_state = match get("finding_state") {
            None => None,
            Some(v) => {
                validate_finding_state(&v)?;
                Some(v)
            }
        };
        let source = match get("source") {
            None => None,
            Some(v) => {
                validate_source(&v)?;
                Some(v)
            }
        };
        let deferral_ref = match get("deferral_ref") {
            None => None,
            Some(v) => {
                let clean = crate::defer::validate_deferral_ref(&v)?;
                Some(clean)
            }
        };
        let deferral_authority = match get("deferral_authority") {
            None => None,
            Some(v) => {
                validate_deferral_authority(&v)?;
                Some(v)
            }
        };
        let deferral_proof = match get("deferral_proof") {
            None => None,
            Some(v) => Some(validate_deferral_proof(&v)?),
        };
        let (stamp, drifted) = match (get("stamp"), stamp_line) {
            (Some(v), Some((from, to))) => {
                let stored = parse_stamp(&v)?;
                let plain = format!("{}{}", &text[..from], &text[to..]);
                let drifted = c1_stamp(&plain) != stored;
                (Some(stored), drifted)
            }
            _ => (None, true),
        };
        let body = text[consumed.min(text.len())..]
            .trim_matches('\n')
            .to_string();
        Ok(Claim {
            id: id.to_string(),
            summary,
            author: need("author")?,
            created: need("created")?,
            evidence,
            tags,
            severity,
            finding_state,
            source,
            deferral_ref,
            deferral_authority,
            deferral_proof,
            body,
            stamp,
            drifted,
            extra,
        })
    }
}
