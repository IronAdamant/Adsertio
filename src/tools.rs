//! The tool table: what an agent can do, over MCP or the CLI.

use crate::claim::{self, Claim};
use crate::fsx;
use crate::json::Value;
use crate::store::Store;
use crate::tool::{Args, Kind, Param, Tool, MAX_PAGE};
use crate::verdict;

pub const GROUPS: &[&str] = &["core"];

pub static TOOLS: &[Tool] = &[
    Tool {
        name: "adsertio_claim",
        group: "core",
        description: "State a result so it can be checked. Pass claims: [{summary, evidence}] (first call creates store). Evidence uses tool:path#selector (trammel, chisel, probatio, relatum, sigillum, attestation).",
        read_only: false,
        params: &[
            Param { name: "claims", kind: Kind::ObjList, required: false, doc: "Batch [{summary, evidence?, ...}]. Not with single fields.", choices: &[], fields: CLAIM_FIELDS },
            Param { name: "summary", kind: Kind::Str, required: false, doc: "One line, <=200 chars.", choices: &[], fields: &[] },
            Param { name: "evidence", kind: Kind::StrList, required: false, doc: "Pointers in tool:path#selector form (trammel, chisel, probatio, relatum, sigillum, attestation).", choices: &[], fields: &[] },
            Param { name: "author", kind: Kind::Str, required: false, doc: "Author slug. Default: agent.", choices: &[], fields: &[] },
            Param { name: "body", kind: Kind::Str, required: false, doc: "Optional detail text (<=20000 bytes).", choices: &[], fields: &[] },
            Param { name: "id", kind: Kind::Str, required: false, doc: "Claim id slug; generated from summary if omitted.", choices: &[], fields: &[] },
            Param { name: "tags", kind: Kind::StrList, required: false, doc: "Tag slugs for filtering.", choices: &[], fields: &[] },
            Param { name: "severity", kind: Kind::Str, required: false, doc: "Finding severity: p0/p1 (blocking) or p2.", choices: &["p0", "p1", "p2"], fields: &[] },
            Param { name: "finding_state", kind: Kind::Str, required: false, doc: "Finding state; p0/p1 disproven needs HEAD receipt or signature.", choices: &["open", "resolved", "partial", "regressed", "disproven"], fields: &[] },
        ],
        run: claim_add,
    },
    Tool {
        name: "adsertio_view",
        group: "core",
        description: "Check claims: verified, refuted or unverified from disk evidence. Filter by id, author, tag or verdict; staged checks git write-tree; omit limit for all.",
        read_only: true,
        params: &[
            Param { name: "id", kind: Kind::Str, required: false, doc: "Single claim id.", choices: &[], fields: &[] },
            Param { name: "author", kind: Kind::Str, required: false, doc: "Filter by author slug.", choices: &[], fields: &[] },
            Param { name: "tag", kind: Kind::Str, required: false, doc: "Filter by tag slug.", choices: &[], fields: &[] },
            Param { name: "score", kind: Kind::Bool, required: false, doc: "Tally counts only.", choices: &[], fields: &[] },
            Param { name: "verdict", kind: Kind::Str, required: false, doc: "Filter one verdict. Not with states.", choices: &["verified", "refuted", "unverified"], fields: &[] },
            Param { name: "states", kind: Kind::StrList, required: false, doc: "Filter verdict list. Not with verdict.", choices: &["verified", "refuted", "unverified"], fields: &[] },
            Param { name: "compact", kind: Kind::Bool, required: false, doc: "Omit pointer detail.", choices: &[], fields: &[] },
            Param { name: "staged", kind: Kind::Bool, required: false, doc: "Check staged git write-tree.", choices: &[], fields: &[] },
            Param { name: "limit", kind: Kind::UInt, required: false, doc: "Page size (1..500); omit for all.", choices: &[], fields: &[] },
            Param { name: "offset", kind: Kind::UInt, required: false, doc: "Row offset (prefer after).", choices: &[], fields: &[] },
            Param { name: "after", kind: Kind::Str, required: false, doc: "next_after cursor.", choices: &[], fields: &[] },
        ],
        run: view,
    },
    Tool {
        name: "adsertio_attach",
        group: "core",
        description: "Add tool:path#selector evidence pointers or update finding_state on existing claims (batch via items). Any error writes nothing.",
        read_only: false,
        params: &[
            Param { name: "items", kind: Kind::ObjList, required: false, doc: "Batch [{id, evidence?, finding_state?}].", choices: &[], fields: ATTACH_FIELDS },
            Param { name: "id", kind: Kind::Str, required: false, doc: "Claim id to update.", choices: &[], fields: &[] },
            Param { name: "evidence", kind: Kind::StrList, required: false, doc: "Evidence pointers in tool:path#selector form.", choices: &[], fields: &[] },
            Param { name: "finding_state", kind: Kind::Str, required: false, doc: "New finding state; p0/p1 disproven needs HEAD receipt or signature.", choices: &["open", "resolved", "partial", "regressed", "disproven"], fields: &[] },
        ],
        run: attach,
    },
    Tool {
        name: "adsertio_ingest_report",
        group: "core",
        description: "Read verified: lines (optional | evidence: tool:path#selector) from a report file, create claims, check verifiable pointers now, leave others unverified. Creates store; idempotent.",
        read_only: false,
        params: &[
            Param { name: "file", kind: Kind::Str, required: true, doc: "Report file path with verified: lines.", choices: &[], fields: &[] },
            Param { name: "author", kind: Kind::Str, required: false, doc: "Author slug. Default: agent.", choices: &[], fields: &[] },
        ],
        run: ingest_report,
    },
    Tool {
        name: "adsertio_ls",
        group: "core",
        description: "List claim ids, summaries and pointer counts. Cheap: reads no evidence.",
        read_only: true,
        params: &[
            Param { name: "limit", kind: Kind::UInt, required: false, doc: "Page size (1..500); omit for all.", choices: &[], fields: &[] },
            Param { name: "offset", kind: Kind::UInt, required: false, doc: "Row offset.", choices: &[], fields: &[] },
        ],
        run: ls,
    },
    Tool {
        name: "adsertio_doctor",
        group: "core",
        description: "Diagnose store, claims, git, signers file and evidence stores. Returns {ok, checks}.",
        read_only: false,
        params: &[
            Param { name: "fix", kind: Kind::Bool, required: false, doc: "Remove abandoned temp/old lock files.", choices: &[], fields: &[] },
        ],
        run: doctor,
    },
    Tool {
        name: "adsertio_guide",
        group: "core",
        description: "Verdict rules, tool:path#selector pointer shapes, findings, staged mode, paging.",
        read_only: true,
        params: &[],
        run: guide,
    },
];

/// The fields of one claim: the single-claim arguments, and each object in
/// `claims`.
const CLAIM_FIELDS: &[Param] = &[
    Param {
        name: "summary",
        kind: Kind::Str,
        required: true,
        doc: "One-line statement, <=200 chars.",
        choices: &[],
        fields: &[],
    },
    Param {
        name: "evidence",
        kind: Kind::StrList,
        required: false,
        doc: "Evidence pointers in tool:path#selector form.",
        choices: &[],
        fields: &[],
    },
    Param {
        name: "author",
        kind: Kind::Str,
        required: false,
        doc: "Author slug. Default: agent.",
        choices: &[],
        fields: &[],
    },
    Param {
        name: "body",
        kind: Kind::Str,
        required: false,
        doc: "Optional detail text (<=20000 bytes).",
        choices: &[],
        fields: &[],
    },
    Param {
        name: "id",
        kind: Kind::Str,
        required: false,
        doc: "Optional claim id slug.",
        choices: &[],
        fields: &[],
    },
    Param {
        name: "tags",
        kind: Kind::StrList,
        required: false,
        doc: "Tag slugs for filtering.",
        choices: &[],
        fields: &[],
    },
    Param {
        name: "severity",
        kind: Kind::Str,
        required: false,
        doc: "Finding severity: p0, p1, or p2.",
        choices: &["p0", "p1", "p2"],
        fields: &[],
    },
    Param {
        name: "finding_state",
        kind: Kind::Str,
        required: false,
        doc: "Finding state: open, resolved, partial, regressed, or disproven.",
        choices: &["open", "resolved", "partial", "regressed", "disproven"],
        fields: &[],
    },
];

/// The fields of one attach: the single-attach arguments, and each object in
/// `items`.
const ATTACH_FIELDS: &[Param] = &[
    Param {
        name: "id",
        kind: Kind::Str,
        required: true,
        doc: "Existing claim id to update.",
        choices: &[],
        fields: &[],
    },
    Param {
        name: "evidence",
        kind: Kind::StrList,
        required: false,
        doc: "Evidence pointers to add in tool:path#selector form.",
        choices: &[],
        fields: &[],
    },
    Param {
        name: "finding_state",
        kind: Kind::Str,
        required: false,
        doc: "New finding state: open, resolved, partial, regressed, or disproven.",
        choices: &["open", "resolved", "partial", "regressed", "disproven"],
        fields: &[],
    },
];

/// A claim that passed every check and is ready to write.
struct Draft {
    explicit: Option<String>,
    slug: String,
    summary: String,
    author: String,
    body: String,
    evidence: Vec<String>,
    tags: Vec<String>,
    severity: Option<String>,
    finding_state: Option<String>,
}

fn draft(a: &Args) -> Result<Draft, String> {
    let summary = a.str("summary").unwrap_or_default();
    claim::validate_summary(summary)?;
    let mut evidence: Vec<String> = a.list("evidence").iter().map(|s| s.to_string()).collect();
    for p in &evidence {
        crate::selector::check(p)?;
    }
    evidence = dedupe(evidence);
    if evidence.len() > claim::MAX_POINTERS {
        return Err(format!(
            "a claim holds {} pointers at most",
            claim::MAX_POINTERS
        ));
    }
    let mut tags: Vec<String> = a.list("tags").iter().map(|s| s.to_string()).collect();
    if let Some(bad) = tags.iter().find(|t| !fsx::valid_slug(t)) {
        return Err(format!("bad tag \"{}\": use a slug", fsx::clip(bad, 40)));
    }
    tags = dedupe(tags);
    let severity = match a.str("severity") {
        Some(s) => {
            claim::validate_severity(s)?;
            Some(s.to_string())
        }
        None => None,
    };
    let finding_state = match a.str("finding_state") {
        Some(s) => {
            claim::validate_finding_state(s)?;
            Some(s.to_string())
        }
        None => None,
    };
    let author = a.str("author").unwrap_or("agent");
    if !fsx::valid_slug(author) {
        return Err(format!(
            "invalid author \"{}\": use a slug",
            fsx::clip(author, 40)
        ));
    }
    let body = a.str("body").unwrap_or_default();
    if body.len() > claim::MAX_BODY_BYTES {
        return Err(format!(
            "body is longer than {} bytes",
            claim::MAX_BODY_BYTES
        ));
    }
    let explicit = a.str("id").map(str::to_string);
    if let Some(id) = &explicit {
        fsx::join_id(std::path::Path::new("."), id, 1)?;
    }
    let slug = explicit.clone().unwrap_or_else(|| slug_from(summary));
    Ok(Draft {
        explicit,
        slug,
        summary: summary.to_string(),
        author: author.to_string(),
        body: body.to_string(),
        evidence,
        tags,
        severity,
        finding_state,
    })
}

impl Draft {
    fn claim(&self, id: &str) -> Result<(Claim, Vec<u8>), String> {
        let mut c = Claim {
            id: id.to_string(),
            summary: self.summary.clone(),
            author: self.author.clone(),
            created: fsx::now_iso(),
            evidence: self.evidence.clone(),
            tags: self.tags.clone(),
            severity: self.severity.clone(),
            finding_state: self.finding_state.clone(),
            body: self.body.clone(),
            stamp: None,
            drifted: false,
            extra: Vec::new(),
        };
        let bytes = c.seal().into_bytes();
        if bytes.len() as u64 > claim::MAX_CLAIM_BYTES {
            return Err(format!(
                "claim \"{id}\" would be larger than {} bytes",
                claim::MAX_CLAIM_BYTES
            ));
        }
        Ok((c, bytes))
    }

    /// The candidate ids, in order: the explicit id alone, or the slug, then
    /// `slug-2`, `slug-3`, and so on.
    fn candidate(&self, n: usize) -> Option<String> {
        match &self.explicit {
            Some(id) if n == 1 => Some(id.clone()),
            Some(_) => None,
            None if n == 1 => Some(self.slug.clone()),
            None if n < 1000 => Some(format!("{}-{n}", self.slug)),
            None => None,
        }
    }
}

/// `label: e. Nothing was written.`, without saying it twice.
fn nothing_written(label: &str, e: &str) -> String {
    let e = e.trim_end_matches('.');
    let e = e
        .strip_suffix("; nothing was written")
        .or_else(|| e.strip_suffix(". Nothing was written"))
        .unwrap_or(e);
    if e.ends_with('?') {
        return format!("{label}: {e} Nothing was written.");
    }
    format!("{label}: {e}. Nothing was written.")
}

fn exists_message(id: &str) -> String {
    format!(
        "claim \"{id}\" already exists at .adsertio/claims/{id}.md. Use another id, or adsertio_attach to add evidence."
    )
}

/// Write one draft with `overwrite = false`. A made-up id that is taken moves
/// on to the next free one; `reserved` holds ids other drafts in this call
/// will use. Returns the id written and its pointer count.
fn write_draft(
    dir: &std::path::Path,
    d: &Draft,
    reserved: &[String],
) -> Result<(Claim, usize), String> {
    for n in 1.. {
        let Some(id) = d.candidate(n) else {
            break;
        };
        if d.explicit.is_none() && reserved.contains(&id) {
            continue;
        }
        let path = fsx::join_id(dir, &id, 1)?.with_extension("md");
        let (c, bytes) = d.claim(&id)?;
        match fsx::write_atomic(&path, &bytes, false) {
            Ok(()) => {
                let count = c.evidence.len();
                return Ok((c, count));
            }
            Err(e) if e.contains("already exists") && d.explicit.is_none() => continue,
            Err(e) if e.contains("already exists") => return Err(exists_message(&id)),
            Err(e) => return Err(format!("claim \"{id}\" not written: {e}")),
        }
    }
    Err("could not find a free id; pass id".into())
}

fn claim_add(a: &Args) -> Result<Value, String> {
    let (store, made) = Store::open_or_init()?;
    crate::store::claims_ready(&store, true)?;
    let mut out = if a.has("claims") {
        claim_batch(&store, a)?
    } else {
        claim_one(&store, a)?
    };
    if made {
        if let Value::Object(fields) = &mut out {
            fields.push((
                "store".to_string(),
                Value::String(format!(
                    "created {} (first claim in this project; nothing else to set up)",
                    store.dir.display()
                )),
            ));
        }
    }
    Ok(out)
}

fn claim_one(store: &Store, a: &Args) -> Result<Value, String> {
    if !a.has("summary") {
        return Err(
            "missing required argument: summary. To record several claims, pass claims: [{summary, evidence}, ...] in one call."
                .into(),
        );
    }
    let d = draft(a)?;
    let (preview, _) = d.claim(&d.slug)?;
    verdict::check_disproof_authority(&store.project, &preview)?;
    let (written, count) = write_draft(&store.claims_dir(), &d, &[])?;
    let mut out = vec![
        ("id", Value::String(written.id)),
        ("evidence", Value::uint(count as u64)),
    ];
    if let Some(sev) = written.severity {
        out.push(("severity", Value::String(sev)));
    }
    if let Some(fs) = written.finding_state {
        out.push(("finding_state", Value::String(fs)));
    }
    if let Some(stamp) = written.stamp {
        out.push(("stamp", Value::String(stamp)));
    }
    Ok(Value::obj(out))
}

/// `claims`: check every item, then write each with `overwrite = false`.
/// A bad item writes nothing. A write that fails part way says which were
/// written and which were not.
fn claim_batch(store: &Store, a: &Args) -> Result<Value, String> {
    if let Some(field) = CLAIM_FIELDS.iter().find(|p| a.has(p.name)) {
        return Err(format!(
            "pass claims, or the single-claim fields, not both (got claims and {}). Put {} inside each item.",
            field.name, field.name
        ));
    }
    let items = a.objects("claims");
    if items.is_empty() {
        return Err("claims is empty; pass one or more {summary, evidence} objects".into());
    }
    let dir = store.claims_dir();
    let mut drafts: Vec<Draft> = Vec::new();
    for (n, item) in items.iter().enumerate() {
        let label = format!("claims item {}", n + 1);
        let d = crate::tool::validate_fields("a claims item", CLAIM_FIELDS, item)
            .and_then(|args| draft(&args))
            .map_err(|e| nothing_written(&label, &e))?;
        if let Some(id) = &d.explicit {
            if let Some(first) = drafts
                .iter()
                .position(|o| o.explicit.as_deref() == Some(id.as_str()))
            {
                return Err(format!(
                    "{label}: id \"{id}\" is also claims item {}. Each claim needs its own id. Nothing was written.",
                    first + 1
                ));
            }
            let path = fsx::join_id(&dir, id, 1)?.with_extension("md");
            if std::fs::symlink_metadata(&path).is_ok() {
                return Err(nothing_written(&label, &exists_message(id)));
            }
        }
        let (preview, _) = d.claim(&d.slug).map_err(|e| nothing_written(&label, &e))?;
        verdict::check_disproof_authority(&store.project, &preview)
            .map_err(|e| nothing_written(&label, &e))?;
        drafts.push(d);
    }
    let mut reserved: Vec<String> = drafts.iter().filter_map(|d| d.explicit.clone()).collect();
    let mut written: Vec<String> = Vec::new();
    for (n, d) in drafts.iter().enumerate() {
        match write_draft(&dir, d, &reserved) {
            Ok((claim, _)) => {
                reserved.push(claim.id.clone());
                written.push(claim.id);
            }
            Err(e) => {
                let rest: Vec<String> = drafts[n..]
                    .iter()
                    .enumerate()
                    .map(|(k, d)| match &d.explicit {
                        Some(id) => format!("item {} ({id})", n + k + 1),
                        None => format!("item {}", n + k + 1),
                    })
                    .collect();
                return Err(format!(
                    "claims item {} not written: {}. Written: [{}]. Not written: [{}]. Call adsertio_claim again with only the items not written.",
                    n + 1,
                    e.trim_end_matches('.'),
                    written.join(", "),
                    rest.join(", ")
                ));
            }
        }
    }
    Ok(Value::obj(vec![
        (
            "ids",
            Value::Array(written.iter().map(|id| Value::str(id.as_str())).collect()),
        ),
        ("count", Value::uint(written.len() as u64)),
    ]))
}

fn dedupe(items: Vec<String>) -> Vec<String> {
    let mut kept = Vec::new();
    for item in items {
        if !kept.iter().any(|seen: &String| seen == &item) {
            kept.push(item);
        }
    }
    kept
}

fn slug_from(summary: &str) -> String {
    let mut slug: String = summary
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    slug.truncate(48);
    let slug = slug.trim_matches('-').to_string();
    if slug.is_empty() {
        "claim".to_string()
    } else {
        slug
    }
}

/// The pointers one attach adds: not empty, each valid, none repeated.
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

fn attach(a: &Args) -> Result<Value, String> {
    let store = Store::open()?;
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

/// `items`: check every item against its claim, then attach each under that
/// claim's own lock. A bad item writes nothing.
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

/// Add `incoming` pointers and/or update `finding_state` on claim `id`. With
/// `write` false this only checks, without the lock, that the attach would
/// succeed now.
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
        if meta.file_type().is_symlink() || !meta.is_file() {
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
        if let Some(fs) = finding_state {
            claim::validate_finding_state(fs)?;
            claim.finding_state = Some(fs.to_string());
        }
        verdict::check_disproof_authority(&store.project, &claim)?;
        let bytes = claim.seal().into_bytes();
        if bytes.len() as u64 > claim::MAX_CLAIM_BYTES {
            return Err(format!(
                "claim \"{id}\" would be larger than {} bytes; nothing was written.",
                claim::MAX_CLAIM_BYTES
            ));
        }
        if write {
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
        // No lock file for an id with no claim: one lock file per claim, at most.
        if std::fs::symlink_metadata(&path).is_err() {
            return body();
        }
        fsx::with_claim_lock(&store.attach_lock(id)?, body)
    } else {
        body()
    }
}

fn ls(a: &Args) -> Result<Value, String> {
    let (limit, offset) = page_args(a)?;
    let Some(store) = Store::open_if_any()? else {
        return Ok(no_claims_yet(vec![
            ("claims", Value::Array(Vec::new())),
            ("count", Value::uint(0)),
        ]));
    };
    let claims = claim::load_all(&store)?;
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
    Ok(finish_page(
        "adsertio_ls",
        rows,
        limit,
        offset,
        vec![("count", Value::uint(total))],
        a,
    ))
}

fn view(a: &Args) -> Result<Value, String> {
    let (limit, offset) = page_args(a)?;
    let filter = verdict_filter(a)?;
    let after = crate::paging::parse_after(a.str("after"))?;
    let compact = a.bool("compact") == Some(true);
    let staged = a.bool("staged") == Some(true);
    let Some(store) = Store::open_if_any()? else {
        if let Some(id) = a.str("id") {
            return Err(format!(
                "no claim with id \"{}\": {}",
                fsx::clip(id, 60),
                crate::store::NO_CLAIMS_YET
            ));
        }
        return Ok(no_claims_yet(vec![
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
        ]));
    };
    let mut claims = claim::load_all(&store)?;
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
    } else if let Some((created, id)) = &after {
        claims.retain(|claim| claim::is_after(claim, created, id));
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
        after,
        compact,
        staged,
        scoped,
    };
    if score {
        return crate::cache::with_cache(|| tally(&project, &claims, a, staged));
    }
    crate::cache::with_cache(|| Ok(crate::paging::assemble(&project, &claims, &query, &hint)))
}

/// The answer to a read when no claim was ever recorded.
fn no_claims_yet(mut fields: Vec<(&str, Value)>) -> Value {
    fields.push(("note", Value::str(crate::store::NO_CLAIMS_YET)));
    Value::obj(fields)
}

/// `score`: how many claims (of this author or tag) are verified, refuted
/// or still open, in one sentence and as numbers. No rows.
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

const LARGE_LIST: u64 = 100;

/// `None` means no verdict filter. `verdict` and `states` are not combined.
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

fn ingest_report(a: &Args) -> Result<Value, String> {
    let file = a.str("file").ok_or("missing required argument: file")?;
    let res = crate::ingest::ingest_file_mcp(file, a.str("author"))?;
    Ok(res.to_value())
}

fn doctor(a: &Args) -> Result<Value, String> {
    Ok(crate::doctor::run(a.bool("fix") == Some(true)))
}

pub fn store_check() -> Result<Value, String> {
    let store = Store::open()?;
    crate::store::claims_ready(&store, false)?;
    let found = claim_problems(&store, true, true)?;
    if !found.problems.is_empty() {
        return Err(found.problems.join("\n"));
    }
    Ok(Value::obj(vec![
        ("ok", Value::Bool(true)),
        ("claims", Value::uint(found.claims as u64)),
        (
            "stray_temp_files",
            Value::Array(found.strays.into_iter().map(Value::String).collect()),
        ),
        (
            "warnings",
            Value::Array(found.warnings.into_iter().map(Value::String).collect()),
        ),
        (
            "drifted",
            Value::Array(found.drifted.into_iter().map(Value::String).collect()),
        ),
    ]))
}

/// What `check` finds in the claims folder.
pub struct Findings {
    pub claims: usize,
    pub problems: Vec<String>,
    /// Non-fatal warnings: preserved unknown keys and drifted stamps.
    pub warnings: Vec<String>,
    /// Claim ids whose file content no longer matches their stored `stamp`.
    pub drifted: Vec<String>,
    /// Temp files still there after the sweep (younger than an hour, or all
    /// of them when `clean` is false).
    pub strays: Vec<String>,
}

/// The claim checks `check` and `doctor` share. With `clean`, temp files
/// over an hour old and the lock files 1.3 left in `claims` are removed
/// first, as `check` does. With `evidence`, every pointer is read once for a
/// malformed timestamp or commit. `Err` is a claim that could not be read at
/// all. The lock files in `.adsertio/locks/` are not looked at.
pub fn claim_problems(store: &Store, clean: bool, evidence: bool) -> Result<Findings, String> {
    let mut problems = Vec::new();
    let mut warnings = Vec::new();
    let mut drifted = Vec::new();
    let mut strays = Vec::new();
    let dir = store.claims_dir();
    if clean {
        fsx::clear_abandoned(&dir);
    }
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if fsx::is_old_lock(&name) || fsx::is_os_file(&name) {
                continue;
            }
            if fsx::is_work_file(&name) {
                strays.push(name);
                continue;
            }
            let slug = name.strip_suffix(".md");
            let kind = entry.file_type().ok();
            if kind.is_some_and(|kind| kind.is_symlink()) {
                problems.push(format!(
                    ".adsertio/claims/{name} is a symlink, which is not followed. Make it a real <id>.md file. It is left out of adsertio_view and adsertio_ls."
                ));
                continue;
            }
            let file = kind.is_some_and(|kind| kind.is_file());
            if !file || slug.is_none_or(|id| !fsx::valid_slug(id)) {
                problems.push(format!(
                    ".adsertio/claims/{name} is not a claim file. Use a slug id ending in .md. It is left out of adsertio_ls."
                ));
            }
        }
    }
    strays.sort();
    let claims = claim::load_all_with(store, clean)?;
    for claim in &claims {
        if !crate::fresh::valid_created(&claim.created) {
            problems.push(format!(
                "claim \"{}\" created time \"{}\" must be YYYY-MM-DDTHH:MM:SSZ",
                claim.id, claim.created
            ));
        }
        warnings.extend(claim::extra_warnings(claim));
        if claim.drifted {
            drifted.push(claim.id.clone());
            let why = if claim.stamp.is_none() {
                "missing stamp"
            } else {
                "stamp mismatch"
            };
            warnings.push(format!(
                "claim {}: drifted (edited outside adsertio; {why})",
                claim.id
            ));
        }
    }
    if crate::trust::legacy_project_signers_exists(&store.project) {
        let signers = crate::trust::signers_file();
        warnings.push(crate::trust::legacy_project_signers_note(
            signers.as_deref(),
        ));
    }
    if evidence {
        let project = store.project.clone();
        crate::cache::with_cache(|| {
            for claim in &claims {
                for pointer in &claim.evidence {
                    let evidence = verdict::read_evidence(&project, pointer);
                    if evidence.malformed {
                        problems.push(format!(
                            "claim \"{}\" pointer {} has a malformed timestamp or commit",
                            claim.id, evidence.pointer
                        ));
                    }
                }
            }
        });
    }
    Ok(Findings {
        claims: claims.len(),
        problems,
        warnings,
        drifted,
        strays,
    })
}

fn guide(_a: &Args) -> Result<Value, String> {
    Ok(Value::obj(vec![
        (
            "verdict",
            Value::str(
                "verified: every pointer passed, and there is at least one. refuted: any pointer failed. unverified: anything else. Computed by adsertio_view, never stored.",
            ),
        ),
        (
            "after_compaction",
            Value::str(
                "Call adsertio_view with states [\"unverified\", \"refuted\"] and compact true for the open claims (adsertio hook prints a session-start hook that does this), then adsertio_view for the ids that matter. Do not repeat a verdict from memory.",
            ),
        ),
        (
            "stale_after_commit",
            Value::str(
                "A pass that names HEAD's commit (or, for Chisel, HEAD's tested tree) counts even if it ran before the claim, so run first and claim after works. A Chisel or Trammel pass recorded before a commit is stale once HEAD moves, unless Chisel recorded the tested tree (Chisel 0.25.0 and later) and it is HEAD's tree: testing uncommitted work, then committing exactly that work, keeps the pass fresh. Otherwise rerun the tests at HEAD (for example chisel run -- <test command>), then view again.",
            ),
        ),
        (
            "hand_back",
            Value::str(
                "End a task with its results as claims, one call, every item tagged with your lane slug: adsertio_claim {\"claims\":[{\"summary\":\"cargo test passed on commit 1a2b3c4\",\"evidence\":[\"trammel:.trammel/store#plan-3/step-2\"],\"author\":\"lane-a\",\"tags\":[\"lane-a\"]},{\"summary\":\"test t_cap holds the fix\",\"evidence\":[\"chisel:.chisel/store#test:tests/cap.rs:t_cap\"],\"author\":\"lane-a\",\"tags\":[\"lane-a\"]}]}. Put the returned ids and the tag in your hand-back. A reviewer's first step is adsertio_view {\"tag\":\"lane-a\",\"compact\":true}: any unverified or refuted claim is a finding. A claim whose evidence did not come from a run (no pointer yet) is unverified, which is the honest state.",
            ),
        ),
        (
            "predictions",
            Value::str(
                "State a guess before its test: adsertio_claim with tags [\"prediction\"] and no evidence (it is unverified, which means still open). When the test runs, adsertio_attach the pointer: it becomes verified or refuted. Your record: adsertio_view {\"tag\":\"prediction\",\"author\":\"<you>\",\"score\":true} answers \"of N claims: verified, refuted, still open\".",
            ),
        ),
        (
            "stores",
            Value::str(
                "A pointer names the store as it sits in the project (.trammel/store, .chisel/store). When TRAMMEL_DB_PATH or CHISEL_STORAGE_DIR is set (Mem-Harness sets both), that tool's store is read from that folder instead. adsertio_doctor says where each was read.",
            ),
        ),
        (
            "relatum",
            Value::str(
                "relatum:.swarmnotes#<note-id> judges that one Relatum note: active passes, superseded fails (point the claim at its superseded_by), draft is inconclusive. A rule is a state, not an event, so a Relatum pass is never stale.",
            ),
        ),
        (
            "sigillum",
            Value::str(
                "sigillum:file:<manifest>@<stamp>[#strict] checks the manifest stamp and every listed file (#strict fails on unlisted files); sigillum:<file>@<stamp> checks one file; sigillum:<target>#sig:<sig> verifies a detached OpenSSH signature against your signers file (~/.config/sigillum/allowed_signers) using the system ssh-keygen binary.",
            ),
        ),
        (
            "attestation",
            Value::str(
                "attestation:<json>[#<gate>] checks exit_code == 0, file and test counts (scanned_file_count > 0, executed_test_count >= expected_test_count, skipped == 0), and the 5-state tool_ledger (PASS, FAIL, NOT_INSTALLED, UNSUPPORTED_ENV, NOT_RUN). A failing attestation refutes a claim; an unsigned self-authored attestation never verifies a claim or unlocks disproven.",
            ),
        ),
        (
            "findings",
            Value::str(
                "Findings use severity (p0, p1, p2) and finding_state (open, resolved, partial, regressed, disproven). Blocking p0/p1 findings cannot be marked disproven without a fresh passing receipt (trammel or probatio tied to HEAD, with no failing evidence) or an independent detached OpenSSH signature verified against your signers file (principal != author). Chisel pointers and self-authored attestations do not unlock disproven. A regressed finding refutes the claim; open and partial findings stay unverified.",
            ),
        ),
        (
            "staged",
            Value::str(
                "adsertio_view with staged: true (CLI: adsertio view --staged) compares every passing evidence tree against git write-tree (allowing tool-state-only diffs); passes without a matching recorded tree become stale.",
            ),
        ),
        (
            "problems",
            Value::str(
                "adsertio_doctor reports what is wrong with the store, damaged claims, git, or the evidence files, each with a fix. fix: true first removes temp and lock files whose writer is gone. adsertio check (CLI) fails on any damaged claim, for scripts and CI.",
            ),
        ),
        (
            "selectors",
            Value::Array(crate::selector::SHAPES.iter().map(|s| Value::str(*s)).collect()),
        ),
        (
            "paging",
            Value::str(
                "Omit limit and adsertio_ls and adsertio_view return every matching claim. Pass limit (1 to 500) to page. For adsertio_view, pass after as the next_after cursor so a verdict that changes behind the cursor does not skip a claim. offset still skips a count of matches and can skip one when a verdict changes. counts on a page covers the claims that page judged; counts_complete is true when that is the whole scope. count on adsertio_ls is still the whole store.",
            ),
        ),
        (
            "writes",
            Value::str(
                "Record all claims in one call: adsertio_claim with claims, a list of up to 50 {summary, evidence, id?}. Add pointers to several claims in one call: adsertio_attach with items, a list of {id, evidence}. Every item is checked first and a bad one writes nothing. Ids in one call must differ. adsertio_claim never overwrites. A repeated pointer is an error and the file is left unchanged. A claim holds at most 50 pointers. The body is at most 20000 bytes. The claim file is at most 262144 bytes. Duplicate tags and evidence on a new claim are kept once. A pointer whose selector can never be valid (see selectors) is refused, with the expected shape and often the fix; whether its file or row is there is judged at view. A Relatum pointer is the store folder, then #, then the note id, never the .md file.",
            ),
        ),
    ]))
}
