//! Claim creation (`adsertio_claim` single and batch) and shared draft
//! helpers split out of `src/tools.rs`.

use crate::claim::{self, Claim};
use crate::fsx;
use crate::json::Value;
use crate::store::Store;
use crate::tool::{Args, Kind, Param};
use crate::verdict;

/// The fields of one claim: the single-claim arguments, and each object in
/// `claims`.
pub(crate) const CLAIM_FIELDS: &[Param] = &[
    Param {
        name: "summary",
        kind: Kind::Str,
        required: true,
        doc: "Summary <=200c.",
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
        name: "author",
        kind: Kind::Str,
        required: false,
        doc: "Author.",
        choices: &[],
        fields: &[],
    },
    Param {
        name: "body",
        kind: Kind::Str,
        required: false,
        doc: "Details.",
        choices: &[],
        fields: &[],
    },
    Param {
        name: "id",
        kind: Kind::Str,
        required: false,
        doc: "Claim id.",
        choices: &[],
        fields: &[],
    },
    Param {
        name: "tags",
        kind: Kind::StrList,
        required: false,
        doc: "Tags.",
        choices: &[],
        fields: &[],
    },
    Param {
        name: "severity",
        kind: Kind::Str,
        required: false,
        doc: "Severity.",
        choices: &["p0", "p1", "p2"],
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
    Param {
        name: "source",
        kind: Kind::Str,
        required: false,
        doc: "Source tag.",
        choices: &[],
        fields: &[],
    },
];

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
    source: Option<String>,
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
        Some("deferred_approved") => {
            return Err(
                "deferred_approved is refused over MCP and claim/attach; use CLI-only `adsertio defer --id <claim> --ref <issue>`"
                    .into(),
            );
        }
        Some(s) => {
            claim::validate_finding_state(s)?;
            Some(s.to_string())
        }
        None => None,
    };
    let source = match a.str("source") {
        Some(s) => {
            claim::validate_source(s)?;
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
        source,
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
            source: self.source.clone(),
            deferral_ref: None,
            deferral_authority: None,
            deferral_proof: None,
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
pub(crate) fn nothing_written(label: &str, e: &str) -> String {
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

pub(crate) fn claim_add(a: &Args) -> Result<Value, String> {
    let (store, made) = Store::open_or_init_at(
        a.str("project_root"),
        a.bool("allow_home_root") == Some(true),
    )?;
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
    if let Some(src) = written.source {
        out.push(("source", Value::String(src)));
    }
    if let Some(stamp) = written.stamp {
        out.push(("stamp", Value::String(stamp)));
    }
    Ok(Value::obj(out))
}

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
