//! CLI subcommands with custom flags or human output (`ready`, `ingest-report`)
//! and top-level help text.

use crate::json::Value;
use crate::{store::Store, VERSION};

pub const HELP: &str = r#"adsertio: one verified-or-unverified view per claim

USAGE
  adsertio init [--project-root DIR]  create .adsertio/ in this folder
  adsertio claim --claims JSON | --claims-file PATH    several claims at once (preferred)
  adsertio claim --summary S [--evidence tool:path[#selector]]... [--author A] [--body B] [--id I] [--tags T]... [--severity p0|p1|p2] [--finding-state open|resolved|partial|regressed|disproven] [--source TAG] [--project-root DIR]
  adsertio attach --items JSON | --items-file PATH     several claims at once
  adsertio attach --id I [--evidence tool:path[#selector]]... [--finding-state S] [--project-root DIR]
  adsertio defer --id I --ref ISSUE [--sig FILE] [--payload FILE] [--project-root DIR]
                                      CLI-only: transition a p2 finding to deferred_approved
                                      (requires interactive TTY or detached Sigillum sig with principal != author)
  adsertio ingest-report --file PATH [--author A] [--project-root DIR] [--json]
  adsertio view [--id I] [--verdict verified|refuted|unverified] [--states S]... [--compact] [--staged] [--gate-keep] [--verbose] [--project-root DIR] [--limit N] [--offset N] [--after CURSOR] [--wrap cursor|claude-subagent|agy] [--if-store]
  adsertio ls [--limit N] [--offset N] [--verbose] [--project-root DIR]
  adsertio guide
  adsertio check [--project-root DIR] read every claim; fail on any damage
  adsertio ready [--json] [--project-root DIR]         5-state health readiness line
  adsertio doctor [--fix] [--verbose] [--project-root DIR]
  adsertio hook [--host claude|cursor|agy|generic]    print a session-start hook to paste
  adsertio mcp                        start the stdio MCP server (same as adsertio-mcp)
  adsertio --version

A value that starts with -- goes after =, as in --summary=--fast, or after a
lone --, as in --summary -- --fast. Each flag is given once, except --evidence,
--tags and --states, which repeat.

--claims is a JSON array of up to 50 objects, each with the fields of one
claim: [{"summary":"...","evidence":["chisel:.chisel/store#test:t1"]}].
--items is a JSON array of {"id":"...","evidence":[...]}. On Windows, where
quoting JSON differs between cmd, PowerShell and Git Bash, write the array to
a file and pass --claims-file or --items-file.

Evidence tools: trammel, chisel, probatio, relatum, sigillum, attestation, proof-cite, praxis, certum, limes, bilanx. Output is JSON; the exit code is 1 on
any error (or --gate-keep block), 2 on a usage error. doctor exits 1 when a check fails."#;

/// `ingest-report --file PATH [--author AGENT] [--json]`: turn `verified:`
/// lines in a report into claims, checking verifiable pointers now and leaving
/// the rest unverified. Creates the store on first use; idempotent on re-run.
pub fn ingest_report(argv: &[String]) -> i32 {
    let mut file: Option<String> = None;
    let mut author: Option<String> = None;
    let mut project_root: Option<String> = None;
    let mut allow_home_root = false;
    let mut json = false;
    let mut i = 0;
    while i < argv.len() {
        let word = &argv[i];
        let Some(rest) = word.strip_prefix("--") else {
            eprintln!("unexpected argument \"{word}\". usage: adsertio ingest-report --file PATH [--author AGENT] [--project-root DIR] [--json]");
            return 2;
        };
        if rest == "json" {
            if json {
                eprintln!("--json given twice");
                return 2;
            }
            json = true;
            i += 1;
            continue;
        }
        if rest == "allow-home-root" {
            allow_home_root = true;
            i += 1;
            continue;
        }
        let (name, inline) = match rest.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (rest, None),
        };
        if name == "json" {
            match inline.as_deref() {
                Some("true") => {
                    if json {
                        eprintln!("--json given twice");
                        return 2;
                    }
                    json = true;
                    i += 1;
                    continue;
                }
                Some("false") => {
                    i += 1;
                    continue;
                }
                Some(v) => {
                    eprintln!("--json is true or false, got \"{v}\"");
                    return 2;
                }
                None => {}
            }
        }
        let target = match name {
            "file" => &mut file,
            "author" => &mut author,
            "project-root" => &mut project_root,
            _ => {
                eprintln!(
                    "unknown flag --{name} for ingest-report; flags: --file, --author, --project-root, --allow-home-root, --json"
                );
                return 2;
            }
        };
        if target.is_some() {
            eprintln!("--{name} given twice");
            return 2;
        }
        let (value, used) = match inline {
            Some(v) => (Some(v), 1),
            None => match argv.get(i + 1).map(String::as_str) {
                Some("--") => match argv.get(i + 2) {
                    Some(v) => (Some(v.clone()), 3),
                    None => {
                        eprintln!("--{name} needs a value after --");
                        return 2;
                    }
                },
                Some(v) if !v.starts_with("--") => (Some(v.to_string()), 2),
                _ => (None, 1),
            },
        };
        let Some(v) = value else {
            eprintln!("--{name} needs a value");
            return 2;
        };
        *target = Some(v);
        i += used;
    }
    let Some(file) = file else {
        eprintln!("missing required flag --file. usage: adsertio ingest-report --file PATH [--author AGENT] [--json]");
        return 2;
    };
    match crate::ingest::ingest_file_with(
        &file,
        author.as_deref(),
        true,
        project_root.as_deref(),
        allow_home_root,
    ) {
        Ok(res) => {
            if json {
                println!("{}", res.to_value().to_json());
            } else {
                print!("{}", res.to_human());
            }
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

/// `ready [--json] [--project-root DIR] [--allow-home-root]`: one line saying
/// whether the store is usable, reporting unambiguous 5-state `health`
/// (`velum::health::HealthState`).
pub fn ready(argv: &[String]) -> i32 {
    let mut json = false;
    let mut project_root: Option<String> = None;
    let mut allow_home_root = false;
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--json" => json = true,
            "--allow-home-root" => allow_home_root = true,
            "--project-root" => {
                i += 1;
                let Some(val) = argv.get(i) else {
                    eprintln!(
                        "usage: adsertio ready [--json] [--project-root DIR] [--allow-home-root]"
                    );
                    return 2;
                };
                project_root = Some(val.clone());
            }
            other if other.starts_with("--project-root=") => {
                project_root = Some(other["--project-root=".len()..].to_string());
            }
            _ => {
                eprintln!(
                    "usage: adsertio ready [--json] [--project-root DIR] [--allow-home-root]"
                );
                return 2;
            }
        }
        i += 1;
    }
    let (signers_file, signers_state) = crate::trust::inspect_user_signers();
    let signers_state_str = signers_state.as_ready_str();
    let verifier = crate::trust::system_ssh_keygen();
    let mut project_hint = std::env::current_dir().ok();
    let root_refused;
    let mut drifted_claims: Vec<String> = Vec::new();
    let (state, health, ok, mut summary) = match Store::open_if_any_at(
        project_root.as_deref(),
        allow_home_root,
    ) {
        Err(e) => {
            root_refused = project_root.is_some()
                || e.contains("refusing home directory")
                || e.contains("refusing filesystem root")
                || e.contains("unsafe path rejected");
            (
                "damaged",
                crate::velum::health::HealthState::Error,
                false,
                e,
            )
        }
        Ok(None) => {
            root_refused = false;
            (
                "missing",
                crate::velum::health::HealthState::ReadyEmpty,
                true,
                "no store; the first adsertio_claim creates it".to_string(),
            )
        }
        Ok(Some(store)) => {
            root_refused = false;
            project_hint = Some(store.project.clone());
            match crate::claim::load_all_strict(&store, true) {
                Err(e) => (
                    "damaged",
                    crate::velum::health::HealthState::Error,
                    false,
                    crate::fsx::clip(&e, 150),
                ),
                Ok(claims) if claims.is_empty() => (
                    "empty",
                    crate::velum::health::HealthState::ReadyEmpty,
                    true,
                    "no claims yet".to_string(),
                ),
                Ok(claims) => {
                    drifted_claims = claims
                        .iter()
                        .filter(|c| c.drifted)
                        .map(|c| c.id.clone())
                        .collect();
                    if !drifted_claims.is_empty() {
                        let shown: Vec<&str> =
                            drifted_claims.iter().take(5).map(String::as_str).collect();
                        let more = drifted_claims.len().saturating_sub(shown.len());
                        let tail = if more > 0 {
                            format!(" (and {more} more)")
                        } else {
                            String::new()
                        };
                        (
                            "damaged",
                            crate::velum::health::HealthState::Error,
                            false,
                            crate::fsx::clip(
                                &format!(
                                    "{} drifted claim(s) (stamp missing or mismatched): {}{tail}; run adsertio doctor or check",
                                    drifted_claims.len(),
                                    shown.join(", ")
                                ),
                                150,
                            ),
                        )
                    } else {
                        let bare = claims.iter().filter(|c| c.evidence.is_empty()).count();
                        (
                            "ready",
                            crate::velum::health::HealthState::Ready,
                            true,
                            format!(
                                "{} claims, {bare} with no evidence yet (open); adsertio_view gives verdicts",
                                claims.len()
                            ),
                        )
                    }
                }
            }
        }
    };
    let legacy_signers_note = project_hint
        .as_deref()
        .filter(|p| crate::trust::legacy_project_signers_exists(p))
        .map(|_| crate::trust::legacy_project_signers_note(signers_file.as_deref()));
    if let Some(note) = &legacy_signers_note {
        summary.push_str(&format!("; {note}"));
    }
    let fix = if ok {
        None
    } else if root_refused {
        Some("Pass a repository directory to --project-root (or --allow-home-root)")
    } else {
        Some("adsertio doctor")
    };
    if json {
        let mut fields = vec![
            ("tool", Value::str("adsertio")),
            ("version", Value::str(VERSION)),
            ("ready", Value::Bool(ok)),
            ("health", Value::str(health.as_str())),
            ("state", Value::str(state)),
            ("summary", Value::str(summary)),
            (
                "fix",
                match fix {
                    Some(f) => Value::str(f),
                    None => Value::Null,
                },
            ),
            (
                "signers_file",
                match &signers_file {
                    Some(p) => Value::str(p.display().to_string()),
                    None => Value::Null,
                },
            ),
            ("signers_file_state", Value::str(signers_state_str)),
            (
                "verifier",
                match &verifier {
                    Some(v) => Value::str(v.display().to_string()),
                    None => Value::Null,
                },
            ),
        ];
        if !drifted_claims.is_empty() {
            fields.push((
                "drifted",
                Value::Array(drifted_claims.into_iter().map(Value::String).collect()),
            ));
        }
        if let Some(note) = legacy_signers_note {
            fields.push(("note", Value::str(note)));
        }
        println!("{}", Value::obj(fields).to_json());
    } else {
        println!("{summary}");
        if let Some(f) = fix {
            println!("fix: {f}");
        }
    }
    if ok {
        0
    } else {
        1
    }
}
