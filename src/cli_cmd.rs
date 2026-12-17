//! CLI subcommands with custom flags or human output (`ready`, `ingest-report`)
//! and top-level help text.

use crate::json::Value;
use crate::{store::Store, VERSION};

pub const HELP: &str = r#"adsertio: one verified-or-unverified view per claim

USAGE
  adsertio init                       create .adsertio/ in this folder
  adsertio claim --claims JSON | --claims-file PATH    several claims at once (preferred)
  adsertio claim --summary S [--evidence tool:path[#selector]]... [--author A] [--body B] [--id I] [--tags T]... [--severity p0|p1|p2] [--finding-state open|resolved|partial|regressed|disproven]
  adsertio attach --items JSON | --items-file PATH     several claims at once
  adsertio attach --id I [--evidence tool:path[#selector]]... [--finding-state S]
  adsertio ingest-report --file PATH [--author A] [--json]
  adsertio view [--id I] [--verdict verified|refuted|unverified] [--states S]... [--compact] [--staged] [--limit N] [--offset N] [--after CURSOR] [--wrap cursor|claude-subagent|agy] [--if-store]
  adsertio ls [--limit N] [--offset N]
  adsertio guide
  adsertio check                      read every claim; fail on any damage
  adsertio ready [--json]             one line: is the store usable (exit 0 either way)
  adsertio doctor [--fix]             diagnose the store, git and the evidence stores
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

Evidence tools: trammel, chisel, probatio, relatum, sigillum, attestation. Output is JSON; the exit code is 1 on
any error, 2 on a usage error (an unknown command or flag, a repeated flag, a
missing or bad value). doctor exits 1 when a check fails."#;

/// `ingest-report --file PATH [--author AGENT] [--json]`: turn `verified:`
/// lines in a report into claims, checking verifiable pointers now and leaving
/// the rest unverified. Creates the store on first use; idempotent on re-run.
pub fn ingest_report(argv: &[String]) -> i32 {
    let mut file: Option<String> = None;
    let mut author: Option<String> = None;
    let mut json = false;
    let mut i = 0;
    while i < argv.len() {
        let word = &argv[i];
        let Some(rest) = word.strip_prefix("--") else {
            eprintln!("unexpected argument \"{word}\". usage: adsertio ingest-report --file PATH [--author AGENT] [--json]");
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
            _ => {
                eprintln!(
                    "unknown flag --{name} for ingest-report; flags: --file, --author, --json"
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
    match crate::ingest::ingest_file(&file, author.as_deref()) {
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

/// `ready [--json]`: one line saying whether the store is usable. Exit 0
/// whatever the answer; 2 for a usage error. Reads claim files only, never
/// the evidence, so it answers at once.
pub fn ready(argv: &[String]) -> i32 {
    let json = match argv {
        [] => false,
        [flag] if flag == "--json" => true,
        _ => {
            eprintln!("usage: adsertio ready [--json]");
            return 2;
        }
    };
    let (signers_file, signers_state) = crate::trust::inspect_user_signers();
    let signers_state_str = signers_state.as_ready_str();
    let verifier = crate::trust::system_ssh_keygen();
    let mut project_hint = std::env::current_dir().ok();
    let (state, ok, mut summary) = match Store::open_if_any() {
        Err(e) => ("damaged", false, e),
        Ok(None) => (
            "missing",
            true,
            "no store; the first adsertio_claim creates it".to_string(),
        ),
        Ok(Some(store)) => {
            project_hint = Some(store.project.clone());
            match crate::claim::load_all(&store) {
                Err(e) => ("damaged", false, crate::fsx::clip(&e, 150)),
                Ok(claims) if claims.is_empty() => ("empty", true, "no claims yet".to_string()),
                Ok(claims) => {
                    let bare = claims.iter().filter(|c| c.evidence.is_empty()).count();
                    (
                        "ready",
                        true,
                        format!(
                            "{} claims, {bare} with no evidence yet (open); adsertio_view gives verdicts",
                            claims.len()
                        ),
                    )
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
    let fix = if ok { None } else { Some("adsertio doctor") };
    if json {
        let mut fields = vec![
            ("tool", Value::str("adsertio")),
            ("version", Value::str(VERSION)),
            ("ready", Value::Bool(ok)),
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
    0
}
