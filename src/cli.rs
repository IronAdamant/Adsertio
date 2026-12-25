//! The command line: `adsertio <command> --flag value ...`.
//!
//! Commands are the MCP tools without the `adsertio_` prefix (claim, view), plus
//! init, check, mcp. Flags come from the same parameter table as
//! the MCP schema. An unknown flag, a repeated flag, a flag with no value, or
//! a bad number is a usage error (exit 2); nothing is guessed. A value that
//! starts with `--` is passed as `--name=value` or `--name -- value`.

use crate::cli_cmd::{self, HELP};
use crate::json::Value;
use crate::tool::{Kind, Param, Tool};
use crate::{store::Store, tools, SERVER, VERSION};

pub fn run(args: &[String], as_mcp: bool) -> i32 {
    if as_mcp {
        return run_mcp(args, "adsertio-mcp");
    }
    let Some(cmd) = args.first() else {
        eprintln!("{HELP}");
        return 2;
    };
    match cmd.as_str() {
        "--version" | "-V" | "version" => {
            if args.len() > 1 {
                eprintln!("unexpected argument \"{}\" for {}", args[1], cmd);
                return 2;
            }
            println!("{{\"name\":\"adsertio\",\"version\":\"{VERSION}\"}}");
            0
        }
        "--help" | "-h" | "help" => {
            println!("{HELP}");
            0
        }
        "mcp" | "serve-mcp" => run_mcp(&args[1..], "adsertio mcp"),
        "init" => cli_root_cmd("init", &args[1..], |pr, allow| {
            Store::init_at(pr, allow)
                .map(|s| Value::obj(vec![("store", Value::String(s.dir.display().to_string()))]))
        }),
        "check" => cli_root_cmd("check", &args[1..], crate::tools::store_check_at),
        "defer" => crate::defer::cli_defer(&args[1..]),
        "ready" => cli_cmd::ready(&args[1..]),
        "hook" => match crate::hook::from_argv(&args[1..]) {
            Ok(text) => {
                print!("{text}");
                0
            }
            Err(e) => {
                eprintln!("{e}");
                2
            }
        },
        "view" => view(&args[1..]),
        "ingest-report" => cli_cmd::ingest_report(&args[1..]),
        "doctor" => doctor(&args[1..]),
        other => match tools::TOOLS
            .iter()
            .find(|t| t.name.strip_prefix("adsertio_") == Some(other))
        {
            None => {
                eprintln!("unknown command \"{other}\"\n\n{HELP}");
                2
            }
            Some(tool) => match build_args(tool, &args[1..]) {
                Err(e) => {
                    eprintln!("{e}");
                    2
                }
                Ok(v) => {
                    let out = tool.validate(&v).and_then(|a| (tool.run)(&a));
                    finish(out)
                }
            },
        },
    }
}

fn run_mcp(args: &[String], prog: &str) -> i32 {
    match args {
        [] => crate::mcp::serve(&SERVER),
        [flag] if matches!(flag.as_str(), "-h" | "--help") => {
            println!("{prog}: stdio JSON-RPC 2.0 MCP server for Adsertio ({VERSION})\n\nUSAGE\n  {prog}\n  {prog} --help | --version");
            0
        }
        [flag] if matches!(flag.as_str(), "-V" | "--version") => {
            println!("{{\"name\":\"adsertio-mcp\",\"version\":\"{VERSION}\"}}");
            0
        }
        [first, ..] => {
            eprintln!(
                "unexpected argument \"{first}\" for {prog}; usage: {prog} [--help | --version]"
            );
            2
        }
    }
}

fn tool(name: &str) -> &'static Tool {
    tools::TOOLS
        .iter()
        .find(|t| t.name == name)
        .expect("the tool is in the table")
}

fn run_tool(tool: &Tool, argv: &[String]) -> Result<Result<Value, String>, i32> {
    match build_args(tool, argv) {
        Err(e) => {
            eprintln!("{e}");
            Err(2)
        }
        Ok(v) => Ok(tool.validate(&v).and_then(|a| (tool.run)(&a))),
    }
}

fn cli_root_cmd(
    name: &str,
    argv: &[String],
    f: fn(Option<&str>, bool) -> Result<Value, String>,
) -> i32 {
    let params = &[
        Param {
            name: "project_root",
            kind: Kind::Str,
            required: false,
            doc: "",
            choices: &[],
            fields: &[],
        },
        Param {
            name: "allow_home_root",
            kind: Kind::Bool,
            required: false,
            doc: "",
            choices: &[],
            fields: &[],
        },
    ];
    let parsed = match parse_flags(params, name, argv) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let pr = parsed.get("project_root").and_then(Value::as_str);
    let allow = parsed
        .get("allow_home_root")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    finish(f(pr, allow))
}

/// `view`, plus CLI-only flags: `--wrap cursor|claude-subagent|agy`,
/// `--if-store`, and `--gate-keep` (Idea 1.13: exit 1 if any `p0`/`p1` is not
/// resolved/disproven OR any `p2` remains open/partial/regressed).
fn view(argv: &[String]) -> i32 {
    let mut rest = Vec::new();
    let mut wrap: Option<String> = None;
    let mut if_store = false;
    let mut gate_keep = false;
    let mut i = 0;
    while i < argv.len() {
        let word = &argv[i];
        if word == "--if-store" {
            if if_store {
                eprintln!("--if-store given twice");
                return 2;
            }
            if_store = true;
            i += 1;
            continue;
        }
        if word == "--gate-keep" {
            if gate_keep {
                eprintln!("--gate-keep given twice");
                return 2;
            }
            gate_keep = true;
            i += 1;
            continue;
        }
        let value = if word == "--wrap" {
            i += 1;
            match argv.get(i) {
                Some(v) if !v.starts_with("--") => Some(v.clone()),
                _ => {
                    eprintln!("--wrap needs a value: {}", crate::hook::WRAPS.join(" or "));
                    return 2;
                }
            }
        } else {
            word.strip_prefix("--wrap=").map(str::to_string)
        };
        match value {
            Some(v) if wrap.is_some() => {
                eprintln!("--wrap given twice (second: {v})");
                return 2;
            }
            Some(v) if !crate::hook::WRAPS.contains(&v.as_str()) => {
                eprintln!(
                    "--wrap must be one of: {}, not \"{v}\"",
                    crate::hook::WRAPS.join(", ")
                );
                return 2;
            }
            Some(v) => wrap = Some(v),
            None => rest.push(word.clone()),
        }
        i += 1;
    }
    if wrap.as_deref() == Some("agy") {
        let mut stdin = String::new();
        let mut limited = std::io::Read::take(std::io::stdin().lock(), 1_048_576);
        let _ = std::io::Read::read_to_string(&mut limited, &mut stdin);
        if let Ok(doc) = crate::json::parse(stdin.trim()) {
            let cwd = doc
                .get("cwd")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(std::path::PathBuf::from);
            let ws: Vec<std::path::PathBuf> = doc
                .get("workspacePaths")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .map(std::path::PathBuf::from)
                        .collect()
                })
                .unwrap_or_default();
            if let Ok(chosen) =
                crate::velum::root::select_workspace_root(cwd.as_deref(), &ws, false)
            {
                let _ = std::env::set_current_dir(chosen);
            } else if let Some(valid_dir) = cwd
                .iter()
                .chain(ws.iter())
                .find(|p| crate::velum::root::validate_root_path(p, false).is_ok() && p.is_dir())
            {
                let _ = std::env::set_current_dir(valid_dir);
            }
        }
    }
    let parsed_args = match build_args(tool("adsertio_view"), &rest) {
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
        Ok(v) => v,
    };
    let pr = parsed_args.get("project_root").and_then(Value::as_str);
    let allow_home = parsed_args
        .get("allow_home_root")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if if_store {
        match crate::store::Store::open_if_any_at(pr, allow_home) {
            Ok(Some(_)) => {}
            Ok(None) => {
                if wrap.as_deref() == Some("agy") {
                    println!("{{}}");
                }
                return 0;
            }
            Err(e) => return finish(Err(e)),
        }
    }
    let validated = match tool("adsertio_view").validate(&parsed_args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let (out, gate_passed) = if gate_keep {
        match crate::tools::view_with_gate_keep(&validated) {
            Ok((mut v, gate)) => {
                let passed = gate.passed;
                v.insert("gate_keep", gate.to_value());
                (Ok(v), passed)
            }
            Err(e) => return finish(Err(e)),
        }
    } else {
        ((tool("adsertio_view").run)(&validated), true)
    };
    let code = match (wrap, out) {
        (Some(host), Ok(v)) => match crate::hook::wrap(&host, &v.to_json()) {
            Ok(text) => {
                println!("{text}");
                0
            }
            Err(e) => finish(Err(e)),
        },
        (_, out) => finish(out),
    };
    if code != 0 {
        code
    } else if gate_passed {
        0
    } else {
        1
    }
}

/// `doctor` prints its JSON report either way and exits 1 when a check failed.
fn doctor(argv: &[String]) -> i32 {
    match run_tool(tool("adsertio_doctor"), argv) {
        Err(code) => code,
        Ok(Ok(v)) => {
            println!("{}", v.to_json());
            if v.get("ok").and_then(Value::as_bool) == Some(true) {
                0
            } else {
                1
            }
        }
        Ok(Err(e)) => finish(Err(e)),
    }
}

fn finish(r: Result<Value, String>) -> i32 {
    match r {
        Ok(v) => {
            println!("{}", v.to_json());
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn build_args(tool: &Tool, argv: &[String]) -> Result<Value, String> {
    parse_flags(tool.params, tool.name.trim_start_matches("adsertio_"), argv)
}

/// Longest JSON file `--<name>-file` reads, the same as one MCP message.
const MAX_FLAG_FILE: u64 = crate::mcp::MAX_LINE as u64;

/// Parse `--name value` flags against a parameter table. The rules every
/// command shares: an unknown flag, a repeated flag (other than a list), a
/// missing value, or a bad number is an error. A list-of-objects parameter
/// takes JSON text (`--claims '[...]'`) or a JSON file (`--claims-file PATH`).
pub fn parse_flags(params: &[Param], command: &str, argv: &[String]) -> Result<Value, String> {
    let mut pairs: Vec<(String, Value)> = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let raw = argv[i].strip_prefix("--").ok_or_else(|| {
            format!(
                "unexpected argument \"{}\"; flags look like --name value",
                argv[i]
            )
        })?;
        // `--name=value` carries its value in the same word, so the value
        // may itself start with `--`.
        let (name, inline) = match raw.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (raw, None),
        };
        let mut flag = name.replace('-', "_");
        let mut from_file = false;
        if !params.iter().any(|p| p.name == flag) {
            if let Some(base) = flag.strip_suffix("_file") {
                if params
                    .iter()
                    .any(|p| p.name == base && p.kind == Kind::ObjList)
                {
                    flag = base.to_string();
                    from_file = true;
                }
            }
        }
        let Some(param) = params.iter().find(|p| p.name == flag) else {
            let mut known: Vec<String> = Vec::new();
            for p in params {
                known.push(format!("--{}", p.name.replace('_', "-")));
                if p.kind == Kind::ObjList {
                    known.push(format!("--{}-file", p.name.replace('_', "-")));
                }
            }
            return Err(format!(
                "unknown flag --{name} for {command}; flags: {}",
                if known.is_empty() {
                    "none".to_string()
                } else {
                    known.join(", ")
                }
            ));
        };
        let kind = param.kind;
        if !matches!(kind, Kind::StrList) && pairs.iter().any(|(k, _)| *k == flag) {
            if kind == Kind::ObjList {
                let dashed = flag.replace('_', "-");
                return Err(format!(
                    "--{dashed} or --{dashed}-file, once: they were given together or twice"
                ));
            }
            return Err(format!("--{name} given twice"));
        }
        // The value: inline after `=`, the word after `--` when the next
        // word is exactly `--`, or the next word when it is not a flag.
        let (value, used) = match inline {
            Some(v) => (Some(v), 1),
            None => match argv.get(i + 1).map(String::as_str) {
                Some("--") => match argv.get(i + 2) {
                    Some(v) => (Some(v.clone()), 3),
                    None => return Err(format!("--{name} needs a value after --")),
                },
                Some(v) if !v.starts_with("--") => (Some(v.to_string()), 2),
                _ => (None, 1),
            },
        };
        match (kind, value) {
            (Kind::Bool, Some(v)) if v == "true" || v == "false" => {
                pairs.push((flag, Value::Bool(v == "true")));
                i += used;
            }
            (Kind::Bool, Some(v)) if used != 2 => {
                return Err(format!("--{name} is true or false, got \"{v}\""));
            }
            (Kind::Bool, _) => {
                pairs.push((flag, Value::Bool(true)));
                i += 1;
            }
            (_, None) => return Err(format!("--{name} needs a value")),
            (Kind::UInt, Some(v)) => {
                let n: u64 = v
                    .parse()
                    .map_err(|_| format!("--{name} must be a whole number, got \"{v}\""))?;
                pairs.push((flag, Value::uint(n)));
                i += used;
            }
            (Kind::StrList, Some(v)) => {
                match pairs.iter_mut().find(|(k, _)| *k == flag) {
                    Some((_, Value::Array(items))) => items.push(Value::str(v.as_str())),
                    _ => pairs.push((flag, Value::Array(vec![Value::str(v.as_str())]))),
                }
                i += used;
            }
            (Kind::ObjList, Some(v)) => {
                let text = if from_file {
                    read_flag_file(name, &v)?
                } else {
                    v
                };
                let parsed = crate::json::parse(&text)
                    .map_err(|e| format!("--{name} is not valid JSON: {e}"))?;
                if !matches!(parsed, Value::Array(_)) {
                    return Err(format!(
                        "--{name} must be a JSON array of objects, got {}",
                        parsed.type_name()
                    ));
                }
                pairs.push((flag, parsed));
                i += used;
            }
            (Kind::Str, Some(v)) => {
                pairs.push((flag, Value::str(v.as_str())));
                i += used;
            }
        }
    }
    Ok(Value::Object(pairs))
}

fn read_flag_file(flag: &str, path: &str) -> Result<String, String> {
    crate::path_guard::validate_external_path(path, &format!("--{flag}"))?;
    let path = std::path::Path::new(path);
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("--{flag}: cannot read {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("--{flag}: {} is not a file", path.display()));
    }
    if meta.len() > MAX_FLAG_FILE {
        return Err(format!(
            "--{flag}: {} is larger than {MAX_FLAG_FILE} bytes",
            path.display()
        ));
    }
    let text = crate::fsx::read_strict(path).map_err(|e| format!("--{flag}: {e}"))?;
    // Windows PowerShell 5 writes a byte order mark at the start of a UTF-8 file.
    Ok(text.strip_prefix('\u{feff}').unwrap_or(&text).to_string())
}
