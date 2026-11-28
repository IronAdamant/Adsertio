//! Round 3: set-up on first use, stores that moved, predictions, ready.
mod common;
use common::*;
use std::fs;
use std::path::Path;
use std::process::Command;

fn run(dir: &Path, env: &[(&str, &Path)], args: &[&str]) -> (i32, String) {
    let mut cmd = Command::new(CLI);
    cmd.args(args)
        .current_dir(dir)
        .env_remove("ADSERTIO_DIR")
        .env_remove("TRAMMEL_DB_PATH")
        .env_remove("CHISEL_STORAGE_DIR")
        .env_remove("MEM_HARNESS_TOOL_PREFIX");
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code().unwrap_or(-1), text)
}

fn view_id(dir: &Path, env: &[(&str, &Path)], id: &str) -> String {
    let (code, text) = run(dir, env, &["view", "--id", id]);
    assert_eq!(code, 0, "{text}");
    text
}

#[test]
fn the_first_claim_creates_the_store_and_says_so_once() {
    let dir = project("r3-first");
    let (code, text) = run(&dir, &[], &["claim", "--summary", "it works", "--id", "a"]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("\"store\":\"created"), "{text}");
    assert!(dir.join(".adsertio/claims/a.md").is_file());
    let (code, text) = run(&dir, &[], &["claim", "--summary", "again", "--id", "b"]);
    assert_eq!(code, 0, "{text}");
    assert!(!text.contains("created"), "{text}");
}

#[test]
fn the_first_claim_over_mcp_creates_the_store() {
    let dir = project("r3-first-mcp");
    let replies = talk(
        &dir,
        call("adsertio_claim", r#"{"claims":[{"summary":"s one"}]}"#, 1).as_bytes(),
    );
    assert!(is_ok(&replies[0]), "{}", replies[0]);
    assert!(replies[0].contains("created"), "{}", replies[0]);
    assert!(dir.join(".adsertio/claims").is_dir());
}

#[test]
fn reads_without_a_store_say_no_claims_yet_and_create_nothing() {
    let dir = project("r3-nostore");
    for args in [&["view"][..], &["ls"][..]] {
        let (code, text) = run(&dir, &[], args);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("no claims yet"), "{text}");
        assert!(text.contains("\"claims\":[]"), "{text}");
    }
    assert!(!dir.join(".adsertio").exists());
    let replies = talk(&dir, call("adsertio_view", "{}", 1).as_bytes());
    assert!(is_ok(&replies[0]), "{}", replies[0]);
}

const TRAMMEL: &str = include_str!("fixtures/trammel/store.json");
const CHISEL: &str = include_str!("fixtures/chisel/store.json");

fn claim_with(dir: &Path, id: &str, pointer: &str) {
    let (code, text) = run(
        dir,
        &[],
        &["claim", "--summary", id, "--id", id, "--evidence", pointer],
    );
    assert_eq!(code, 0, "{text}");
}

#[test]
fn a_trammel_store_outside_the_project_resolves() {
    let dir = project("r3-trammel");
    claim_with(&dir, "t", "trammel:.trammel/store#plan-1/step-1");
    // Reproduced: with the variable set and nothing inside the project, the
    // pointer used to be missing.
    let elsewhere = project("r3-trammel-home").join("projects/x/trammel");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::write(elsewhere.join("store"), TRAMMEL).unwrap();
    let text = view_id(&dir, &[("TRAMMEL_DB_PATH", &elsewhere)], "t");
    assert!(text.contains("\"state\":\"pass\""), "{text}");
    // Without the variable, the project's own folder is read.
    let text = view_id(&dir, &[], "t");
    assert!(text.contains("\"state\":\"missing\""), "{text}");
    assert!(!dir.join(".trammel").exists());
}

#[test]
fn a_trammel_db_path_means_the_dot_trammel_folder_beside_it() {
    let dir = project("r3-trammel-db");
    claim_with(&dir, "t", "trammel:.trammel/store#plan-1/step-1");
    let base = project("r3-trammel-db-home");
    fs::create_dir_all(base.join(".trammel")).unwrap();
    fs::write(base.join(".trammel/store"), TRAMMEL).unwrap();
    let db = base.join("trammel.db");
    let text = view_id(&dir, &[("TRAMMEL_DB_PATH", &db)], "t");
    assert!(text.contains("\"state\":\"pass\""), "{text}");
}

#[test]
fn a_moved_trammel_store_that_is_absent_says_where_it_looked() {
    let dir = project("r3-trammel-gone");
    claim_with(&dir, "t", "trammel:.trammel/store#plan-1/step-1");
    let elsewhere = project("r3-trammel-gone-home").join("nothing");
    let text = view_id(&dir, &[("TRAMMEL_DB_PATH", &elsewhere)], "t");
    assert!(text.contains("TRAMMEL_DB_PATH"), "{text}");
    assert!(text.contains("nothing"), "{text}");
}

#[test]
fn a_chisel_store_and_its_shards_outside_the_project_resolve() {
    let dir = project("r3-chisel");
    claim_with(&dir, "c", "chisel:.chisel/store#test:tests/a.rs:t1");
    let home = project("r3-chisel-home").join("projects/x/chisel");
    fs::create_dir_all(home.join("shards/net")).unwrap();
    fs::write(
        home.join("store"),
        include_str!("fixtures/chisel/sharded-root.json"),
    )
    .unwrap();
    fs::write(
        home.join("shards/net/store"),
        include_str!("fixtures/chisel/sharded-net.json"),
    )
    .unwrap();
    let text = view_id(&dir, &[("CHISEL_STORAGE_DIR", &home)], "c");
    assert!(text.contains("\"state\":\"pass\""), "{text}");
    let text = view_id(&dir, &[], "c");
    assert!(text.contains("\"state\":\"missing\""), "{text}");
    // The plain store, without shards, in the same layout.
    let plain = project("r3-chisel-plain").join("c");
    fs::create_dir_all(&plain).unwrap();
    fs::write(plain.join("store"), CHISEL).unwrap();
    let text = view_id(&dir, &[("CHISEL_STORAGE_DIR", &plain)], "c");
    assert!(text.contains("\"state\":\"pass\""), "{text}");
}

#[test]
fn the_project_layout_still_works_with_the_variables_unset() {
    let dir = project("r3-inside");
    fs::create_dir_all(dir.join(".trammel")).unwrap();
    fs::write(dir.join(".trammel/store"), TRAMMEL).unwrap();
    claim_with(&dir, "t", "trammel:.trammel/store#plan-1/step-1");
    let text = view_id(&dir, &[], "t");
    assert!(text.contains("\"state\":\"pass\""), "{text}");
}

#[test]
fn doctor_says_where_it_looked() {
    let dir = project("r3-doctor");
    init(&dir);
    let t = project("r3-doctor-t").join("t");
    let c = project("r3-doctor-c").join("c");
    fs::create_dir_all(&t).unwrap();
    fs::write(t.join("store"), TRAMMEL).unwrap();
    let (_, text) = run(
        &dir,
        &[("TRAMMEL_DB_PATH", &t), ("CHISEL_STORAGE_DIR", &c)],
        &["doctor"],
    );
    assert!(text.contains("TRAMMEL_DB_PATH is set"), "{text}");
    assert!(text.contains("CHISEL_STORAGE_DIR is set"), "{text}");
    assert!(text.contains("looked at"), "{text}");
}

#[test]
fn predictions_are_scored_by_author_and_tag() {
    let dir = project("r3-predict");
    let elsewhere = project("r3-predict-home").join("t");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::write(elsewhere.join("store"), TRAMMEL).unwrap();
    let env = [("TRAMMEL_DB_PATH", elsewhere.as_path())];
    let make = |id: &str, author: &str, tag: &str, ev: Option<&str>| {
        let mut args = vec![
            "claim",
            "--summary",
            id,
            "--id",
            id,
            "--author",
            author,
            "--tags",
            tag,
        ];
        if let Some(e) = ev {
            args.push("--evidence");
            args.push(e);
        }
        let (code, text) = run(&dir, &env, &args);
        assert_eq!(code, 0, "{text}");
    };
    make("p1", "lead", "prediction", None);
    make(
        "p2",
        "lead",
        "prediction",
        Some("trammel:.trammel/store#plan-1/step-2"),
    );
    make(
        "p3",
        "lead",
        "prediction",
        Some("trammel:.trammel/store#plan-2"),
    );
    make("p4", "lane", "prediction", None);
    make("other", "lead", "note", None);
    let (code, text) = run(
        &dir,
        &env,
        &["view", "--tag", "prediction", "--author", "lead", "--score"],
    );
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("\"total\":3"), "{text}");
    assert!(text.contains("\"refuted\":1"), "{text}");
    assert!(text.contains("\"open\":"), "{text}");
    assert!(text.contains("tagged prediction by lead"), "{text}");
    let (_, text) = run(&dir, &env, &["view", "--tag", "prediction", "--compact"]);
    assert!(!text.contains("\"id\":\"other\""), "{text}");
}

#[test]
fn ready_says_missing_empty_or_counts() {
    let dir = project("r3-ready");
    let (code, text) = run(&dir, &[], &["ready", "--json"]);
    assert_eq!(code, 0);
    assert!(text.contains("\"state\":\"missing\""), "{text}");
    assert!(
        text.contains("the first adsertio_claim creates it"),
        "{text}"
    );
    assert_eq!(text.trim().lines().count(), 1);
    init(&dir);
    let (_, text) = run(&dir, &[], &["ready", "--json"]);
    assert!(text.contains("\"state\":\"empty\""), "{text}");
    claim_with(&dir, "a", "relatum:.swarmnotes#n1");
    let (code, text) = run(&dir, &[], &["ready", "--json"]);
    assert_eq!(code, 0);
    assert!(text.contains("\"ready\":true"), "{text}");
    assert!(text.contains("1 claims"), "{text}");
}

#[test]
fn read_only_tools_are_marked_in_tools_list() {
    let dir = project("r3-annot");
    let replies = talk(
        &dir,
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n",
    );
    let text = &replies[0];
    for name in ["adsertio_view", "adsertio_ls", "adsertio_guide"] {
        let at = text.find(&format!("\"name\":\"{name}\"")).unwrap();
        let rest = &text[at..];
        let end = rest[1..].find("\"name\":").map_or(rest.len(), |n| n + 1);
        assert!(rest[..end].contains("\"readOnlyHint\":true"), "{name}");
    }
    assert_eq!(text.matches("readOnlyHint").count(), 3, "{text}");
}

#[test]
fn the_tool_prefix_is_used_in_hints() {
    let dir = project("r3-prefix");
    init(&dir);
    for id in ["a", "b"] {
        let (code, text) = run(&dir, &[], &["claim", "--summary", id, "--id", id]);
        assert_eq!(code, 0, "{text}");
    }
    let out = Command::new(CLI)
        .args(["view", "--limit", "1"])
        .current_dir(&dir)
        .env_remove("ADSERTIO_DIR")
        .env("MEM_HARNESS_TOOL_PREFIX", "h_")
        .output()
        .unwrap();
    let out = String::from_utf8(out.stdout).unwrap();
    assert!(out.contains("next: h_adsertio_view"), "{out}");
}
