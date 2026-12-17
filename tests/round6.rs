//! Round 6 integration tests:
//! 1. `ingest-report` CLI (`--json` and human) + MCP `adsertio_ingest_report`
//! 2. Self-authored `attestation:` JSON proves nothing (never verified, never unlocks `disproven`)
//! 3. Per-user signers file + system `ssh-keygen` (ignores `HOME`, `USERPROFILE`, `SIGILLUM_BIN`,
//!    `PATH`, `.agent/allowed_signers`) + `ready --json` signers/verifier fields + legacy notice
//! 4. Plain Windows paths (no `\\?\`) for `ssh-keygen` + verifier error stays `Unreadable`
//! 5. Deleting a claim's `stamp:` line keeps `drifted: true`
//! 6. Plain words (no private labels) and no SQLite legacy messages in MCP output

mod common;

use adsertio::json::{self, Value};
use adsertio::sigillum_ev::evaluate_with;
use adsertio::trust;
use adsertio::verdict::State;
use common::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn cli_out(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(CLI)
        .args(args)
        .current_dir(dir)
        .env_remove("ADSERTIO_DIR")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn git_repo(name: &str) -> PathBuf {
    let dir = project(name);
    git(&dir, &["init", "-q"]);
    for (k, v) in [
        ("user.email", "test@example.com"),
        ("user.name", "Test"),
        ("core.autocrlf", "false"),
        ("commit.gpgsign", "false"),
    ] {
        git(&dir, &["config", k, v]);
    }
    dir
}

#[test]
fn ingest_report_cli_mcp_auto_init_checks_pointers_and_is_idempotent() {
    let dir = git_repo("r6-ingest");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
    git(&dir, &["add", "src/lib.rs"]);
    git(&dir, &["commit", "-q", "-m", "init"]);
    let head = git(&dir, &["rev-parse", "HEAD"]);

    // Do NOT call init(&dir): ingest-report must create .adsertio/ on first use.
    assert!(!dir.join(".adsertio").exists());

    // Set up one passing Trammel step, one failing Trammel step, and one self-authored attestation.
    fs::create_dir_all(dir.join(".trammel")).unwrap();
    fs::write(
        dir.join(".trammel/store"),
        format!(
            r#"{{"schema_version":1,"plans":[{{"id":1}}],"steps":[{{"id":1,"plan_id":1,"verification":{{"passed":true,"commit":"{head}","at":4102444800}}}},{{"id":2,"plan_id":1,"verification":{{"passed":false,"commit":"{head}","at":4102444800}}}}]}}"#
        ),
    )
    .unwrap();
    fs::write(dir.join("a.json"), r#"{"executed_test_count":1}"#).unwrap();

    let report = dir.join("handback.md");
    fs::write(
        &report,
        "\
Done: work complete
- verified: Trammel step 1 passes | evidence: trammel:.trammel/store#plan-1/step-1
  * VERIFIED: Trammel step 2 passes | evidence: trammel:.trammel/store#plan-1/step-2
1. Verified: Build is clean | evidence: cargo test -> 10 passed
    verified: No stray processes left
- verified: Fake JSON claim | evidence: attestation:a.json
Not a claim: verified: inside text
",
    )
    .unwrap();

    let (code, out, err) = cli_out(
        &dir,
        &[
            "ingest-report",
            "--file",
            report.to_str().unwrap(),
            "--author",
            "Lane_Alpha",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert!(dir.join(".adsertio/claims").is_dir());

    let doc = json::parse(out.trim()).unwrap_or_else(|e| panic!("bad json ({e}): {out}"));
    let created = doc.get("created").and_then(Value::as_array).unwrap();
    assert_eq!(created.len(), 5, "{out}");
    assert_eq!(doc.get("skipped").and_then(Value::as_u64), Some(0), "{out}");
    assert_eq!(
        doc.get("verified").and_then(Value::as_u64),
        Some(1),
        "{out}"
    );
    assert_eq!(doc.get("refuted").and_then(Value::as_u64), Some(1), "{out}");
    // Prose evidence + no evidence + self-authored attestation = 3 unverified
    assert_eq!(
        doc.get("unverified").and_then(Value::as_u64),
        Some(3),
        "{out}"
    );

    // Second call on the same file adds nothing and skips all 5
    let (code, out2, err) = cli_out(
        &dir,
        &[
            "ingest-report",
            "--file",
            report.to_str().unwrap(),
            "--author",
            "Lane_Alpha",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let doc2 = json::parse(out2.trim()).unwrap();
    assert_eq!(
        doc2.get("created").and_then(Value::as_array).unwrap().len(),
        0,
        "{out2}"
    );
    assert_eq!(
        doc2.get("skipped").and_then(Value::as_u64),
        Some(5),
        "{out2}"
    );
    assert_eq!(
        doc2.get("unverified").and_then(Value::as_u64),
        Some(0),
        "{out2}"
    );

    // Human output (without --json) on a new report prints one line per claim
    let report2 = dir.join("handback2.md");
    fs::write(
        &report2,
        "verified: Fresh human line | evidence: trammel:.trammel/store#plan-1/step-1\n",
    )
    .unwrap();
    let (code, human, err) = cli_out(
        &dir,
        &[
            "ingest-report",
            "--file",
            report2.to_str().unwrap(),
            "--author",
            "lane-beta",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert!(human.contains("verified"), "{human}");
    assert!(human.contains("Fresh human line"), "{human}");
    assert!(human.contains("created 1, skipped 0"), "{human}");

    // MCP adsertio_ingest_report works and is idempotent
    let report3 = dir.join("handback3.md");
    fs::write(&report3, "verified: MCP ingested item\n").unwrap();
    let req = call(
        "adsertio_ingest_report",
        r#"{"file":"handback3.md","author":"mcp-agent"}"#,
        1,
    );
    let replies = talk(&dir, req.as_bytes());
    assert!(is_ok(&replies[0]), "{}", replies[0]);
    assert!(
        replies[0].contains(r#"\"unverified\":1"#) && replies[0].contains(r#"\"skipped\":0"#),
        "{}",
        replies[0]
    );
    let replies2 = talk(&dir, req.as_bytes());
    assert!(is_ok(&replies2[0]), "{}", replies2[0]);
    assert!(
        replies2[0].contains(r#"\"created\":[]"#) && replies2[0].contains(r#"\"skipped\":1"#),
        "{}",
        replies2[0]
    );
}

#[test]
fn self_authored_attestation_and_commitless_receipt_cannot_verify_or_disprove() {
    let dir = git_repo("r6-bypass");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn f() -> bool { true }\n").unwrap();
    git(&dir, &["add", "src/lib.rs"]);
    git(&dir, &["commit", "-q", "-m", "init"]);
    let head = git(&dir, &["rev-parse", "HEAD"]);
    init(&dir);

    // Exact Finding 2 one-line JSON file
    fs::write(dir.join("a.json"), r#"{"executed_test_count":1}"#).unwrap();

    // 1. Plain claim with attestation:a.json stays unverified (never verified)
    let (code, _, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "c-att",
            "--summary",
            "Self attested claim",
            "--evidence",
            "attestation:a.json",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let (_, out, _) = cli_out(&dir, &["view", "--id", "c-att"]);
    let doc = json::parse(out.trim()).unwrap();
    let claim = &doc.get("claims").unwrap().as_array().unwrap()[0];
    assert_eq!(
        claim.get("verdict").and_then(Value::as_str),
        Some("unverified"),
        "{out}"
    );

    // 2. Blocking p0 finding: attach attestation:a.json + --finding-state disproven MUST FAIL
    let (code, _, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "f1",
            "--summary",
            "Critical bug",
            "--severity",
            "p0",
            "--finding-state",
            "open",
            "--author",
            "critic",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = cli_out(
        &dir,
        &[
            "attach",
            "--id",
            "f1",
            "--evidence",
            "attestation:a.json",
            "--finding-state",
            "disproven",
        ],
    );
    assert_ne!(code, 0, "one-line JSON bypass unexpectedly succeeded");
    assert!(err.contains("disproven"), "{err}");

    // 3. Untied commitless Probatio run (no git_commit/git_tree) cannot unlock disproven on p0
    fs::create_dir_all(dir.join("patches")).unwrap();
    fs::write(dir.join("patches/mutants.json"), r#"[{"id":"m1"}]"#).unwrap();
    fs::create_dir_all(dir.join(".probatio/untied/results")).unwrap();
    fs::write(
        dir.join(".probatio/untied/results/m1.json"),
        r#"{"id":"m1","outcome":"killed"}"#,
    )
    .unwrap();
    fs::write(
        dir.join(".probatio/untied/run.json"),
        r#"{"patches":["patches/mutants.json"]}"#,
    )
    .unwrap();
    let (code, _, _) = cli_out(
        &dir,
        &[
            "attach",
            "--id",
            "f1",
            "--evidence",
            "probatio:.probatio/untied#survivors",
            "--finding-state",
            "disproven",
        ],
    );
    assert_ne!(code, 0, "commitless Probatio run should not unlock p0");

    // 4. HEAD-tied Trammel receipt DOES unlock disproven on p0
    fs::create_dir_all(dir.join(".trammel")).unwrap();
    fs::write(
        dir.join(".trammel/store"),
        format!(
            r#"{{"schema_version":1,"plans":[{{"id":1}}],"steps":[{{"id":1,"plan_id":1,"verification":{{"passed":true,"commit":"{head}","at":4102444800}}}}]}}"#
        ),
    )
    .unwrap();
    let (code, _, err) = cli_out(
        &dir,
        &[
            "attach",
            "--id",
            "f1",
            "--evidence",
            "trammel:.trammel/store#plan-1/step-1",
            "--finding-state",
            "disproven",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let (_, out, _) = cli_out(&dir, &["view", "--id", "f1"]);
    let doc = json::parse(out.trim()).unwrap();
    let claim = &doc.get("claims").unwrap().as_array().unwrap()[0];
    assert_eq!(
        claim.get("verdict").and_then(Value::as_str),
        Some("verified"),
        "{out}"
    );
    assert_eq!(
        claim.get("finding_state").and_then(Value::as_str),
        Some("disproven"),
        "{out}"
    );
}

#[test]
fn signers_file_ignores_spoofed_env_and_project_anchor_and_ready_reports_it() {
    let dir = project("r6-trust");
    let fake_home = project("r6-fake-home");
    init(&dir);

    let keygen = trust::system_ssh_keygen().expect("system ssh-keygen installed");
    let key_path = fake_home.join("k");
    let st = Command::new(&keygen)
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "attacker", "-f"])
        .arg(&key_path)
        .output()
        .unwrap();
    assert!(st.status.success());
    let pub_key = fs::read_to_string(fake_home.join("k.pub"))
        .unwrap()
        .trim()
        .to_string();

    // Put fake allowed_signers in BOTH spoofed HOME/.config/sigillum/ AND project .agent/
    fs::create_dir_all(fake_home.join(".config/sigillum")).unwrap();
    fs::write(
        fake_home.join(".config/sigillum/allowed_signers"),
        format!("owner {pub_key}\n"),
    )
    .unwrap();
    fs::create_dir_all(dir.join(".agent")).unwrap();
    fs::write(
        dir.join(".agent/allowed_signers"),
        format!("owner {pub_key}\n"),
    )
    .unwrap();

    // Also create a fake SIGILLUM_BIN script
    let fake_sigillum = fake_home.join(if cfg!(windows) {
        "fake-sigillum.cmd"
    } else {
        "fake-sigillum.sh"
    });
    if cfg!(windows) {
        fs::write(
            &fake_sigillum,
            "@echo {\"valid\":true,\"principal\":\"owner\"}\r\n",
        )
        .unwrap();
    } else {
        fs::write(
            &fake_sigillum,
            "#!/bin/sh\necho '{\"valid\":true,\"principal\":\"owner\"}'\n",
        )
        .unwrap();
    }

    let note = dir.join("note.txt");
    fs::write(&note, "hello\n").unwrap();
    let sign_out = Command::new(&keygen)
        .args(["-Y", "sign", "-f"])
        .arg(&key_path)
        .args(["-n", "sigillum"])
        .arg(&note)
        .output()
        .unwrap();
    assert!(sign_out.status.success());

    // Spoofing HOME, USERPROFILE, SIGILLUM_BIN, and writing .agent/allowed_signers MUST NOT unlock disproven
    let out = Command::new(CLI)
        .args([
            "claim",
            "--id",
            "f-spoof",
            "--summary",
            "Spoofed env attack",
            "--author",
            "agent",
            "--severity",
            "p0",
            "--finding-state",
            "disproven",
            "--evidence",
            "sigillum:note.txt#sig:note.txt.sig",
        ])
        .current_dir(&dir)
        .env_remove("ADSERTIO_DIR")
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .env("SIGILLUM_BIN", &fake_sigillum)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "spoofed HOME/USERPROFILE/SIGILLUM_BIN unexpectedly unlocked disproven"
    );

    // ready --json reports signers_file (ignoring spoofed HOME/USERPROFILE), signers_file_state, verifier,
    // AND warns once that .agent/allowed_signers is no longer read
    let ready_out = Command::new(CLI)
        .args(["ready", "--json"])
        .current_dir(&dir)
        .env_remove("ADSERTIO_DIR")
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .output()
        .unwrap();
    assert!(ready_out.status.success());
    let ready_text = String::from_utf8(ready_out.stdout).unwrap();
    let ready_doc = json::parse(ready_text.trim()).unwrap();
    let signers_file = ready_doc
        .get("signers_file")
        .and_then(Value::as_str)
        .expect("signers_file string");
    assert!(
        !signers_file.contains("r6-fake-home"),
        "ready --json used spoofed HOME/USERPROFILE: {signers_file}"
    );
    assert!(
        signers_file.ends_with("allowed_signers"),
        "unexpected signers_file: {signers_file}"
    );
    let state = ready_doc
        .get("signers_file_state")
        .and_then(Value::as_str)
        .expect("signers_file_state");
    assert!(
        state == "present" || state == "missing" || state.starts_with("unusable:"),
        "unexpected signers_file_state: {state}"
    );
    let verifier = ready_doc
        .get("verifier")
        .and_then(Value::as_str)
        .expect("verifier path");
    assert!(
        verifier.to_ascii_lowercase().contains("ssh-keygen"),
        "unexpected verifier: {verifier}"
    );
    assert!(
        ready_text.contains(".agent/allowed_signers is no longer read"),
        "ready should warn about legacy .agent/allowed_signers: {ready_text}"
    );

    // check also warns about legacy .agent/allowed_signers
    let (code, check_out, err) = cli_out(&dir, &["check"]);
    assert_eq!(code, 0, "{err}");
    assert!(
        check_out.contains(".agent/allowed_signers is no longer read"),
        "{check_out}"
    );

    // Windows verbatim \\?\ path passed into library evaluator still verifies cleanly
    // because plain_path strips \\?\ before calling ssh-keygen.
    let real_signers = fake_home.join(".config/sigillum/allowed_signers");
    let canon_signers = fs::canonicalize(&real_signers).unwrap();
    let ev = evaluate_with(
        &dir,
        "sigillum:note.txt#sig:note.txt.sig",
        Some(&canon_signers),
        Some(&keygen),
    );
    assert_eq!(ev.state, State::Pass, "{}", ev.detail);
    assert_eq!(ev.principal.as_deref(), Some("owner"));

    // Nonexistent verifier returns State::Unreadable (not checked), never State::Fail (refuted)
    let missing_bin = fake_home.join("no-such-ssh-keygen");
    let ev_missing = evaluate_with(
        &dir,
        "sigillum:note.txt#sig:note.txt.sig",
        Some(&canon_signers),
        Some(&missing_bin),
    );
    assert_eq!(ev_missing.state, State::Unreadable, "{}", ev_missing.detail);
}

#[test]
fn deleting_stamp_line_does_not_clear_drifted() {
    let dir = project("r6-drift");
    init(&dir);

    let (code, _, err) = cli_out(
        &dir,
        &["claim", "--id", "c1", "--summary", "Original summary"],
    );
    assert_eq!(code, 0, "{err}");

    let claim_path = dir.join(".adsertio/claims/c1.md");
    let raw = fs::read_to_string(&claim_path).unwrap();
    assert!(raw.contains("stamp: sha256-c1:"), "{raw}");

    // Tamper summary AND delete the entire `stamp:` line
    let mut stripped = raw
        .replace("Original summary", "Tampered summary")
        .lines()
        .filter(|line| !line.starts_with("stamp:"))
        .collect::<Vec<_>>()
        .join("\n");
    stripped.push('\n');
    assert!(!stripped.contains("stamp:"), "{stripped}");
    fs::write(&claim_path, &stripped).unwrap();

    // view still reports drifted: true
    let (code, out, err) = cli_out(&dir, &["view", "--id", "c1"]);
    assert_eq!(code, 0, "{err}");
    let doc = json::parse(out.trim()).unwrap();
    let claim = &doc.get("claims").unwrap().as_array().unwrap()[0];
    assert_eq!(
        claim.get("drifted").and_then(Value::as_bool),
        Some(true),
        "{out}"
    );

    // check still lists c1 in drifted and warns missing stamp
    let (code, check_out, err) = cli_out(&dir, &["check"]);
    assert_eq!(code, 0, "{err}");
    assert!(check_out.contains("\"drifted\":[\"c1\"]"), "{check_out}");
    assert!(check_out.contains("missing stamp"), "{check_out}");
}

#[test]
fn mcp_tools_and_guide_use_plain_words_without_private_labels() {
    let dir = project("r6-plain-words");
    init(&dir);
    let list = talk(
        &dir,
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n",
    );
    let guide = talk(&dir, call("adsertio_guide", "{}", 2).as_bytes());
    let combined = format!("{}\n{}", list[0], guide[0]);
    for forbidden in [
        "PA-01",
        "PA-05",
        "PA-04",
        "IDEA-12",
        "IDEA-16",
        "Contract 1",
        "Contract 2",
        "Contract 3",
        "Rule 5",
        "Section 2",
        "denominator honesty",
        "trust anchor",
        "SQLite",
    ] {
        assert!(
            !combined.contains(forbidden),
            "found private or legacy label {forbidden:?} in MCP output"
        );
    }
}
