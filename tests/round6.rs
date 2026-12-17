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

    // Spoofing HOME, USERPROFILE, SIGILLUM_BIN, PATH (with a fake ssh-keygen), and writing .agent/allowed_signers MUST NOT unlock disproven
    let fake_path_dir = fake_home.join("fake-bin");
    fs::create_dir_all(&fake_path_dir).unwrap();
    if cfg!(windows) {
        fs::write(
            fake_path_dir.join("ssh-keygen.cmd"),
            "@echo owner\r\n@exit /b 0\r\n",
        )
        .unwrap();
    } else {
        let p = fake_path_dir.join("ssh-keygen");
        fs::write(&p, "#!/bin/sh\necho owner\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o755));
        }
    }
    let sep = if cfg!(windows) { ";" } else { ":" };
    let spoofed_path = format!(
        "{}{sep}{}",
        fake_path_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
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
        .env("PATH", &spoofed_path)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "spoofed HOME/USERPROFILE/SIGILLUM_BIN/PATH unexpectedly unlocked disproven"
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

#[test]
fn chisel_record_result_and_mixed_pass_fail_cannot_unlock_blocking_disproven() {
    let dir = git_repo("r6-p1-chisel-mixed");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn a() -> u32 { 1 }\n").unwrap();
    git(&dir, &["add", "src/lib.rs"]);
    git(&dir, &["commit", "-q", "-m", "init"]);
    let head = git(&dir, &["rev-parse", "HEAD"]);
    let tree = git(&dir, &["rev-parse", "HEAD^{tree}"]);
    init(&dir);

    // Chisel store carrying a caller-asserted record_result pass with HEAD commit & tree
    fs::create_dir_all(dir.join(".chisel")).unwrap();
    fs::write(
        dir.join(".chisel/store"),
        format!(
            r#"{{"magic":"chisel-store","version":1,"test_results":[{{"test_id":"tests/fake.rs:forged","passed":true,"recorded_at":4102444800,"commit":"{head}","tree":"{tree}"}}],"test_passes":{{"tests/fake.rs:forged":{{"commit":"{head}","tree":"{tree}"}}}}}}"#
        ),
    )
    .unwrap();

    // 1. Chisel record_result MUST NOT unlock p0 disproven at write-time
    let (code, _, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "p0-chisel",
            "--summary",
            "Attempt p0 disproof via chisel record_result",
            "--severity",
            "p0",
            "--finding-state",
            "disproven",
            "--evidence",
            "chisel:.chisel/store#test:tests/fake.rs:forged",
        ],
    );
    assert_ne!(code, 0, "chisel record_result unlocked p0 disproven");
    assert!(err.contains("disproven"), "{err}");

    // 2. Mixed 1 passing Trammel step + 1 failing Trammel step MUST NOT unlock p0 disproven
    fs::create_dir_all(dir.join(".trammel")).unwrap();
    fs::write(
        dir.join(".trammel/store"),
        format!(
            r#"{{"schema_version":1,"plans":[{{"id":1}}],"steps":[{{"id":1,"plan_id":1,"verification":{{"passed":true,"commit":"{head}","tree":"{tree}","at":4102444800}}}},{{"id":2,"plan_id":1,"verification":{{"passed":false,"commit":"{head}","tree":"{tree}","at":4102444800}}}}]}}"#
        ),
    )
    .unwrap();
    let (code, _, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "p0-mixed",
            "--summary",
            "Mixed pass and fail evidence",
            "--severity",
            "p0",
            "--finding-state",
            "disproven",
            "--evidence",
            "trammel:.trammel/store#plan-1/step-1",
            "--evidence",
            "trammel:.trammel/store#plan-1/step-2",
        ],
    );
    assert_ne!(code, 0, "mixed pass+fail evidence unlocked p0 disproven");
    assert!(err.contains("disproven"), "{err}");
    assert!(!dir.join(".adsertio/claims/p0-mixed.md").exists());
}

#[test]
fn stale_tree_with_head_commit_and_mixed_step_plans_are_rejected() {
    let dir = git_repo("r6-p1-stale-tree");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();
    git(&dir, &["add", "src/lib.rs"]);
    git(&dir, &["commit", "-q", "-m", "v1"]);
    let old_commit = git(&dir, &["rev-parse", "HEAD"]);
    let old_tree = git(&dir, &["rev-parse", "HEAD^{tree}"]);

    fs::write(dir.join("src/lib.rs"), "pub fn v() -> u32 { 2 }\n").unwrap();
    git(&dir, &["add", "src/lib.rs"]);
    git(&dir, &["commit", "-q", "-m", "v2"]);
    let head = git(&dir, &["rev-parse", "HEAD"]);
    let head_tree = git(&dir, &["rev-parse", "HEAD^{tree}"]);
    assert_ne!(old_tree, head_tree);
    init(&dir);

    // Trammel store with:
    // - plan 1: step 1 has tree=HEAD_TREE (no commit), step 2 has commit=OLD (no tree) -> MUST be stale!
    // - plan 2: step 3 has commit=HEAD AND tree=OLD_TREE -> MUST be stale!
    // - plan 3: step 4 has commit=HEAD (no tree), step 5 has tree=OLD_TREE (no commit) -> MUST be stale!
    // - plan 4: step 6 has commit=HEAD, step 7 has NO commit/tree -> MUST NOT unlock p0 disproven!
    // - plan 5: step 8 has commit=HEAD+tree=HEAD_TREE (fresh), step 9 has at=1000 with NO commit/tree -> MUST stay stale on non-blocking claim!
    fs::create_dir_all(dir.join(".trammel")).unwrap();
    fs::write(
        dir.join(".trammel/store"),
        format!(
            r#"{{"schema_version":1,"plans":[{{"id":1}},{{"id":2}},{{"id":3}},{{"id":4}},{{"id":5}}],"steps":[
              {{"id":1,"plan_id":1,"verification":{{"passed":true,"tree":"{head_tree}","at":4102444800}}}},
              {{"id":2,"plan_id":1,"verification":{{"passed":true,"commit":"{old_commit}","at":4102444800}}}},
              {{"id":3,"plan_id":2,"verification":{{"passed":true,"commit":"{head}","tree":"{old_tree}","at":4102444800}}}},
              {{"id":4,"plan_id":3,"verification":{{"passed":true,"commit":"{head}","at":4102444800}}}},
              {{"id":5,"plan_id":3,"verification":{{"passed":true,"tree":"{old_tree}","at":4102444800}}}},
              {{"id":6,"plan_id":4,"verification":{{"passed":true,"commit":"{head}","at":4102444800}}}},
              {{"id":7,"plan_id":4,"verification":{{"passed":true,"at":4102444800}}}},
              {{"id":8,"plan_id":5,"verification":{{"passed":true,"commit":"{head}","tree":"{head_tree}","at":4102444800}}}},
              {{"id":9,"plan_id":5,"verification":{{"passed":true,"at":1000}}}}
            ]}}"#
        ),
    )
    .unwrap();

    // Probatio run with git_commit=HEAD and git_tree=OLD_TREE -> MUST be stale!
    fs::create_dir_all(dir.join("patches")).unwrap();
    fs::write(dir.join("patches/mutants.json"), r#"[{"id":"m1"}]"#).unwrap();
    fs::create_dir_all(dir.join(".probatio/stale/results")).unwrap();
    fs::write(
        dir.join(".probatio/stale/results/m1.json"),
        r#"{"id":"m1","outcome":"killed"}"#,
    )
    .unwrap();
    fs::write(
        dir.join(".probatio/stale/run.json"),
        format!(
            r#"{{"patches":["patches/mutants.json"],"git_commit":"{head}","git_tree":"{old_tree}","timestamp":4102444800}}"#
        ),
    )
    .unwrap();

    for (id, ptr) in [
        ("p-plan1", "trammel:.trammel/store#plan-1"),
        ("p-step3", "trammel:.trammel/store#plan-2/step-3"),
        ("p-plan3", "trammel:.trammel/store#plan-3"),
        ("p-plan4", "trammel:.trammel/store#plan-4"),
        ("p-prob", "probatio:.probatio/stale#survivors"),
    ] {
        let (code, _, err) = cli_out(
            &dir,
            &[
                "claim",
                "--id",
                id,
                "--summary",
                "Attempt p0 disproof with stale or mixed provenance",
                "--severity",
                "p0",
                "--finding-state",
                "disproven",
                "--evidence",
                ptr,
            ],
        );
        assert_ne!(code, 0, "{id} ({ptr}) unexpectedly unlocked p0 disproven");
        assert!(err.contains("disproven"), "{id}: {err}");
    }

    // Non-blocking claim on plan-5 (1 HEAD step + 1 old untracked step) MUST stay stale/unverified
    let (code, _, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "nb-plan5",
            "--summary",
            "Plan with one HEAD step and one old untracked step",
            "--evidence",
            "trammel:.trammel/store#plan-5",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let (code, view_out, err) = cli_out(&dir, &["view", "--id", "nb-plan5"]);
    assert_eq!(code, 0, "{err}");
    assert!(
        view_out.contains("\"verdict\":\"unverified\"") && view_out.contains("\"state\":\"stale\""),
        "old untracked step was improperly waived by sibling HEAD step: {view_out}"
    );
}

#[test]
fn attach_refuses_to_launder_drifted_or_stamp_stripped_claims() {
    let dir = project("r6-p1-launder");
    init(&dir);

    let (code, _, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "d-del",
            "--summary",
            "Original p0 bug",
            "--severity",
            "p0",
            "--finding-state",
            "open",
        ],
    );
    assert_eq!(code, 0, "{err}");

    let claim_path = dir.join(".adsertio/claims/d-del.md");
    let raw = fs::read_to_string(&claim_path).unwrap();
    let mut tampered = raw
        .replace("Original p0 bug", "Downplayed bug")
        .replace("severity: p0", "severity: p2")
        .lines()
        .filter(|line| !line.starts_with("stamp:"))
        .collect::<Vec<_>>()
        .join("\n");
    tampered.push('\n');
    fs::write(&claim_path, &tampered).unwrap();

    // attach MUST refuse to overwrite or re-seal the drifted claim
    let (code, _, err) = cli_out(
        &dir,
        &["attach", "--id", "d-del", "--finding-state", "open"],
    );
    assert_ne!(code, 0, "attach laundered drifted claim");
    assert!(err.contains("drifted"), "{err}");

    // check still flags d-del as drifted
    let (code, check_out, _) = cli_out(&dir, &["check"]);
    assert_eq!(code, 0);
    assert!(check_out.contains("\"drifted\":[\"d-del\"]"), "{check_out}");
}

#[test]
fn ingest_report_containment_fences_and_no_store_on_missing_file() {
    let outer = project("r6-p1-ingest-outer");
    let dir = outer.join("proj");
    fs::create_dir_all(&dir).unwrap();
    let outside_secret = outer.join("outside_secret.md");
    fs::write(&outside_secret, "verified: leaked secret line\n").unwrap();

    // 1. CLI --file does-not-exist.md exits 1 and creates NO .adsertio/ folder
    let (code, _, _) = cli_out(
        &dir,
        &["ingest-report", "--file", "does-not-exist.md", "--json"],
    );
    assert_eq!(code, 1);
    assert!(
        !dir.join(".adsertio").exists(),
        "missing report file must not create .adsertio/"
    );

    // 2. MCP adsertio_ingest_report refuses ../outside_secret.md and absolute outside paths
    for bad_path in [
        "../outside_secret.md".to_string(),
        outside_secret.display().to_string().replace('\\', "/"),
    ] {
        let req = call(
            "adsertio_ingest_report",
            &format!(r#"{{"file":"{bad_path}","author":"agent"}}"#),
            1,
        );
        let replies = talk(&dir, req.as_bytes());
        assert!(
            is_error(&replies[0]),
            "MCP accepted outside path {bad_path}: {}",
            replies[0]
        );
        assert!(
            !dir.join(".adsertio").exists(),
            "failed MCP ingest created .adsertio/"
        );
    }

    // 3. Fenced code blocks (``` and ~~~) are skipped while real verified: lines are ingested
    let fenced_report = dir.join("fenced.md");
    fs::write(
        &fenced_report,
        "\
```markdown
verified: inside backtick fence should be ignored
```
~~~text
verified: inside tilde fence should be ignored
~~~
verified: real line outside fences
",
    )
    .unwrap();
    let (code, out, err) = cli_out(
        &dir,
        &[
            "ingest-report",
            "--file",
            fenced_report.to_str().unwrap(),
            "--author",
            "agent",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let doc = json::parse(out.trim()).unwrap();
    let created = doc.get("created").and_then(Value::as_array).unwrap();
    assert_eq!(created.len(), 1, "{out}");
    assert!(out.contains("real line outside fences"), "{out}");
    assert!(!out.contains("inside backtick fence"), "{out}");
    assert!(!out.contains("inside tilde fence"), "{out}");
}

#[test]
fn verifier_crash_locked_sig_and_no_verbatim_prefix_sent_to_verifier() {
    let dir = project("r6-p1-verifier");
    let scratch_dir = project("r6-p1-verifier-bin");
    init(&dir);

    let keygen = trust::system_ssh_keygen().expect("system ssh-keygen installed");
    let key_path = scratch_dir.join("k");
    let st = Command::new(&keygen)
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "owner", "-f"])
        .arg(&key_path)
        .output()
        .unwrap();
    assert!(st.status.success());
    let pub_key = fs::read_to_string(scratch_dir.join("k.pub"))
        .unwrap()
        .trim()
        .to_string();
    let signers = scratch_dir.join("allowed_signers");
    fs::write(&signers, format!("owner {pub_key}\n")).unwrap();

    let note = dir.join("doc.txt");
    fs::write(&note, "approved\n").unwrap();
    let sign_out = Command::new(&keygen)
        .args(["-Y", "sign", "-f"])
        .arg(&key_path)
        .args(["-n", "sigillum"])
        .arg(&note)
        .output()
        .unwrap();
    assert!(sign_out.status.success());

    // 1. Crashing verifier (exits 139 with stderr) -> State::Unreadable, NEVER State::Fail
    let crash_bin = scratch_dir.join(if cfg!(windows) {
        "crash-verifier.cmd"
    } else {
        "crash-verifier.sh"
    });
    if cfg!(windows) {
        fs::write(
            &crash_bin,
            "@echo segmentation fault 1>&2\r\n@exit /b 139\r\n",
        )
        .unwrap();
    } else {
        fs::write(
            &crash_bin,
            "#!/bin/sh\necho 'segmentation fault' >&2\nexit 139\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&crash_bin, fs::Permissions::from_mode(0o755));
        }
    }
    let ev_crash = evaluate_with(
        &dir,
        "sigillum:doc.txt#sig:doc.txt.sig",
        Some(&signers),
        Some(&crash_bin),
    );
    assert_eq!(ev_crash.state, State::Unreadable, "{}", ev_crash.detail);

    // 2. Windows exclusively locked .sig file -> State::Unreadable (caught before ssh-keygen)
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let _locked = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(dir.join("doc.txt.sig"))
            .unwrap();
        let ev_locked = evaluate_with(
            &dir,
            "sigillum:doc.txt#sig:doc.txt.sig",
            Some(&signers),
            Some(&keygen),
        );
        assert_eq!(ev_locked.state, State::Unreadable, "{}", ev_locked.detail);
    }

    // 3. Verifier wrapper that rejects any `\\?\` or `//?/` argument -> proves plain_path actually strips verbatim prefixes
    #[cfg(windows)]
    {
        let check_bin = scratch_dir.join("reject-verbatim.cmd");
        let sys_str = keygen.display().to_string();
        fs::write(
            &check_bin,
            format!(
                "@echo off\r\nsetlocal enabledelayedexpansion\r\n:loop\r\nif \"%~1\"==\"\" goto run\r\nset \"arg=%~1\"\r\nif \"!arg:~0,4!\"==\"\\\\?\\\" (\r\n  echo saw verbatim prefix !arg! 1>&2\r\n  exit /b 99\r\n)\r\nif \"!arg:~0,4!\"==\"//?/\" (\r\n  echo saw verbatim prefix !arg! 1>&2\r\n  exit /b 99\r\n)\r\nshift\r\ngoto loop\r\n:run\r\n\"{sys_str}\" %*\r\n"
            ),
        )
        .unwrap();
        // Self-check: wrapper MUST fail with exit 99 when actually handed a verbatim prefix
        for bad_arg in [r"\\?\C:\probe.txt", "//?/C:/probe.txt"] {
            let probe = Command::new(&check_bin)
                .arg("-f")
                .arg(bad_arg)
                .output()
                .unwrap();
            assert_eq!(
                probe.status.code(),
                Some(99),
                "reject-verbatim.cmd failed to reject {bad_arg}: stdout={} stderr={}",
                String::from_utf8_lossy(&probe.stdout),
                String::from_utf8_lossy(&probe.stderr)
            );
        }
        let canon_signers = fs::canonicalize(&signers).unwrap();
        assert!(
            canon_signers.to_string_lossy().starts_with(r"\\?\"),
            "expected canonicalize to produce \\\\?\\ path: {}",
            canon_signers.display()
        );
        let ev_plain = evaluate_with(
            &dir,
            "sigillum:doc.txt#sig:doc.txt.sig",
            Some(&canon_signers),
            Some(&check_bin),
        );
        assert_eq!(ev_plain.state, State::Pass, "{}", ev_plain.detail);
        assert_eq!(ev_plain.principal.as_deref(), Some("owner"));
    }
}
