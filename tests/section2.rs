//! Section 2 integration tests for Adsertio v1.7.0:
//! - `sigillum:` file, manifest (`#strict`), and detached signature verification
//! - `attestation:` JSON denominator honesty & 5-state `tool_ledger`
//! - `PA-01` blocking finding disproof lock (write-time and read-time)
//! - `PA-05` Round-2 finding states (`open`, `partial`, `regressed`, `resolved`)
//! - `--staged` freshness mode (`git write-tree`) & 6-dir `TOOL_STATE`
//! - Contract 3 `Probatio` `run.json` `git_commit`/`git_tree` provenance
//! - Sigillum WIRING Rule 5 `Extra` unknown frontmatter preservation & `stamp` drift
//! - `#153` read-side non-creation

mod common;

use adsertio::claim::{c1_stamp, Claim};
use adsertio::json::{self, Value};
use adsertio::sigillum_ev::evaluate_with;
use adsertio::trust;
use adsertio::verdict::{
    check_disproof_authority_with, read_evidence, view_with_trust, State, Verdict,
};
use common::*;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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

fn cli_env(dir: &Path, args: &[&str], key: &str, val: &str) -> (i32, String, String) {
    let out = Command::new(CLI)
        .args(args)
        .current_dir(dir)
        .env_remove("ADSERTIO_DIR")
        .env(key, val)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn talk_env(dir: &Path, input: &[u8], key: &str, val: &str) -> Vec<String> {
    let mut child = Command::new(SERVER)
        .current_dir(dir)
        .env_remove("ADSERTIO_DIR")
        .env(key, val)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let data = input.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&data);
    });
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(out.status.success(), "server exited with {:?}", out.status);
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(String::from)
        .collect()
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

fn parse_view_first(stdout: &str) -> Value {
    let doc = json::parse(stdout.trim()).unwrap_or_else(|e| panic!("bad json ({e}): {stdout}"));
    doc.get("claims")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or_else(|| panic!("no claims in {stdout}"))
}

fn keygen_bin() -> PathBuf {
    trust::system_ssh_keygen().expect("system ssh-keygen must be installed")
}

fn make_ssh_keypair(dir: &Path, name: &str) -> (PathBuf, String) {
    let key_path = dir.join(name);
    let out = Command::new(keygen_bin())
        .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
        .arg(&key_path)
        .output()
        .expect("ssh-keygen must be installed");
    assert!(
        out.status.success(),
        "ssh-keygen keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pub_key = fs::read_to_string(dir.join(format!("{name}.pub")))
        .unwrap()
        .trim()
        .to_string();
    (key_path, pub_key)
}

fn ssh_sign(key_path: &Path, target: &Path, namespace: &str) -> PathBuf {
    let out = Command::new(keygen_bin())
        .args(["-Y", "sign", "-f"])
        .arg(key_path)
        .args(["-n", namespace])
        .arg(target)
        .output()
        .expect("ssh-keygen sign");
    assert!(
        out.status.success(),
        "ssh-keygen sign failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut sig_name = target.as_os_str().to_os_string();
    sig_name.push(".sig");
    PathBuf::from(sig_name)
}

#[test]
fn sigillum_file_and_manifest_strict_and_non_strict() {
    let dir = project("s2-sigillum-manifest");
    init(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/a.rs"), "pub fn a() -> u32 { 1 }\n").unwrap();
    fs::write(dir.join("src/b.rs"), "pub fn b() -> u32 { 2 }\n").unwrap();

    let a_stamp = c1_stamp("pub fn a() -> u32 { 1 }\n");
    let b_stamp = c1_stamp("pub fn b() -> u32 { 2 }\n");
    let manifest_text = format!("{a_stamp}  src/a.rs\n{b_stamp}  src/b.rs\n");
    fs::write(dir.join("release.manifest"), &manifest_text).unwrap();
    let m_stamp = c1_stamp(&manifest_text);

    // Single file match + tamper
    let single_ptr = format!("sigillum:src/a.rs@{a_stamp}");
    assert_eq!(read_evidence(&dir, &single_ptr).state, State::Pass);

    // Non-strict & strict manifest pass when exact set matches
    let manifest_ptr = format!("sigillum:file:release.manifest@{m_stamp}");
    let strict_ptr = format!("sigillum:file:release.manifest@{m_stamp}#strict");
    assert_eq!(read_evidence(&dir, &manifest_ptr).state, State::Pass);
    assert_eq!(read_evidence(&dir, &strict_ptr).state, State::Pass);

    // Unlisted extra file: non-strict still passes, #strict fails closed
    fs::write(dir.join("src/extra.rs"), "pub fn sneaky() {}\n").unwrap();
    assert_eq!(read_evidence(&dir, &manifest_ptr).state, State::Pass);
    let strict_ev = read_evidence(&dir, &strict_ptr);
    assert_eq!(strict_ev.state, State::Fail, "{}", strict_ev.detail);
    assert!(
        strict_ev.detail.contains("src/extra.rs"),
        "{}",
        strict_ev.detail
    );

    // Tampered listed file fails manifest and single-file pointers
    fs::remove_file(dir.join("src/extra.rs")).unwrap();
    fs::write(dir.join("src/a.rs"), "pub fn a() -> u32 { 999 }\n").unwrap();
    assert_eq!(read_evidence(&dir, &single_ptr).state, State::Fail);
    assert_eq!(read_evidence(&dir, &manifest_ptr).state, State::Fail);
    assert_eq!(
        read_evidence(&dir, &format!("sigillum:src/missing.rs@{a_stamp}")).state,
        State::Missing
    );
}

#[test]
fn sigillum_detached_sig_verifies_via_system_ssh_keygen() {
    let dir = project("s2-sigillum-detached");
    let keydir = project("s2-sigillum-keys");
    init(&dir);

    let (alice_key, alice_pub) = make_ssh_keypair(&keydir, "alice");
    let (mallory_key, _mallory_pub) = make_ssh_keypair(&keydir, "mallory");

    let signers = keydir.join("allowed_signers");
    fs::write(&signers, format!("critic-alice {alice_pub}\n")).unwrap();
    fs::write(
        dir.join("custom_signers"),
        format!("critic-alice {alice_pub}\n"),
    )
    .unwrap();

    fs::create_dir_all(dir.join("docs")).unwrap();
    let target = dir.join("docs/waiver.txt");
    fs::write(&target, "Approved exception\nLine two\n").unwrap();
    let sig_file = ssh_sign(&alice_key, &target, "sigillum");
    assert!(sig_file.is_file());

    // Write target with CRLF to prove sha256-c1 canonicalization holds across line endings
    fs::write(&target, "Approved exception\r\nLine two\r\n").unwrap();

    let ptr = "sigillum:docs/waiver.txt#sig:docs/waiver.txt.sig";
    let ptr_custom = "sigillum:docs/waiver.txt#sig:docs/waiver.txt.sig@custom_signers";

    // Explicit per-project @custom_signers is refused
    let custom_ev = evaluate_with(&dir, ptr_custom, Some(&signers), None);
    assert_eq!(custom_ev.state, State::Unreadable, "{}", custom_ev.detail);
    assert!(!custom_ev.canonical_signers);

    // Valid signature verifies against the supplied signers file via system ssh-keygen
    let ok_ev = evaluate_with(&dir, ptr, Some(&signers), None);
    assert_eq!(ok_ev.state, State::Pass, "{}", ok_ev.detail);
    assert_eq!(ok_ev.principal.as_deref(), Some("critic-alice"));
    assert!(ok_ev.canonical_signers);

    // Tamper 1 byte -> State::Fail
    fs::write(&target, "Approved exception!\r\nLine two\r\n").unwrap();
    let bad_ev = evaluate_with(&dir, ptr, Some(&signers), None);
    assert_eq!(bad_ev.state, State::Fail, "{}", bad_ev.detail);

    // Untrusted signer (mallory not in signers file) -> State::Fail
    let other = dir.join("docs/forged.txt");
    fs::write(&other, "forged waiver\n").unwrap();
    let _ = ssh_sign(&mallory_key, &other, "sigillum");
    let forged_ev = evaluate_with(
        &dir,
        "sigillum:docs/forged.txt#sig:docs/forged.txt.sig",
        Some(&signers),
        None,
    );
    assert_eq!(forged_ev.state, State::Fail, "{}", forged_ev.detail);
}

#[test]
fn attestation_denominators_and_5_state_tool_ledger() {
    let dir = project("s2-attestation");
    init(&dir);
    fs::create_dir_all(dir.join("reports")).unwrap();

    // Valid self-authored attestation with mixed 5-state tool_ledger:
    // never returns State::Pass (returns State::Inconclusive so claims stay unverified),
    // while still surfacing non-PASS tools.
    fs::write(
        dir.join("reports/ok.json"),
        r#"{
  "gate": "unit-tests",
  "exit_code": 0,
  "scanned_file_count": 12,
  "skipped_file_count": 0,
  "skipped_rule_count": 0,
  "skipped_test_count": 0,
  "executed_test_count": 8,
  "expected_test_count": 8,
  "tool_ledger": [
    {"tool": "cargo test", "status": "PASS", "evidence": "8 passed, 0 failed, 0 ignored"},
    {"tool": "cargo-llvm-cov", "status": "NOT_INSTALLED", "evidence": "not on PATH"},
    {"tool": "tsan", "status": "UNSUPPORTED_ENV", "evidence": "unsupported on windows-msvc"},
    {"tool": "probatio_mutate_diff", "status": "NOT_RUN", "evidence": "risk_tier=R0"}
  ]
}"#,
    )
    .unwrap();

    let ev = read_evidence(&dir, "attestation:reports/ok.json#unit-tests");
    assert_eq!(ev.state, State::Inconclusive, "{}", ev.detail);
    assert!(ev.detail.contains("NOT_INSTALLED"), "{}", ev.detail);
    assert!(ev.detail.contains("UNSUPPORTED_ENV"), "{}", ev.detail);
    assert!(ev.detail.contains("NOT_RUN"), "{}", ev.detail);
    assert!(ev.detail.contains("not independent proof"), "{}", ev.detail);

    // Gate mismatch -> Fail
    let wrong_gate = read_evidence(&dir, "attestation:reports/ok.json#lint");
    assert_eq!(wrong_gate.state, State::Fail, "{}", wrong_gate.detail);

    // Denominator traps & exit_code != 0 & tool_ledger FAIL -> all Fail
    let fail_cases = [
        ("exit.json", r#"{"exit_code":1,"executed_test_count":5}"#),
        ("zero_scan.json", r#"{"scanned_file_count":0}"#),
        (
            "skip_file.json",
            r#"{"scanned_file_count":5,"skipped_file_count":1}"#,
        ),
        (
            "skip_rule.json",
            r#"{"scanned_file_count":5,"skipped_rule_count":1}"#,
        ),
        (
            "skip_test.json",
            r#"{"executed_test_count":5,"skipped_test_count":1}"#,
        ),
        ("zero_exec.json", r#"{"executed_test_count":0}"#),
        (
            "short_exec.json",
            r#"{"executed_test_count":3,"expected_test_count":5}"#,
        ),
        (
            "ledger_fail.json",
            r#"{"tool_ledger":[{"tool":"clippy","status":"FAIL","evidence":"2 warnings"}]}"#,
        ),
    ];
    for (name, body) in fail_cases {
        fs::write(dir.join("reports").join(name), body).unwrap();
        let ev = read_evidence(&dir, &format!("attestation:reports/{name}"));
        assert_eq!(ev.state, State::Fail, "{name}: {}", ev.detail);
    }

    // Invalid tool_ledger status string & missing positive-schema fields -> Unreadable
    let unreadable_cases = [
        (
            "bad_status.json",
            r#"{"tool_ledger":[{"tool":"x","status":"SKIPPED","evidence":"y"}]}"#,
        ),
        (
            "lowercase_status.json",
            r#"{"tool_ledger":[{"tool":"x","status":"pass","evidence":"y"}]}"#,
        ),
        ("empty_obj.json", r#"{"exit_code":0}"#),
        ("empty_ledger.json", r#"{"tool_ledger":[]}"#),
        ("not_json.json", r#"{"broken":"#),
    ];
    for (name, body) in unreadable_cases {
        fs::write(dir.join("reports").join(name), body).unwrap();
        let ev = read_evidence(&dir, &format!("attestation:reports/{name}"));
        assert_eq!(ev.state, State::Unreadable, "{name}: {}", ev.detail);
    }

    // Zero failures AND zero positive work proved -> Inconclusive
    fs::write(
        dir.join("reports/inconclusive.json"),
        r#"{"tool_ledger":[{"tool":"cargo-llvm-cov","status":"NOT_INSTALLED","evidence":"missing"},{"tool":"probatio","status":"NOT_RUN","evidence":"R0"}]}"#,
    )
    .unwrap();
    let inc = read_evidence(&dir, "attestation:reports/inconclusive.json");
    assert_eq!(inc.state, State::Inconclusive, "{}", inc.detail);
    assert!(inc.detail.contains("NOT_INSTALLED"), "{}", inc.detail);
}

#[test]
fn pa01_blocking_finding_disproof_lock_enforced_at_write_and_read() {
    let dir = git_repo("s2-pa01");
    let keydir = project("s2-pa01-keys");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();
    git(&dir, &["add", "src/lib.rs"]);
    git(&dir, &["commit", "-q", "-m", "init"]);
    let head = git(&dir, &["rev-parse", "HEAD"]);
    init(&dir);

    // Active Relatum note (must NEVER unlock disproven on a p0/p1 finding)
    fs::create_dir_all(dir.join(".swarmnotes/net")).unwrap();
    fs::write(
        dir.join(".swarmnotes/net/rule.md"),
        "---\nkind: rule\nstatus: active\nsummary: Retry rule\nauthor: critic\ncreated: 2026-01-01T00:00:00Z\n---\n",
    )
    .unwrap();

    // Self-authored attestation JSON (must NEVER unlock disproven)
    fs::create_dir_all(dir.join("reports")).unwrap();
    fs::write(
        dir.join("reports/probe.json"),
        r#"{"executed_test_count":4,"expected_test_count":4,"skipped_test_count":0}"#,
    )
    .unwrap();

    // Passing HEAD-matched Trammel step receipt (DOES unlock disproven)
    fs::create_dir_all(dir.join(".trammel")).unwrap();
    fs::write(
        dir.join(".trammel/store"),
        format!(
            r#"{{"schema_version":1,"plans":[{{"id":1}}],"steps":[{{"id":1,"plan_id":1,"verification":{{"passed":true,"commit":"{head}","at":4102444800}}}}]}}"#
        ),
    )
    .unwrap();

    // Independent critic key & builder self-key in a scratch signers file
    let (critic_key, critic_pub) = make_ssh_keypair(&keydir, "critic");
    let (builder_key, builder_pub) = make_ssh_keypair(&keydir, "builder");
    let signers = keydir.join("allowed_signers");
    fs::write(
        &signers,
        format!("critic-alice {critic_pub}\nbuilder-bob {builder_pub}\n"),
    )
    .unwrap();
    let conc_path = dir.join("concurrence.txt");
    fs::write(&conc_path, "Finding disproved after trace inspection.\n").unwrap();
    let _ = ssh_sign(&critic_key, &conc_path, "sigillum");

    let self_path = dir.join("self_sign.txt");
    fs::write(&self_path, "I swear it is fine.\n").unwrap();
    let _ = ssh_sign(&builder_key, &self_path, "sigillum");

    // 1. Write-time rejection: p0 finding disproven with NO evidence
    let (code, _, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "f-none",
            "--summary",
            "Critical race",
            "--author",
            "builder-bob",
            "--severity",
            "p0",
            "--finding-state",
            "disproven",
        ],
    );
    assert_ne!(code, 0);
    assert!(err.contains("disproven"), "{err}");
    assert!(!dir.join(".adsertio/claims/f-none.md").exists());

    // 2. Write-time rejection: p1 finding (via tags: finding, p1) disproven with relatum: alone
    let (code, _, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "f-relatum",
            "--summary",
            "Auth bypass",
            "--author",
            "builder-bob",
            "--tags",
            "finding",
            "--tags",
            "p1",
            "--finding-state",
            "disproven",
            "--evidence",
            "relatum:.swarmnotes#net/rule",
        ],
    );
    assert_ne!(code, 0);
    assert!(err.contains("disproven"), "{err}");
    assert!(!dir.join(".adsertio/claims/f-relatum.md").exists());

    // 3. Write-time rejection: self-authored attestation JSON MUST NOT unlock disproven
    let (code, _, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "f-att",
            "--summary",
            "Attempted bypass via attestation",
            "--author",
            "builder-bob",
            "--severity",
            "p0",
            "--finding-state",
            "disproven",
            "--evidence",
            "attestation:reports/probe.json",
        ],
    );
    assert_ne!(code, 0);
    assert!(err.contains("disproven"), "{err}");
    assert!(!dir.join(".adsertio/claims/f-att.md").exists());

    // 4. Self-signed detached signature (principal == author) rejected
    let self_claim = Claim {
        id: "f-self".into(),
        summary: "Self sign attempt".into(),
        author: "builder-bob".into(),
        created: "2026-01-01T00:00:00Z".into(),
        evidence: vec!["sigillum:self_sign.txt#sig:self_sign.txt.sig".into()],
        tags: Vec::new(),
        severity: Some("p0".into()),
        finding_state: Some("disproven".into()),
        body: String::new(),
        stamp: None,
        drifted: false,
        extra: Vec::new(),
    };
    assert!(check_disproof_authority_with(&dir, &self_claim, Some(&signers), None).is_err());

    // 5. Write-time ALLOW: blocking p0 finding disproven with HEAD-matched Trammel receipt
    let (code, _, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "f-mech",
            "--summary",
            "Disproven by Trammel receipt",
            "--author",
            "builder-bob",
            "--severity",
            "p0",
            "--finding-state",
            "disproven",
            "--evidence",
            "trammel:.trammel/store#plan-1/step-1",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let (_, out, _) = cli_out(&dir, &["view", "--id", "f-mech"]);
    let view = parse_view_first(&out);
    assert_eq!(
        view.get("verdict").and_then(Value::as_str),
        Some("verified"),
        "{out}"
    );
    assert_eq!(
        view.get("finding_state").and_then(Value::as_str),
        Some("disproven"),
        "{out}"
    );

    // 6. Independent critic detached signature verified against signers file unlocks disproven
    let critic_claim = Claim {
        id: "f-sig".into(),
        summary: "Disproven by independent critic".into(),
        author: "builder-bob".into(),
        created: "2026-01-01T00:00:00Z".into(),
        evidence: vec!["sigillum:concurrence.txt#sig:concurrence.txt.sig".into()],
        tags: Vec::new(),
        severity: Some("p1".into()),
        finding_state: Some("disproven".into()),
        body: String::new(),
        stamp: None,
        drifted: false,
        extra: Vec::new(),
    };
    assert!(check_disproof_authority_with(&dir, &critic_claim, Some(&signers), None).is_ok());
    let sig_view = view_with_trust(&dir, &critic_claim, false, Some(&signers), None);
    assert_eq!(sig_view.verdict, Verdict::Verified);
    assert_eq!(sig_view.finding_state.as_deref(), Some("disproven"));

    // 7. Read-time enforcement: hand-edited on disk `finding_state: disproven` without authority -> Refuted + effective "open"
    fs::write(
        dir.join(".adsertio/claims/f-tampered.md"),
        "---\nsummary: Hand-edited disproof\nauthor: builder-bob\ncreated: 2026-01-01T00:00:00Z\nevidence: [relatum:.swarmnotes#net/rule]\nseverity: p0\nfinding_state: disproven\n---\n",
    )
    .unwrap();
    let (_, out, _) = cli_out(&dir, &["view", "--id", "f-tampered"]);
    let view = parse_view_first(&out);
    assert_eq!(
        view.get("verdict").and_then(Value::as_str),
        Some("refuted"),
        "{out}"
    );
    assert_eq!(
        view.get("finding_state").and_then(Value::as_str),
        Some("open"),
        "{out}"
    );
    assert!(
        view.get("reason")
            .and_then(Value::as_str)
            .is_some_and(|r| r.contains("disproven")),
        "{out}"
    );

    // 8. Non-blocking p2 finding is not blocked by the p0/p1 disproof gate
    let (code, _, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "f-p2",
            "--summary",
            "Minor style nit",
            "--author",
            "builder-bob",
            "--severity",
            "p2",
            "--finding-state",
            "disproven",
            "--evidence",
            "relatum:.swarmnotes#net/rule",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let (_, out, _) = cli_out(&dir, &["view", "--id", "f-p2"]);
    assert_eq!(
        parse_view_first(&out)
            .get("verdict")
            .and_then(Value::as_str),
        Some("verified"),
        "{out}"
    );
}

#[test]
fn pa05_round2_finding_states_control_verdict() {
    let dir = git_repo("s2-pa05");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn parse() -> bool { true }\n").unwrap();
    git(&dir, &["add", "src/lib.rs"]);
    git(&dir, &["commit", "-q", "-m", "init"]);
    let head = git(&dir, &["rev-parse", "HEAD"]);
    init(&dir);
    fs::create_dir_all(dir.join(".trammel")).unwrap();
    fs::write(
        dir.join(".trammel/store"),
        format!(
            r#"{{"schema_version":1,"plans":[{{"id":1}}],"steps":[{{"id":1,"plan_id":1,"verification":{{"passed":true,"commit":"{head}","at":4102444800}}}}]}}"#
        ),
    )
    .unwrap();

    // Start as open -> even with passing receipt, capped at unverified
    let (code, _, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "f1",
            "--summary",
            "Null deref in parser",
            "--severity",
            "p1",
            "--finding-state",
            "open",
            "--evidence",
            "trammel:.trammel/store#plan-1/step-1",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let (_, out, _) = cli_out(&dir, &["view", "--id", "f1"]);
    assert_eq!(
        parse_view_first(&out)
            .get("verdict")
            .and_then(Value::as_str),
        Some("unverified"),
        "{out}"
    );

    // Update finding_state alone via attach -> partial still capped at unverified
    let (code, _, err) = cli_out(
        &dir,
        &["attach", "--id", "f1", "--finding-state", "partial"],
    );
    assert_eq!(code, 0, "{err}");
    let (_, out, _) = cli_out(&dir, &["view", "--id", "f1"]);
    assert_eq!(
        parse_view_first(&out)
            .get("verdict")
            .and_then(Value::as_str),
        Some("unverified"),
        "{out}"
    );

    // regressed -> forces Refuted even when evidence passes
    let (code, _, err) = cli_out(
        &dir,
        &["attach", "--id", "f1", "--finding-state", "regressed"],
    );
    assert_eq!(code, 0, "{err}");
    let (_, out, _) = cli_out(&dir, &["view", "--id", "f1"]);
    assert_eq!(
        parse_view_first(&out)
            .get("verdict")
            .and_then(Value::as_str),
        Some("refuted"),
        "{out}"
    );

    // resolved -> normal verdict from evidence (verified)
    let (code, _, err) = cli_out(
        &dir,
        &["attach", "--id", "f1", "--finding-state", "resolved"],
    );
    assert_eq!(code, 0, "{err}");
    let (_, out, _) = cli_out(&dir, &["view", "--id", "f1"]);
    assert_eq!(
        parse_view_first(&out)
            .get("verdict")
            .and_then(Value::as_str),
        Some("verified"),
        "{out}"
    );
}

#[test]
fn staged_freshness_matches_git_write_tree_and_six_tool_state_dirs() {
    let dir = git_repo("s2-staged");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();
    git(&dir, &["add", "src/lib.rs"]);
    git(&dir, &["commit", "-q", "-m", "init"]);

    // Stage an uncommitted edit to src/lib.rs
    fs::write(dir.join("src/lib.rs"), "pub fn v() -> u32 { 2 }\n").unwrap();
    git(&dir, &["add", "src/lib.rs"]);
    let staged_tree = git(&dir, &["write-tree"]);
    let head_tree = git(&dir, &["rev-parse", "HEAD^{tree}"]);
    assert_ne!(staged_tree, head_tree);

    init(&dir);
    fs::create_dir_all(dir.join("patches")).unwrap();
    fs::write(dir.join("patches/mutants.json"), r#"[{"id":"m1"}]"#).unwrap();

    fs::create_dir_all(dir.join(".probatio/staged/results")).unwrap();
    fs::write(
        dir.join(".probatio/staged/results/m1.json"),
        r#"{"id":"m1","outcome":"killed"}"#,
    )
    .unwrap();
    fs::write(
        dir.join(".probatio/staged/run.json"),
        format!(r#"{{"patches":["patches/mutants.json"],"git_tree":"{staged_tree}"}}"#),
    )
    .unwrap();

    fs::create_dir_all(dir.join(".probatio/notree/results")).unwrap();
    fs::write(
        dir.join(".probatio/notree/results/m1.json"),
        r#"{"id":"m1","outcome":"killed"}"#,
    )
    .unwrap();
    fs::write(
        dir.join(".probatio/notree/run.json"),
        r#"{"patches":["patches/mutants.json"]}"#,
    )
    .unwrap();

    let (code, _, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "staged-ok",
            "--summary",
            "Staged tree tested",
            "--evidence",
            "probatio:.probatio/staged#survivors",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "no-tree",
            "--summary",
            "No tree recorded",
            "--evidence",
            "probatio:.probatio/notree#survivors",
        ],
    );
    assert_eq!(code, 0, "{err}");

    // Under --staged: staged-ok passes, no-tree is stale
    let (code, out, err) = cli_out(&dir, &["view", "--id", "staged-ok", "--staged"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        parse_view_first(&out)
            .get("verdict")
            .and_then(Value::as_str),
        Some("verified"),
        "{out}"
    );
    let (_, out, _) = cli_out(&dir, &["view", "--id", "no-tree", "--staged"]);
    assert_eq!(
        parse_view_first(&out)
            .get("verdict")
            .and_then(Value::as_str),
        Some("unverified"),
        "{out}"
    );

    // Stage tool-state-only files under .libellus/ and .swarmnotes/ -> STILL fresh under --staged!
    fs::create_dir_all(dir.join(".libellus")).unwrap();
    fs::write(dir.join(".libellus/note.md"), "note\n").unwrap();
    fs::create_dir_all(dir.join(".swarmnotes")).unwrap();
    fs::write(dir.join(".swarmnotes/rule.md"), "rule\n").unwrap();
    git(&dir, &["add", ".libellus/note.md", ".swarmnotes/rule.md"]);
    assert_ne!(git(&dir, &["write-tree"]), staged_tree);

    let (_, out, _) = cli_out(&dir, &["view", "--id", "staged-ok", "--staged"]);
    let view = parse_view_first(&out);
    assert_eq!(
        view.get("verdict").and_then(Value::as_str),
        Some("verified"),
        "{out}"
    );
    assert!(
        out.contains(".libellus") && out.contains(".swarmnotes"),
        "{out}"
    );

    // Stage a real code change -> now stale under --staged!
    fs::write(dir.join("src/lib.rs"), "pub fn v() -> u32 { 3 }\n").unwrap();
    git(&dir, &["add", "src/lib.rs"]);
    let (_, out, _) = cli_out(&dir, &["view", "--id", "staged-ok", "--staged"]);
    assert_eq!(
        parse_view_first(&out)
            .get("verdict")
            .and_then(Value::as_str),
        Some("unverified"),
        "{out}"
    );
    assert!(out.contains("stale"), "{out}");
}

#[test]
fn probatio_run_json_provenance_enforces_freshness_and_keeps_legacy_compat() {
    let dir = git_repo("s2-probatio-prov");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn x() -> i32 { 1 }\n").unwrap();
    git(&dir, &["add", "src/lib.rs"]);
    git(&dir, &["commit", "-q", "-m", "v1"]);
    let commit1 = git(&dir, &["rev-parse", "HEAD"]);
    let tree1 = git(&dir, &["rev-parse", "HEAD^{tree}"]);

    init(&dir);
    fs::create_dir_all(dir.join("patches")).unwrap();
    fs::write(dir.join("patches/mutants.json"), r#"[{"id":"m1"}]"#).unwrap();

    // Run with Contract 3 provenance
    fs::create_dir_all(dir.join(".probatio/run/results")).unwrap();
    fs::write(
        dir.join(".probatio/run/results/m1.json"),
        r#"{"id":"m1","outcome":"killed"}"#,
    )
    .unwrap();
    fs::write(
        dir.join(".probatio/run/run.json"),
        format!(
            r#"{{"patches":["patches/mutants.json"],"git_commit":"{commit1}","git_tree":"{tree1}","timestamp":2000000000}}"#
        ),
    )
    .unwrap();

    // Legacy run without git_commit / git_tree
    fs::create_dir_all(dir.join(".probatio/legacy/results")).unwrap();
    fs::write(
        dir.join(".probatio/legacy/results/m1.json"),
        r#"{"id":"m1","outcome":"killed"}"#,
    )
    .unwrap();
    fs::write(
        dir.join(".probatio/legacy/run.json"),
        r#"{"patches":["patches/mutants.json"]}"#,
    )
    .unwrap();

    let (code, _, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "prov",
            "--summary",
            "Probatio with provenance",
            "--evidence",
            "probatio:.probatio/run#survivors",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "legacy",
            "--summary",
            "Legacy Probatio run",
            "--evidence",
            "probatio:.probatio/legacy#survivors",
        ],
    );
    assert_eq!(code, 0, "{err}");

    // At commit1: both verified
    let (_, out, _) = cli_out(&dir, &["view", "--id", "prov"]);
    assert_eq!(
        parse_view_first(&out)
            .get("verdict")
            .and_then(Value::as_str),
        Some("verified"),
        "{out}"
    );
    let (_, out, _) = cli_out(&dir, &["view", "--id", "legacy"]);
    assert_eq!(
        parse_view_first(&out)
            .get("verdict")
            .and_then(Value::as_str),
        Some("verified"),
        "{out}"
    );

    // Commit a code change -> prov becomes stale, legacy remains compatible
    fs::write(dir.join("src/lib.rs"), "pub fn x() -> i32 { 2 }\n").unwrap();
    git(&dir, &["add", "src/lib.rs"]);
    git(&dir, &["commit", "-q", "-m", "v2"]);

    let (_, out, _) = cli_out(&dir, &["view", "--id", "prov"]);
    assert_eq!(
        parse_view_first(&out)
            .get("verdict")
            .and_then(Value::as_str),
        Some("unverified"),
        "{out}"
    );
    assert!(out.contains("stale"), "{out}");

    let (_, out, _) = cli_out(&dir, &["view", "--id", "legacy"]);
    assert_eq!(
        parse_view_first(&out)
            .get("verdict")
            .and_then(Value::as_str),
        Some("verified"),
        "{out}"
    );
}

#[test]
fn rule5_extra_frontmatter_and_stamp_drift_and_no_read_creation() {
    // #153 read-side non-creation on untouched repo
    let clean = git_repo("s2-no-create");
    for msg in [
        call("adsertio_view", "{}", 1),
        call("adsertio_view", r#"{"staged":true}"#, 2),
        call("adsertio_ls", "{}", 3),
        call("adsertio_guide", "{}", 4),
    ] {
        let r = talk(&clean, msg.as_bytes());
        assert!(is_ok(&r[0]), "{}", r[0]);
    }
    assert!(
        !clean.join(".adsertio").exists(),
        "#153 violated: read call created .adsertio"
    );

    // Rule 5 Extra key preservation + stamp drift detection
    let dir = project("s2-rule5");
    init(&dir);
    let (code, out, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "stamped",
            "--summary",
            "Claim with stamp",
            "--author",
            "main",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("sha256-c1:"), "{out}");

    let path = dir.join(".adsertio/claims/stamped.md");
    let raw = fs::read_to_string(&path).unwrap();
    assert!(raw.contains("stamp: sha256-c1:"), "{raw}");
    assert!(!Claim::parse("stamped", &raw).unwrap().drifted);

    // Hand-edit on disk: add unknown future key `reviewed_by` without re-stamping
    let edited = raw.replace("author: main\n", "author: main\nreviewed_by: critic-7\n");
    fs::write(&path, &edited).unwrap();

    // View reports drifted: true, check exits 0 with warnings + drifted, doctor stays ok with warning
    let (code, out, err) = cli_out(&dir, &["view", "--id", "stamped"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        parse_view_first(&out)
            .get("drifted")
            .and_then(Value::as_bool),
        Some(true),
        "{out}"
    );

    let (code, check_out, err) = cli_out(&dir, &["check"]);
    assert_eq!(code, 0, "{err}");
    assert!(
        check_out.contains("unknown key reviewed_by, kept"),
        "{check_out}"
    );
    assert!(check_out.contains("stamped"), "{check_out}");

    let (_, doc_out, _) = cli_out(&dir, &["doctor"]);
    let doc = json::parse(doc_out.trim()).unwrap();
    let claims_check = doc
        .get("checks")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .find(|c| c.get("name").and_then(Value::as_str) == Some("claims"))
        .unwrap();
    assert_eq!(
        claims_check.get("ok").and_then(Value::as_bool),
        Some(true),
        "{doc_out}"
    );
    assert!(
        claims_check
            .get("detail")
            .and_then(Value::as_str)
            .is_some_and(|d| d.contains("unknown key reviewed_by, kept") && d.contains("drifted")),
        "{doc_out}"
    );

    // Attach MUST REFUSE to launder a drifted claim (exits non-zero, preserves drifted file)
    let (code, _, err) = cli_out(
        &dir,
        &[
            "attach",
            "--id",
            "stamped",
            "--evidence",
            "probatio:.probatio/run",
        ],
    );
    assert_ne!(code, 0, "attach unexpectedly laundered drifted claim");
    assert!(err.contains("drifted"), "{err}");
    assert!(
        Claim::parse("stamped", &fs::read_to_string(&path).unwrap())
            .unwrap()
            .drifted
    );

    // A newer writer that re-stamps with an unknown key `reviewed_by: critic-7` is NOT drifted;
    // attach preserves `reviewed_by: critic-7` in place and updates the stamp.
    let mut newer = Claim::parse("stamped", &edited).unwrap();
    let restamped = newer.seal();
    fs::write(&path, &restamped).unwrap();
    assert!(!Claim::parse("stamped", &restamped).unwrap().drifted);

    let (code, _, err) = cli_out(
        &dir,
        &[
            "attach",
            "--id",
            "stamped",
            "--evidence",
            "probatio:.probatio/run",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let after = fs::read_to_string(&path).unwrap();
    assert!(
        after.contains("author: main\nreviewed_by: critic-7\n"),
        "{after}"
    );
    let parsed_after = Claim::parse("stamped", &after).unwrap();
    assert!(!parsed_after.drifted);
    assert_eq!(parsed_after.extra.len(), 1);
}

#[test]
fn pa01_rejects_custom_signers_override_on_cli_and_mcp_write_and_read() {
    let dir = project("s2-pa01-r2-signers");
    let keydir = project("s2-pa01-r2-keys");
    init(&dir);

    let (human_key, human_pub) = make_ssh_keypair(&keydir, "human");
    let (attacker_key, attacker_pub) = make_ssh_keypair(&keydir, "attacker");

    // User's shared signers file (in scratch for library tests) trusts ONLY human-reviewer.
    let user_signers = keydir.join("allowed_signers");
    fs::write(&user_signers, format!("human-reviewer {human_pub}\n")).unwrap();

    // Attacker writes per-project .agent/allowed_signers and custom signers files inside the repo
    // and signs disproof.md with their own ephemeral key.
    fs::create_dir_all(dir.join(".agent")).unwrap();
    fs::write(
        dir.join(".agent/allowed_signers"),
        format!("human-reviewer {attacker_pub}\n"),
    )
    .unwrap();
    fs::write(
        dir.join("evil_signers"),
        format!("fake-reviewer {attacker_pub}\n"),
    )
    .unwrap();
    fs::write(
        dir.join("evil_spoof_signers"),
        format!("human-reviewer {attacker_pub}\n"),
    )
    .unwrap();

    let disproof = dir.join("disproof.md");
    fs::write(&disproof, "Claiming p0 finding is a false positive.\n").unwrap();
    let forged_sig_tmp = ssh_sign(&attacker_key, &disproof, "sigillum");
    let forged_sig = dir.join("disproof.forged.sig");
    fs::rename(&forged_sig_tmp, &forged_sig).unwrap();

    let human_sig_tmp = ssh_sign(&human_key, &disproof, "sigillum");
    let human_sig = dir.join("disproof.human.sig");
    fs::rename(&human_sig_tmp, &human_sig).unwrap();

    let evil_ptr = "sigillum:disproof.md#sig:disproof.forged.sig@evil_signers";
    let spoof_ptr = "sigillum:disproof.md#sig:disproof.forged.sig@evil_spoof_signers";
    let forged_proj_ptr = "sigillum:disproof.md#sig:disproof.forged.sig@.agent/allowed_signers";
    let forged_default_ptr = "sigillum:disproof.md#sig:disproof.forged.sig";
    let human_default_ptr = "sigillum:disproof.md#sig:disproof.human.sig";

    // Any @<signers> override is refused outright as State::Unreadable.
    for ptr in [evil_ptr, spoof_ptr, forged_proj_ptr] {
        let ev = evaluate_with(&dir, ptr, Some(&user_signers), None);
        assert_eq!(ev.state, State::Unreadable, "{ptr}: {}", ev.detail);
        assert!(!ev.canonical_signers);
    }

    // 1. CLI write-time REJECTION for per-project .agent/allowed_signers, @overrides, and fake SIGILLUM_BIN.
    for (id, ptr) in [
        ("p0-adv", evil_ptr),
        ("p0-spoof", spoof_ptr),
        ("p0-forged-proj", forged_proj_ptr),
        ("p0-forged-default", forged_default_ptr),
        (
            "p0-dot",
            "sigillum:disproof.md#sig:disproof.human.sig@.agent/allowed_signers.",
        ),
        (
            "p0-ads",
            "sigillum:disproof.md#sig:disproof.forged.sig@.agent/allowed_signers:ads",
        ),
        (
            "p0-upper",
            "sigillum:disproof.md#sig:disproof.human.sig@.AGENT/ALLOWED_SIGNERS",
        ),
    ] {
        let (code, _, err) = cli_env(
            &dir,
            &[
                "claim",
                "--id",
                id,
                "--summary",
                "Forged p0 disproof",
                "--author",
                "agent-a",
                "--severity",
                "p0",
                "--finding-state",
                "disproven",
                "--evidence",
                ptr,
            ],
            "SIGILLUM_BIN",
            "ignored-attacker-script",
        );
        assert_ne!(code, 0, "ptr={ptr} unexpectedly succeeded");
        assert!(err.contains("disproven"), "ptr={ptr}: {err}");
        assert!(!dir.join(format!(".adsertio/claims/{id}.md")).exists());
    }

    // 2. MCP adsertio_claim write-time REJECTION (single and atomic batch).
    let mcp_single = call(
        "adsertio_claim",
        &format!(
            r#"{{"id":"p0-adv-mcp","summary":"Forged MCP disproof","author":"agent-a","severity":"p0","finding_state":"disproven","evidence":["{evil_ptr}"]}}"#
        ),
        1,
    );
    let r = talk_env(&dir, mcp_single.as_bytes(), "SIGILLUM_BIN", "ignored");
    assert!(is_error(&r[0]), "{}", r[0]);
    assert!(r[0].contains("disproven"), "{}", r[0]);
    assert!(!dir.join(".adsertio/claims/p0-adv-mcp.md").exists());

    let mcp_batch = call(
        "adsertio_claim",
        &format!(
            r#"{{"claims":[{{"id":"batch-ok","summary":"Normal note"}},{{"id":"batch-evil","summary":"Forged batch p1","author":"agent-a","severity":"p1","finding_state":"disproven","evidence":["{evil_ptr}"]}}]}}"#
        ),
        2,
    );
    let r = talk_env(&dir, mcp_batch.as_bytes(), "SIGILLUM_BIN", "ignored");
    assert!(is_error(&r[0]), "{}", r[0]);
    assert!(r[0].contains("disproven"), "{}", r[0]);
    assert!(!dir.join(".adsertio/claims/batch-ok.md").exists());
    assert!(!dir.join(".adsertio/claims/batch-evil.md").exists());

    // 3. CLI & MCP attach write-time REJECTION on an existing open p0 finding.
    let (code, _, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "p0-open",
            "--summary",
            "Real p0 bug",
            "--author",
            "agent-a",
            "--severity",
            "p0",
            "--finding-state",
            "open",
        ],
    );
    assert_eq!(code, 0, "{err}");

    let (code, _, err) = cli_out(
        &dir,
        &[
            "attach",
            "--id",
            "p0-open",
            "--evidence",
            evil_ptr,
            "--finding-state",
            "disproven",
        ],
    );
    assert_ne!(code, 0, "attach unexpectedly succeeded");
    assert!(err.contains("disproven"), "{err}");

    let mcp_attach = call(
        "adsertio_attach",
        &format!(r#"{{"id":"p0-open","evidence":["{evil_ptr}"],"finding_state":"disproven"}}"#),
        3,
    );
    let r = talk(&dir, mcp_attach.as_bytes());
    assert!(is_error(&r[0]), "{}", r[0]);
    assert!(r[0].contains("disproven"), "{}", r[0]);
    let stored = fs::read_to_string(dir.join(".adsertio/claims/p0-open.md")).unwrap();
    assert!(stored.contains("finding_state: open"), "{stored}");
    assert!(!stored.contains("evil_signers"), "{stored}");

    // 4. Read-time enforcement (CLI & MCP view): hand-edited claim on disk with @evil_signers
    //    MUST be forced to verdict:"refuted", finding_state:"open".
    fs::write(
        dir.join(".adsertio/claims/p0-tampered-evil.md"),
        format!(
            "---\nsummary: Hand-edited evil signers disproof\nauthor: agent-a\ncreated: 2026-01-01T00:00:00Z\nevidence: [{evil_ptr}]\nseverity: p0\nfinding_state: disproven\n---\n"
        ),
    )
    .unwrap();
    let (code, out, err) = cli_out(&dir, &["view", "--id", "p0-tampered-evil"]);
    assert_eq!(code, 0, "{err}");
    let view = parse_view_first(&out);
    assert_eq!(
        view.get("verdict").and_then(Value::as_str),
        Some("refuted"),
        "{out}"
    );
    assert_eq!(
        view.get("finding_state").and_then(Value::as_str),
        Some("open"),
        "{out}"
    );
    assert!(
        view.get("reason")
            .and_then(Value::as_str)
            .is_some_and(|r| r.contains("disproven")),
        "{out}"
    );

    let mcp_view = call("adsertio_view", r#"{"id":"p0-tampered-evil"}"#, 4);
    let r = talk(&dir, mcp_view.as_bytes());
    assert!(is_ok(&r[0]), "{}", r[0]);
    assert!(
        r[0].contains(r#"\"verdict\":\"refuted\""#)
            && r[0].contains(r#"\"finding_state\":\"open\""#)
            && r[0].contains("disproven"),
        "{}",
        r[0]
    );

    // 5. Legitimate independent human signature verified against the user's signers file succeeds,
    //    while self-signing (principal == author) fails.
    let legit_claim = Claim {
        id: "p0-legit".into(),
        summary: "Legitimate disproof via user signers file".into(),
        author: "agent-a".into(),
        created: "2026-01-01T00:00:00Z".into(),
        evidence: vec![human_default_ptr.into()],
        tags: Vec::new(),
        severity: Some("p0".into()),
        finding_state: Some("disproven".into()),
        body: String::new(),
        stamp: None,
        drifted: false,
        extra: Vec::new(),
    };
    assert!(check_disproof_authority_with(&dir, &legit_claim, Some(&user_signers), None).is_ok());
    let v = view_with_trust(&dir, &legit_claim, false, Some(&user_signers), None);
    assert_eq!(v.verdict, Verdict::Verified);
    assert_eq!(v.finding_state.as_deref(), Some("disproven"));

    let mut self_claim = legit_claim.clone();
    self_claim.author = "human-reviewer".into();
    assert!(check_disproof_authority_with(&dir, &self_claim, Some(&user_signers), None).is_err());

    // 6. Symlinked signers file MUST be refused.
    let sym_dir = project("s2-pa01-r2-symlink");
    init(&sym_dir);
    let real_signers = sym_dir.join("real_signers");
    let link_signers = sym_dir.join("linked_signers");
    fs::write(&real_signers, format!("human-reviewer {human_pub}\n")).unwrap();
    fs::copy(&disproof, sym_dir.join("disproof.md")).unwrap();
    fs::copy(&human_sig, sym_dir.join("disproof.human.sig")).unwrap();

    #[cfg(unix)]
    let link_res = std::os::unix::fs::symlink(&real_signers, &link_signers);
    #[cfg(windows)]
    let link_res = std::os::windows::fs::symlink_file(&real_signers, &link_signers);

    if link_res.is_ok() {
        let sym_ev = evaluate_with(&sym_dir, human_default_ptr, Some(&link_signers), None);
        assert_eq!(sym_ev.state, State::Unreadable, "{}", sym_ev.detail);
        assert!(sym_ev.detail.contains("symbolic link"), "{}", sym_ev.detail);
        assert!(!sym_ev.canonical_signers);
        assert!(
            check_disproof_authority_with(&sym_dir, &legit_claim, Some(&link_signers), None)
                .is_err()
        );
    }
}
