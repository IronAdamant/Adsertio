//! Section 2 integration tests (Part 1): `sigillum:` file/manifest/detached
//! signatures and `attestation:` denominators + 5-state `tool_ledger`.
//!
//! Additional Section 2 suites live in `tests/section2_findings.rs` and
//! `tests/section2_provenance.rs` so every file stays under 500 executable LOC.

mod common;

use adsertio::claim::c1_stamp;
use adsertio::sigillum_ev::evaluate_with;
use adsertio::verdict::{read_evidence, State};
use common::section2_helpers::{make_ssh_keypair, ssh_sign};
use common::*;
use std::fs;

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

    let single_ptr = format!("sigillum:src/a.rs@{a_stamp}");
    assert_eq!(read_evidence(&dir, &single_ptr).state, State::Pass);

    let manifest_ptr = format!("sigillum:file:release.manifest@{m_stamp}");
    let strict_ptr = format!("sigillum:file:release.manifest@{m_stamp}#strict");
    assert_eq!(read_evidence(&dir, &manifest_ptr).state, State::Pass);
    assert_eq!(read_evidence(&dir, &strict_ptr).state, State::Pass);

    fs::write(dir.join("src/extra.rs"), "pub fn sneaky() {}\n").unwrap();
    assert_eq!(read_evidence(&dir, &manifest_ptr).state, State::Pass);
    let strict_ev = read_evidence(&dir, &strict_ptr);
    assert_eq!(strict_ev.state, State::Fail, "{}", strict_ev.detail);
    assert!(
        strict_ev.detail.contains("src/extra.rs"),
        "{}",
        strict_ev.detail
    );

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

    fs::write(&target, "Approved exception\r\nLine two\r\n").unwrap();

    let ptr = "sigillum:docs/waiver.txt#sig:docs/waiver.txt.sig";
    let ptr_custom = "sigillum:docs/waiver.txt#sig:docs/waiver.txt.sig@custom_signers";

    let custom_ev = evaluate_with(&dir, ptr_custom, Some(&signers), None);
    assert_eq!(custom_ev.state, State::Unreadable, "{}", custom_ev.detail);
    assert!(!custom_ev.canonical_signers);

    let ok_ev = evaluate_with(&dir, ptr, Some(&signers), None);
    assert_eq!(ok_ev.state, State::Pass, "{}", ok_ev.detail);
    assert_eq!(ok_ev.principal.as_deref(), Some("critic-alice"));
    assert!(ok_ev.canonical_signers);

    fs::write(&target, "Approved exception!\r\nLine two\r\n").unwrap();
    let bad_ev = evaluate_with(&dir, ptr, Some(&signers), None);
    assert_eq!(bad_ev.state, State::Fail, "{}", bad_ev.detail);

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

    let wrong_gate = read_evidence(&dir, "attestation:reports/ok.json#lint");
    assert_eq!(wrong_gate.state, State::Fail, "{}", wrong_gate.detail);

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

    fs::write(
        dir.join("reports/inconclusive.json"),
        r#"{"tool_ledger":[{"tool":"cargo-llvm-cov","status":"NOT_INSTALLED","evidence":"missing"},{"tool":"probatio","status":"NOT_RUN","evidence":"R0"}]}"#,
    )
    .unwrap();
    let inc = read_evidence(&dir, "attestation:reports/inconclusive.json");
    assert_eq!(inc.state, State::Inconclusive, "{}", inc.detail);
    assert!(inc.detail.contains("NOT_INSTALLED"), "{}", inc.detail);
}
