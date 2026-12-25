//! Integration tests for Adsertio passive disk evidence adapters:
//! - Idea 1.1 (`sigillum:spec-lock` + `#require-sig`)
//! - Idea 1.4 (`sigillum:allowlist`, hardcoded `.sigillum/allowlist.json` + Law G2)
//! - Idea 1.3 & 1.6 (`chisel:runner-gate`, `proof-cite:`)
//! - Idea 1.5 (`attestation:` Law G2/G4 hardening)
//! - Idea 1.8 (`trammel:` & `praxis:` Schema v2 `host_checks` Law G7)
//! - Phase 5 passive receipt adapters (`certum:`, `limes:`, `bilanx:`)

mod common;

use adsertio::json::Value;
use adsertio::trust;
use adsertio::velum::stamp::{canonicalise, hash, Scheme};
use adsertio::verdict::{read_evidence, read_evidence_with, State};
use common::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn keygen_bin() -> PathBuf {
    trust::system_ssh_keygen().expect("system ssh-keygen required")
}

fn gen_key(dir: &Path, name: &str) -> (PathBuf, String) {
    let key = dir.join(name);
    let out = Command::new(keygen_bin())
        .args(["-q", "-t", "ed25519", "-N", ""])
        .arg("-f")
        .arg(&key)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out);
    let pub_key = fs::read_to_string(dir.join(format!("{name}.pub")))
        .unwrap()
        .trim()
        .to_string();
    (key, pub_key)
}

fn sign_c1(dir: &Path, key: &Path, namespace: &str, stem: &str, raw: &[u8]) -> PathBuf {
    let canon = canonicalise(raw, Scheme::C1).unwrap();
    let msg = dir.join(format!("{stem}.canon"));
    fs::write(&msg, &canon).unwrap();
    let out = Command::new(keygen_bin())
        .args(["-Y", "sign", "-f"])
        .arg(key)
        .args(["-n", namespace])
        .arg(&msg)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    dir.join(format!("{stem}.canon.sig"))
}

fn make_file_symlink(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(target, link).unwrap();
}

#[test]
fn sigillum_spec_lock_adapter_passes_refutes_drift_and_enforces_require_sig() {
    let dir = project("vnext-speclock");
    let keys = project("vnext-speclock-keys");
    fs::create_dir_all(dir.join("specs")).unwrap();
    fs::create_dir_all(dir.join(".sigillum")).unwrap();
    let spec_bytes = b"invariant: never trust guest JSON alone\n";
    fs::write(dir.join("specs/law.md"), spec_bytes).unwrap();
    let stamp = hash(spec_bytes, Scheme::C1).unwrap();
    let manifest = format!("{stamp}  specs/law.md\n");
    fs::write(dir.join(".sigillum/spec-lock.manifest"), &manifest).unwrap();

    let ev = read_evidence(&dir, "sigillum:spec-lock");
    assert_eq!(ev.state, State::Pass, "{}", ev.detail);

    // `#require-sig` fails closed without `.sig`.
    let req_missing = read_evidence(&dir, "sigillum:spec-lock#require-sig");
    assert_eq!(req_missing.state, State::Fail, "{}", req_missing.detail);

    // Sign with dedicated namespace `sigillum-spec-lock`.
    let (key, pub_key) = gen_key(&keys, "reviewer");
    let signers = keys.join("allowed_signers");
    fs::write(&signers, format!("reviewer {pub_key}\n")).unwrap();
    let good_sig = sign_c1(&keys, &key, "sigillum-spec-lock", "sl", manifest.as_bytes());
    fs::copy(&good_sig, dir.join(".sigillum/spec-lock.manifest.sig")).unwrap();
    let kg = keygen_bin();
    let signed_ev = read_evidence_with(
        &dir,
        "sigillum:spec-lock#require-sig",
        Some(&signers),
        Some(&kg),
    );
    assert_eq!(signed_ev.state, State::Pass, "{}", signed_ev.detail);
    assert_eq!(signed_ev.principal.as_deref(), Some("reviewer"));

    // Wrong namespace fails closed.
    let bad_ns = sign_c1(&keys, &key, "sigillum", "sl_bad", manifest.as_bytes());
    fs::copy(&bad_ns, dir.join(".sigillum/spec-lock.manifest.sig")).unwrap();
    let bad_ev = read_evidence_with(
        &dir,
        "sigillum:spec-lock#require-sig",
        Some(&signers),
        Some(&kg),
    );
    assert_eq!(bad_ev.state, State::Fail, "{}", bad_ev.detail);
    fs::copy(&good_sig, dir.join(".sigillum/spec-lock.manifest.sig")).unwrap();

    // Modified file refutes.
    fs::write(dir.join("specs/law.md"), "weakened spec\n").unwrap();
    let drifted = read_evidence_with(
        &dir,
        "sigillum:spec-lock#require-sig",
        Some(&signers),
        Some(&kg),
    );
    assert_eq!(drifted.state, State::Fail, "{}", drifted.detail);
    assert!(drifted.detail.contains("modified"), "{}", drifted.detail);

    // Deleted file refutes.
    fs::remove_file(dir.join("specs/law.md")).unwrap();
    let deleted = read_evidence_with(&dir, "sigillum:spec-lock", Some(&signers), Some(&kg));
    assert_eq!(deleted.state, State::Fail, "{}", deleted.detail);

    // Symlink substitution refutes.
    fs::write(dir.join("specs/target.md"), spec_bytes).unwrap();
    make_file_symlink(&dir.join("specs/target.md"), &dir.join("specs/law.md"));
    let sym = read_evidence_with(&dir, "sigillum:spec-lock", Some(&signers), Some(&kg));
    assert_eq!(sym.state, State::Fail, "{}", sym.detail);
}

#[test]
fn sigillum_allowlist_adapter_enforces_hardcoded_path_schema_sig_and_line_hash() {
    let dir = project("vnext-allowlist");
    let keys = project("vnext-allowlist-keys");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join(".sigillum")).unwrap();
    let line = "pub fn safe_wrapper() { /* verified */ }";
    fs::write(dir.join("src/lib.rs"), format!("{line}\n")).unwrap();
    let line_hash = hash(line.as_bytes(), Scheme::C1).unwrap();

    // Zero-entry fast path: missing file passes without signature.
    let missing_ok = read_evidence(&dir, "sigillum:allowlist");
    assert_eq!(missing_ok.state, State::Pass, "{}", missing_ok.detail);

    // Empty entries passes without signature.
    fs::write(
        dir.join(".sigillum/allowlist.json"),
        r#"{"schema_version":1,"entries":[]}"#,
    )
    .unwrap();
    let empty_ok = read_evidence(&dir, "sigillum:allowlist");
    assert_eq!(empty_ok.state, State::Pass, "{}", empty_ok.detail);

    // Forbidden `approvedBy` field fails closed.
    fs::write(
        dir.join(".sigillum/allowlist.json"),
        format!(
            r#"{{"schema_version":1,"entries":[{{"id":"a1","ruleId":"R1","path":"src/lib.rs","symbol":"safe_wrapper","line":1,"lineSha256":"{line_hash}","reason":"ok","approvedBy":"agent"}}]}}"#
        ),
    )
    .unwrap();
    let bad_field = read_evidence(&dir, "sigillum:allowlist");
    assert_eq!(bad_field.state, State::Fail, "{}", bad_field.detail);
    assert!(
        bad_field.detail.contains("approvedBy"),
        "{}",
        bad_field.detail
    );

    // Valid schema without `.sig` fails closed.
    let valid_json = format!(
        r#"{{"schema_version":1,"entries":[{{"id":"a1","ruleId":"R1","path":"src/lib.rs","symbol":"safe_wrapper","line":1,"lineSha256":"{line_hash}","reason":"audited"}}]}}"#
    );
    fs::write(dir.join(".sigillum/allowlist.json"), &valid_json).unwrap();
    let unsigned = read_evidence(&dir, "sigillum:allowlist");
    assert_eq!(unsigned.state, State::Fail, "{}", unsigned.detail);

    // Signed under `-n sigillum-allowlist` passes.
    let (key, pub_key) = gen_key(&keys, "human");
    let signers = keys.join("allowed_signers");
    fs::write(&signers, format!("human {pub_key}\n")).unwrap();
    let kg = keygen_bin();
    let good_sig = sign_c1(
        &keys,
        &key,
        "sigillum-allowlist",
        "alw",
        valid_json.as_bytes(),
    );
    fs::copy(&good_sig, dir.join(".sigillum/allowlist.json.sig")).unwrap();
    let verified = read_evidence_with(&dir, "sigillum:allowlist", Some(&signers), Some(&kg));
    assert_eq!(verified.state, State::Pass, "{}", verified.detail);
    assert_eq!(verified.principal.as_deref(), Some("human"));

    // Wrong namespace fails closed.
    let wrong_ns = sign_c1(
        &keys,
        &key,
        "sigillum-spec-lock",
        "alw_bad",
        valid_json.as_bytes(),
    );
    fs::copy(&wrong_ns, dir.join(".sigillum/allowlist.json.sig")).unwrap();
    let bad_ns = read_evidence_with(&dir, "sigillum:allowlist", Some(&signers), Some(&kg));
    assert_eq!(bad_ns.state, State::Fail, "{}", bad_ns.detail);
    fs::copy(&good_sig, dir.join(".sigillum/allowlist.json.sig")).unwrap();

    // Live disk line drift refutes.
    fs::write(dir.join("src/lib.rs"), "pub fn altered() {}\n").unwrap();
    let drifted = read_evidence_with(&dir, "sigillum:allowlist", Some(&signers), Some(&kg));
    assert_eq!(drifted.state, State::Fail, "{}", drifted.detail);
    assert!(drifted.detail.contains("lineSha256"), "{}", drifted.detail);
}

#[test]
fn chisel_runner_gate_and_proof_cite_passive_adapters() {
    let dir = project("vnext-chisel-proof");
    fs::create_dir_all(dir.join(".chisel")).unwrap();

    // Passing runner-gate receipts (both real Chisel `[]` array and legacy `0`).
    fs::write(
        dir.join(".chisel/runner-gate.json"),
        r#"{"tool":"chisel","kind":"runner_gate","status":"pass","passed":true,"scanned_files":12,"skipped_files":0,"skipped_rule_count":0,"subprocess_exit_code":0,"unused_allowlist_entries":[],"violations":[]}"#,
    )
    .unwrap();
    assert_eq!(read_evidence(&dir, "chisel:runner-gate").state, State::Pass);
    fs::write(
        dir.join(".chisel/runner-gate.json"),
        r#"{"tool":"chisel","kind":"runner_gate","status":"pass","passed":true,"scanned_files":12,"skipped_files":0,"skipped_rule_count":0,"subprocess_exit_code":0,"unused_allowlist_entries":0,"violations":[]}"#,
    )
    .unwrap();
    assert_eq!(read_evidence(&dir, "chisel:runner-gate").state, State::Pass);

    // P0 violation refutes.
    fs::write(
        dir.join(".chisel/runner-gate.json"),
        r#"{"status":"pass","scanned_files":12,"violations":[{"rule_id":"RG-01","file":"tests/e2e.rs","line":42}]}"#,
    )
    .unwrap();
    let viol = read_evidence(&dir, "chisel:runner-gate");
    assert_eq!(viol.state, State::Fail, "{}", viol.detail);
    assert!(viol.detail.contains("RG-01"), "{}", viol.detail);

    // Law G4: 0 scanned, missing scanned, skipped > 0, exit code != 0, unused allowlist all fail.
    for bad in [
        r#"{"status":"pass","scanned_files":0,"violations":[]}"#,
        r#"{"status":"pass","violations":[]}"#,
        r#"{"status":"pass","scanned_files":5,"skipped_files":1,"violations":[]}"#,
        r#"{"status":"pass","scanned_files":5,"subprocess_exit_code":2,"violations":[]}"#,
        r#"{"status":"pass","scanned_files":5,"unused_allowlist_entries":1,"violations":[]}"#,
    ] {
        fs::write(dir.join(".chisel/runner-gate.json"), bad).unwrap();
        let ev = read_evidence(&dir, "chisel:runner-gate");
        assert_eq!(ev.state, State::Fail, "case {bad}: {}", ev.detail);
    }

    // `proof-cite:` 3-link verification.
    let ptr =
        "proof-cite:tests/auth.rs::test_ttl->target:src/auth.rs::check_ttl@.chisel/proof-cite.json";
    fs::write(
        dir.join(".chisel/proof-cite.json"),
        r#"{"tool":"chisel","kind":"proof_citation","citation":"tests/auth.rs::test_ttl->target:src/auth.rs::check_ttl","status":"pass","passed":true,"checks":{"test_node_exists":true,"test_not_skipped":true,"invokes_target_symbol":true,"live_executed_count":2}}"#,
    )
    .unwrap();
    assert_eq!(read_evidence(&dir, ptr).state, State::Pass);

    for bad in [
        r#"{"citation":"tests/auth.rs::test_ttl->target:src/auth.rs::check_ttl","status":"pass","checks":{"test_node_exists":true,"test_not_skipped":true,"invokes_target_symbol":true,"live_executed_count":0}}"#,
        r#"{"citation":"tests/auth.rs::test_ttl->target:src/auth.rs::check_ttl","status":"pass","checks":{"test_node_exists":true,"test_not_skipped":true,"invokes_target_symbol":false,"live_executed_count":1}}"#,
        r#"{"citation":"tests/other.rs::other->target:src/auth.rs::check_ttl","status":"pass","checks":{"test_node_exists":true,"test_not_skipped":true,"invokes_target_symbol":true,"live_executed_count":1}}"#,
    ] {
        fs::write(dir.join(".chisel/proof-cite.json"), bad).unwrap();
        let ev = read_evidence(&dir, ptr);
        assert_eq!(ev.state, State::Fail, "case {bad}: {}", ev.detail);
    }
}

#[test]
fn phase5_passive_receipt_adapters_certum_limes_bilanx() {
    let dir = project("vnext-phase5");
    fs::create_dir_all(dir.join("receipts")).unwrap();

    // Certum: proved + cached pass; weakening_blocked, assumed_sites, failed goal fail.
    fs::write(
        dir.join("receipts/certum.json"),
        r#"{"tool":"certum","contract_guard":"clean","goals":[{"goal_id":"g1","function":"verify","status":"proved"},{"goal_id":"g2","function":"hash","status":"cached"}],"assumed_sites":[]}"#,
    )
    .unwrap();
    assert_eq!(
        read_evidence(&dir, "certum:receipts/certum.json").state,
        State::Pass
    );
    assert_eq!(
        read_evidence(&dir, "certum:receipts/certum.json#verify").state,
        State::Pass
    );
    for bad in [
        r#"{"tool":"certum","contract_guard":"weakening_blocked","goals":[{"goal_id":"g1","status":"proved"}]}"#,
        r#"{"tool":"certum","contract_guard":"clean","goals":[{"goal_id":"g1","status":"proved"}],"assumed_sites":[{"file":"src/lib.rs","line":9}]}"#,
        r#"{"tool":"certum","contract_guard":"clean","goals":[{"goal_id":"g1","status":"failed"}]}"#,
    ] {
        fs::write(dir.join("receipts/certum.json"), bad).unwrap();
        assert_eq!(
            read_evidence(&dir, "certum:receipts/certum.json").state,
            State::Fail,
            "{bad}"
        );
    }

    // Limes: clean pass; undocumented_unsafe, unapproved added_in_diff, #strict, 0/missing scanned fail.
    fs::write(
        dir.join("receipts/limes.json"),
        r#"{"tool":"limes","denominator":{"scanned_file_count":8,"skipped_file_count":0,"subprocess_exit_code":0},"allowlist_status":"zero_entries","summary":{"undocumented_unsafe":0,"added_in_diff":0}}"#,
    )
    .unwrap();
    assert_eq!(
        read_evidence(&dir, "limes:receipts/limes.json").state,
        State::Pass
    );
    // Claiming allowlist_status="verified" with NO signed .sigillum/allowlist.json MUST fail closed!
    fs::write(
        dir.join("receipts/limes.json"),
        r#"{"tool":"limes","denominator":{"scanned_file_count":8,"skipped_file_count":0},"allowlist_status":"verified","summary":{"undocumented_unsafe":0,"added_in_diff":1}}"#,
    )
    .unwrap();
    assert_eq!(
        read_evidence(&dir, "limes:receipts/limes.json").state,
        State::Fail
    );
    assert_eq!(
        read_evidence(&dir, "limes:receipts/limes.json#strict").state,
        State::Fail
    );
    // With a genuinely OpenSSH-signed .sigillum/allowlist.json matching disk, non-strict passes
    // while `#strict` still fails on `added_in_diff: 1`.
    let keys = project("vnext-phase5-limes-keys");
    let (key, pub_key) = gen_key(&keys, "human");
    let signers = keys.join("allowed_signers");
    fs::write(&signers, format!("human {pub_key}\n")).unwrap();
    let kg = keygen_bin();
    fs::create_dir_all(dir.join(".sigillum")).unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();
    let unsafe_line = "unsafe { core::ptr::null::<u8>() }";
    fs::write(dir.join("src/tcb.rs"), format!("{unsafe_line}\n")).unwrap();
    let lh = hash(unsafe_line.as_bytes(), Scheme::C1).unwrap();
    let alw_json = format!(
        r#"{{"schema_version":1,"entries":[{{"id":"u1","ruleId":"L1","path":"src/tcb.rs","symbol":"tcb","line":1,"lineSha256":"{lh}","reason":"verified"}}]}}"#
    );
    fs::write(dir.join(".sigillum/allowlist.json"), &alw_json).unwrap();
    let alw_sig = sign_c1(
        &keys,
        &key,
        "sigillum-allowlist",
        "limes_alw",
        alw_json.as_bytes(),
    );
    fs::copy(&alw_sig, dir.join(".sigillum/allowlist.json.sig")).unwrap();
    assert_eq!(
        read_evidence_with(&dir, "limes:receipts/limes.json", Some(&signers), Some(&kg)).state,
        State::Pass
    );
    assert_eq!(
        read_evidence_with(
            &dir,
            "limes:receipts/limes.json#strict",
            Some(&signers),
            Some(&kg)
        )
        .state,
        State::Fail
    );
    // Clean up allowlist before negative tests below.
    let _ = fs::remove_dir_all(dir.join(".sigillum"));
    for bad in [
        r#"{"tool":"limes","denominator":{"scanned_file_count":8},"summary":{"undocumented_unsafe":1,"added_in_diff":0}}"#,
        r#"{"tool":"limes","denominator":{"scanned_file_count":8},"allowlist_status":"missing","summary":{"undocumented_unsafe":0,"added_in_diff":1}}"#,
        r#"{"tool":"limes","denominator":{"scanned_file_count":8},"allowlist_status":"symlink_rejected","summary":{"undocumented_unsafe":0,"added_in_diff":0}}"#,
        r#"{"tool":"limes","denominator":{"scanned_file_count":8},"allowlist_status":"unsigned","summary":{"undocumented_unsafe":0,"added_in_diff":0}}"#,
        r#"{"tool":"limes","denominator":{"scanned_file_count":8},"allowlist_status":1,"summary":{"undocumented_unsafe":0,"added_in_diff":0}}"#,
        r#"{"tool":"limes","denominator":{"scanned_file_count":8},"allowlist_status":"zero_entries","summary":{"added_in_diff":0}}"#,
        r#"{"tool":"limes","denominator":{"scanned_file_count":8},"allowlist_status":"zero_entries","summary":{"undocumented_unsafe":0}}"#,
        r#"{"tool":"limes","denominator":{"scanned_file_count":8},"allowlist_status":"zero_entries","summary":{"undocumented_unsafe":"0","added_in_diff":0}}"#,
        r#"{"tool":"limes","denominator":{"scanned_file_count":0},"summary":{"undocumented_unsafe":0,"added_in_diff":0}}"#,
        r#"{"tool":"limes","denominator":{},"summary":{"undocumented_unsafe":0,"added_in_diff":0}}"#,
    ] {
        fs::write(dir.join("receipts/limes.json"), bad).unwrap();
        assert_eq!(
            read_evidence(&dir, "limes:receipts/limes.json").state,
            State::Fail,
            "{bad}"
        );
    }

    // Bilanx: pass + `#min:N`; 0 cases, below threshold, divergences, reproducers fail.
    fs::write(
        dir.join("receipts/bilanx.json"),
        r#"{"tool":"bilanx","status":"pass","cases_executed":250,"divergences_found":0,"reproducers":[]}"#,
    )
    .unwrap();
    assert_eq!(
        read_evidence(&dir, "bilanx:receipts/bilanx.json#min:100").state,
        State::Pass
    );
    assert_eq!(
        read_evidence(&dir, "bilanx:receipts/bilanx.json#min:500").state,
        State::Fail
    );
    for bad in [
        r#"{"tool":"bilanx","status":"pass","cases_executed":0,"divergences_found":0}"#,
        r#"{"tool":"bilanx","status":"pass","cases_executed":100,"divergences_found":1}"#,
        r#"{"tool":"bilanx","status":"pass","cases_executed":100,"divergences_found":0,"reproducers":["case-7"]}"#,
    ] {
        fs::write(dir.join("receipts/bilanx.json"), bad).unwrap();
        assert_eq!(
            read_evidence(&dir, "bilanx:receipts/bilanx.json").state,
            State::Fail,
            "{bad}"
        );
    }
}

#[test]
fn attestation_law_g2_and_g4_refutes_self_approval_and_incomplete_scans() {
    let dir = project("vnext-att");
    fs::create_dir_all(dir.join("out")).unwrap();

    // Clean self-authored attestation remains Inconclusive (not Pass).
    fs::write(
        dir.join("out/ok.json"),
        r#"{"denominator":{"scanned_file_count":10,"skipped_file_count":0,"skipped_rule_count":0},"subprocess_exit_code":0}"#,
    )
    .unwrap();
    assert_eq!(
        read_evidence(&dir, "attestation:out/ok.json").state,
        State::Inconclusive
    );

    // Law G2 & G4 refutations.
    for bad in [
        r#"{"denominator":{"scanned_file_count":0,"skipped_file_count":0}}"#,
        r#"{"denominator":{"scanned_file_count":5,"skipped_file_count":1}}"#,
        r#"{"denominator":{"scanned_file_count":5,"skipped_rule_count":1}}"#,
        r#"{"denominator":{"scanned_file_count":5},"subprocess_exit_code":1}"#,
        r#"{"scanned_file_count":5,"allowlist":{"entries":[{"id":"a","approvedBy":"self"}]}}"#,
        r#"{"scanned_file_count":5,"allowlist":{"entries":[{"id":"a"}],"signed":false}}"#,
        r#"{"scanned_file_count":5,"allowlist":{"entries":[{"id":"a"}],"signature_verified":true}}"#,
        r#"{"scanned_file_count":5,"allowlist":"custom/allowlist.json"}"#,
    ] {
        fs::write(dir.join("out/bad.json"), bad).unwrap();
        let ev = read_evidence(&dir, "attestation:out/bad.json");
        assert_eq!(ev.state, State::Fail, "case {bad}: {}", ev.detail);
    }
}

#[test]
fn law_g7_schema_v2_host_checks_on_trammel_and_praxis_refute_fail_closed() {
    let dir = project("vnext-law-g7");
    fs::create_dir_all(dir.join("oracles")).unwrap();
    fs::create_dir_all(dir.join(".trammel")).unwrap();

    let valid_v2 = r#"{"tool":"praxis","schema_version":2,"receipt_kind":"host_oracle","oracle_id":"e2e-live","passed":true,"guest_summary_trusted_alone":false,"host_checks":{"service_health_before":"RUNNING","service_health_after":"RUNNING","wire_provenance":"verified_upstream","stderr_clean":true,"executed_target_count":4,"expected_target_count":4,"skipped_target_count":0,"raw_artifact_entropy_ok":true}}"#;
    fs::write(dir.join("oracles/run.json"), valid_v2).unwrap();
    fs::write(
        dir.join("oracles/trammel_run.json"),
        valid_v2.replace("\"tool\":\"praxis\"", "\"tool\":\"trammel\""),
    )
    .unwrap();
    assert_eq!(
        read_evidence(&dir, "praxis:oracles/run.json#e2e-live").state,
        State::Pass
    );
    assert_eq!(
        read_evidence(&dir, "trammel:oracles/trammel_run.json#host-oracle").state,
        State::Pass
    );

    // Every single Law G7 failure mode MUST refute fail-closed on both praxis: and trammel:#host-oracle.
    let broken_cases = [
        valid_v2.replace(
            "\"guest_summary_trusted_alone\":false",
            "\"guest_summary_trusted_alone\":true",
        ),
        valid_v2.replace(
            "\"service_health_before\":\"RUNNING\"",
            "\"service_health_before\":\"DOWN\"",
        ),
        valid_v2.replace(
            "\"service_health_after\":\"RUNNING\"",
            "\"service_health_after\":\"DOWN\"",
        ),
        valid_v2.replace(
            "\"wire_provenance\":\"verified_upstream\"",
            "\"wire_provenance\":\"loopback_impostor_detected\"",
        ),
        valid_v2.replace("\"stderr_clean\":true", "\"stderr_clean\":false"),
        valid_v2.replace("\"executed_target_count\":4", "\"executed_target_count\":3"),
        valid_v2.replace("\"executed_target_count\":4", "\"executed_target_count\":0"),
        valid_v2.replace("\"skipped_target_count\":0", "\"skipped_target_count\":1"),
        valid_v2.replace(
            "\"raw_artifact_entropy_ok\":true",
            "\"raw_artifact_entropy_ok\":false",
        ),
        valid_v2.replace("\"passed\":true", "\"passed\":\"false\""),
        valid_v2.replace("\"passed\":true", "\"passed\":\"true\""),
        valid_v2.replace("\"passed\":true,", "\"status\":1,"),
        valid_v2.replace("\"passed\":true,", ""),
        r#"{"tool":"praxis","schema_version":2,"receipt_kind":"host_oracle","oracle_id":"e2e-live","passed":true}"#.to_string(),
    ];
    for (idx, body) in broken_cases.iter().enumerate() {
        fs::write(dir.join("oracles/bad.json"), body).unwrap();
        let pe = read_evidence(&dir, "praxis:oracles/bad.json#e2e-live");
        assert_eq!(pe.state, State::Fail, "praxis case {idx}: {}", pe.detail);
        let te = read_evidence(&dir, "trammel:oracles/bad.json#host-oracle");
        assert_eq!(te.state, State::Fail, "trammel case {idx}: {}", te.detail);
    }

    // Schema v2 Trammel step verification with failing OR stripped host_checks refutes.
    let trammel_store = r#"{
        "magic": "trammel-store",
        "schema_version": 2,
        "plans": [{"id": 1, "status": "active"}],
        "steps": [
            {"plan_id": 1, "id": 1, "status": "done", "verification": {"passed": true, "schema_version": 2, "guest_summary_trusted_alone": true, "host_checks": {"service_health_before": "RUNNING", "service_health_after": "DOWN", "wire_provenance": "loopback_impostor_detected", "stderr_clean": false, "executed_target_count": 1, "expected_target_count": 2, "skipped_target_count": 1, "raw_artifact_entropy_ok": false}}},
            {"plan_id": 1, "id": 2, "status": "done", "verification": {"passed": true, "schema_version": 2}},
            {"plan_id": 1, "id": 3, "status": "done", "verification": {"passed": true, "schema_version": 99}}
        ]
    }"#;
    fs::write(dir.join(".trammel/store"), trammel_store).unwrap();
    let step_ev = read_evidence(&dir, "trammel:.trammel/store#plan-1/step-1");
    assert_eq!(step_ev.state, State::Fail, "{}", step_ev.detail);
    assert!(
        step_ev.detail.contains("Law G7") || step_ev.detail.contains("loopback_impostor_detected"),
        "{}",
        step_ev.detail
    );
    let stripped_ev = read_evidence(&dir, "trammel:.trammel/store#plan-1/step-2");
    assert_eq!(stripped_ev.state, State::Fail, "{}", stripped_ev.detail);
    assert!(
        stripped_ev.detail.contains("Law G7"),
        "{}",
        stripped_ev.detail
    );
    let bad_ver_ev = read_evidence(&dir, "trammel:.trammel/store#plan-1/step-3");
    assert_eq!(bad_ver_ev.state, State::Unreadable, "{}", bad_ver_ev.detail);
    let _ = Value::Null;
}
