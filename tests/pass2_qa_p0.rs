//! Pass #2 Adversarial QA regression tests — P0 defects (`AD-P2-1`..`AD-P2-4`).

mod common;

use adsertio::json::{self, Value};
use adsertio::velum::stamp::{canonicalise, hash, Scheme};
use adsertio::verdict::{read_evidence, read_evidence_with, State};
use common::section2_helpers::{git, git_repo, keygen_bin, make_ssh_keypair, parse_view_first};
use common::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn cli_with_env(dir: &Path, args: &[&str], envs: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = Command::new(CLI);
    cmd.current_dir(dir)
        .args(args)
        .env_remove("ADSERTIO_DIR")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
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
    assert!(out.status.success(), "{:?}", out);
    dir.join(format!("{stem}.canon.sig"))
}

#[test]
fn ad_p2_1_git_env_and_path_hijack_cannot_defeat_freshness_staged_or_disproven() {
    let old_repo = git_repo("p2-1-old");
    fs::create_dir_all(old_repo.join("src")).unwrap();
    fs::write(old_repo.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
    git(&old_repo, &["add", "src/lib.rs"]);
    git(&old_repo, &["commit", "-q", "-m", "c1"]);
    let c1 = git(&old_repo, &["rev-parse", "HEAD"]);
    let t1 = git(&old_repo, &["rev-parse", "HEAD^{tree}"]);

    let live = git_repo("p2-1-live");
    fs::create_dir_all(live.join("src")).unwrap();
    fs::write(live.join("src/lib.rs"), "pub fn v() -> i32 { 2 }\n").unwrap();
    git(&live, &["add", "src/lib.rs"]);
    git(&live, &["commit", "-q", "-m", "c2"]);
    init(&live);

    fs::create_dir_all(live.join(".trammel")).unwrap();
    fs::write(
        live.join(".trammel/store"),
        format!(
            r#"{{"schema_version":1,"plans":[{{"id":1}}],"steps":[{{"id":1,"plan_id":1,"verification":{{"passed":true,"commit":"{c1}","tree":"{t1}","at":4102444800}}}}]}}"#
        ),
    )
    .unwrap();

    // Baseline: stale receipt cannot unlock P0 disproven.
    let claim_args = [
        "claim",
        "--id",
        "p0-stale",
        "--summary",
        "Stale disproof",
        "--severity",
        "p0",
        "--finding-state",
        "disproven",
        "--evidence",
        "trammel:.trammel/store#plan-1/step-1",
    ];
    let (code, _, _) = cli_with_env(&live, &claim_args, &[]);
    assert_ne!(code, 0);

    // Attack 1: GIT_DIR / GIT_WORK_TREE / GIT_COMMON_DIR / GIT_OBJECT_DIRECTORY / GIT_INDEX_FILE.
    let old_git = old_repo.join(".git").display().to_string();
    let old_idx = old_repo.join(".git/index").display().to_string();
    let old_obj = old_repo.join(".git/objects").display().to_string();
    let old_wt = old_repo.display().to_string();
    for env_set in [
        vec![("GIT_DIR", old_git.as_str())],
        vec![
            ("GIT_DIR", old_git.as_str()),
            ("GIT_WORK_TREE", old_wt.as_str()),
        ],
        vec![
            ("GIT_COMMON_DIR", old_git.as_str()),
            ("GIT_OBJECT_DIRECTORY", old_obj.as_str()),
        ],
        vec![("GIT_INDEX_FILE", old_idx.as_str())],
        vec![
            ("GIT_EXEC_PATH", old_wt.as_str()),
            ("GIT_CONFIG_PARAMETERS", "'core.bare=true'"),
        ],
    ] {
        let (code, _, err) = cli_with_env(&live, &claim_args, &env_set);
        assert_ne!(code, 0, "hijack {env_set:?} bypassed P0 disproven: {err}");
    }

    // Record claim as resolved and verify `--staged` & `--gate-keep` stay stale under GIT_DIR/GIT_INDEX_FILE.
    let (code, _, err) = cli_with_env(
        &live,
        &[
            "claim",
            "--id",
            "p0-res",
            "--summary",
            "Resolved with stale receipt",
            "--severity",
            "p0",
            "--finding-state",
            "resolved",
            "--evidence",
            "trammel:.trammel/store#plan-1/step-1",
        ],
        &[],
    );
    assert_eq!(code, 0, "{err}");

    let (code, out, _) = cli_with_env(
        &live,
        &["view", "--id", "p0-res", "--staged"],
        &[("GIT_INDEX_FILE", &old_idx), ("GIT_DIR", &old_git)],
    );
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        parse_view_first(&out)
            .get("verdict")
            .and_then(Value::as_str),
        Some("unverified"),
        "GIT_INDEX_FILE hijacked --staged: {out}"
    );

    let (code, out, _) = cli_with_env(
        &live,
        &["view", "--gate-keep"],
        &[("GIT_DIR", &old_git), ("GIT_WORK_TREE", &old_wt)],
    );
    assert_eq!(code, 1, "GIT_DIR hijacked --gate-keep: {out}");

    // Attack 2: Spoofed `git` prepended on PATH (forged script/cmd/exe) must be ignored.
    let fake_bin = project("p2-1-fake-git");
    #[cfg(windows)]
    {
        fs::write(
            fake_bin.join("git.cmd"),
            format!("@echo off\r\necho {c1}\r\necho {t1}\r\n"),
        )
        .unwrap();
        // Also place a fake `git.exe` (empty/forged file) ahead of PATH.
        fs::write(fake_bin.join("git.exe"), b"not-a-real-git").unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = fake_bin.join("git");
        fs::write(&p, format!("#!/bin/sh\necho {c1}\necho {t1}\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let sep = if cfg!(windows) { ";" } else { ":" };
    let orig_path = std::env::var("PATH").unwrap_or_default();
    let spoofed_path = format!("{}{sep}{orig_path}", fake_bin.display());
    let (code, _, _) = cli_with_env(&live, &claim_args, &[("PATH", &spoofed_path)]);
    assert_ne!(code, 0, "spoofed PATH git unlocked P0 disproven");
}

#[test]
fn ad_p2_2_real_chisel_runner_gate_array_and_suppress_scan_coercion() {
    let dir = project("p2-2-runner-gate");
    fs::create_dir_all(dir.join(".chisel")).unwrap();

    // Real `chisel runner-gate --corpus --json` shape (`unused_allowlist_entries: []`).
    fs::write(
        dir.join(".chisel/runner-gate.json"),
        r#"{"schema_version":1,"tool":"chisel","kind":"runner_gate","status":"pass","passed":true,"scanned_files":14,"skipped_files":0,"denominator":{"scanned_file_count":14,"skipped_file_count":0,"skipped_rule_count":0,"subprocess_exit_code":0},"subprocess_exit_code":0,"allowlist_status":"zero_entries","unused_allowlist_entries":[],"violations":[]}"#,
    )
    .unwrap();
    let ok = read_evidence(&dir, "chisel:runner-gate");
    assert_eq!(ok.state, State::Pass, "{}", ok.detail);

    // Non-empty `unused_allowlist_entries` array MUST refute.
    fs::write(
        dir.join(".chisel/runner-gate.json"),
        r#"{"tool":"chisel","kind":"runner_gate","status":"pass","passed":true,"scanned_files":14,"skipped_files":0,"unused_allowlist_entries":["stale-entry-1"],"violations":[]}"#,
    )
    .unwrap();
    assert_eq!(read_evidence(&dir, "chisel:runner-gate").state, State::Fail);

    // `suppress-scan` receipt / missing `kind` / `passed: false` / wrong `tool` MUST refute.
    for bad in [
        r#"{"tool":"chisel","kind":"suppress_scan","status":"pass","passed":true,"scanned_files":14,"skipped_files":0,"unused_allowlist_entries":[],"violations":[]}"#,
        r#"{"tool":"chisel","status":"pass","passed":true,"scanned_files":14,"skipped_files":0,"unused_allowlist_entries":[],"violations":[]}"#,
        r#"{"tool":"chisel","kind":"runner_gate","status":"pass","passed":false,"scanned_files":14,"skipped_files":0,"unused_allowlist_entries":[],"violations":[]}"#,
        r#"{"tool":"attestation","kind":"runner_gate","status":"pass","passed":true,"scanned_files":14,"skipped_files":0,"unused_allowlist_entries":[],"violations":[]}"#,
    ] {
        fs::write(dir.join(".chisel/runner-gate.json"), bad).unwrap();
        let ev = read_evidence(&dir, "chisel:runner-gate");
        assert_eq!(ev.state, State::Fail, "coerced {bad}: {}", ev.detail);
    }

    // `attestation:` also accepts `unused_allowlist_entries: []` (staying Inconclusive) and fails on non-empty array.
    fs::write(
        dir.join(".chisel/att.json"),
        r#"{"scanned_file_count":5,"skipped_file_count":0,"unused_allowlist_entries":[]}"#,
    )
    .unwrap();
    assert_eq!(
        read_evidence(&dir, "attestation:.chisel/att.json").state,
        State::Inconclusive
    );
    fs::write(
        dir.join(".chisel/att.json"),
        r#"{"scanned_file_count":5,"skipped_file_count":0,"unused_allowlist_entries":["u1"]}"#,
    )
    .unwrap();
    assert_eq!(
        read_evidence(&dir, "attestation:.chisel/att.json").state,
        State::Fail
    );
}

#[test]
fn ad_p2_3_receipt_coercion_proof_cite_and_certum_violations_and_unlock_binding() {
    let dir = project("p2-3-coercion");
    let keys = project("p2-3-keys");
    fs::create_dir_all(dir.join("receipts")).unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();

    // 1. Self-authored attestation JSON with schema_version=2 & host_checks MUST NOT pass as praxis: or trammel:#host-oracle.
    let att_v2 = r#"{
        "tool":"attestation","gate":"unit-tests","schema_version":2,"receipt_kind":"host_oracle",
        "status":"ok","passed":true,"scanned_file_count":5,"guest_summary_trusted_alone":false,
        "host_checks":{"service_health_before":"RUNNING","service_health_after":"RUNNING","wire_provenance":"verified_upstream","stderr_clean":true,"executed_target_count":2,"expected_target_count":2,"skipped_target_count":0,"raw_artifact_entropy_ok":true}
    }"#;
    fs::write(dir.join("receipts/att.json"), att_v2).unwrap();
    assert_eq!(
        read_evidence(&dir, "attestation:receipts/att.json#unit-tests").state,
        State::Inconclusive
    );
    assert_eq!(
        read_evidence(&dir, "praxis:receipts/att.json").state,
        State::Fail
    );
    assert_eq!(
        read_evidence(&dir, "trammel:receipts/att.json#host-oracle").state,
        State::Fail
    );

    // Cross-tool coercion & self-authored `gate` inside praxis receipt MUST fail.
    fs::write(
        dir.join("receipts/praxis_with_gate.json"),
        att_v2.replace("\"tool\":\"attestation\"", "\"tool\":\"praxis\""),
    )
    .unwrap();
    assert_eq!(
        read_evidence(&dir, "praxis:receipts/praxis_with_gate.json").state,
        State::Fail
    );

    // 2. `proof-cite:` enforces exact tool="chisel", kind="proof_citation", passed!=false.
    let cite_ptr = "proof-cite:tests/a.rs::t1->target:src/a.rs::f1@receipts/cite.json";
    for bad in [
        r#"{"tool":"anything-bogus","kind":"proof_citation","citation":"tests/a.rs::t1->target:src/a.rs::f1","status":"pass","passed":true,"checks":{"test_node_exists":true,"test_not_skipped":true,"invokes_target_symbol":true,"live_executed_count":1}}"#,
        r#"{"tool":"chisel","kind":"other","citation":"tests/a.rs::t1->target:src/a.rs::f1","status":"pass","passed":true,"checks":{"test_node_exists":true,"test_not_skipped":true,"invokes_target_symbol":true,"live_executed_count":1}}"#,
        r#"{"tool":"chisel","kind":"proof_citation","citation":"tests/a.rs::t1->target:src/a.rs::f1","status":"pass","passed":false,"checks":{"test_node_exists":true,"test_not_skipped":true,"invokes_target_symbol":true,"live_executed_count":1}}"#,
        r#"{"citation":"tests/a.rs::t1->target:src/a.rs::f1","status":"pass","checks":{"test_node_exists":true,"test_not_skipped":true,"invokes_target_symbol":true,"live_executed_count":1}}"#,
    ] {
        fs::write(dir.join("receipts/cite.json"), bad).unwrap();
        assert_eq!(read_evidence(&dir, cite_ptr).state, State::Fail, "{bad}");
    }

    // 3. `certum:` with `contract_guard: "clean"` AND non-empty `violations` MUST fail closed.
    fs::write(
        dir.join("receipts/certum_viol.json"),
        r#"{"tool":"certum","contract_guard":"clean","assumed_sites":[],"violations":[{"file":"src/lib.rs","kind":"weakened_ensures"}],"goals":[{"goal_id":"g1","file":"src/lib.rs","status":"proved"}]}"#,
    )
    .unwrap();
    assert_eq!(
        read_evidence(&dir, "certum:receipts/certum_viol.json").state,
        State::Fail
    );

    // 4. `certum:` multi-goal `unlocked_by_sigillum` binding & `before` stamp enforcement.
    let (key, pub_key) = make_ssh_keypair(&keys, "reviewer");
    let signers = keys.join("allowed_signers");
    fs::write(&signers, format!("reviewer {pub_key}\n")).unwrap();
    let kg = keygen_bin();

    let before_a = b"#[ensures(x > 0)]\npub fn a(x: i32) -> i32 { x }\n";
    let after_a = b"#[ensures(x >= 0)]\npub fn a(x: i32) -> i32 { x }\n";
    fs::write(dir.join("src/a.rs"), after_a).unwrap();
    fs::write(dir.join("src/b.rs"), b"pub fn b() {}\n").unwrap();
    let st_before = hash(before_a, Scheme::C1).unwrap();
    let st_after = hash(after_a, Scheme::C1).unwrap();
    let unlock = format!(
        "spec-unlock-v1\naction: modify\npath: src/a.rs\nbefore: {st_before}\nafter: {st_after}\nreason: reviewed\n"
    );
    fs::write(dir.join("receipts/a.unlock"), &unlock).unwrap();
    let sig = sign_c1(&keys, &key, "sigillum-spec-lock", "u_a", unlock.as_bytes());
    fs::copy(&sig, dir.join("receipts/a.unlock.sig")).unwrap();

    fs::write(
        dir.join("receipts/multi.json"),
        r#"{"tool":"certum","contract_guard":"unlocked_by_sigillum","unlock_payload":"receipts/a.unlock","unlock_sig":"receipts/a.unlock.sig","assumed_sites":[],"goals":[{"goal_id":"g1","file":"src/a.rs","status":"proved"},{"goal_id":"g2","file":"src/b.rs","status":"proved"}]}"#,
    )
    .unwrap();
    // Unfiltered multi-goal receipt & `#g2` (src/b.rs) MUST fail; `#g1` (src/a.rs) passes!
    assert_eq!(
        read_evidence_with(
            &dir,
            "certum:receipts/multi.json",
            Some(&signers),
            Some(&kg)
        )
        .state,
        State::Fail
    );
    assert_eq!(
        read_evidence_with(
            &dir,
            "certum:receipts/multi.json#g2",
            Some(&signers),
            Some(&kg)
        )
        .state,
        State::Fail
    );
    assert_eq!(
        read_evidence_with(
            &dir,
            "certum:receipts/multi.json#g1",
            Some(&signers),
            Some(&kg)
        )
        .state,
        State::Pass
    );

    // Mismatched `before` stamp against `.sigillum/spec-lock.manifest` MUST fail closed!
    fs::create_dir_all(dir.join(".sigillum")).unwrap();
    let other_before = hash(b"different locked content\n", Scheme::C1).unwrap();
    fs::write(
        dir.join(".sigillum/spec-lock.manifest"),
        format!("{other_before}  src/a.rs\n"),
    )
    .unwrap();
    assert_eq!(
        read_evidence_with(
            &dir,
            "certum:receipts/multi.json#g1",
            Some(&signers),
            Some(&kg)
        )
        .state,
        State::Fail
    );
}

#[test]
fn ad_p2_4_store_integrity_junction_if_store_and_uppercase_md_fail_closed() {
    // 1. `--if-store --gate-keep` MUST NOT swallow invalid `--project-root` errors.
    let dir = project("p2-4-ifstore");
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap();
    let fs_root = if cfg!(windows) { r"C:\" } else { "/" };
    for bad_root in [r"\\?\CON", fs_root, &home] {
        let (code, out, err) = cli_with_env(
            &dir,
            &[
                "view",
                "--if-store",
                "--gate-keep",
                "--project-root",
                bad_root,
            ],
            &[],
        );
        assert_ne!(
            code, 0,
            "--if-store --gate-keep swallowed bad root {bad_root}: {out} {err}"
        );
    }

    // 2. Case-renamed `.MD` claim file MUST fail closed under `--gate-keep` AND `ready --json`.
    let dir_md = project("p2-4-upper-md");
    init(&dir_md);
    let (code, _, err) = cli_with_env(
        &dir_md,
        &[
            "claim",
            "--id",
            "p0-crit",
            "--summary",
            "Critical open finding",
            "--severity",
            "p0",
            "--finding-state",
            "open",
        ],
        &[],
    );
    assert_eq!(code, 0, "{err}");
    // Rename via two steps on case-insensitive Windows NTFS.
    fs::rename(
        dir_md.join(".adsertio/claims/p0-crit.md"),
        dir_md.join(".adsertio/claims/p0-crit.tmp-rename"),
    )
    .unwrap();
    fs::rename(
        dir_md.join(".adsertio/claims/p0-crit.tmp-rename"),
        dir_md.join(".adsertio/claims/p0-crit.MD"),
    )
    .unwrap();

    let (code, out, err) = cli_with_env(&dir_md, &["view", "--gate-keep"], &[]);
    assert_eq!(code, 1, "uppercase .MD bypassed --gate-keep: {out} {err}");
    let (code, out, _) = cli_with_env(&dir_md, &["ready", "--json"], &[]);
    assert_eq!(code, 1, "uppercase .MD passed ready: {out}");
    let rdoc = json::parse(out.trim()).unwrap();
    assert_eq!(
        rdoc.get("health").and_then(Value::as_str),
        Some("ERROR"),
        "{out}"
    );

    // 3. `.adsertio` directory junction / symlink MUST fail closed (never "no claims store"!).
    let dir_junc = project("p2-4-junc");
    let target_store = project("p2-4-junc-target");
    init(&target_store);
    let (code, _, err) = cli_with_env(
        &target_store,
        &[
            "claim",
            "--id",
            "p0-hidden",
            "--summary",
            "Hidden P0 behind junction",
            "--severity",
            "p0",
            "--finding-state",
            "open",
        ],
        &[],
    );
    assert_eq!(code, 0, "{err}");

    let junc_path = dir_junc.join(".adsertio");
    let target_dot = target_store.join(".adsertio");
    #[cfg(windows)]
    let linked = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junc_path)
        .arg(&target_dot)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&target_dot, &junc_path).is_ok();

    if linked {
        let (code, out, err) = cli_with_env(&dir_junc, &["view", "--gate-keep"], &[]);
        assert_eq!(
            code, 1,
            ".adsertio junction bypassed --gate-keep: {out} {err}"
        );
        let (code, out, err) = cli_with_env(&dir_junc, &["view", "--if-store", "--gate-keep"], &[]);
        assert_eq!(
            code, 1,
            ".adsertio junction bypassed --if-store --gate-keep: {out} {err}"
        );
        let (code, out, _) = cli_with_env(&dir_junc, &["ready", "--json"], &[]);
        assert_eq!(code, 1, ".adsertio junction passed ready: {out}");
        let _ = fs::remove_dir(&junc_path).or_else(|_| fs::remove_file(&junc_path));
    }
}
