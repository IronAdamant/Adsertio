//! Meta-Adversarial Review #1 (`MR1-14`, `MR1-15`) regression tests for Adsertio.

mod common;

use adsertio::defer;
use adsertio::trust;
use adsertio::velum::stamp::{canonicalise, hash, Scheme};
use adsertio::verdict::{read_evidence_with, State};
use common::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn run_cli(dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = Command::new(CLI);
    cmd.current_dir(dir)
        .args(args)
        .env_remove("ADSERTIO_DIR")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, _) in std::env::vars() {
        let upper = k.to_ascii_uppercase();
        if upper == "CLAUDECODE"
            || upper.starts_with("CLAUDE_CODE_")
            || upper.starts_with("ANTIGRAVITY_")
            || matches!(
                upper.as_str(),
                "MEM_HARNESS" | "LEGATUS_SUBAGENT" | "MEM_HARNESS_SUBAGENT"
            )
        {
            cmd.env_remove(&k);
        }
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn gen_key(dir: &Path, name: &str) -> (PathBuf, String) {
    let kg = trust::system_ssh_keygen().expect("system ssh-keygen required");
    let key = dir.join(name);
    let out = Command::new(&kg)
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
    let kg = trust::system_ssh_keygen().expect("system ssh-keygen required");
    let canon = canonicalise(raw, Scheme::C1).unwrap();
    let msg = dir.join(format!("{stem}.canon"));
    fs::write(&msg, &canon).unwrap();
    let out = Command::new(&kg)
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

#[test]
fn mr1_14_defer_human_gate_blocks_mixed_case_and_subagent_env_vars() {
    for (k, v) in [
        ("claudecode", "1"),
        ("ClaudeCode", "1"),
        ("claude_code_session", "s1"),
        ("antigravity_session", "1"),
        ("AntiGravity_Agent", "true"),
        ("mem_harness", "1"),
        ("Mem_Harness", "true"),
        ("LEGATUS_SUBAGENT", "1"),
        ("legatus_subagent", "worker-2"),
        ("MEM_HARNESS_SUBAGENT", "1"),
        ("mem_harness_subagent", "true"),
    ] {
        let err = defer::check_human_gate_with("adsertio defer", true, &[(k.into(), v.into())])
            .unwrap_err();
        assert!(
            err.contains(k),
            "expected env var {k} in refusal error, got: {err}"
        );
    }

    // Explicitly disabled/empty values must not false-block an interactive human.
    assert!(defer::check_human_gate_with(
        "adsertio defer",
        true,
        &[
            ("mem_harness".into(), "0".into()),
            ("legatus_subagent".into(), "0".into()),
            ("mem_harness_subagent".into(), "false".into()),
        ],
    )
    .is_ok());

    // Live CLI test with lowercase/subagent env vars.
    let dir = project("mr1-14-cli");
    init(&dir);
    let (c, _, e) = run_cli(
        &dir,
        &[
            "claim",
            "--id",
            "p2-case",
            "--summary",
            "P2 finding",
            "--severity",
            "p2",
            "--finding-state",
            "open",
        ],
        &[],
    );
    assert_eq!(c, 0, "{e}");
    for (k, v) in [
        ("antigravity_session", "1"),
        ("claudecode", "1"),
        ("mem_harness", "1"),
        ("legatus_subagent", "1"),
        ("mem_harness_subagent", "1"),
    ] {
        let (code, _, err) = run_cli(
            &dir,
            &["defer", "--id", "p2-case", "--ref", "GH-77"],
            &[(k, v)],
        );
        assert_eq!(code, 1, "{k}: {err}");
        assert!(
            err.to_ascii_lowercase().contains(&k.to_ascii_lowercase()),
            "{k}: {err}"
        );
    }
}

#[test]
fn mr1_15_certum_unlocked_by_sigillum_requires_verified_bound_spec_unlock_v1() {
    let dir = project("mr1-15-certum-unlock");
    let keys = project("mr1-15-certum-keys");
    fs::create_dir_all(dir.join(".sigillum")).unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("receipts")).unwrap();

    let (key, pub_key) = gen_key(&keys, "reviewer");
    let signers = keys.join("allowed_signers");
    fs::write(&signers, format!("reviewer {pub_key}\n")).unwrap();
    let kg = trust::system_ssh_keygen().unwrap();

    // Place valid signed spec-lock.manifest.sig AND allowlist.json.sig on disk.
    let spec_bytes = b"locked spec\n";
    fs::write(dir.join("src/spec.md"), spec_bytes).unwrap();
    let spec_st = hash(spec_bytes, Scheme::C1).unwrap();
    let manifest = format!("{spec_st}  src/spec.md\n");
    fs::write(dir.join(".sigillum/spec-lock.manifest"), &manifest).unwrap();
    let msig = sign_c1(
        &keys,
        &key,
        "sigillum-spec-lock",
        "manifest",
        manifest.as_bytes(),
    );
    fs::copy(&msig, dir.join(".sigillum/spec-lock.manifest.sig")).unwrap();

    let alw_line = "pub fn ok() {}";
    fs::write(dir.join("src/ok.rs"), format!("{alw_line}\n")).unwrap();
    let alw_hash = hash(alw_line.as_bytes(), Scheme::C1).unwrap();
    let alw_json = format!(
        r#"{{"schema_version":1,"entries":[{{"id":"e1","ruleId":"R1","path":"src/ok.rs","symbol":"ok","line":1,"lineSha256":"{alw_hash}","reason":"ok"}}]}}"#
    );
    fs::write(dir.join(".sigillum/allowlist.json"), &alw_json).unwrap();
    let asig = sign_c1(
        &keys,
        &key,
        "sigillum-allowlist",
        "allowlist",
        alw_json.as_bytes(),
    );
    fs::copy(&asig, dir.join(".sigillum/allowlist.json.sig")).unwrap();

    // 1. Forged receipt with NO spec-unlock-v1 MUST FAIL even though both .sigillum/*.sig exist!
    fs::write(
        dir.join("receipts/forged.json"),
        r#"{"tool":"certum","contract_guard":"unlocked_by_sigillum","assumed_sites":[],"goals":[{"goal_id":"g1","file":"src/auth.rs","status":"proved"}]}"#,
    )
    .unwrap();
    let ev1 = read_evidence_with(
        &dir,
        "certum:receipts/forged.json",
        Some(&signers),
        Some(&kg),
    );
    assert_eq!(ev1.state, State::Fail, "{}", ev1.detail);

    // Prepare a real signed spec-unlock-v1 for src/auth.rs.
    let before_bytes = b"#[ensures(x > 0)]\npub fn auth(x: i32) -> i32 { x }\n";
    let after_bytes = b"#[ensures(x >= 0)]\npub fn auth(x: i32) -> i32 { x }\n";
    fs::write(dir.join("src/auth.rs"), after_bytes).unwrap();
    let before_st = hash(before_bytes, Scheme::C1).unwrap();
    let after_st = hash(after_bytes, Scheme::C1).unwrap();
    let unlock_txt = format!(
        "spec-unlock-v1\naction: modify\npath: src/auth.rs\nbefore: {before_st}\nafter: {after_st}\nreason: zero allowed\n"
    );
    fs::write(dir.join("receipts/auth.unlock"), &unlock_txt).unwrap();
    let good_sig = sign_c1(
        &keys,
        &key,
        "sigillum-spec-lock",
        "auth_u",
        unlock_txt.as_bytes(),
    );
    fs::copy(&good_sig, dir.join("receipts/auth.unlock.sig")).unwrap();

    // 2. Valid signed spec-unlock-v1 bound to goals[].file + live disk stamp PASSES.
    fs::write(
        dir.join("receipts/valid.json"),
        r#"{"tool":"certum","contract_guard":"unlocked_by_sigillum","unlock_payload":"receipts/auth.unlock","unlock_sig":"receipts/auth.unlock.sig","assumed_sites":[],"goals":[{"goal_id":"g1","file":"src/auth.rs","status":"proved"}]}"#,
    )
    .unwrap();
    let ev2 = read_evidence_with(
        &dir,
        "certum:receipts/valid.json",
        Some(&signers),
        Some(&kg),
    );
    assert_eq!(ev2.state, State::Pass, "{}", ev2.detail);
    assert_eq!(ev2.principal.as_deref(), Some("reviewer"));
    assert!(ev2.canonical_signers);

    // 3. Replaying src/auth.rs unlock on a receipt for src/other.rs MUST FAIL.
    fs::write(
        dir.join("receipts/wrong_file.json"),
        r#"{"tool":"certum","contract_guard":"unlocked_by_sigillum","unlock_payload":"receipts/auth.unlock","unlock_sig":"receipts/auth.unlock.sig","assumed_sites":[],"goals":[{"goal_id":"g1","file":"src/other.rs","status":"proved"}]}"#,
    )
    .unwrap();
    let ev3 = read_evidence_with(
        &dir,
        "certum:receipts/wrong_file.json",
        Some(&signers),
        Some(&kg),
    );
    assert_eq!(ev3.state, State::Fail, "{}", ev3.detail);

    // 4. Receipt omitting goals[].file MUST FAIL (no file binding).
    fs::write(
        dir.join("receipts/no_file.json"),
        r#"{"tool":"certum","contract_guard":"unlocked_by_sigillum","unlock_payload":"receipts/auth.unlock","unlock_sig":"receipts/auth.unlock.sig","assumed_sites":[],"goals":[{"goal_id":"g1","status":"proved"}]}"#,
    )
    .unwrap();
    let ev4 = read_evidence_with(
        &dir,
        "certum:receipts/no_file.json",
        Some(&signers),
        Some(&kg),
    );
    assert_eq!(ev4.state, State::Fail, "{}", ev4.detail);

    // 5. Wrong OpenSSH namespace MUST FAIL.
    let bad_ns = sign_c1(&keys, &key, "sigillum", "auth_badns", unlock_txt.as_bytes());
    fs::copy(&bad_ns, dir.join("receipts/auth.badns.sig")).unwrap();
    fs::write(
        dir.join("receipts/bad_ns.json"),
        r#"{"tool":"certum","contract_guard":"unlocked_by_sigillum","sigillum_unlock":{"payload":"receipts/auth.unlock","sig":"receipts/auth.badns.sig"},"assumed_sites":[],"goals":[{"goal_id":"g1","file":"src/auth.rs","status":"proved"}]}"#,
    )
    .unwrap();
    let ev5 = read_evidence_with(
        &dir,
        "certum:receipts/bad_ns.json",
        Some(&signers),
        Some(&kg),
    );
    assert_eq!(ev5.state, State::Fail, "{}", ev5.detail);

    // 6. Modifying src/auth.rs after signing invalidates `after` stamp (anti-replay) -> FAIL.
    fs::write(
        dir.join("src/auth.rs"),
        b"#[ensures(true)]\npub fn auth(x: i32) -> i32 { x }\n",
    )
    .unwrap();
    let ev6 = read_evidence_with(
        &dir,
        "certum:receipts/valid.json",
        Some(&signers),
        Some(&kg),
    );
    assert_eq!(ev6.state, State::Fail, "{}", ev6.detail);
    assert!(
        ev6.detail.contains("after stamp mismatch"),
        "{}",
        ev6.detail
    );

    // 7. Delete unlock fails while file exists, passes once file is deleted.
    fs::write(dir.join("src/old.rs"), b"pub fn old() {}\n").unwrap();
    let old_st = hash(b"pub fn old() {}\n", Scheme::C1).unwrap();
    let del_txt = format!(
        "spec-unlock-v1\naction: delete\npath: src/old.rs\nbefore: {old_st}\nafter: NONE\nreason: retired\n"
    );
    fs::write(dir.join("receipts/del.unlock"), &del_txt).unwrap();
    let dsig = sign_c1(
        &keys,
        &key,
        "sigillum-spec-lock",
        "del_u",
        del_txt.as_bytes(),
    );
    fs::copy(&dsig, dir.join("receipts/del.unlock.sig")).unwrap();
    fs::write(
        dir.join("receipts/del.json"),
        r#"{"tool":"certum","contract_guard":"unlocked_by_sigillum","unlocked_file":"src/old.rs","sigillum_unlock":{"payload":"receipts/del.unlock","sig":"receipts/del.unlock.sig"},"assumed_sites":[],"goals":[{"goal_id":"g2","file":"src/ok.rs","status":"proved"}]}"#,
    )
    .unwrap();
    let ev7_still = read_evidence_with(&dir, "certum:receipts/del.json", Some(&signers), Some(&kg));
    assert_eq!(ev7_still.state, State::Fail, "{}", ev7_still.detail);
    fs::remove_file(dir.join("src/old.rs")).unwrap();
    let ev7_gone = read_evidence_with(&dir, "certum:receipts/del.json", Some(&signers), Some(&kg));
    assert_eq!(ev7_gone.state, State::Pass, "{}", ev7_gone.detail);
}
