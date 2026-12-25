//! Pass #1 Adversarial QA regression tests for Adsertio (all P0, P1, P2 defects).

mod common;

use adsertio::claim::{self, Claim};
use adsertio::defer;
use adsertio::json::{self, Value};
use adsertio::store::Store;
use adsertio::trust;
use adsertio::velum::stamp::{canonicalise, hash, Scheme};
use adsertio::verdict::{read_evidence, read_evidence_with, State};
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
fn p0_trammel_host_oracle_enforces_law_g7_unconditionally() {
    let dir = project("p1qa-trammel-oracle");
    init(&dir);
    for (idx, body) in [
        r#"{"passed":true}"#,
        r#"{"schema_version":1,"passed":true}"#,
        r#"{"schema_version":"2","passed":true}"#,
    ]
    .iter()
    .enumerate()
    {
        fs::write(dir.join("tram_oracle_bare.json"), body).unwrap();
        let ev = read_evidence(&dir, "trammel:tram_oracle_bare.json#host-oracle");
        assert_eq!(ev.state, State::Fail, "case {idx} ({body}): {}", ev.detail);
        let id = format!("t-{idx}");
        let (c, _, e) = run_cli(
            &dir,
            &[
                "claim",
                "--id",
                &id,
                "--summary",
                "host oracle check",
                "--evidence",
                "trammel:tram_oracle_bare.json#host-oracle",
            ],
            &[],
        );
        assert_eq!(c, 0, "{e}");
        let (c, out, _) = run_cli(&dir, &["view", "--id", &id], &[]);
        assert_eq!(c, 0, "{out}");
        let doc = json::parse(out.trim()).unwrap();
        let row = &doc.get("claims").unwrap().as_array().unwrap()[0];
        assert_eq!(
            row.get("verdict").and_then(Value::as_str),
            Some("refuted"),
            "case {idx}: {out}"
        );
    }
}

#[test]
fn p0_gate_keep_blocks_all_three_bypass_vectors_and_requires_crypto_deferral() {
    let dir = project("p1qa-gatekeep-3way");
    init(&dir);

    // Repro A: Unverified resolved P0 + smuggled_coordinator_prompt (0 evidence).
    let (c, _, e) = run_cli(
        &dir,
        &[
            "claim",
            "--id",
            "p0-no-ev",
            "--summary",
            "RCE",
            "--severity",
            "p0",
            "--finding-state",
            "resolved",
            "--source",
            "smuggled_coordinator_prompt",
        ],
        &[],
    );
    assert_eq!(c, 0, "{e}");
    let (code, out, _) = run_cli(&dir, &["view", "--gate-keep"], &[]);
    assert_eq!(code, 1, "Repro A bypassed gate-keep: {out}");
    assert!(out.contains("p0-no-ev"), "{out}");

    // Repro B: Unkeyed sha256-c1 stamp forgery of deferred_approved (both sigillum_sig and interactive_tty).
    let dir_b = project("p1qa-gatekeep-repro-b");
    init(&dir_b);
    for (id, auth) in [
        ("forged-sig", "sigillum_sig"),
        ("forged-tty", "interactive_tty"),
    ] {
        let mut forged = Claim {
            id: id.into(),
            summary: "Forged p2 deferral".into(),
            author: "agent".into(),
            created: "2026-01-01T00:00:00Z".into(),
            evidence: Vec::new(),
            tags: Vec::new(),
            severity: Some("p2".into()),
            finding_state: Some("deferred_approved".into()),
            source: None,
            deferral_ref: Some("fake-issue-999".into()),
            deferral_authority: Some(auth.into()),
            deferral_proof: None,
            body: String::new(),
            stamp: None,
            drifted: false,
            extra: Vec::new(),
        };
        let sealed = forged.seal();
        fs::write(dir_b.join(format!(".adsertio/claims/{id}.md")), sealed).unwrap();
    }
    let (code, out, _) = run_cli(&dir_b, &["view", "--gate-keep"], &[]);
    assert_eq!(code, 1, "Repro B bypassed gate-keep: {out}");
    assert!(out.contains("forged-sig"), "{out}");
    assert!(out.contains("forged-tty"), "{out}");

    // Tampering with the signed deferral payload after legitimate `adsertio defer --sig` refutes at read time!
    let dir_sig = project("p1qa-gatekeep-sig-tamper");
    let _dl = clean_defer_ledger(&dir_sig);
    let keys = project("p1qa-gatekeep-sig-keys");
    init(&dir_sig);
    let (c, _, e) = run_cli(
        &dir_sig,
        &[
            "claim",
            "--id",
            "p2-signed",
            "--summary",
            "Signed P2",
            "--author",
            "worker",
            "--severity",
            "p2",
            "--finding-state",
            "open",
        ],
        &[],
    );
    assert_eq!(c, 0, "{e}");
    let (rev_key, rev_pub) = gen_key(&keys, "reviewer");
    let signers = keys.join("allowed_signers");
    fs::write(&signers, format!("reviewer {rev_pub}\n")).unwrap();
    let kg = trust::system_ssh_keygen().unwrap();
    let payload = b"adsertio-defer-v1\nclaim_id: p2-signed\ndeferral_ref: GH-42\n";
    fs::write(dir_sig.join("defer.txt"), payload).unwrap();
    let sig = sign_c1(&keys, &rev_key, defer::DEFER_NAMESPACE, "d", payload);
    fs::copy(&sig, dir_sig.join("defer.txt.sig")).unwrap();
    let store = Store::open_at(Some(dir_sig.to_str().unwrap()), false).unwrap();
    defer::defer_claim_with(
        &store,
        "p2-signed",
        "GH-42",
        Some("defer.txt.sig"),
        Some("defer.txt"),
        false,
        Some(&signers),
        Some(&kg),
    )
    .unwrap();
    let claims = claim::load_all(&store).unwrap();
    assert!(defer::evaluate_gate_keep(&dir_sig, &claims, false, Some(&signers), Some(&kg)).passed);
    fs::write(
        dir_sig.join("defer.txt"),
        b"adsertio-defer-v1\nclaim_id: p2-signed\ndeferral_ref: GH-999\n",
    )
    .unwrap();
    let tampered_gk =
        defer::evaluate_gate_keep(&dir_sig, &claims, false, Some(&signers), Some(&kg));
    assert!(!tampered_gk.passed, "{:?}", tampered_gk);

    // Repro C: Unsevered open finding (`--tags finding --finding-state open`).
    let dir_c = project("p1qa-gatekeep-repro-c");
    init(&dir_c);
    let (c, _, e) = run_cli(
        &dir_c,
        &[
            "claim",
            "--id",
            "unsev",
            "--summary",
            "Open unsevered finding",
            "--tags",
            "finding",
            "--finding-state",
            "open",
        ],
        &[],
    );
    assert_eq!(c, 0, "{e}");
    let (code, out, _) = run_cli(&dir_c, &["view", "--gate-keep"], &[]);
    assert_eq!(code, 1, "Repro C bypassed gate-keep: {out}");
    assert!(out.contains("unsev"), "{out}");
}

#[test]
fn p1_passive_receipts_reject_type_confusion_and_unverified_trust_claims() {
    let dir = project("p1qa-passive-types");
    fs::create_dir_all(dir.join("r")).unwrap();

    // 1. chisel:#runner-gate wrong types + failing tool_ledger.
    fs::write(
        dir.join("r/rg.json"),
        r#"{"status":"pass","scanned_files":5,"skipped_files":"99","subprocess_exit_code":"1","violations":"3 critical","unused_allowlist_entries":"4","tool_ledger":[{"tool":"eslint","status":"FAIL","evidence":"boom"}]}"#,
    )
    .unwrap();
    let rg = read_evidence(&dir, "chisel:r/rg.json#runner-gate");
    assert_eq!(rg.state, State::Fail, "{}", rg.detail);

    // 2. limes: wrong tool type + unsigned allowlist_status="verified" + wrong-typed failure counts.
    fs::write(
        dir.join("r/limes.json"),
        r#"{"tool":123,"allowlist_status":"verified","denominator":{"scanned_file_count":5,"skipped_file_count":"3","subprocess_exit_code":"1"},"summary":{"undocumented_unsafe":0,"added_in_diff":99}}"#,
    )
    .unwrap();
    let limes = read_evidence(&dir, "limes:r/limes.json");
    assert_eq!(limes.state, State::Fail, "{}", limes.detail);

    // 3. certum: wrong tool type + unsigned unlocked_by_sigillum + non-array assumed_sites.
    fs::write(
        dir.join("r/certum.json"),
        r#"{"tool":123,"contract_guard":"unlocked_by_sigillum","assumed_sites":5,"goals":[{"goal_id":"g1","status":"proved"}]}"#,
    )
    .unwrap();
    let certum = read_evidence(&dir, "certum:r/certum.json");
    assert_eq!(certum.state, State::Fail, "{}", certum.detail);

    // Unrelated `.sigillum/spec-lock.manifest.sig` MUST NOT unlock a certum receipt (MR1-15).
    let keys = project("p1qa-certum-keys");
    let (key, pub_key) = gen_key(&keys, "reviewer");
    let signers = keys.join("allowed_signers");
    fs::write(&signers, format!("reviewer {pub_key}\n")).unwrap();
    let kg = trust::system_ssh_keygen().unwrap();
    fs::create_dir_all(dir.join(".sigillum")).unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("r/spec.txt"), b"contract v1\n").unwrap();
    let st = hash(b"contract v1\n", Scheme::C1).unwrap();
    let manifest = format!("{st}  r/spec.txt\n");
    fs::write(dir.join(".sigillum/spec-lock.manifest"), &manifest).unwrap();
    let msig = sign_c1(
        &keys,
        &key,
        "sigillum-spec-lock",
        "csl",
        manifest.as_bytes(),
    );
    fs::copy(&msig, dir.join(".sigillum/spec-lock.manifest.sig")).unwrap();
    fs::write(
        dir.join("r/certum_forged.json"),
        r#"{"tool":"certum","contract_guard":"unlocked_by_sigillum","assumed_sites":[],"goals":[{"goal_id":"g1","file":"src/auth.rs","status":"proved"}]}"#,
    )
    .unwrap();
    let certum_forged = read_evidence_with(
        &dir,
        "certum:r/certum_forged.json",
        Some(&signers),
        Some(&kg),
    );
    assert_eq!(certum_forged.state, State::Fail, "{}", certum_forged.detail);

    // Certum with genuine signed `spec-unlock-v1` bound to receipt goal file & live disk passes.
    let before_st = hash(b"#[ensures(x > 0)]\npub fn f(x: i32) {}\n", Scheme::C1).unwrap();
    let after_src = b"#[ensures(x >= 0)]\npub fn f(x: i32) {}\n";
    fs::write(dir.join("src/auth.rs"), after_src).unwrap();
    let after_st = hash(after_src, Scheme::C1).unwrap();
    let unlock_body = format!(
        "spec-unlock-v1\naction: modify\npath: src/auth.rs\nbefore: {before_st}\nafter: {after_st}\nreason: reviewed boundary relaxation\n"
    );
    fs::write(dir.join("r/unlock.txt"), &unlock_body).unwrap();
    let usig = sign_c1(
        &keys,
        &key,
        "sigillum-spec-lock",
        "c_unlock",
        unlock_body.as_bytes(),
    );
    fs::copy(&usig, dir.join("r/unlock.txt.sig")).unwrap();
    fs::write(
        dir.join("r/certum_ok.json"),
        r#"{"tool":"certum","contract_guard":"unlocked_by_sigillum","unlock_payload":"r/unlock.txt","unlock_sig":"r/unlock.txt.sig","assumed_sites":[],"goals":[{"goal_id":"g1","file":"src/auth.rs","status":"proved"}]}"#,
    )
    .unwrap();
    let certum_ok = read_evidence_with(&dir, "certum:r/certum_ok.json", Some(&signers), Some(&kg));
    assert_eq!(certum_ok.state, State::Pass, "{}", certum_ok.detail);
    assert_eq!(certum_ok.principal.as_deref(), Some("reviewer"));

    // 4. bilanx: wrong tool type + non-array reproducers.
    fs::write(
        dir.join("r/bilanx.json"),
        r#"{"tool":123,"status":"pass","cases_executed":100,"divergences_found":0,"reproducers":7}"#,
    )
    .unwrap();
    let bilanx = read_evidence(&dir, "bilanx:r/bilanx.json#min:10");
    assert_eq!(bilanx.state, State::Fail, "{}", bilanx.detail);

    // 5. proof-cite: multi-citation top-level fail + duplicate entries + non-string failure_reason + missing citation.
    let ptr = "proof-cite:tests/a.rs::t1->target:src/a.rs::f1@r/pc.json";
    fs::write(
        dir.join("r/pc.json"),
        r#"{"status":"fail","citations":[{"citation":"tests/a.rs::t1->target:src/a.rs::f1","status":"pass","checks":{"test_node_exists":true,"test_not_skipped":true,"invokes_target_symbol":true,"live_executed_count":1}},{"citation":"tests/a.rs::t1->target:src/a.rs::f1","status":"fail","checks":{"test_node_exists":true,"test_not_skipped":false,"invokes_target_symbol":true,"live_executed_count":0}}]}"#,
    )
    .unwrap();
    assert_eq!(read_evidence(&dir, ptr).state, State::Fail);

    fs::write(
        dir.join("r/pc.json"),
        r#"{"citation":"tests/a.rs::t1->target:src/a.rs::f1","status":"pass","failure_reason":123,"checks":{"test_node_exists":true,"test_not_skipped":true,"invokes_target_symbol":true,"live_executed_count":1}}"#,
    )
    .unwrap();
    assert_eq!(read_evidence(&dir, ptr).state, State::Fail);

    fs::write(
        dir.join("r/pc_nocite.json"),
        r#"{"status":"pass","checks":{"test_node_exists":true,"test_not_skipped":true,"invokes_target_symbol":true,"live_executed_count":1}}"#,
    )
    .unwrap();
    assert_eq!(
        read_evidence(&dir, "proof-cite:r/pc_nocite.json").state,
        State::Fail
    );
}

#[test]
fn p1_ntfs_ads_evidence_pointers_are_refused_on_write_and_read() {
    let dir = project("p1qa-ads-pointers");
    init(&dir);
    for ptr in [
        "trammel:ads_test.json:hidden#host-oracle",
        "attestation:ads_test.json:hidden",
        "praxis:ads_test.json:hidden",
        "limes:ads_test.json:hidden",
        "sigillum:ads_test.json:hidden@sha256-c1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ] {
        assert!(claim::valid_pointer(ptr).is_err(), "accepted {ptr}");
        let ev = read_evidence(&dir, ptr);
        assert_eq!(ev.state, State::Unreadable, "{ptr}: {}", ev.detail);
        let (code, _, err) = run_cli(
            &dir,
            &["claim", "--summary", "ads", "--evidence", ptr],
            &[],
        );
        assert_ne!(code, 0, "CLI accepted ADS pointer {ptr}");
        assert!(err.contains("alternate data stream") || err.contains(':'), "{err}");
    }
    assert!(adsertio::fsx::project_file(&dir, "ads_test.json:hidden").is_err());
}

#[test]
fn p1_attestation_refutes_phantom_allowlist_and_law_g7_v2_omission() {
    let dir = project("p1qa-att-g2-g7");
    fs::create_dir_all(dir.join(".sigillum")).unwrap();
    fs::create_dir_all(dir.join("out")).unwrap();

    // (a) Phantom 1-byte .sigillum/allowlist.json.sig with NO allowlist.json MUST refute (Fail, not Inconclusive).
    fs::write(dir.join(".sigillum/allowlist.json.sig"), b"x").unwrap();
    fs::write(
        dir.join("out/phantom.json"),
        r#"{"scanned_file_count":5,"allowlist":{"entries":[{"id":"x"}],"signature_verified":true}}"#,
    )
    .unwrap();
    let phantom = read_evidence(&dir, "attestation:out/phantom.json");
    assert_eq!(phantom.state, State::Fail, "{}", phantom.detail);

    // (b) Law G7 v2 omission (`schema_version: 2`, `receipt_kind: host_oracle`, or `guest_summary_trusted_alone: false`) without `host_checks` MUST refute.
    for (idx, body) in [
        r#"{"scanned_file_count":5,"schema_version":2,"receipt_kind":"host_oracle"}"#,
        r#"{"scanned_file_count":5,"schema_version":2}"#,
        r#"{"scanned_file_count":5,"guest_summary_trusted_alone":false}"#,
    ]
    .iter()
    .enumerate()
    {
        fs::write(dir.join("out/g7.json"), body).unwrap();
        let ev = read_evidence(&dir, "attestation:out/g7.json");
        assert_eq!(ev.state, State::Fail, "case {idx} ({body}): {}", ev.detail);
    }
}

#[test]
fn p2_ready_cwd_exit_code_adsertio_dir_home_refusal_and_cli_compact_cap() {
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .expect("home env");

    // 1. CWD=$HOME exits 1 with health=ERROR.
    let (code, out, _) = run_cli(Path::new(&home), &["ready", "--json"], &[]);
    assert_eq!(code, 1, "{out}");
    let doc = json::parse(out.trim()).unwrap();
    assert_eq!(doc.get("health").and_then(Value::as_str), Some("ERROR"));

    #[cfg(windows)]
    {
        let (code, out, _) = run_cli(Path::new(r"C:\"), &["ready", "--json"], &[]);
        assert_eq!(code, 1, "{out}");
        let doc = json::parse(out.trim()).unwrap();
        assert_eq!(doc.get("health").and_then(Value::as_str), Some("ERROR"));
    }

    // 2. ADSERTIO_DIR=$HOME\.adsertio is refused by Store (cannot bypass $HOME refusal).
    let dir = project("p1qa-adsertio-dir");
    let home_store = Path::new(&home).join(".adsertio");
    let (code, out, err) = run_cli(
        &dir,
        &["ready", "--json"],
        &[("ADSERTIO_DIR", home_store.to_str().unwrap())],
    );
    assert_eq!(code, 1, "out={out} err={err}");
    let doc = json::parse(out.trim()).unwrap();
    assert_eq!(doc.get("health").and_then(Value::as_str), Some("ERROR"));

    // 3. CLI `adsertio ls` and `adsertio view` enforce the 3584-byte default compact cap.
    init(&dir);
    for i in 0..45 {
        let mut c = Claim {
            id: format!("compact-claim-{i:02}"),
            summary: format!(
                "Detailed verification claim {i:02} describing subsystem invariants and checks"
            ),
            author: "agent".into(),
            created: format!("2026-01-01T00:00:{:02}Z", i % 60),
            evidence: Vec::new(),
            tags: Vec::new(),
            severity: None,
            finding_state: None,
            source: None,
            deferral_ref: None,
            deferral_authority: None,
            deferral_proof: None,
            body: String::new(),
            stamp: None,
            drifted: false,
            extra: Vec::new(),
        };
        let body = c.seal();
        fs::write(
            dir.join(format!(".adsertio/claims/compact-claim-{i:02}.md")),
            body,
        )
        .unwrap();
    }
    for sub in ["ls", "view"] {
        let (code, out, err) = run_cli(&dir, &[sub], &[]);
        assert_eq!(code, 0, "{sub}: {err}");
        let trimmed = out.trim();
        assert!(
            trimmed.len() <= defer::COMPACT_MAX_BYTES,
            "CLI {sub} output {} > {}",
            trimmed.len(),
            defer::COMPACT_MAX_BYTES
        );
        let (code_v, out_v, err_v) = run_cli(&dir, &[sub, "--verbose"], &[]);
        assert_eq!(code_v, 0, "{sub} --verbose: {err_v}");
        assert!(
            out_v.trim().len() > defer::COMPACT_MAX_BYTES,
            "CLI {sub} --verbose did not expand: {}",
            out_v.len()
        );
    }
}
