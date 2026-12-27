//! Section 2 integration tests (Part 3): Probatio `run.json` provenance,
//! Sigillum Rule 5 extra-frontmatter & drift, `#153` read-side non-creation,
//! and custom `@signers` override refusal.

mod common;

use adsertio::claim::Claim;
use adsertio::json::{self, Value};
use adsertio::sigillum_ev::evaluate_with;
use adsertio::verdict::{check_disproof_authority_with, view_with_trust, State, Verdict};
use common::section2_helpers::{
    cli_env, cli_out, git, git_repo, make_ssh_keypair, parse_view_first, ssh_sign, talk_env,
};
use common::*;
use std::fs;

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

    let edited = raw.replace("author: main\n", "author: main\nreviewed_by: critic-7\n");
    fs::write(&path, &edited).unwrap();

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

    let (doc_code, doc_out, _) = cli_out(&dir, &["doctor"]);
    assert_eq!(
        doc_code, 1,
        "doctor must exit 1 on drifted claim: {doc_out}"
    );
    let doc = json::parse(doc_out.trim()).unwrap();
    assert_eq!(
        doc.get("ok").and_then(Value::as_bool),
        Some(false),
        "{doc_out}"
    );
    let doc_drifted = doc
        .get("drifted")
        .and_then(Value::as_array)
        .expect("doctor drifted array");
    assert!(
        doc_drifted.iter().any(|v| v.as_str() == Some("stamped")),
        "{doc_out}"
    );
    let claims_check = doc
        .get("checks")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .find(|c| c.get("name").and_then(Value::as_str) == Some("claims"))
        .unwrap();
    assert_eq!(
        claims_check.get("ok").and_then(Value::as_bool),
        Some(false),
        "{doc_out}"
    );
    assert!(
        claims_check
            .get("fix")
            .and_then(Value::as_str)
            .is_some_and(|f| !f.is_empty() && f.contains("adsertio check")),
        "{doc_out}"
    );
    assert!(
        claims_check
            .get("detail")
            .and_then(Value::as_str)
            .is_some_and(|d| d.contains("unknown key reviewed_by, kept") && d.contains("drifted")),
        "{doc_out}"
    );

    let (ready_code, ready_out, _) = cli_out(&dir, &["ready", "--json"]);
    assert_eq!(
        ready_code, 1,
        "ready --json must fail on drifted claim: {ready_out}"
    );
    let ready_doc = json::parse(ready_out.trim()).unwrap();
    assert_eq!(
        ready_doc.get("health").and_then(Value::as_str),
        Some("ERROR"),
        "{ready_out}"
    );
    assert_eq!(
        ready_doc.get("ready").and_then(Value::as_bool),
        Some(false),
        "{ready_out}"
    );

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

    let mut newer = Claim::parse("stamped", &edited).unwrap();
    let restamped = newer.seal();
    fs::write(&path, &restamped).unwrap();
    assert!(!Claim::parse("stamped", &restamped).unwrap().drifted);

    // An undrifted claim carrying only an informational unknown key stays a passing warning.
    let (_, clean_doc_out, _) = cli_out(&dir, &["doctor"]);
    let clean_doc = json::parse(clean_doc_out.trim()).unwrap();
    assert!(clean_doc.get("drifted").is_none(), "{clean_doc_out}");
    let clean_claims = clean_doc
        .get("checks")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .find(|c| c.get("name").and_then(Value::as_str) == Some("claims"))
        .unwrap();
    assert_eq!(
        clean_claims.get("ok").and_then(Value::as_bool),
        Some(true),
        "{clean_doc_out}"
    );
    assert!(
        clean_claims
            .get("detail")
            .and_then(Value::as_str)
            .is_some_and(|d| d.contains("unknown key reviewed_by, kept")),
        "{clean_doc_out}"
    );
    let (clean_ready_code, clean_ready_out, _) = cli_out(&dir, &["ready", "--json"]);
    assert_eq!(clean_ready_code, 0, "{clean_ready_out}");
    assert!(
        clean_ready_out.contains("\"health\":\"READY\""),
        "{clean_ready_out}"
    );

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

    let user_signers = keydir.join("allowed_signers");
    fs::write(&user_signers, format!("human-reviewer {human_pub}\n")).unwrap();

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

    for ptr in [evil_ptr, spoof_ptr, forged_proj_ptr] {
        let ev = evaluate_with(&dir, ptr, Some(&user_signers), None);
        assert_eq!(ev.state, State::Unreadable, "{ptr}: {}", ev.detail);
        assert!(!ev.canonical_signers);
    }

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
        assert!(
            err.contains("disproven")
                || err.contains("alternate data stream")
                || err.contains("trailing dot or space"),
            "ptr={ptr}: {err}"
        );
        assert!(!dir.join(format!(".adsertio/claims/{id}.md")).exists());
    }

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

    let legit_claim = Claim {
        id: "p0-legit".into(),
        summary: "Legitimate disproof via user signers file".into(),
        author: "agent-a".into(),
        created: "2026-01-01T00:00:00Z".into(),
        evidence: vec![human_default_ptr.into()],
        tags: Vec::new(),
        severity: Some("p0".into()),
        finding_state: Some("disproven".into()),
        source: None,
        deferral_ref: None,
        deferral_authority: None,
        deferral_proof: None,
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

/// Chaos-2 regression: tampering a claim's `summary:` without updating its
/// `stamp:` AND planting a claim with a forged `sha256-c1:0000...` stamp MUST
/// fail `adsertio doctor` (`ok: false`, exit 1, failing `claims` check with
/// actionable `fix` and top-level `drifted` IDs), MCP `adsertio_doctor`, and
/// `adsertio ready --json` (`health: "ERROR"`, exit 1).
#[test]
fn chaos2_tampered_summary_and_forged_stamp_fail_doctor_and_ready() {
    let dir = git_repo("s2-chaos2-drift");
    fs::write(dir.join("README.md"), "repo\n").unwrap();
    git(&dir, &["add", "README.md"]);
    git(&dir, &["commit", "-q", "-m", "init"]);
    init(&dir);

    let (code, _, err) = cli_out(
        &dir,
        &[
            "claim",
            "--id",
            "tampered",
            "--summary",
            "Original verified claim",
            "--author",
            "main",
        ],
    );
    assert_eq!(code, 0, "{err}");

    // Baseline healthy store passes both doctor and ready.
    let (code, ok_doc, _) = cli_out(&dir, &["doctor"]);
    assert_eq!(code, 0, "clean git repo doctor should pass: {ok_doc}");
    assert!(ok_doc.contains("\"ok\":true"), "{ok_doc}");
    assert!(!ok_doc.contains("\"drifted\""), "{ok_doc}");

    // 1. Modify `summary:` without updating `stamp:`.
    let tampered_path = dir.join(".adsertio/claims/tampered.md");
    let raw = fs::read_to_string(&tampered_path).unwrap();
    fs::write(
        &tampered_path,
        raw.replace("Original verified claim", "Tampered summary text"),
    )
    .unwrap();

    // 2. Add a claim carrying a forged all-zero `sha256-c1:` stamp.
    let forged_path = dir.join(".adsertio/claims/forged.md");
    fs::write(
        &forged_path,
        "---\nsummary: Claim with forged stamp\nauthor: main\ncreated: 2026-01-01T00:00:00Z\nstamp: sha256-c1:0000000000000000000000000000000000000000000000000000000000000000\n---\n",
    )
    .unwrap();

    // CLI `adsertio doctor` must fail closed (`rc=1`, `ok: false`).
    let (code, doc_out, _) = cli_out(&dir, &["doctor"]);
    assert_eq!(
        code, 1,
        "doctor must exit 1 on tampered/forged stamps: {doc_out}"
    );
    let doc = json::parse(doc_out.trim()).expect("doctor json");
    assert_eq!(
        doc.get("ok").and_then(Value::as_bool),
        Some(false),
        "{doc_out}"
    );
    let drifted: Vec<&str> = doc
        .get("drifted")
        .and_then(Value::as_array)
        .expect("top-level drifted array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(drifted.contains(&"tampered"), "{doc_out}");
    assert!(drifted.contains(&"forged"), "{doc_out}");
    let claims = doc
        .get("checks")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .find(|c| c.get("name").and_then(Value::as_str) == Some("claims"))
        .expect("claims check");
    assert_eq!(
        claims.get("ok").and_then(Value::as_bool),
        Some(false),
        "{doc_out}"
    );
    let detail = claims.get("detail").and_then(Value::as_str).unwrap_or("");
    assert!(
        detail.contains("drifted") && detail.contains("tampered") && detail.contains("forged"),
        "{doc_out}"
    );
    let fix = claims.get("fix").and_then(Value::as_str).unwrap_or("");
    assert!(
        fix.contains("adsertio check") && fix.contains("adsertio claim"),
        "{doc_out}"
    );

    // MCP `adsertio_doctor` returns the same failure envelope.
    let mcp = talk(&dir, call("adsertio_doctor", "{}", 1).as_bytes());
    assert!(is_ok(&mcp[0]), "{}", mcp[0]);
    let rpc = json::parse(&mcp[0]).expect("mcp rpc");
    let text = rpc
        .get("result")
        .and_then(|r| r.get("content"))
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|c| c.get("text"))
        .and_then(Value::as_str)
        .expect("mcp text");
    let mcp_doc = json::parse(text).expect("mcp doctor payload");
    assert_eq!(
        mcp_doc.get("ok").and_then(Value::as_bool),
        Some(false),
        "{text}"
    );
    let mcp_drifted: Vec<&str> = mcp_doc
        .get("drifted")
        .and_then(Value::as_array)
        .expect("mcp drifted")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        mcp_drifted.contains(&"tampered") && mcp_drifted.contains(&"forged"),
        "{text}"
    );

    // CLI `adsertio ready --json` must also fail closed with `health: "ERROR"`.
    let (ready_code, ready_out, _) = cli_out(&dir, &["ready", "--json"]);
    assert_eq!(
        ready_code, 1,
        "ready --json must exit 1 on drifted claims: {ready_out}"
    );
    let ready = json::parse(ready_out.trim()).expect("ready json");
    assert_eq!(
        ready.get("ready").and_then(Value::as_bool),
        Some(false),
        "{ready_out}"
    );
    assert_eq!(
        ready.get("health").and_then(Value::as_str),
        Some("ERROR"),
        "{ready_out}"
    );
    assert_eq!(
        ready.get("state").and_then(Value::as_str),
        Some("damaged"),
        "{ready_out}"
    );
    let ready_drifted: Vec<&str> = ready
        .get("drifted")
        .and_then(Value::as_array)
        .expect("ready drifted")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        ready_drifted.contains(&"tampered") && ready_drifted.contains(&"forged"),
        "{ready_out}"
    );
}
