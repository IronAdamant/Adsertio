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
