//! Section 2 integration tests (Part 2): `PA-01` blocking finding disproof
//! lock, `PA-05` finding states, and `--staged` freshness (`git write-tree`).

mod common;

use adsertio::claim::Claim;
use adsertio::json::Value;
use adsertio::verdict::{check_disproof_authority_with, view_with_trust, Verdict};
use common::section2_helpers::{
    cli_out, git, git_repo, make_ssh_keypair, parse_view_first, ssh_sign,
};
use common::*;
use std::fs;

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

    fs::create_dir_all(dir.join(".swarmnotes/net")).unwrap();
    fs::write(
        dir.join(".swarmnotes/net/rule.md"),
        "---\nkind: rule\nstatus: active\nsummary: Retry rule\nauthor: critic\ncreated: 2026-01-01T00:00:00Z\n---\n",
    )
    .unwrap();

    fs::create_dir_all(dir.join("reports")).unwrap();
    fs::write(
        dir.join("reports/probe.json"),
        r#"{"executed_test_count":4,"expected_test_count":4,"skipped_test_count":0}"#,
    )
    .unwrap();

    fs::create_dir_all(dir.join(".trammel")).unwrap();
    fs::write(
        dir.join(".trammel/store"),
        format!(
            r#"{{"schema_version":1,"plans":[{{"id":1}}],"steps":[{{"id":1,"plan_id":1,"verification":{{"passed":true,"commit":"{head}","at":4102444800}}}}]}}"#
        ),
    )
    .unwrap();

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

    let self_claim = Claim {
        id: "f-self".into(),
        summary: "Self sign attempt".into(),
        author: "builder-bob".into(),
        created: "2026-01-01T00:00:00Z".into(),
        evidence: vec!["sigillum:self_sign.txt#sig:self_sign.txt.sig".into()],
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
    assert!(check_disproof_authority_with(&dir, &self_claim, Some(&signers), None).is_err());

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

    let critic_claim = Claim {
        id: "f-sig".into(),
        summary: "Disproven by independent critic".into(),
        author: "builder-bob".into(),
        created: "2026-01-01T00:00:00Z".into(),
        evidence: vec!["sigillum:concurrence.txt#sig:concurrence.txt.sig".into()],
        tags: Vec::new(),
        severity: Some("p1".into()),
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
    assert!(check_disproof_authority_with(&dir, &critic_claim, Some(&signers), None).is_ok());
    let sig_view = view_with_trust(&dir, &critic_claim, false, Some(&signers), None);
    assert_eq!(sig_view.verdict, Verdict::Verified);
    assert_eq!(sig_view.finding_state.as_deref(), Some("disproven"));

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
