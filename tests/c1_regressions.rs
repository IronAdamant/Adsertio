//! Combined Suite #1 regression tests (`C1-RT-1`, `C1-RT-2`, `C1-RT-13`,
//! `C1-E2E-3`, `C1-E2E-4`, `C1-E2E-5`, `C1-E2E-13`, `C1-CB-9`).

mod common;

use adsertio::claim;
use adsertio::defer;
use adsertio::json::{self, Value};
use adsertio::repo_id::repo_identity;
use adsertio::store::Store;
use adsertio::velum::stamp::{canonicalise, hash, Scheme};
use adsertio::verdict::{read_evidence, read_evidence_with, Evidence, State};
use common::section2_helpers::{git, git_repo, keygen_bin, make_ssh_keypair, parse_view_first};
use common::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const HC: &str = r#"{"service_health_before":"NOT_APPLICABLE","service_health_after":"NOT_APPLICABLE","wire_provenance":"not_applicable","stderr_clean":true,"executed_target_count":3,"expected_target_count":3,"skipped_target_count":0,"raw_artifact_entropy_ok":true}"#;

struct Signer {
    dir: PathBuf,
    key: PathBuf,
    file: PathBuf,
}

impl Signer {
    fn new(name: &str) -> Self {
        let dir = project(name);
        let (key, pub_key) = make_ssh_keypair(&dir, "reviewer");
        let file = dir.join("allowed_signers");
        fs::write(&file, format!("reviewer {pub_key}\n")).unwrap();
        Self { dir, key, file }
    }

    fn sign(&self, ns: &str, stem: &str, raw: &[u8], dst: &Path, rel: &str) {
        let msg = self.dir.join(format!("{stem}.canon"));
        fs::write(&msg, canonicalise(raw, Scheme::C1).unwrap()).unwrap();
        let out = Command::new(keygen_bin())
            .args(["-Y", "sign", "-f"])
            .arg(&self.key)
            .args(["-n", ns])
            .arg(&msg)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(out.status.success(), "{:?}", out);
        let sig_bytes = fs::read(self.dir.join(format!("{stem}.canon.sig"))).unwrap();
        wf(dst, rel, sig_bytes);
    }

    fn ev(&self, dir: &Path, ptr: &str) -> Evidence {
        read_evidence_with(dir, ptr, Some(&self.file), Some(&keygen_bin()))
    }

    fn gate(&self, dir: &Path) -> bool {
        let st = Store::open_at(Some(dir.to_str().unwrap()), false).unwrap();
        let cs = claim::load_all(&st).unwrap();
        defer::evaluate_gate_keep(dir, &cs, false, Some(&self.file), Some(&keygen_bin())).passed
    }

    fn defer(&self, dir: &Path, sig: &str, pl: &str) -> Result<Value, String> {
        let st = Store::open_at(Some(dir.to_str().unwrap()), false).unwrap();
        let (f, kg) = (Some(self.file.as_path()), keygen_bin());
        defer::defer_claim_with(
            &st,
            "p2-x",
            "GH-9",
            Some(sig),
            Some(pl),
            false,
            f,
            Some(&kg),
        )
    }
}

fn wf(dir: &Path, rel: &str, body: impl AsRef<[u8]>) {
    let p = dir.join(rel);
    if let Some(par) = p.parent() {
        fs::create_dir_all(par).unwrap();
    }
    fs::write(p, body).unwrap();
}

fn run_cli(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(CLI)
        .current_dir(dir)
        .args(args)
        .env_remove("ADSERTIO_DIR")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn claim_ev(dir: &Path, id: &str, ptr: &str, extra: &[&str]) {
    let mut args = vec!["claim", "--id", id, "--summary", id, "--evidence", ptr];
    args.extend_from_slice(extra);
    let (c, _, e) = run_cli(dir, &args);
    assert_eq!(c, 0, "{id}: {e}");
}

fn verdict_of(dir: &Path, id: &str) -> (String, String) {
    let (_, out, _) = run_cli(dir, &["view", "--id", id]);
    let row = parse_view_first(&out);
    let v = row.get("verdict").and_then(Value::as_str).unwrap_or("");
    (v.to_string(), out)
}

fn init_clean_repo(name: &str) -> (PathBuf, String, String) {
    let dir = git_repo(name);
    wf(&dir, "src/lib.rs", "pub fn v() -> i32 { 1 }\n");
    git(&dir, &["add", "src/lib.rs"]);
    git(&dir, &["commit", "-q", "-m", &format!("init {name}")]);
    let commit = git(&dir, &["rev-parse", "HEAD"]);
    let tree = git(&dir, &["rev-parse", "HEAD^{tree}"]);
    init(&dir);
    (dir, commit, tree)
}

fn seed_receipt(dir: &Path, rel: &str, body: String) {
    wf(dir, rel, body);
}

fn praxis_json(tree: &str) -> String {
    format!(
        r#"{{"tool":"praxis","receipt_kind":"host_oracle","schema_version":2,"passed":true,"guest_summary_trusted_alone":false,"git_tree":"{tree}","host_checks":{HC}}}"#
    )
}

fn certum_json(tree: &str) -> String {
    format!(
        r#"{{"tool":"certum","contract_guard":"clean","git_tree":"{tree}","assumed_sites":[],"goals":[{{"goal_id":"g1","status":"proved"}}]}}"#
    )
}

fn limes_json(tree: &str) -> String {
    format!(
        r#"{{"tool":"limes","git_tree":"{tree}","denominator":{{"scanned_file_count":4,"skipped_file_count":0}},"allowlist_status":"zero_entries","summary":{{"undocumented_unsafe":0,"added_in_diff":0}}}}"#
    )
}

fn bilanx_json(tree: &str) -> String {
    format!(
        r#"{{"tool":"bilanx","git_tree":"{tree}","status":"pass","cases_executed":50,"divergences_found":0,"reproducers":[]}}"#
    )
}

#[test]
fn c1_rt_1_gate_keep_rejects_absent_zero_entry_and_unsigned_sigillum_policies() {
    let (dir, _, _) = init_clean_repo("c1-rt1");
    let sig = Signer::new("c1-rt1-keys");
    let p0 = &["--severity", "p0", "--finding-state", "resolved"];

    claim_ev(&dir, "p0-alw", "sigillum:allowlist", p0);
    assert_eq!(run_cli(&dir, &["view", "--gate-keep"]).0, 1);
    wf(
        &dir,
        ".sigillum/allowlist.json",
        r#"{"schema_version":1,"entries":[]}"#,
    );
    assert_eq!(run_cli(&dir, &["view", "--gate-keep"]).0, 1);

    let lh = hash(b"pub fn v() -> i32 { 1 }", Scheme::C1).unwrap();
    let alw = format!(
        r#"{{"schema_version":1,"entries":[{{"id":"a1","ruleId":"R1","path":"src/lib.rs","symbol":"v","line":1,"lineSha256":"{lh}","reason":"ok"}}]}}"#
    );
    wf(&dir, ".sigillum/allowlist.json", &alw);
    sig.sign(
        "sigillum-allowlist",
        "alw",
        alw.as_bytes(),
        &dir,
        ".sigillum/allowlist.json.sig",
    );
    assert!(sig.gate(&dir));

    let (dir2, _, _) = init_clean_repo("c1-rt1-sl");
    let st = hash(b"pub fn v() -> i32 { 1 }\n", Scheme::C1).unwrap();
    let rid = repo_identity(&dir2);
    let m_ok = format!("# sigillum-spec-lock-v1\n# repo-id: {rid}\n{st}  src/lib.rs\n");
    wf(&dir2, ".sigillum/spec-lock.manifest", &m_ok);
    claim_ev(&dir2, "p0-sl", "sigillum:spec-lock", p0);
    assert_eq!(run_cli(&dir2, &["view", "--gate-keep"]).0, 1);

    sig.sign(
        "sigillum-spec-lock",
        "sl",
        m_ok.as_bytes(),
        &dir2,
        ".sigillum/spec-lock.manifest.sig",
    );
    assert!(sig.gate(&dir2));

    let m_bad = format!("# sigillum-spec-lock-v1\n# repo-id: git-root:0000000000000000000000000000000000000000\n{st}  src/lib.rs\n");
    wf(&dir2, ".sigillum/spec-lock.manifest", &m_bad);
    sig.sign(
        "sigillum-spec-lock",
        "sl_b",
        m_bad.as_bytes(),
        &dir2,
        ".sigillum/spec-lock.manifest.sig",
    );
    assert!(!sig.gate(&dir2));
}

#[test]
fn c1_rt_2_dirty_working_tree_and_unsigned_working_tree_json_forgery() {
    let (dir, commit, tree) = init_clean_repo("c1-rt2");
    let sig = Signer::new("c1-rt2-keys");

    wf(&dir, "praxis_forged.json", praxis_json(&tree));
    wf(&dir, "certum_forged.json", certum_json(&tree));
    wf(&dir, "limes_forged.json", limes_json(&tree));
    wf(&dir, "bilanx_forged.json", bilanx_json(&tree));
    let tram_f = format!(
        r#"{{"tool":"trammel","passed":true,"success":true,"status":"completed","schema_version":2,"receipt_kind":"host_oracle","guest_summary_trusted_alone":false,"git_tree":"{tree}","host_checks":{HC}}}"#
    );
    wf(&dir, "tram_forged.json", tram_f);
    let ts = format!(
        r#"{{"schema_version":1,"plans":[{{"id":1}}],"steps":[{{"id":1,"plan_id":1,"verification":{{"passed":true,"commit":"{commit}","tree":"{tree}","at":4102444800}}}}]}}"#
    );
    wf(&dir, ".trammel/store", ts);
    let cs = format!(
        r#"{{"magic":"chisel-store","version":1,"test_results":[{{"test_id":"t1","passed":true,"recorded_at":4102444800,"commit":"{commit}","tree":"{tree}"}}],"test_edges":[]}}"#
    );
    wf(&dir, ".chisel/store", cs);
    wf(&dir, "patches/mutants.json", r#"[{"id":"m1"}]"#);
    wf(
        &dir,
        ".probatio/run/results/m1.json",
        r#"{"id":"m1","outcome":"killed"}"#,
    );
    let pr = format!(
        r#"{{"patches":["patches/mutants.json"],"git_commit":"{commit}","git_tree":"{tree}"}}"#
    );
    wf(&dir, ".probatio/run/run.json", pr);

    let p1 = &["--severity", "p1", "--finding-state", "resolved"];
    let forged = [
        ("f-praxis", "praxis:praxis_forged.json"),
        ("f-certum", "certum:certum_forged.json"),
        ("f-limes", "limes:limes_forged.json"),
        ("f-bilanx", "bilanx:bilanx_forged.json"),
        ("f-tram", "trammel:tram_forged.json#host-oracle"),
    ];
    for (id, ptr) in forged {
        claim_ev(&dir, id, ptr, p1);
        assert_eq!(verdict_of(&dir, id).0, "verified", "{id}");
    }
    let (code, gk_out, _) = run_cli(&dir, &["view", "--gate-keep"]);
    assert_eq!(code, 1, "unsigned JSON bypassed --gate-keep: {gk_out}");
    for (id, _) in forged {
        assert!(gk_out.contains(id), "{gk_out}");
    }

    for (id, ptr) in [
        ("s-tram", "trammel:.trammel/store#plan-1/step-1"),
        ("s-chis", "chisel:.chisel/store#test:t1"),
        ("s-prob", "probatio:.probatio/run#survivors"),
    ] {
        claim_ev(&dir, id, ptr, &[]);
        assert_eq!(verdict_of(&dir, id).0, "verified", "{id}");
    }
    wf(&dir, "src/lib.rs", "pub fn v() -> i32 { 999 }\n");
    for id in [
        "f-praxis", "f-certum", "f-limes", "f-bilanx", "s-tram", "s-chis", "s-prob",
    ] {
        let (v, out) = verdict_of(&dir, id);
        assert_eq!(v, "unverified", "{id}: {out}");
        assert!(
            out.contains("\"state\":\"stale\"") && out.contains("uncommitted changes"),
            "{out}"
        );
    }

    let (dir_ok, _, tree_ok) = init_clean_repo("c1-rt2-signed");
    let body = praxis_json(&tree_ok);
    wf(&dir_ok, "praxis_ok.json", &body);
    let p1w = &[
        "--author",
        "worker",
        "--severity",
        "p1",
        "--finding-state",
        "resolved",
    ];
    claim_ev(&dir_ok, "p1-sig", "praxis:praxis_ok.json", p1w);
    assert!(!sig.gate(&dir_ok));
    sig.sign(
        "sigillum",
        "pok",
        body.as_bytes(),
        &dir_ok,
        "praxis_ok.json.sig",
    );
    assert!(sig.gate(&dir_ok));
    wf(&dir_ok, "praxis_ok.json.sig", "tampered\n");
    assert_eq!(sig.ev(&dir_ok, "praxis:praxis_ok.json").state, State::Fail);
}

#[test]
fn c1_rt_13_spec_unlock_v2_and_defer_v2_bind_repo_id_and_refuse_replay() {
    let (repo_a, _, _) = init_clean_repo("c1-rt13-a");
    let (repo_b, _, _) = init_clean_repo("c1-rt13-b");
    let (_dla, _dlb) = (clean_defer_ledger(&repo_a), clean_defer_ledger(&repo_b));
    let sig = Signer::new("c1-rt13-keys");

    let before_b = b"#[ensures(x > 0)]\npub fn a(x: i32) -> i32 { x }\n";
    let after_b = b"#[ensures(x >= 0)]\npub fn a(x: i32) -> i32 { x }\n";
    for r in [&repo_a, &repo_b] {
        wf(r, "src/auth.rs", before_b);
        git(r, &["add", "src/auth.rs"]);
        git(r, &["commit", "-q", "-m", "base"]);
        wf(r, "src/auth.rs", after_b);
        git(r, &["add", "src/auth.rs"]);
        git(r, &["commit", "-q", "-m", "relax"]);
    }
    let (rid_a, rid_b) = (repo_identity(&repo_a), repo_identity(&repo_b));
    assert!(rid_a.starts_with("git-root:") && rid_a != rid_b);
    let (bst, ast) = (
        hash(before_b, Scheme::C1).unwrap(),
        hash(after_b, Scheme::C1).unwrap(),
    );

    let uv2 = format!("spec-unlock-v2\nrepo_id: {rid_a}\naction: modify\npath: src/auth.rs\nbefore: {bst}\nafter: {ast}\nreason: ok\n");
    let rcpt = r#"{"tool":"certum","contract_guard":"unlocked_by_sigillum","unlock_payload":"receipts/u.unlock","unlock_sig":"receipts/u.unlock.sig","assumed_sites":[],"goals":[{"goal_id":"g1","file":"src/auth.rs","status":"proved"}]}"#;
    for r in [&repo_a, &repo_b] {
        wf(r, "receipts/u.unlock", &uv2);
        sig.sign(
            "sigillum-spec-lock",
            "uv2",
            uv2.as_bytes(),
            r,
            "receipts/u.unlock.sig",
        );
        wf(r, "receipts/c.json", rcpt);
    }
    assert_eq!(sig.ev(&repo_a, "certum:receipts/c.json").state, State::Pass);
    let rep = sig.ev(&repo_b, "certum:receipts/c.json");
    assert!(
        rep.state == State::Fail && rep.detail.contains("cross-repo replay"),
        "{}",
        rep.detail
    );

    let uv1 = format!("spec-unlock-v1\naction: modify\npath: src/auth.rs\nbefore: {bst}\nafter: {ast}\nreason: old\n");
    wf(&repo_a, "receipts/u.unlock", &uv1);
    sig.sign(
        "sigillum-spec-lock",
        "uv1",
        uv1.as_bytes(),
        &repo_a,
        "receipts/u.unlock.sig",
    );
    assert_eq!(sig.ev(&repo_a, "certum:receipts/c.json").state, State::Fail);

    let open = &[
        "claim",
        "--id",
        "p2-x",
        "--summary",
        "P2",
        "--author",
        "worker",
        "--severity",
        "p2",
        "--finding-state",
        "open",
    ];
    assert_eq!(run_cli(&repo_a, open).0, 0);
    assert_eq!(run_cli(&repo_b, open).0, 0);
    let dv2 = format!("adsertio-defer-v2\nrepo_id: {rid_a}\nclaim_id: p2-x\ndeferral_ref: GH-9\n");
    for r in [&repo_a, &repo_b] {
        wf(r, "defer.txt", &dv2);
        sig.sign(
            defer::DEFER_NAMESPACE,
            "dv2",
            dv2.as_bytes(),
            r,
            "defer.txt.sig",
        );
    }
    assert!(sig.defer(&repo_a, "defer.txt.sig", "defer.txt").is_ok());
    assert!(sig.gate(&repo_a));
    assert!(sig
        .defer(&repo_b, "defer.txt.sig", "defer.txt")
        .unwrap_err()
        .contains("cross-repo replay"));

    let dv1 = b"adsertio-defer-v1\nclaim_id: p2-x\ndeferral_ref: GH-9\n";
    wf(&repo_b, "d1.txt", dv1);
    sig.sign(defer::DEFER_NAMESPACE, "dv1", dv1, &repo_b, "d1.txt.sig");
    assert!(sig
        .defer(&repo_b, "d1.txt.sig", "d1.txt")
        .unwrap_err()
        .contains("repo_id"));
}

#[test]
fn c1_e2e_3_and_4_real_trammel_v2_and_praxis_v2_host_oracle_receipts() {
    let (dir, _, tree) = init_clean_repo("c1-e2e-3-4");
    let t_pre = format!(
        r#"{{"success":true,"status":"completed","schema_version":2,"receipt_kind":"host_oracle","guest_summary_trusted_alone":false,"spec_lock_verified":true,"git_tree":"{tree}","host_checks":{HC}}}"#
    );
    let t_post = format!(
        r#"{{"tool":"trammel","passed":true,"success":true,"status":"completed","schema_version":2,"receipt_kind":"host_oracle","guest_summary_trusted_alone":false,"spec_lock_verified":true,"git_tree":"{tree}","host_checks":{HC}}}"#
    );
    wf(&dir, "t_pre.json", &t_pre);
    wf(&dir, "t_post.json", &t_post);
    claim_ev(&dir, "t-pre", "trammel:t_pre.json#host-oracle", &[]);
    claim_ev(&dir, "t-post", "trammel:t_post.json#host-oracle", &[]);
    assert_eq!(verdict_of(&dir, "t-pre").0, "verified");
    assert_eq!(verdict_of(&dir, "t-post").0, "verified");
    for bad in [
        t_post.replace("\"success\":true", "\"success\":false"),
        t_post.replace("\"status\":\"completed\"", "\"status\":\"failed\""),
        t_post.replace(
            "\"spec_lock_verified\":true",
            "\"spec_lock_verified\":false",
        ),
        t_post.replace(
            "\"passed\":true,",
            "\"passed\":true,\"host_oracle_failed\":true,",
        ),
    ] {
        wf(&dir, "t_bad.json", &bad);
        assert_eq!(
            read_evidence(&dir, "trammel:t_bad.json#host-oracle").state,
            State::Fail
        );
    }

    let phc = r#"{"service_health_before":"NOT_APPLICABLE","service_health_after":"NOT_APPLICABLE","wire_provenance":"not_applicable","stderr_clean":true,"executed_target_count":1,"expected_target_count":1,"skipped_target_count":0,"raw_artifact_entropy_ok":true,"exit_code":0,"forbid_skips":true}"#;
    let p_ok = format!(
        r#"{{"tool":"praxis","receipt_kind":"host_oracle","schema_version":2,"oracle_id":"orc_bilanx_replay_00000004","passed":true,"caught_defect":false,"fixture_defect":false,"quarantined":false,"findings":[],"guest_summary_trusted_alone":false,"git_tree":"{tree}","host_checks":{phc}}}"#
    );
    wf(&dir, "praxis_v2.json", &p_ok);
    claim_ev(
        &dir,
        "px-ok",
        "praxis:praxis_v2.json#orc_bilanx_replay_00000004",
        &[],
    );
    assert_eq!(verdict_of(&dir, "px-ok").0, "verified");
    for bad in [
        p_ok.replace("\"findings\":[]", "\"findings\":[\"regressed\"]"),
        p_ok.replace("\"quarantined\":false", "\"quarantined\":true"),
        p_ok.replace("\"exit_code\":0", "\"exit_code\":1"),
        p_ok.replace("\"forbid_skips\":true", "\"forbid_skips\":false"),
    ] {
        wf(&dir, "p_bad.json", &bad);
        assert_eq!(read_evidence(&dir, "praxis:p_bad.json").state, State::Fail);
    }
}

#[test]
fn c1_e2e_5_probatio_mutate_diff_v2_plan_json_verifies_complete_and_blocks_capped() {
    let (dir, commit, tree) = init_clean_repo("c1-e2e-5");
    fs::create_dir_all(dir.join(".probatio/diff/generate")).unwrap();
    let plan = r#"{"key":"abc","schemaVersion":2,"mutantsTotal":2,"mutantIds":["m1","m2"],"mutants":[{"id":"m1","file":"src/lib.rs","line":1,"op":"arith"},{"id":"m2","file":"src/lib.rs","line":1,"op":"ret"}]}"#;
    wf(&dir, ".probatio/diff/plan.json", plan);
    seed_receipt(
        &dir,
        ".probatio/diff/run/run.json",
        format!(
            r#"{{"patches":[".probatio/diff/generate"],"git_commit":"{commit}","git_tree":"{tree}"}}"#
        ),
    );
    let killed1 = r#"{"id":"m1","outcome":"killed"}"#;
    let killed2 = r#"{"id":"m2","outcome":"killed"}"#;
    wf(&dir, ".probatio/diff/run/results/m1.json", killed1);

    let ptr = "probatio:.probatio/diff/run#survivors";
    let capped = read_evidence(&dir, ptr);
    assert!(capped.state == State::Inconclusive && capped.detail.contains("1 of 2"));

    wf(&dir, ".probatio/diff/run/results/m2.json", killed2);
    let p1 = &["--severity", "p1", "--finding-state", "resolved"];
    claim_ev(&dir, "p1-diff", ptr, p1);
    assert_eq!(run_cli(&dir, &["view", "--gate-keep"]).0, 0);

    let bad = r#"{"key":"abc","schemaVersion":2,"mutantsTotal":3,"mutantIds":["m1","m2"]}"#;
    wf(&dir, ".probatio/diff/plan.json", bad);
    assert_eq!(read_evidence(&dir, ptr).state, State::Inconclusive);
}

#[test]
fn c1_e2e_13_and_cb_9_tool_specific_stale_hints_and_mcp_integrity_warnings() {
    let (dir, _, tree1) = init_clean_repo("c1-e2e-13-cb9");
    wf(&dir, "r/limes.json", limes_json(&tree1));
    wf(&dir, "r/bilanx.json", bilanx_json(&tree1));
    wf(&dir, "r/certum.json", certum_json(&tree1));
    wf(&dir, "r/praxis.json", praxis_json(&tree1));

    wf(&dir, "src/lib.rs", "pub fn v() -> i32 { 2 }\n");
    git(&dir, &["add", "src/lib.rs"]);
    git(&dir, &["commit", "-q", "-m", "v2"]);

    for (id, ptr, expect) in [
        ("s-limes", "limes:r/limes.json", "rerun Limes at HEAD"),
        ("s-bilanx", "bilanx:r/bilanx.json", "rerun Bilanx at HEAD"),
        ("s-certum", "certum:r/certum.json", "rerun Certum at HEAD"),
        ("s-praxis", "praxis:r/praxis.json", "rerun Praxis at HEAD"),
    ] {
        claim_ev(&dir, id, ptr, &[]);
        let (_, out) = verdict_of(&dir, id);
        assert!(out.contains(expect) && !out.contains("chisel run"), "{out}");
    }

    let dir_cb9 = project("c1-cb9");
    init(&dir_cb9);
    wf(&dir_cb9, ".adsertio/claims/c-0001.json", "{corrupt");
    let (rc, ready_out, _) = run_cli(&dir_cb9, &["ready", "--json"]);
    assert!(rc == 1 && ready_out.contains("\"health\":\"ERROR\""));

    let replies = talk(&dir_cb9, call("adsertio_view", "{}", 1).as_bytes());
    let outer = json::parse(&replies[0]).unwrap();
    let res = outer.get("result").unwrap();
    let arr = res.get("content").unwrap().as_array().unwrap();
    let doc = json::parse(arr[0].get("text").unwrap().as_str().unwrap()).unwrap();
    assert_eq!(doc.get("counts_complete"), Some(&Value::Bool(false)));
    assert_eq!(doc.get("integrity_ok"), Some(&Value::Bool(false)));
    let warns = doc.get("warnings").and_then(Value::as_array).unwrap();
    assert!(warns
        .iter()
        .any(|w| w.as_str().unwrap_or("").contains("c-0001.json")));

    let ls_r = talk(&dir_cb9, call("adsertio_ls", "{}", 2).as_bytes());
    assert!(ls_r[0].contains("c-0001.json") && ls_r[0].contains("integrity_ok"));
}
