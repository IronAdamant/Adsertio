//! Meta-Adversarial Review #2 regression tests for Adsertio:
//! `MR2-S-2`, `MR2-S-3` + `MR2-L-9`, `MR2-S-5`, `MR2-S-6`, `MR2-S-7`,
//! `MR2-S-8` + `MR2-S-15`, `MR2-S-10`, `MR2-S-14`.

mod common;

use adsertio::claim;
use adsertio::defer;
use adsertio::defer_ledger;
use adsertio::git_exec;
use adsertio::json::{self, Value};
use adsertio::redact;
use adsertio::repo_id::repo_identity;
use adsertio::store::Store;
use adsertio::trust;
use adsertio::velum::crypto;
use adsertio::velum::stamp::{canonicalise, hash, Scheme};
use adsertio::verdict::{read_evidence, read_evidence_with, Evidence, State};
use common::section2_helpers::{git, git_repo, keygen_bin, make_ssh_keypair, parse_view_first};
use common::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct UnsetEnv(&'static str);
impl Drop for UnsetEnv {
    fn drop(&mut self) {
        std::env::remove_var(self.0);
    }
}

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
        assert!(out.status.success(), "{out:?}");
        wf(
            dst,
            rel,
            fs::read(self.dir.join(format!("{stem}.canon.sig"))).unwrap(),
        );
    }

    fn ev(&self, dir: &Path, ptr: &str) -> Evidence {
        read_evidence_with(dir, ptr, Some(&self.file), Some(&keygen_bin()))
    }

    fn gate(&self, dir: &Path) -> bool {
        let st = Store::open_at(Some(dir.to_str().unwrap()), false).unwrap();
        let cs = claim::load_all(&st).unwrap();
        let kg = keygen_bin();
        defer::evaluate_gate_keep(dir, &cs, false, Some(&self.file), Some(&kg)).passed
    }

    fn defer_p2(
        &self,
        dir: &Path,
        id: &str,
        r: &str,
        sig: &str,
        pl: &str,
    ) -> Result<Value, String> {
        let st = Store::open_at(Some(dir.to_str().unwrap()), false).unwrap();
        let kg = keygen_bin();
        defer::defer_claim_with(
            &st,
            id,
            r,
            Some(sig),
            Some(pl),
            false,
            Some(&self.file),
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

fn cli(dir: &Path, args: &[&str]) -> (i32, String) {
    let out = Command::new(CLI)
        .current_dir(dir)
        .args(args)
        .env_remove("ADSERTIO_DIR")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

fn init_repo(name: &str) -> PathBuf {
    let dir = git_repo(name);
    wf(&dir, "src/lib.rs", "pub fn v() -> i32 { 1 }\n");
    git(&dir, &["add", "src/lib.rs"]);
    git(&dir, &["commit", "-q", "-m", name]);
    init(&dir);
    dir
}

fn sigillum_ext_ledger(repo: &Path) -> PathBuf {
    let key = crypto::sha256_hex(repo_identity(repo).as_bytes());
    let home = trust::os_home_dir().expect("os home");
    #[cfg(windows)]
    let dir = trust::plain_path(&home).join("AppData/Local/sigillum/applied-unlocks");
    #[cfg(not(windows))]
    let dir = home.join(".local/state/sigillum/applied-unlocks");
    dir.join(format!("{key}.jsonl"))
}

fn make_dir_link(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    {
        Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

#[test]
fn mr2_s2_and_l9_certum_post_apply_manifest_and_external_sigillum_replay_ledger() {
    let dir = init_repo("mr2-s2-l9");
    let sig = Signer::new("mr2-s2-keys");
    let ext_sig = sigillum_ext_ledger(&dir);
    let _clean = Cleanup(ext_sig.clone());

    let (before_b, after_b) = (
        b"#[ensures(x > 0)]\npub fn f(x: i32) -> i32 { x }\n",
        b"#[ensures(x >= 0)]\npub fn f(x: i32) -> i32 { x }\n",
    );
    wf(&dir, "src/auth.rs", before_b);
    git(&dir, &["add", "src/auth.rs"]);
    git(&dir, &["commit", "-q", "-m", "base"]);
    wf(&dir, "src/auth.rs", after_b);
    git(&dir, &["add", "src/auth.rs"]);
    git(&dir, &["commit", "-q", "-m", "relax"]);

    let rid = repo_identity(&dir);
    let (bst, ast) = (
        hash(before_b, Scheme::C1).unwrap(),
        hash(after_b, Scheme::C1).unwrap(),
    );
    let m_pre = format!("# sigillum-spec-lock-v1\n# repo-id: {rid}\n{bst}  src/auth.rs\n");
    let mb1 = hash(m_pre.as_bytes(), Scheme::C1).unwrap();
    let uv2 = format!("spec-unlock-v2\nrepo_id: {rid}\nmanifest_before: {mb1}\naction: modify\npath: src/auth.rs\nbefore: {bst}\nafter: {ast}\nreason: approved\n");
    let tok_digest = hash(uv2.as_bytes(), Scheme::C1).unwrap().to_string();
    wf(&dir, "r/u.unlock", &uv2);
    sig.sign(
        "sigillum-spec-lock",
        "u2",
        uv2.as_bytes(),
        &dir,
        "r/u.unlock.sig",
    );
    let rcpt = r#"{"tool":"certum","contract_guard":"unlocked_by_sigillum","sigillum_unlock":{"payload":"r/u.unlock","sig":"r/u.unlock.sig"},"assumed_sites":[],"goals":[{"goal_id":"g1","file":"src/auth.rs","status":"proved"}]}"#;
    wf(&dir, "r/c.json", rcpt);

    // 1. Post-apply manifest (`locked == after`) + both ledgers -> PASS!
    let m_post = format!("# sigillum-spec-lock-v1\n# repo-id: {rid}\n{ast}  src/auth.rs\n");
    wf(&dir, ".sigillum/spec-lock.manifest", &m_post);
    let row = format!(
        "{{\"digest\":\"{tok_digest}\",\"action\":\"modify\",\"path\":\"src/auth.rs\",\"repo_id\":\"{rid}\"}}\n"
    );
    wf(&dir, ".sigillum/applied-unlocks.jsonl", &row);
    fs::create_dir_all(ext_sig.parent().unwrap()).unwrap();
    fs::write(&ext_sig, &row).unwrap();
    assert_eq!(sig.ev(&dir, "certum:r/c.json").state, State::Pass);

    // 2. Forged rotated post-apply manifest -> FAIL CLOSED!
    wf(
        &dir,
        ".sigillum/spec-lock.manifest",
        format!("# sigillum-spec-lock-v1\n# repo-id: {rid}\n# rotated\n{ast}  src/auth.rs\n"),
    );
    let bad = sig.ev(&dir, "certum:r/c.json");
    assert!(bad.state == State::Fail && bad.detail.contains("manifest_before"));

    // 3. MR2-L-9: Deleting `.sigillum/` still fails closed via OS-home external ledger!
    fs::remove_dir_all(dir.join(".sigillum")).unwrap();
    let del = sig.ev(&dir, "certum:r/c.json");
    assert!(del.state == State::Fail && del.detail.contains("already applied"));

    // 4. Superseded token in external ledger -> FAIL CLOSED!
    wf(&dir, ".sigillum/spec-lock.manifest", &m_post);
    wf(&dir, ".sigillum/applied-unlocks.jsonl", &row);
    let sup = format!(
        "{row}{{\"digest\":\"sha256-c1:0000000000000000000000000000000000000000000000000000000000000000\",\"action\":\"modify\",\"path\":\"src/auth.rs\",\"repo_id\":\"{rid}\"}}\n"
    );
    fs::write(&ext_sig, sup).unwrap();
    let srep = sig.ev(&dir, "certum:r/c.json");
    assert!(srep.state == State::Fail && srep.detail.contains("superseded"));

    // 5. Post-apply Delete manifest (entry absent) backed by git HEAD -> PASS!
    let _ = fs::remove_file(&ext_sig);
    let _ = fs::remove_file(dir.join(".sigillum/applied-unlocks.jsonl"));
    let old_b = b"pub fn old() {}\n";
    let ost = hash(old_b, Scheme::C1).unwrap();
    let kst = hash(b"pub fn v() -> i32 { 1 }\n", Scheme::C1).unwrap();
    wf(&dir, "src/old.rs", old_b);
    git(&dir, &["add", "src/old.rs"]);
    git(&dir, &["commit", "-q", "-m", "add old"]);
    fs::remove_file(dir.join("src/old.rs")).unwrap();
    let mb_del = hash(
        format!(
            "# sigillum-spec-lock-v1\n# repo-id: {rid}\n{kst}  src/lib.rs\n{ost}  src/old.rs\n"
        )
        .as_bytes(),
        Scheme::C1,
    )
    .unwrap();
    wf(
        &dir,
        ".sigillum/spec-lock.manifest",
        format!("# sigillum-spec-lock-v1\n# repo-id: {rid}\n{kst}  src/lib.rs\n"),
    );
    let u_del = format!("spec-unlock-v2\nrepo_id: {rid}\nmanifest_before: {mb_del}\naction: delete\npath: src/old.rs\nbefore: {ost}\nafter: NONE\nreason: retire\n");
    wf(&dir, "r/del.unlock", &u_del);
    sig.sign(
        "sigillum-spec-lock",
        "udel",
        u_del.as_bytes(),
        &dir,
        "r/del.unlock.sig",
    );
    wf(
        &dir,
        "r/del.json",
        r#"{"tool":"certum","contract_guard":"unlocked_by_sigillum","unlocked_file":"src/old.rs","sigillum_unlock":{"payload":"r/del.unlock","sig":"r/del.unlock.sig"},"assumed_sites":[],"goals":[{"goal_id":"g1","file":"src/lib.rs","status":"proved"}]}"#,
    );
    assert_eq!(sig.ev(&dir, "certum:r/del.json").state, State::Pass);
}

#[test]
fn mr2_s3_and_l9_external_deferral_ledger_no_shadowing_and_fail_closed() {
    let dir = init_repo("mr2-s3-l9");
    let sig = Signer::new("mr2-s3-keys");
    let ext_defer = defer_ledger::external_deferral_ledger_path(&dir).unwrap();
    let _clean = Cleanup(ext_defer.clone());
    let rid = repo_identity(&dir);

    let claim_args = [
        "claim",
        "--id",
        "p2-a",
        "--summary",
        "P2",
        "--author",
        "worker",
        "--severity",
        "p2",
        "--finding-state",
        "open",
    ];
    assert_eq!(cli(&dir, &claim_args).0, 0);
    let d1 = format!(
        "adsertio-defer-v2\nrepo_id: {rid}\nclaim_id: p2-a\ndeferral_ref: GH-1\nnonce: n1\n"
    );
    wf(&dir, "d1.txt", &d1);
    sig.sign(
        defer::DEFER_NAMESPACE,
        "d1",
        d1.as_bytes(),
        &dir,
        "d1.txt.sig",
    );
    assert!(sig
        .defer_p2(&dir, "p2-a", "GH-1", "d1.txt.sig", "d1.txt")
        .is_ok());
    assert!(ext_defer.is_file());
    assert!(sig.gate(&dir));

    let cpath = dir.join(".adsertio/claims/p2-a.md");
    let saved = fs::read(&cpath).unwrap();
    assert_eq!(
        cli(
            &dir,
            &["attach", "--id", "p2-a", "--finding-state", "regressed"]
        )
        .0,
        0
    );
    assert!(!sig.gate(&dir));

    // Empty in-repo ledger must NOT shadow OS-home external ledger.
    fs::write(&cpath, &saved).unwrap();
    wf(&dir, ".adsertio/applied-deferrals.jsonl", "");
    assert!(!sig.gate(&dir));

    // Deleting in-repo ledger still blocks replay on both view and defer.
    fs::remove_file(dir.join(".adsertio/applied-deferrals.jsonl")).unwrap();
    assert!(!sig.gate(&dir));
    assert!(sig
        .defer_p2(&dir, "p2-a", "GH-1", "d1.txt.sig", "d1.txt")
        .unwrap_err()
        .contains("replay rejected"));

    // Deleting BOTH ledgers -> active deferral with NO ledger record MUST fail closed!
    fs::remove_file(&ext_defer).unwrap();
    assert!(!sig.gate(&dir));

    // External ADSERTIO_DIR ledger is never shadowed by an empty in-repo file.
    let ext_dir = project("mr2-s3-ext-dir");
    let d1_sha = crypto::sha256_hex(&canonicalise(d1.as_bytes(), Scheme::C1).unwrap());
    let applied = format!(
        "{{\"event\":\"applied\",\"claim_id\":\"p2-a\",\"payload_sha256\":\"{d1_sha}\",\"generation\":1}}\n"
    );
    wf(&ext_dir, "applied-deferrals.jsonl", &applied);
    wf(&dir, ".adsertio/applied-deferrals.jsonl", "");
    std::env::set_var("ADSERTIO_DIR", &ext_dir);
    let _unset = UnsetEnv("ADSERTIO_DIR");
    assert!(sig.gate(&dir));
    wf(
        &ext_dir,
        "applied-deferrals.jsonl",
        format!("{applied}{{\"event\":\"reopened\",\"claim_id\":\"p2-a\",\"state\":\"regressed\",\"generation\":2}}\n"),
    );
    assert!(!sig.gate(&dir));
}

#[test]
fn mr2_s5_s6_s7_sigillum_repo_id_limes_scan_and_tool_state_alignment() {
    let dir = init_repo("mr2-s5-s6-s7");
    let sig = Signer::new("mr2-s5-keys");
    let st = hash(b"pub fn v() -> i32 { 1 }\n", Scheme::C1).unwrap();
    let m_no_rid = format!("# sigillum-spec-lock-v1\n{st}  src/lib.rs\n");
    wf(&dir, ".sigillum/spec-lock.manifest", &m_no_rid);
    sig.sign(
        "sigillum-spec-lock",
        "norid",
        m_no_rid.as_bytes(),
        &dir,
        ".sigillum/spec-lock.manifest.sig",
    );
    for ptr in ["sigillum:spec-lock", "sigillum:spec-lock#require-sig"] {
        let ev = sig.ev(&dir, ptr);
        assert!(
            ev.state == State::Fail && ev.detail.contains("repo-id"),
            "{ptr}"
        );
    }

    let tree = git(&dir, &["rev-parse", "HEAD^{tree}"]);
    let scan1 = format!(
        r#"{{"schema_version":1,"tool":"limes","git_tree":"{tree}","denominator":{{"source":"git","scanned_file_count":3,"skipped_file_count":0,"subprocess_exit_code":0}},"summary":{{"total_axioms":0,"undocumented_unsafe":0}},"axioms":[]}}"#
    );
    let scan2 = format!(
        r#"{{"schema_version":1,"tool":"limes","git_tree":"{tree}","denominator":{{"source":"git","scanned_file_count":3,"skipped_file_count":0,"subprocess_exit_code":0}},"summary":{{"total_axioms":0,"added_in_diff":0,"undocumented_unsafe":0}},"axioms":[]}}"#
    );
    let bad_diff = format!(
        r#"{{"tool":"limes","git_tree":"{tree}","denominator":{{"scanned_file_count":3,"skipped_file_count":0}},"allowlist_status":"zero_entries","ratchet_passed":false,"summary":{{"undocumented_unsafe":0,"added_in_diff":0}}}}"#
    );
    wf(&dir, "r/l1.json", &scan1);
    wf(&dir, "r/l2.json", &scan2);
    wf(&dir, "r/lbad.json", &bad_diff);
    for ptr in [
        "limes:r/l1.json",
        "limes:r/l1.json#strict",
        "limes:r/l2.json",
        "limes:r/l2.json#strict",
    ] {
        assert_eq!(read_evidence(&dir, ptr).state, State::Pass, "{ptr}");
    }
    assert_eq!(read_evidence(&dir, "limes:r/lbad.json").state, State::Fail);

    let dirs = [
        ".certum",
        ".limes",
        ".bilanx",
        ".praxis",
        ".sigillum",
        ".fabrica",
        ".legatus",
    ];
    for d in dirs {
        wf(&dir, &format!("{d}/state.json"), "{}\n");
    }
    let mut add_args = vec!["add"];
    add_args.extend_from_slice(&dirs);
    git(&dir, &add_args);
    assert_ne!(git(&dir, &["write-tree"]), tree);
    git(&dir, &["commit", "-q", "-m", "tool state only"]);
    assert_eq!(
        cli(
            &dir,
            &[
                "claim",
                "--id",
                "ts",
                "--summary",
                "t",
                "--evidence",
                "limes:r/l2.json"
            ]
        )
        .0,
        0
    );
    let (_, out) = cli(&dir, &["view", "--id", "ts"]);
    assert_eq!(
        parse_view_first(&out)
            .get("verdict")
            .and_then(Value::as_str),
        Some("verified"),
        "{out}"
    );
}

#[test]
fn mr2_s8_s10_s14_s15_utf8_gitfile_autocrlf_pem_json_and_junctions() {
    assert_eq!(
        git_exec::parse_core_autocrlf("\u{FEFF}[core]\n\tautocrlf\n").as_deref(),
        Some("true")
    );
    assert_eq!(
        git_exec::parse_core_autocrlf("\u{FEFF}[core]\n\tautocrlf = false\n").as_deref(),
        Some("false")
    );

    let fg = project("mr2-s8-git");
    wf(&fg, "cmd/git.exe", b"stub");
    wf(&fg, "etc/gitconfig", "[core]\n\tautocrlf = true\n");
    let gbin = fg.join("cmd/git.exe");

    let utf8_repo = project("mr2-s8-utf8");
    for raw in ["€€€€\n", "g€tdir: foo\n"] {
        wf(&utf8_repo, ".git", raw);
        assert_eq!(
            git_exec::resolve_system_autocrlf_for(&utf8_repo, &gbin),
            None
        );
    }

    let wt_main = init_repo("mr2-s15-wtcfg");
    let _ = Command::new(git_exec::system_git().unwrap())
        .current_dir(&wt_main)
        .args(["config", "--unset", "core.autocrlf"])
        .output();
    wf(
        &wt_main,
        ".git/config.worktree",
        "[core]\n\tautocrlf = false\n",
    );
    assert_eq!(
        git_exec::resolve_system_autocrlf_for(&wt_main, &gbin),
        Some("true")
    );
    let mut cfg = fs::read_to_string(wt_main.join(".git/config")).unwrap();
    cfg.push_str("\n[extensions]\n\tworktreeConfig = true\n");
    fs::write(wt_main.join(".git/config"), cfg).unwrap();
    assert_eq!(git_exec::resolve_system_autocrlf_for(&wt_main, &gbin), None);

    // MR2-S-10: truncated JSON-escaped PEM redacts base64 body and preserves valid JSON!
    let json_trunc = r#"{"secret":"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890ABCDEF\nSECONDLINE==","keep":"safe"}"#;
    let red = redact::redact_secrets(json_trunc);
    assert!(
        !red.contains("MIIEpAIBAAKCAQEA1234567890ABCDEF") && !red.contains("SECONDLINE"),
        "{red}"
    );
    assert!(red.contains("[REDACTED:pem_private_key]"), "{red}");
    assert_eq!(
        json::parse(&red)
            .unwrap()
            .get("keep")
            .and_then(Value::as_str),
        Some("safe")
    );

    let red_plain = redact::redact_secrets(
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA==\nNormal prose stays intact.",
    );
    assert!(
        !red_plain.contains("MIIEpAIBAAKCAQEA") && red_plain.contains("Normal prose stays intact."),
        "{red_plain}"
    );

    // MR2-S-14: NTFS directory junctions rejected in `sigillum_policy` and `sigillum_ev::walk_strict`.
    let (jroot, outside) = (project("mr2-s14"), project("mr2-s14-out"));
    wf(&outside, "spec-lock.manifest", "dummy\n");
    wf(&outside, "leak.txt", "leak\n");
    if make_dir_link(&outside, &jroot.join(".sigillum")) {
        let ev = read_evidence(&jroot, "sigillum:spec-lock");
        assert!(
            ev.state == State::Fail && ev.detail.contains("symlink"),
            "{}",
            ev.detail
        );
        let _ = fs::remove_dir(jroot.join(".sigillum"));
    }
    wf(&jroot, "a.txt", "hello\n");
    let mtxt = format!("{}  a.txt\n", hash(b"hello\n", Scheme::C1).unwrap());
    wf(&jroot, "m.txt", &mtxt);
    let mst = hash(mtxt.as_bytes(), Scheme::C1).unwrap();
    if make_dir_link(&outside, &jroot.join("linked_dir")) {
        let ev = read_evidence(&jroot, &format!("sigillum:file:m.txt@{mst}#strict"));
        assert!(
            ev.state == State::Unreadable && ev.detail.contains("symbolic link"),
            "{}",
            ev.detail
        );
        let _ = fs::remove_dir(jroot.join("linked_dir"));
    }
}
