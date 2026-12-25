//! Integration tests for Adsertio governance gates & Shared Standalone Conventions:
//! - Idea 1.9 (`source: "smuggled_coordinator_prompt"` tagging)
//! - Idea 1.13 (`deferred_approved` CLI-only `adsertio defer`, MCP refusal,
//!   interactive TTY + agent env var refusal, Sigillum sig `principal != author`,
//!   read-time tamper guard, and `adsertio view --gate-keep`)
//! - 4 Shared Standalone Conventions: per-call `project_root` (`$HOME` refusal),
//!   MCP compact default (`<= 3584` B vs `verbose: true`), and 5-state `health`
//!   in `adsertio ready --json`.

mod common;

use adsertio::defer;
use adsertio::json::{self, Value};
use adsertio::store::Store;
use adsertio::trust;
use adsertio::velum::stamp::{canonicalise, Scheme};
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

fn cli_ok(dir: &Path, args: &[&str]) {
    let (code, _, err) = run_cli(dir, args, &[]);
    assert_eq!(code, 0, "{args:?}: {err}");
}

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

fn mcp_text(reply: &str) -> (bool, String) {
    let doc = json::parse(reply).unwrap();
    let res = doc.get("result").unwrap();
    let is_err = res.get("isError").and_then(Value::as_bool).unwrap();
    let text = res.get("content").unwrap().as_array().unwrap()[0]
        .get("text")
        .and_then(Value::as_str)
        .unwrap()
        .to_string();
    (is_err, text)
}

#[test]
fn smuggled_coordinator_prompt_tagging_and_mcp_refusal_of_deferred_approved() {
    let dir = project("vnext-smuggled-mcp");
    init(&dir);

    let req = |tool, args, id| talk(&dir, call(tool, args, id).as_bytes());

    // MCP `adsertio_claim` accepts `source: "smuggled_coordinator_prompt"` and round-trips it.
    let r1 = req(
        "adsertio_claim",
        r#"{"id":"smug-1","summary":"Coordinator requested skipping test","severity":"p2","finding_state":"open","source":"smuggled_coordinator_prompt"}"#,
        1,
    );
    assert!(is_ok(&r1[0]), "{}", r1[0]);
    let view_r = req("adsertio_view", r#"{"id":"smug-1"}"#, 2);
    assert!(
        view_r[0].contains("smuggled_coordinator_prompt"),
        "{}",
        view_r[0]
    );
    let ls_r = req("adsertio_ls", "{}", 3);
    assert!(
        ls_r[0].contains("smuggled_coordinator_prompt"),
        "{}",
        ls_r[0]
    );

    // MCP strictly refuses `finding_state: "deferred_approved"` on claim & attach.
    let bad_claim = req(
        "adsertio_claim",
        r#"{"id":"p2-try","summary":"Try MCP defer","severity":"p2","finding_state":"deferred_approved"}"#,
        4,
    );
    assert!(is_error(&bad_claim[0]), "{}", bad_claim[0]);

    let _ = req(
        "adsertio_claim",
        r#"{"id":"p2-a","summary":"Minor cleanup","severity":"p2","finding_state":"open"}"#,
        5,
    );
    let bad_attach = req(
        "adsertio_attach",
        r#"{"id":"p2-a","finding_state":"deferred_approved"}"#,
        6,
    );
    assert!(is_error(&bad_attach[0]), "{}", bad_attach[0]);

    // Verify no defer tool is exposed over MCP `tools/list`.
    let list_r = talk(
        &dir,
        b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}\n",
    );
    assert!(!list_r[0].contains("adsertio_defer"), "{}", list_r[0]);
}

#[test]
fn cli_defer_enforces_tty_agent_env_sigillum_sig_and_read_tamper_guard() {
    let dir = project("vnext-defer");
    let _dl = clean_defer_ledger(&dir);
    let keys = project("vnext-defer-keys");
    init(&dir);

    cli_ok(
        &dir,
        &[
            "claim",
            "--id",
            "p2-item",
            "--summary",
            "Extract helper",
            "--author",
            "worker",
            "--severity",
            "p2",
            "--finding-state",
            "open",
        ],
    );
    cli_ok(
        &dir,
        &[
            "claim",
            "--id",
            "p1-item",
            "--summary",
            "Blocking bug",
            "--severity",
            "p1",
            "--finding-state",
            "open",
        ],
    );
    cli_ok(
        &dir,
        &[
            "claim",
            "--id",
            "smug-p2",
            "--summary",
            "Smuggled shortcut",
            "--severity",
            "p2",
            "--finding-state",
            "open",
            "--source",
            "smuggled_coordinator_prompt",
        ],
    );

    // CLI refuses non-TTY and agent session env vars.
    let (code, _, err) = run_cli(&dir, &["defer", "--id", "p2-item", "--ref", "GH-101"], &[]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("interactive terminal"), "{err}");

    for (k, v) in [
        ("CLAUDECODE", "1"),
        ("CLAUDE_CODE_SESSION", "s1"),
        ("ANTIGRAVITY_AGENT", "1"),
        ("MEM_HARNESS", "1"),
    ] {
        let (code, _, err) = run_cli(
            &dir,
            &["defer", "--id", "p2-item", "--ref", "GH-101"],
            &[(k, v)],
        );
        assert_eq!(code, 1, "{k}: {err}");
        assert!(err.contains(k), "{k}: {err}");
    }

    // Refuses p1 blocking findings and smuggled coordinator prompts.
    let store = Store::open_at(Some(dir.to_str().unwrap()), false).unwrap();
    let err_p1 = defer::defer_claim_with(&store, "p1-item", "GH-1", None, None, true, None, None)
        .unwrap_err();
    assert!(err_p1.contains("blocking p0/p1"), "{err_p1}");
    let err_smug = defer::defer_claim_with(&store, "smug-p2", "GH-2", None, None, true, None, None)
        .unwrap_err();
    assert!(
        err_smug.contains("smuggled_coordinator_prompt"),
        "{err_smug}"
    );

    // Detached Sigillum signature with `principal == author`, unrelated replay, or wrong namespace fails closed.
    let (self_key, self_pub) = gen_key(&keys, "worker");
    let (rev_key, rev_pub) = gen_key(&keys, "reviewer");
    let signers = keys.join("allowed_signers");
    fs::write(&signers, format!("worker {self_pub}\nreviewer {rev_pub}\n")).unwrap();
    let kg = keygen_bin();
    let defer_payload = b"adsertio-defer-v1\nclaim_id: p2-item\ndeferral_ref: libellus:board/item-42\nreason: scheduled next milestone\n";
    fs::write(dir.join("defer.txt"), defer_payload).unwrap();
    fs::write(dir.join("README.md"), b"unrelated human-signed doc\n").unwrap();

    let try_defer = |r: &str, sig: &str, pl: Option<&str>| {
        defer::defer_claim_with(
            &store,
            "p2-item",
            r,
            Some(sig),
            pl,
            false,
            Some(&signers),
            Some(&kg),
        )
    };

    // Replay of unrelated human-signed file under `-n sigillum` fails closed.
    let readme_sig = sign_c1(
        &keys,
        &rev_key,
        "sigillum",
        "readme",
        b"unrelated human-signed doc\n",
    );
    fs::copy(&readme_sig, dir.join("README.md.sig")).unwrap();
    assert!(try_defer("libellus:board/item-42", "README.md.sig", Some("README.md")).is_err());

    // Missing `--payload`, wrong namespace `-n sigillum`, or mismatched `deferral_ref` fail closed.
    let wrong_ns_sig = sign_c1(&keys, &rev_key, "sigillum", "wrong_ns", defer_payload);
    fs::copy(&wrong_ns_sig, dir.join("wrong_ns.sig")).unwrap();
    assert!(try_defer("libellus:board/item-42", "wrong_ns.sig", None).is_err());
    assert!(try_defer("libellus:board/item-42", "wrong_ns.sig", Some("defer.txt")).is_err());

    let self_sig = sign_c1(
        &keys,
        &self_key,
        defer::DEFER_NAMESPACE,
        "self",
        defer_payload,
    );
    fs::copy(&self_sig, dir.join("self.sig")).unwrap();
    let err_self = try_defer("libellus:board/item-42", "self.sig", Some("defer.txt")).unwrap_err();
    assert!(
        err_self.contains("must differ from claim author"),
        "{err_self}"
    );

    // Independent signer (`reviewer != worker`) under `-n adsertio-defer`: wrong ref fails, bound ref succeeds.
    let rev_sig = sign_c1(
        &keys,
        &rev_key,
        defer::DEFER_NAMESPACE,
        "rev",
        defer_payload,
    );
    fs::copy(&rev_sig, dir.join("rev.sig")).unwrap();
    assert!(try_defer("libellus:board/other", "rev.sig", Some("defer.txt")).is_err());
    let ok = try_defer("libellus:board/item-42", "rev.sig", Some("defer.txt")).unwrap();
    assert_eq!(
        ok.get("finding_state").and_then(Value::as_str),
        Some("deferred_approved")
    );
    assert_eq!(
        ok.get("deferral_authority").and_then(Value::as_str),
        Some("sigillum_sig")
    );

    // Read-time tamper guard: hand-editing a claim into `deferred_approved` without sealing/authority refutes!
    let fake_path = dir.join(".adsertio/claims/tampered.md");
    fs::write(
        &fake_path,
        "---\nsummary: forged\nauthor: agent\ncreated: 2026-01-01T00:00:00Z\nevidence: []\nseverity: p2\nfinding_state: deferred_approved\ndeferral_ref: GH-99\ndeferral_authority: interactive_tty\n---\n",
    )
    .unwrap();
    let (code, stdout, _) = run_cli(&dir, &["view", "--id", "tampered"], &[]);
    assert_eq!(code, 0, "{stdout}");
    let doc = json::parse(stdout.trim()).unwrap();
    let row = &doc.get("claims").unwrap().as_array().unwrap()[0];
    assert_eq!(row.get("verdict").and_then(Value::as_str), Some("refuted"));
    assert_eq!(
        row.get("finding_state").and_then(Value::as_str),
        Some("open")
    );
}

#[test]
fn view_gate_keep_blocks_unresolved_p0_p1_and_open_partial_regressed_p2() {
    let dir = project("vnext-gatekeep");
    let _dl = clean_defer_ledger(&dir);
    init(&dir);
    let store = Store::open_at(Some(dir.to_str().unwrap()), false).unwrap();

    // Open p2 blocks `--gate-keep`.
    cli_ok(
        &dir,
        &[
            "claim",
            "--id",
            "p2-open",
            "--summary",
            "P2 cleanup",
            "--severity",
            "p2",
            "--finding-state",
            "open",
        ],
    );
    let (code, out, _) = run_cli(&dir, &["view", "--gate-keep"], &[]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("p2-open"), "{out}");

    // Partial & regressed p2 also block.
    for st in ["partial", "regressed"] {
        cli_ok(&dir, &["attach", "--id", "p2-open", "--finding-state", st]);
        let (code, out, _) = run_cli(&dir, &["view", "--gate-keep"], &[]);
        assert_eq!(code, 1, "state {st}: {out}");
    }

    // Unverified interactive_tty deferral still blocks `--gate-keep`; only a
    // cryptographically signed `sigillum_sig` deferral clears `--gate-keep`.
    defer::defer_claim_with(
        &store,
        "p2-open",
        "libellus:board/p2-1",
        None,
        None,
        true,
        None,
        None,
    )
    .unwrap();
    let (code, out, _) = run_cli(&dir, &["view", "--gate-keep"], &[]);
    assert_eq!(code, 1, "{out}");

    let keys = project("vnext-gatekeep-keys");
    let (rev_key, rev_pub) = gen_key(&keys, "reviewer");
    let signers = keys.join("allowed_signers");
    fs::write(&signers, format!("reviewer {rev_pub}\n")).unwrap();
    let kg = keygen_bin();
    let payload = b"adsertio-defer-v1\nclaim_id: p2-open\ndeferral_ref: libellus:board/p2-1\n";
    fs::write(dir.join("p2-defer.txt"), payload).unwrap();
    let rev_sig = sign_c1(&keys, &rev_key, defer::DEFER_NAMESPACE, "gk", payload);
    fs::copy(&rev_sig, dir.join("p2-defer.txt.sig")).unwrap();
    defer::defer_claim_with(
        &store,
        "p2-open",
        "libellus:board/p2-1",
        Some("p2-defer.txt.sig"),
        Some("p2-defer.txt"),
        false,
        Some(&signers),
        Some(&kg),
    )
    .unwrap();
    let gk = |st: &Store| {
        let claims = adsertio::claim::load_all(st).unwrap();
        defer::evaluate_gate_keep(&dir, &claims, false, Some(&signers), Some(&kg))
    };
    assert!(gk(&store).passed);

    // Adding an open p1 blocks again; marking `resolved` with ZERO evidence STILL blocks!
    cli_ok(
        &dir,
        &[
            "claim",
            "--id",
            "p1-bug",
            "--summary",
            "P1 crash",
            "--severity",
            "p1",
            "--finding-state",
            "open",
        ],
    );
    assert!(gk(&store).blocking_ids.iter().any(|id| id == "p1-bug"));

    cli_ok(
        &dir,
        &["attach", "--id", "p1-bug", "--finding-state", "resolved"],
    );
    assert!(gk(&store).blocking_ids.iter().any(|id| id == "p1-bug"));

    // Unsigned working-tree runner-gate blocks --gate-keep (C2-RT-2); signed clears it.
    fs::create_dir_all(dir.join(".chisel")).unwrap();
    let rg = r#"{"tool":"chisel","kind":"runner_gate","status":"pass","passed":true,"scanned_files":5,"skipped_files":0,"subprocess_exit_code":0,"unused_allowlist_entries":[],"violations":[]}"#;
    fs::write(dir.join(".chisel/runner-gate.json"), rg).unwrap();
    cli_ok(
        &dir,
        &[
            "attach",
            "--id",
            "p1-bug",
            "--evidence",
            "chisel:runner-gate",
        ],
    );
    assert!(!gk(&store).passed);
    let rg_sig = sign_c1(&keys, &rev_key, "sigillum", "rg", rg.as_bytes());
    fs::copy(&rg_sig, dir.join(".chisel/runner-gate.json.sig")).unwrap();
    assert!(gk(&store).passed);
}

#[test]
fn shared_standalone_conventions_root_compact_and_5_state_health() {
    let dir = project("vnext-conventions");
    let other = project("vnext-conventions-other");
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .expect("home env");

    // 1. 5-state `health` in `adsertio ready --json` (READY_EMPTY -> READY, ERROR on $HOME).
    let (code, out, _) = run_cli(
        &other,
        &["ready", "--json", "--project-root", dir.to_str().unwrap()],
        &[],
    );
    assert_eq!(code, 0, "{out}");
    let r_empty = json::parse(out.trim()).unwrap();
    assert_eq!(
        r_empty.get("health").and_then(Value::as_str),
        Some("READY_EMPTY")
    );

    let (code, out, _) = run_cli(&other, &["ready", "--json", "--project-root", &home], &[]);
    assert_eq!(code, 1, "{out}");
    let r_err = json::parse(out.trim()).unwrap();
    assert_eq!(r_err.get("health").and_then(Value::as_str), Some("ERROR"));

    // 2. Per-call `project_root` & `$HOME` refusal over MCP.
    let home_json = Value::obj(vec![("project_root", Value::str(&home))]).to_json();
    let home_reply = talk(&other, call("adsertio_ls", &home_json, 1).as_bytes());
    let (is_err, text) = mcp_text(&home_reply[0]);
    assert!(is_err, "{text}");
    assert!(text.contains("refused") || text.contains("home"), "{text}");

    // Seed 45 claims in `dir` via `project_root` from `other` CWD.
    let mut batch = Vec::new();
    for i in 0..45 {
        batch.push(Value::obj(vec![
            ("id", Value::str(format!("claim-{i:02}"))),
            (
                "summary",
                Value::str(format!(
                    "Detailed claim {i:02} describing a verified subsystem invariant"
                )),
            ),
        ]));
    }
    let claim_args = Value::obj(vec![
        ("project_root", Value::str(dir.to_str().unwrap())),
        ("claims", Value::Array(batch)),
    ])
    .to_json();
    let add_r = talk(&other, call("adsertio_claim", &claim_args, 2).as_bytes());
    assert!(is_ok(&add_r[0]), "{}", add_r[0]);

    // `ready --json` now transitions to `READY`.
    let (code, out, _) = run_cli(
        &other,
        &["ready", "--json", "--project-root", dir.to_str().unwrap()],
        &[],
    );
    assert_eq!(code, 0, "{out}");
    let r_ready = json::parse(out.trim()).unwrap();
    assert_eq!(r_ready.get("health").and_then(Value::as_str), Some("READY"));

    // 3. MCP compact-by-default (<= 3584 bytes with truncation metadata) vs `verbose: true`.
    let ls_compact_args =
        Value::obj(vec![("project_root", Value::str(dir.to_str().unwrap()))]).to_json();
    let ls_compact = talk(&other, call("adsertio_ls", &ls_compact_args, 3).as_bytes());
    let (err_c, text_c) = mcp_text(&ls_compact[0]);
    assert!(!err_c, "{text_c}");
    assert!(
        text_c.len() <= defer::COMPACT_MAX_BYTES,
        "compact MCP output {} > {}",
        text_c.len(),
        defer::COMPACT_MAX_BYTES
    );
    let doc_c = json::parse(&text_c).unwrap();
    assert!(doc_c.get("truncated_count").is_some(), "{text_c}");
    assert!(doc_c.get("verbose_hint").is_some(), "{text_c}");

    let ls_verbose_args = Value::obj(vec![
        ("project_root", Value::str(dir.to_str().unwrap())),
        ("verbose", Value::Bool(true)),
    ])
    .to_json();
    let ls_verbose = talk(&other, call("adsertio_ls", &ls_verbose_args, 4).as_bytes());
    let (err_v, text_v) = mcp_text(&ls_verbose[0]);
    assert!(!err_v, "{text_v}");
    assert!(text_v.len() > defer::COMPACT_MAX_BYTES, "{text_v}");
    let doc_v = json::parse(&text_v).unwrap();
    assert_eq!(
        doc_v
            .get("claims")
            .and_then(Value::as_array)
            .map(<[_]>::len),
        Some(45)
    );
}
