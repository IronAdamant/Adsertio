#![allow(dead_code)]
pub mod section2_helpers;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const SERVER: &str = env!("CARGO_BIN_EXE_adsertio-mcp");
pub const CLI: &str = env!("CARGO_BIN_EXE_adsertio");

pub fn project(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("adsertio-it-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

pub fn init(dir: &Path) {
    let out = Command::new(CLI)
        .arg("init")
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Send raw bytes to the MCP server (one or more lines), close stdin, and
/// return each reply line parsed loosely as text.
pub fn talk(dir: &Path, input: &[u8]) -> Vec<String> {
    let mut child = Command::new(SERVER)
        .current_dir(dir)
        .env_remove("ADSERTIO_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let data = input.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&data);
    });
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(out.status.success(), "server exited with {:?}", out.status);
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(String::from)
        .collect()
}

pub fn call(name: &str, args: &str, id: u32) -> String {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"tools/call\",\"params\":{{\"name\":\"{name}\",\"arguments\":{args}}}}}\n")
}

/// Write a claim file directly, as stored data that `adsertio_claim` would
/// refuse (a pointer whose selector has the wrong shape) can still hold it.
pub fn write_claim(dir: &Path, id: &str, evidence: &[&str]) {
    let path = dir.join(".adsertio/claims").join(format!("{id}.md"));
    let plain = format!(
        "---\nsummary: {id}\nauthor: main\ncreated: 2026-01-01T00:00:00Z\nevidence: [{}]\n---\n",
        evidence.join(", ")
    );
    let stamp = adsertio::claim::c1_stamp(&plain);
    let text = format!(
        "---\nsummary: {id}\nauthor: main\ncreated: 2026-01-01T00:00:00Z\nevidence: [{}]\nstamp: {stamp}\n---\n",
        evidence.join(", ")
    );
    std::fs::write(path, text).unwrap();
}

pub fn is_error(reply: &str) -> bool {
    reply.contains("\"isError\":true")
}

pub fn is_ok(reply: &str) -> bool {
    reply.contains("\"isError\":false")
}

/// RAII guard removing this test repository's OS-home external deferral ledger
/// on drop so `cargo test` leaves zero orphan `.jsonl` files in the user profile.
pub struct DeferLedgerGuard(Option<PathBuf>);

impl Drop for DeferLedgerGuard {
    fn drop(&mut self) {
        if let Some(p) = &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

pub fn clean_defer_ledger(dir: &Path) -> DeferLedgerGuard {
    DeferLedgerGuard(adsertio::defer_ledger::external_deferral_ledger_path(dir).ok())
}

pub fn strays(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    fn walk(d: &Path, out: &mut Vec<String>) {
        if let Ok(rd) = std::fs::read_dir(d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.file_name().unwrap().to_string_lossy().contains(".tmp-") {
                    out.push(p.display().to_string());
                }
            }
        }
    }
    walk(dir, &mut out);
    out
}
