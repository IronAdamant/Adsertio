#![allow(dead_code)]
//! Shared test helpers for the `tests/section2*.rs` integration suites.

use adsertio::json::{self, Value};
use adsertio::trust;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::{project, CLI, SERVER};

pub fn cli_out(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(CLI)
        .args(args)
        .current_dir(dir)
        .env_remove("ADSERTIO_DIR")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

pub fn cli_env(dir: &Path, args: &[&str], key: &str, val: &str) -> (i32, String, String) {
    let out = Command::new(CLI)
        .args(args)
        .current_dir(dir)
        .env_remove("ADSERTIO_DIR")
        .env(key, val)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

pub fn talk_env(dir: &Path, input: &[u8], key: &str, val: &str) -> Vec<String> {
    let mut child = Command::new(SERVER)
        .current_dir(dir)
        .env_remove("ADSERTIO_DIR")
        .env(key, val)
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

pub fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

pub fn git_repo(name: &str) -> PathBuf {
    let dir = project(name);
    git(&dir, &["init", "-q"]);
    for (k, v) in [
        ("user.email", "test@example.com"),
        ("user.name", "Test"),
        ("core.autocrlf", "false"),
        ("commit.gpgsign", "false"),
    ] {
        git(&dir, &["config", k, v]);
    }
    dir
}

pub fn parse_view_first(stdout: &str) -> Value {
    let doc = json::parse(stdout.trim()).unwrap_or_else(|e| panic!("bad json ({e}): {stdout}"));
    doc.get("claims")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or_else(|| panic!("no claims in {stdout}"))
}

pub fn keygen_bin() -> PathBuf {
    trust::system_ssh_keygen().expect("system ssh-keygen must be installed")
}

pub fn make_ssh_keypair(dir: &Path, name: &str) -> (PathBuf, String) {
    let key_path = dir.join(name);
    let out = Command::new(keygen_bin())
        .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
        .arg(&key_path)
        .output()
        .expect("ssh-keygen must be installed");
    assert!(
        out.status.success(),
        "ssh-keygen keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pub_key = fs::read_to_string(dir.join(format!("{name}.pub")))
        .unwrap()
        .trim()
        .to_string();
    (key_path, pub_key)
}

pub fn ssh_sign(key_path: &Path, target: &Path, namespace: &str) -> PathBuf {
    let out = Command::new(keygen_bin())
        .args(["-Y", "sign", "-f"])
        .arg(key_path)
        .args(["-n", namespace])
        .arg(target)
        .output()
        .expect("ssh-keygen sign");
    assert!(
        out.status.success(),
        "ssh-keygen sign failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut sig_name = target.as_os_str().to_os_string();
    sig_name.push(".sig");
    PathBuf::from(sig_name)
}
