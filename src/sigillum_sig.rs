//! Detached OpenSSH signature verification for `sigillum:<target>#sig:<sig>`.
//!
//! Uses the account's shared signers file (`<os-home>/.config/sigillum/allowed_signers`)
//! and the system's `ssh-keygen` binary by absolute path with a cleared environment.
//! Pre-reads target, signature, and signers files in Rust before invoking `ssh-keygen`,
//! strips Windows verbatim prefixes (`\\?\`), and treats any I/O error, abnormal exit
//! code, or non-verdict failure as `State::Unreadable` (not checked) rather than
//! `State::Fail` (refuted).

use crate::fsx;
use crate::sigillum_ev::{evidence, read_capped, resolve_no_symlinks};
use crate::trust::{self, SignersState};
use crate::velum::stamp::{canonicalise, Scheme};
use crate::verdict::{Evidence, State};
use std::io::{self, Write};
use std::path::Path;
use std::process::Stdio;

const DEFAULT_NAMESPACE: &str = "sigillum";

pub(crate) fn verify_detached(
    project: &Path,
    pointer: &str,
    target_rel: &str,
    sig_rel: &str,
    explicit_signers: Option<&str>,
    signers_override: Option<&Path>,
    verifier_override: Option<&Path>,
) -> Evidence {
    verify_detached_in_namespace(
        project,
        pointer,
        target_rel,
        sig_rel,
        explicit_signers,
        DEFAULT_NAMESPACE,
        signers_override,
        verifier_override,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_detached_in_namespace(
    project: &Path,
    pointer: &str,
    target_rel: &str,
    sig_rel: &str,
    explicit_signers: Option<&str>,
    namespace: &str,
    signers_override: Option<&Path>,
    verifier_override: Option<&Path>,
) -> Evidence {
    let target_path = match resolve_no_symlinks(project, target_rel) {
        Ok(p) => p,
        Err((state, msg)) => return evidence(pointer, state, msg, None),
    };
    let sig_path = match resolve_no_symlinks(project, sig_rel) {
        Ok(p) => p,
        Err((state, msg)) => return evidence(pointer, state, msg, None),
    };
    if let Some(custom) = explicit_signers {
        let where_text = match signers_override {
            Some(p) => trust::plain_path(p).display().to_string(),
            None => trust::signers_file()
                .map(|p| trust::plain_path(&p).display().to_string())
                .unwrap_or_else(|| "~/.config/sigillum/allowed_signers".to_string()),
        };
        return evidence(
            pointer,
            State::Unreadable,
            format!(
                "per-project signers path \"@{}\" is not used; omit @<signers> to verify against your signers file ({where_text})",
                fsx::clip(custom, 80)
            ),
            None,
        );
    }

    let signers_path = match signers_override {
        Some(p) => match trust::inspect_signers_path(p) {
            SignersState::Present => trust::plain_path(p),
            SignersState::Missing => {
                return evidence(
                    pointer,
                    State::Missing,
                    format!("signers file {} does not exist", p.display()),
                    None,
                );
            }
            SignersState::Unusable(why) => {
                return evidence(pointer, State::Unreadable, why, None);
            }
        },
        None => match trust::inspect_user_signers() {
            (Some(p), SignersState::Present) => p,
            (Some(p), SignersState::Missing) => {
                return evidence(
                    pointer,
                    State::Missing,
                    format!("signers file {} does not exist", p.display()),
                    None,
                );
            }
            (_, SignersState::Unusable(why)) => {
                return evidence(pointer, State::Unreadable, why, None);
            }
            (None, _) => {
                return evidence(
                    pointer,
                    State::Unreadable,
                    "account has no home directory on record for the signers file",
                    None,
                );
            }
        },
    };

    let verifier = match verifier_override {
        Some(v) => trust::plain_path(v),
        None => match trust::system_ssh_keygen() {
            Some(v) => v,
            None => {
                return evidence(
                    pointer,
                    State::Unreadable,
                    "system ssh-keygen not found; cannot verify detached signature",
                    None,
                );
            }
        },
    };

    let mut ev = verify_via_ssh_keygen(
        pointer,
        target_rel,
        &target_path,
        sig_rel,
        &trust::plain_path(&sig_path),
        &signers_path,
        &verifier,
        namespace,
    );
    if ev.state == State::Pass {
        ev.canonical_signers = true;
    }
    ev
}

/// Only exit codes that OpenSSH `ssh-keygen` uses for normal verification
/// failures (`1`, `255`, or Windows `-1`). Signal deaths (`None`, `139`, etc.)
/// and Windows NTSTATUS crash codes (`< -1`) are always treated as verifier
/// errors (`State::Unreadable`).
fn is_normal_ssh_failure_code(code: Option<i32>) -> bool {
    matches!(code, Some(1 | 255 | -1))
}

fn has_io_or_runtime_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    [
        "couldn't read",
        "could not read",
        "unable to open",
        "couldn't open",
        "cannot open",
        "no such file",
        "permission denied",
        "broken pipe",
        "is a directory",
        "fatal error",
        "ntcreatedirectoryobject",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// True only when `ssh-keygen -Y find-principals` exited with a normal OpenSSH
/// code and reported an explicit trust/format rejection (not an I/O error or crash).
fn is_find_principals_verdict(code: Option<i32>, stderr: &str) -> bool {
    if !is_normal_ssh_failure_code(code) || has_io_or_runtime_error(stderr) {
        return false;
    }
    let lower = stderr.to_ascii_lowercase();
    [
        "no principal matched",
        "invalid format",
        "not a sshsig",
        "invalid signature",
        "corrupt",
        "unsupported",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// True only when `ssh-keygen -Y verify` exited with a normal OpenSSH code and
/// reported an explicit signature/namespace/validity rejection (not an I/O error or crash).
fn is_verify_verdict(code: Option<i32>, stderr: &str) -> bool {
    if !is_normal_ssh_failure_code(code) || has_io_or_runtime_error(stderr) {
        return false;
    }
    let lower = stderr.to_ascii_lowercase();
    [
        "incorrect signature",
        "signature verification failed",
        "could not verify signature",
        "invalid signature",
        "invalid format",
        "wrong namespace",
        "namespace",
        "not valid",
        "expired",
        "not yet valid",
        "no principal",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

#[allow(clippy::too_many_arguments)]
fn verify_via_ssh_keygen(
    pointer: &str,
    target_rel: &str,
    target_path: &Path,
    sig_rel: &str,
    sig_path: &Path,
    signers_path: &Path,
    verifier: &Path,
    namespace: &str,
) -> Evidence {
    let raw = match read_capped(target_path, target_rel) {
        Ok(b) => b,
        Err((state, msg)) => return evidence(pointer, state, msg, None),
    };
    // Pre-read signature and signers files in Rust so locked or unreadable
    // files always surface as State::Unreadable before invoking ssh-keygen.
    if let Err((state, msg)) = read_capped(sig_path, sig_rel) {
        return evidence(pointer, state, msg, None);
    }
    if let Err((state, msg)) = read_capped(signers_path, "signers file") {
        return evidence(pointer, state, msg, None);
    }
    let canon = match canonicalise(&raw, Scheme::C1) {
        Ok(c) => c,
        Err(e) => {
            return evidence(
                pointer,
                State::Unreadable,
                format!("{target_rel}: {e}"),
                None,
            )
        }
    };
    let find = match trust::verifier_command(verifier)
        .args(["-Y", "find-principals", "-f"])
        .arg(signers_path)
        .arg("-s")
        .arg(sig_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(o) => o,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return evidence(
                pointer,
                State::Unreadable,
                format!(
                    "ssh-keygen not found at {}; cannot verify detached signature",
                    verifier.display()
                ),
                None,
            );
        }
        Err(e) => {
            return evidence(
                pointer,
                State::Unreadable,
                format!("failed to run ssh-keygen: {e}"),
                None,
            );
        }
    };
    if !find.status.success() {
        let stderr = String::from_utf8_lossy(&find.stderr);
        let stdout = String::from_utf8_lossy(&find.stdout);
        if !is_find_principals_verdict(find.status.code(), &stderr) {
            let reason = first_line(&stderr)
                .or_else(|| first_line(&stdout))
                .unwrap_or_else(|| format!("ssh-keygen exited with {:?}", find.status.code()));
            return evidence(
                pointer,
                State::Unreadable,
                format!("could not check signature on {target_rel}: {reason}"),
                None,
            );
        }
        return evidence(
            pointer,
            State::Fail,
            format!("signer not trusted by {}", signers_path.display()),
            None,
        );
    }
    let candidates: Vec<String> = String::from_utf8_lossy(&find.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    if candidates.is_empty() {
        return evidence(
            pointer,
            State::Fail,
            format!("signer not trusted by {}", signers_path.display()),
            None,
        );
    }
    let mut last_err = String::from("signature verification failed");
    for candidate in &candidates {
        let mut child = match trust::verifier_command(verifier)
            .args(["-Y", "verify", "-f"])
            .arg(signers_path)
            .arg("-I")
            .arg(candidate)
            .arg("-n")
            .arg(namespace)
            .arg("-s")
            .arg(sig_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                return evidence(
                    pointer,
                    State::Unreadable,
                    format!("failed to run ssh-keygen: {e}"),
                    None,
                );
            }
        };
        let write_err = {
            let mut stdin = child.stdin.take().expect("piped stdin");
            match stdin.write_all(&canon) {
                Ok(()) => None,
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => None,
                Err(e) => Some(e),
            }
        };
        let out = match child.wait_with_output() {
            Ok(o) => o,
            Err(e) => {
                return evidence(
                    pointer,
                    State::Unreadable,
                    format!("failed to wait for ssh-keygen: {e}"),
                    None,
                );
            }
        };
        if let Some(e) = write_err {
            return evidence(
                pointer,
                State::Unreadable,
                format!("failed to write payload to ssh-keygen: {e}"),
                None,
            );
        }
        if out.status.success() {
            return evidence(
                pointer,
                State::Pass,
                format!("valid signature on {target_rel} by principal {candidate}"),
                Some(candidate.clone()),
            );
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !is_verify_verdict(out.status.code(), &stderr) {
            let reason = first_line(&stderr)
                .or_else(|| first_line(&stdout))
                .unwrap_or_else(|| format!("ssh-keygen exited with {:?}", out.status.code()));
            return evidence(
                pointer,
                State::Unreadable,
                format!("could not check signature on {target_rel}: {reason}"),
                None,
            );
        }
        if let Some(line) = first_line(&stderr) {
            last_err = line;
        }
    }
    evidence(
        pointer,
        State::Fail,
        format!("invalid signature on {target_rel}: {last_err}"),
        None,
    )
}

fn first_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| fsx::clip(l, 200))
}
