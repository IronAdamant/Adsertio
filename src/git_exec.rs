//! Trusted read-only `git` execution isolated from caller environment
//! hijacking (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_COMMON_DIR`,
//! `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_CONFIG_*`,
//! `GIT_EXEC_PATH`, and spoofed `PATH` `git.exe`).
//!
//! Resolves the OS `git` binary strictly from fixed system locations (never
//! consulting `PATH`), strips every `GIT_*` environment variable, sanitizes
//! `PATH` to trusted OS directories, and disables system/global git configs
//! and fsmonitor hooks so hostile repositories or environments cannot spoof
//! freshness, `--staged`, P0/P1 disproof, or `--gate-keep`.

use crate::path_guard::is_symlink_or_reparse;
use crate::trust;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Locate the system `git` binary strictly from fixed trusted OS paths (never `PATH`).
pub fn system_git() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let sys_dir = trust::windows_system_dir()?;
        let drive = trust::windows_drive_prefix(&sys_dir)?;
        let candidates = [
            format!(r"{drive}\Program Files\Git\cmd\git.exe"),
            format!(r"{drive}\Program Files\Git\mingw64\bin\git.exe"),
            format!(r"{drive}\Program Files\Git\bin\git.exe"),
            format!(r"{drive}\Program Files (x86)\Git\cmd\git.exe"),
            format!(r"{drive}\Program Files (x86)\Git\bin\git.exe"),
        ];
        candidates
            .into_iter()
            .map(PathBuf::from)
            .find(|cand| is_regular_non_reparse(cand))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        const CANDIDATES: &[&str] = &[
            "/usr/bin/git",
            "/bin/git",
            "/usr/local/bin/git",
            "/opt/homebrew/bin/git",
            "/run/current-system/sw/bin/git",
        ];
        for cand in CANDIDATES {
            let path = Path::new(cand);
            if let Ok(meta) = fs::metadata(path) {
                if meta.is_file()
                    && meta.uid() == 0
                    && (meta.mode() & 0o022) == 0
                    && (meta.mode() & 0o111) != 0
                {
                    return Some(path.to_path_buf());
                }
            }
        }
        None
    }
    #[cfg(not(any(windows, unix)))]
    {
        None
    }
}

/// Build a read-only `git --no-optional-locks -C <project>` command using the
/// trusted system `git` binary with all `GIT_*` overrides stripped and `PATH`
/// pinned to trusted OS directories.
///
/// On Windows, when `GIT_CONFIG_NOSYSTEM=1` disables system config and the
/// repository's local `.git/config` (resolving linked worktree `gitdir:` +
/// `commondir`) does not explicitly set `[core] autocrlf`, preserves ONLY the
/// safe non-executable `core.autocrlf` (`true`/`false`/`input`) setting from
/// trusted `<GitInstallDir>/etc/gitconfig` so clean Windows CRLF checkouts
/// verify accurately while local `core.autocrlf=false` overrides win.
pub(crate) fn git_cmd(project: &Path) -> Result<Command, String> {
    let git = system_git().ok_or_else(|| {
        "git is not available (system git not found at trusted OS paths)".to_string()
    })?;
    let mut cmd = Command::new(trust::plain_path(&git));
    scrub_git_env(&mut cmd, &git);
    cmd.arg("--no-optional-locks")
        .args(["-c", "core.fsmonitor=false"])
        .args(["-c", "core.quotepath=false"])
        .args(["-c", "safe.directory=*"]);
    #[cfg(windows)]
    if let Some(autocrlf) = resolve_windows_system_autocrlf(project, &git) {
        cmd.args(["-c", &format!("core.autocrlf={autocrlf}")]);
    }
    cmd.arg("-C")
        .arg(trust::plain_path(project))
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null_device())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    Ok(cmd)
}

/// Read a committed file blob at `rev:rel_path` (`rev` restricted to `"HEAD"`
/// or `"HEAD~1"`). Returns `Ok(Some(bytes))` when found, `Ok(None)` when absent
/// at `rev`, or `Err` when git is unavailable or `project` is not a git repo.
pub(crate) fn show_blob(
    project: &Path,
    rev: &str,
    rel_path: &str,
) -> Result<Option<Vec<u8>>, String> {
    if !matches!(rev, "HEAD" | "HEAD~1")
        || rel_path.is_empty()
        || rel_path.starts_with('-')
        || rel_path.contains('\0')
        || rel_path.contains(':')
    {
        return Err("invalid git blob spec".into());
    }
    let spec = format!("{rev}:{rel_path}");
    let out = git_cmd(project)?
        .args(["cat-file", "-p", &spec])
        .output()
        .map_err(|e| format!("git is not available ({e})"))?;
    if !out.status.success() {
        return Ok(None);
    }
    if out.stdout.len() as u64 > crate::read::MAX_EVIDENCE_BYTES {
        return Err("git blob exceeds maximum evidence size".into());
    }
    Ok(Some(out.stdout))
}

fn scrub_git_env(cmd: &mut Command, git_bin: &Path) {
    // Strip every `GIT_*` variable present in the caller's environment
    // (case-insensitively on Windows), including `GIT_CONFIG_KEY_*`,
    // `GIT_CONFIG_VALUE_*`, `GIT_CONFIG_PARAMETERS`, `GIT_DIR`, etc.
    for (k, _) in std::env::vars_os() {
        let upper = k.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("GIT_") {
            cmd.env_remove(&k);
        }
    }
    for key in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_EXEC_PATH",
        "GIT_TEMPLATE_DIR",
        "GIT_NAMESPACE",
        "GIT_CEILING_DIRECTORIES",
        "GIT_DISCOVERY_ACROSS_FILESYSTEM",
        "GIT_SHALLOW_FILE",
        "GIT_GRAFT_FILE",
        "GIT_REPLACE_REF_BASE",
        "GIT_EXTERNAL_DIFF",
    ] {
        cmd.env_remove(key);
    }
    cmd.env("PATH", trusted_path(git_bin));
}

fn trusted_path(git_bin: &Path) -> std::ffi::OsString {
    #[cfg(windows)]
    {
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Some(parent) = git_bin.parent() {
            dirs.push(trust::plain_path(parent));
        }
        if let Some(sys_dir) = trust::windows_system_dir() {
            dirs.push(trust::plain_path(&sys_dir));
        }
        std::env::join_paths(dirs).unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Some(parent) = git_bin.parent() {
            dirs.push(parent.to_path_buf());
        }
        dirs.push(PathBuf::from("/usr/bin"));
        dirs.push(PathBuf::from("/bin"));
        std::env::join_paths(dirs).unwrap_or_default()
    }
}

const fn null_device() -> &'static str {
    #[cfg(windows)]
    {
        "NUL"
    }
    #[cfg(not(windows))]
    {
        "/dev/null"
    }
}

#[cfg(windows)]
fn resolve_windows_system_autocrlf(project: &Path, git_bin: &Path) -> Option<&'static str> {
    resolve_system_autocrlf_for(project, git_bin)
}

/// Pure-Rust lookup of safe non-executable `core.autocrlf` (`true`/`false`/
/// `input`) from trusted `<GitInstallDir>/etc/gitconfig` (walking up from
/// `git_bin` and refusing symlinks/reparse points) when the repository's local
/// `.git/config` (resolving linked worktree `.git` `gitdir:` + `commondir`)
/// does NOT explicitly set `autocrlf` under `[core]`.
pub fn resolve_system_autocrlf_for(project: &Path, git_bin: &Path) -> Option<&'static str> {
    if local_repo_sets_autocrlf(project)? {
        return None;
    }
    let mut cur = git_bin.parent();
    for _ in 0..3 {
        let Some(dir) = cur else {
            break;
        };
        let etc_dir = dir.join("etc");
        let cfg = etc_dir.join("gitconfig");
        if is_regular_non_reparse_dir(&etc_dir) && is_regular_non_reparse_file(&cfg) {
            if let Some(raw) = read_bounded_utf8(&cfg, 256 * 1024) {
                if let Some(val) =
                    parse_core_autocrlf(&raw).and_then(|v| normalize_autocrlf_value(&v))
                {
                    return Some(val);
                }
            }
        }
        cur = dir.parent();
    }
    None
}

/// Returns `Some(true)` if the repository's local git config explicitly sets
/// `[core] autocrlf`, `Some(false)` if confirmed unset locally, or `None` if
/// the git metadata cannot be safely inspected (e.g. symlink/reparse point).
fn local_repo_sets_autocrlf(project: &Path) -> Option<bool> {
    let (gitdir, commondir) = resolve_git_dirs(project)?;
    let mut check_worktree = gitdir != commondir;
    let common_cfg = commondir.join("config");
    match fs::symlink_metadata(&common_cfg) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return None,
        Ok(meta) if is_symlink_or_reparse(&meta) || !meta.is_file() => return None,
        Ok(_) => {
            let text = read_bounded_utf8(&common_cfg, 1024 * 1024)?;
            if parse_core_autocrlf(&text).is_some() {
                return Some(true);
            }
            if parse_gitconfig_key(&text, "extensions", "worktreeconfig")
                .as_deref()
                .and_then(normalize_autocrlf_value)
                == Some("true")
            {
                check_worktree = true;
            }
        }
    }
    if check_worktree {
        let wt_cfg = gitdir.join("config.worktree");
        match fs::symlink_metadata(&wt_cfg) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
            Ok(meta) if is_symlink_or_reparse(&meta) || !meta.is_file() => return None,
            Ok(_) => {
                let text = read_bounded_utf8(&wt_cfg, 1024 * 1024)?;
                if parse_core_autocrlf(&text).is_some() {
                    return Some(true);
                }
            }
        }
    }
    Some(false)
}

fn segment_not_reparse(cur: &Path) -> bool {
    #[cfg(target_os = "macos")]
    if matches!(cur.to_str(), Some("/var" | "/tmp" | "/etc")) {
        return true;
    }
    fs::symlink_metadata(cur).is_ok_and(|m| !is_symlink_or_reparse(&m))
}

fn resolve_rel_no_reparse(base: &Path, target: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut cur = PathBuf::new();
    let step = |cur: &mut PathBuf, comp: Component<'_>| -> bool {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                cur.push(comp.as_os_str());
                true
            }
            Component::CurDir => true,
            Component::ParentDir => {
                cur.pop() && (cur.parent().is_none() || segment_not_reparse(cur))
            }
            Component::Normal(seg) => {
                cur.push(seg);
                segment_not_reparse(cur)
            }
        }
    };
    if !target.is_absolute() {
        for comp in trust::plain_path(base).components() {
            if !step(&mut cur, comp) {
                return None;
            }
        }
    }
    for comp in target.components() {
        if !step(&mut cur, comp) {
            return None;
        }
    }
    is_regular_non_reparse_dir(&cur).then_some(cur)
}

fn resolve_git_dirs(project: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut cur = project;
    for _ in 0..64 {
        let dot_git = cur.join(".git");
        match fs::symlink_metadata(&dot_git) {
            Ok(meta) if is_symlink_or_reparse(&meta) => return None,
            Ok(meta) if meta.is_dir() => return Some((dot_git.clone(), dot_git)),
            Ok(meta) if meta.is_file() => {
                let text = read_bounded_utf8(&dot_git, 64 * 1024)?;
                let line = text
                    .strip_prefix('\u{FEFF}')
                    .unwrap_or(&text)
                    .lines()
                    .find(|l| !l.trim().is_empty())?
                    .trim();
                let raw = line
                    .get(..7)
                    .filter(|p| p.eq_ignore_ascii_case("gitdir:"))
                    .and_then(|_| line.get(7..))?
                    .trim();
                if raw.is_empty() || raw.contains('\0') {
                    return None;
                }
                let gitdir = resolve_rel_no_reparse(cur, Path::new(raw))?;
                let commondir = resolve_commondir(&gitdir)?;
                return Some((gitdir, commondir));
            }
            Ok(_) => return None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
        cur = cur.parent()?;
    }
    None
}

fn resolve_commondir(gitdir: &Path) -> Option<PathBuf> {
    let marker = gitdir.join("commondir");
    match fs::symlink_metadata(&marker) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(gitdir.to_path_buf()),
        Err(_) => return None,
        Ok(meta) if is_symlink_or_reparse(&meta) || !meta.is_file() => return None,
        Ok(_) => {}
    }
    let text = read_bounded_utf8(&marker, 64 * 1024)?;
    let raw = text
        .strip_prefix('\u{FEFF}')
        .unwrap_or(&text)
        .lines()
        .find(|l| !l.trim().is_empty())?
        .trim();
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    resolve_rel_no_reparse(gitdir, Path::new(raw))
}

/// Parse the last valid `[core] autocrlf` setting from gitconfig text (stripping
/// UTF-8 BOM and supporting bare boolean `autocrlf` keys).
pub fn parse_core_autocrlf(text: &str) -> Option<String> {
    parse_gitconfig_key(text, "core", "autocrlf")
}

fn parse_gitconfig_key(text: &str, section: &str, key: &str) -> Option<String> {
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let mut in_sec = false;
    let mut found: Option<String> = None;
    for raw_line in text.lines() {
        let clean = strip_gitconfig_comment(raw_line);
        let mut rest = clean.trim();
        if rest.is_empty() {
            continue;
        }
        if let Some(after_open) = rest.strip_prefix('[') {
            let Some((header, tail)) = after_open.split_once(']') else {
                in_sec = false;
                continue;
            };
            let h = header.trim();
            in_sec = !h.contains('"') && !h.contains(' ') && h.eq_ignore_ascii_case(section);
            rest = tail.trim();
            if rest.is_empty() {
                continue;
            }
        }
        if !in_sec {
            continue;
        }
        if let Some((k, v)) = rest.split_once('=') {
            if k.trim().eq_ignore_ascii_case(key) {
                found = Some(unquote_gitconfig_value(v.trim()));
            }
        } else if rest.eq_ignore_ascii_case(key) {
            found = Some("true".to_string());
        }
    }
    found
}

fn strip_gitconfig_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_quotes && i + 1 < bytes.len() => i += 2,
            b'"' => {
                in_quotes = !in_quotes;
                i += 1;
            }
            b'#' | b';' if !in_quotes => return &line[..i],
            _ => i += 1,
        }
    }
    line
}

fn unquote_gitconfig_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trimmed[1..trimmed.len() - 1].trim().to_string()
    } else {
        trimmed.to_string()
    }
}

fn normalize_autocrlf_value(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some("true"),
        "false" | "no" | "off" | "0" | "" => Some("false"),
        "input" => Some("input"),
        _ => None,
    }
}

fn read_bounded_utf8(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    if bytes.len() as u64 > max_bytes {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn is_regular_non_reparse_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !is_symlink_or_reparse(&m) && m.is_file())
        .unwrap_or(false)
}

fn is_regular_non_reparse_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !is_symlink_or_reparse(&m) && m.is_dir())
        .unwrap_or(false)
}

#[cfg(windows)]
fn is_regular_non_reparse(path: &Path) -> bool {
    is_regular_non_reparse_file(path)
}
