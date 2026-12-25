//! User signers file and system `ssh-keygen` verifier.
//!
//! Detached OpenSSH signatures are verified against one per-user signers file
//! outside the repository (`<os-home>/.config/sigillum/allowed_signers`) using
//! the operating system's `ssh-keygen` binary by absolute path with a cleared
//! environment. Environment variables (`HOME`, `USERPROFILE`, `PATH`,
//! `SIGILLUM_BIN`) and per-project signers files (`.agent/allowed_signers`)
//! are never consulted to pick the signers file or the verifier.

use crate::path_guard::is_symlink_or_reparse;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Relative path under the account's home folder to the shared signers file.
pub const SIGNERS_REL_PARTS: &[&str] = &[".config", "sigillum", "allowed_signers"];

/// State of the user's signers file for `ready --json` and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignersState {
    Present,
    Missing,
    Unusable(String),
}

impl SignersState {
    pub fn as_ready_str(&self) -> String {
        match self {
            SignersState::Present => "present".to_string(),
            SignersState::Missing => "missing".to_string(),
            SignersState::Unusable(why) => format!("unusable: {why}"),
        }
    }
}

/// The account's home directory as recorded by the operating system, ignoring
/// `HOME` and `USERPROFILE`. Returns `None` if unavailable or relative.
pub fn os_home_dir() -> Option<PathBuf> {
    let dir = os_home_dir_inner()?;
    if dir.is_absolute() {
        Some(dir)
    } else {
        None
    }
}

/// The shared per-user signers file: `<os-home>/.config/sigillum/allowed_signers`.
pub fn signers_file() -> Option<PathBuf> {
    let mut path = os_home_dir()?;
    for part in SIGNERS_REL_PARTS {
        path.push(part);
    }
    Some(path)
}

/// Inspect `<os-home>/.config/sigillum/allowed_signers`, refusing symlinks at
/// `.config`, `.config/sigillum`, or `allowed_signers`, and refusing non-files.
pub fn inspect_user_signers() -> (Option<PathBuf>, SignersState) {
    let Some(home) = os_home_dir() else {
        return (
            None,
            SignersState::Unusable("account has no home directory on record".into()),
        );
    };
    let mut cur = home;
    for (idx, part) in SIGNERS_REL_PARTS.iter().enumerate() {
        cur.push(part);
        let is_last = idx + 1 == SIGNERS_REL_PARTS.len();
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut full = cur;
                for rest in &SIGNERS_REL_PARTS[idx + 1..] {
                    full.push(rest);
                }
                return (Some(plain_path(&full)), SignersState::Missing);
            }
            Err(e) => {
                let mut full = cur;
                for rest in &SIGNERS_REL_PARTS[idx + 1..] {
                    full.push(rest);
                }
                return (
                    Some(plain_path(&full)),
                    SignersState::Unusable(format!("cannot stat {}: {e}", full.display())),
                );
            }
            Ok(meta) if is_symlink_or_reparse(&meta) => {
                let what = if is_last {
                    "signers file is a symbolic link".to_string()
                } else {
                    format!("{} is a symbolic link", cur.display())
                };
                let mut full = cur;
                for rest in &SIGNERS_REL_PARTS[idx + 1..] {
                    full.push(rest);
                }
                return (Some(plain_path(&full)), SignersState::Unusable(what));
            }
            Ok(meta) if !is_last && !meta.is_dir() => {
                let what = format!("{} is not a folder", cur.display());
                let mut full = cur;
                for rest in &SIGNERS_REL_PARTS[idx + 1..] {
                    full.push(rest);
                }
                return (Some(plain_path(&full)), SignersState::Unusable(what));
            }
            Ok(meta) if is_last && !meta.is_file() => {
                return (
                    Some(plain_path(&cur)),
                    SignersState::Unusable("signers file is not a regular file".into()),
                );
            }
            Ok(_) => {}
        }
    }
    if let Err(e) = fs::File::open(&cur) {
        return (
            Some(plain_path(&cur)),
            SignersState::Unusable(format!("cannot read signers file: {e}")),
        );
    }
    (Some(plain_path(&cur)), SignersState::Present)
}

/// Inspect an explicit signers file path (used by library tests passing a
/// scratch signers file). Refuses symlinks and non-regular files.
pub fn inspect_signers_path(path: &Path) -> SignersState {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SignersState::Missing,
        Err(e) => SignersState::Unusable(format!("cannot stat signers file: {e}")),
        Ok(meta) if is_symlink_or_reparse(&meta) => {
            SignersState::Unusable("signers file is a symbolic link".into())
        }
        Ok(meta) if !meta.is_file() => {
            SignersState::Unusable("signers file is not a regular file".into())
        }
        Ok(_) => match fs::File::open(path) {
            Ok(_) => SignersState::Present,
            Err(e) => SignersState::Unusable(format!("cannot read signers file: {e}")),
        },
    }
}

/// Strip the Windows verbatim `\\?\` or `//?/` prefix (including `\\?\UNC\`,
/// case-insensitive) so external tools such as Git's `ssh-keygen` can open the path.
pub fn plain_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str() {
            if let Some(rest) = s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix("//?/")) {
                if rest.len() >= 4
                    && rest[..3].eq_ignore_ascii_case("unc")
                    && matches!(rest.as_bytes()[3], b'\\' | b'/')
                {
                    return PathBuf::from(format!(r"\\{}", &rest[4..]));
                }
                let bytes = rest.as_bytes();
                if bytes.len() >= 3
                    && bytes[0].is_ascii_alphabetic()
                    && bytes[1] == b':'
                    && matches!(bytes[2], b'\\' | b'/')
                {
                    return PathBuf::from(rest);
                }
            }
        }
        path.to_path_buf()
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

/// Build a `Command` for `verifier` with a cleared environment. On Windows,
/// provides `SystemRoot` and `ProgramData` derived from `GetSystemDirectoryW`
/// (not from the caller's environment), because System32 `ssh-keygen.exe`
/// exits 255 without `ProgramData`.
pub fn verifier_command(verifier: &Path) -> Command {
    let mut cmd = Command::new(plain_path(verifier));
    cmd.env_clear();
    #[cfg(windows)]
    {
        if let Some((system_root, program_data)) = windows_system_env() {
            cmd.env("SystemRoot", system_root)
                .env("ProgramData", program_data);
        }
    }
    cmd
}

/// Locate the system's `ssh-keygen` binary by fixed OS paths only (never `PATH`
/// and never `SIGILLUM_BIN`).
pub fn system_ssh_keygen() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let sys_dir = windows_system_dir()?;
        let mut candidates = vec![sys_dir.join("OpenSSH").join("ssh-keygen.exe")];
        if let Some(drive) = windows_drive_prefix(&sys_dir) {
            candidates.push(PathBuf::from(format!(
                r"{drive}\Program Files\Git\usr\bin\ssh-keygen.exe"
            )));
        }
        candidates
            .into_iter()
            .find(|cand| is_regular_non_symlink(cand))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        const CANDIDATES: &[&str] = &[
            "/usr/bin/ssh-keygen",
            "/bin/ssh-keygen",
            "/usr/local/bin/ssh-keygen",
            "/run/current-system/sw/bin/ssh-keygen",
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

/// True when a legacy per-project `.agent/allowed_signers` file exists.
pub fn legacy_project_signers_exists(project: &Path) -> bool {
    fs::symlink_metadata(project.join(".agent").join("allowed_signers")).is_ok()
}

/// One-line warning emitted when `.agent/allowed_signers` is present.
pub fn legacy_project_signers_note(signers: Option<&Path>) -> String {
    match signers {
        Some(path) => format!(
            ".agent/allowed_signers is no longer read; detached signatures use {}",
            path.display()
        ),
        None => ".agent/allowed_signers is no longer read; detached signatures use your account signers file (~/.config/sigillum/allowed_signers)".into(),
    }
}

#[cfg(windows)]
fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !is_symlink_or_reparse(&m) && m.is_file())
        .unwrap_or(false)
}

#[cfg(windows)]
pub(crate) fn windows_drive_prefix(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", bytes[0] as char))
    } else {
        None
    }
}

#[cfg(windows)]
pub(crate) fn windows_system_dir() -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }

    let mut buf = vec![0u16; 260];
    // SAFETY: `buf` is a writable UTF-16 buffer of `buf.len()` units.
    let mut len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 {
        return None;
    }
    if (len as usize) >= buf.len() {
        buf.resize(len as usize + 1, 0);
        // SAFETY: `buf` is resized to the required length reported by Windows.
        len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if len == 0 || (len as usize) >= buf.len() {
            return None;
        }
    }
    Some(PathBuf::from(OsString::from_wide(&buf[..len as usize])))
}

#[cfg(windows)]
fn windows_system_env() -> Option<(PathBuf, PathBuf)> {
    let sys_dir = windows_system_dir()?;
    let system_root = sys_dir.parent()?.to_path_buf();
    let drive = windows_drive_prefix(&sys_dir)?;
    let program_data = PathBuf::from(format!(r"{drive}\ProgramData"));
    Some((system_root, program_data))
}

#[cfg(windows)]
fn os_home_dir_inner() -> Option<PathBuf> {
    use std::ffi::{c_void, OsString};
    use std::os::windows::ffi::OsStringExt;

    const TOKEN_QUERY: u32 = 0x0008;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
    }
    #[link(name = "userenv")]
    extern "system" {
        fn GetUserProfileDirectoryW(
            token: *mut c_void,
            profile_dir: *mut u16,
            size: *mut u32,
        ) -> i32;
    }

    let mut token: *mut c_void = std::ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns the current process pseudo-handle
    // and `token` receives the opened process token handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
        || token.is_null()
    {
        return None;
    }

    struct TokenGuard(*mut c_void);
    impl Drop for TokenGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` was returned by `OpenProcessToken`.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    let _guard = TokenGuard(token);

    let mut size: u32 = 0;
    // SAFETY: Passing NULL with `size = 0` queries the required buffer length.
    unsafe {
        GetUserProfileDirectoryW(token, std::ptr::null_mut(), &mut size);
    }
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u16; size as usize];
    // SAFETY: `buf` has length `size` UTF-16 code units.
    if unsafe { GetUserProfileDirectoryW(token, buf.as_mut_ptr(), &mut size) } == 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    if end == 0 {
        return None;
    }
    Some(PathBuf::from(OsString::from_wide(&buf[..end])))
}

#[cfg(unix)]
fn os_home_dir_inner() -> Option<PathBuf> {
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let saved = std::env::var_os("HOME");
    std::env::remove_var("HOME");
    #[allow(
        deprecated,
        reason = "std::env::home_dir queries getpwuid_r when HOME is unset without relying on platform-specific struct passwd layout"
    )]
    let home = std::env::home_dir();
    if let Some(val) = saved {
        std::env::set_var("HOME", val);
    }
    home
}

#[cfg(not(any(windows, unix)))]
fn os_home_dir_inner() -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_path_strips_windows_verbatim_prefix() {
        #[cfg(windows)]
        {
            assert_eq!(
                plain_path(Path::new(r"\\?\C:\Users\alice\file.txt")),
                PathBuf::from(r"C:\Users\alice\file.txt")
            );
            assert_eq!(
                plain_path(Path::new("//?/C:/Users/alice/file.txt")),
                PathBuf::from("C:/Users/alice/file.txt")
            );
            assert_eq!(
                plain_path(Path::new(r"\\?\UNC\server\share\file.txt")),
                PathBuf::from(r"\\server\share\file.txt")
            );
            assert_eq!(
                plain_path(Path::new(r"\\?\unc\server\share\file.txt")),
                PathBuf::from(r"\\server\share\file.txt")
            );
            assert_eq!(
                plain_path(Path::new("//?/unc/server/share/file.txt")),
                PathBuf::from(r"\\server/share/file.txt")
            );
            assert_eq!(
                plain_path(Path::new(r"C:\Users\alice\file.txt")),
                PathBuf::from(r"C:\Users\alice\file.txt")
            );
        }
        #[cfg(not(windows))]
        {
            assert_eq!(
                plain_path(Path::new("/tmp/a.txt")),
                PathBuf::from("/tmp/a.txt")
            );
        }
    }

    #[test]
    fn os_home_dir_returns_absolute_path() {
        let home = os_home_dir().expect("account home dir");
        assert!(home.is_absolute(), "{}", home.display());
    }
}
