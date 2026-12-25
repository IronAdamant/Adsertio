//! Shared path safety guards for Windows DOS devices, device prefixes,
//! NTFS Alternate Data Streams, NTFS trailing dots/spaces, and OS
//! symlinks / Windows NTFS reparse points (junctions).

use crate::velum::root;
use std::fs;
use std::path::Path;

/// True when `meta` is a symbolic link or (on Windows) any NTFS reparse point
/// (directory junction, mount point, or symlink).
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// True when `seg` is a Windows NTFS trailing-dot or trailing-space alias
/// (such as `.sigillum.` or `file `), excluding canonical `.` and `..`.
pub fn has_ntfs_trailing_dot_or_space(seg: &str) -> bool {
    !seg.is_empty() && seg != "." && seg != ".." && (seg.ends_with('.') || seg.ends_with(' '))
}

/// True when `seg` names a reserved Windows DOS device (`CON`, `PRN`, `AUX`,
/// `NUL`, `CONIN$`, `CONOUT$`, `CLOCK$`, `COM1`-`COM9`, `LPT1`-`LPT9`),
/// including variants with extensions (`CON.txt`), trailing spaces/dots
/// (`CLOCK$. `), or ADS suffixes (`CON:ads`).
pub fn is_reserved_dos_device_name(seg: &str) -> bool {
    let base = seg
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '.']);
    let stem = base.split('.').next().unwrap_or("").trim_end_matches(' ');
    let b = stem.as_bytes();
    (matches!(b.len(), 3 | 6 | 7)
        && ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"]
            .iter()
            .any(|d| stem.eq_ignore_ascii_case(d)))
        || (b.len() == 4
            && (b[..3].eq_ignore_ascii_case(b"COM") || b[..3].eq_ignore_ascii_case(b"LPT"))
            && matches!(b[3], b'1'..=b'9'))
}

/// True when `raw` uses a Windows device namespace prefix (`\\.\...`,
/// `//./...`, or non-drive / non-UNC `\\?\...` such as `\\?\CON` or
/// `\\?\GLOBALROOT\...`).
pub fn has_windows_device_prefix(raw: &str) -> bool {
    let b = raw.as_bytes();
    let ns = |x: &[u8; 3], y: &[u8; 3]| {
        b.len() >= 3
            && (&b[..3] == x || &b[..3] == y)
            && (b.len() == 3 || matches!(b[3], b'\\' | b'/'))
    };
    if ns(br"\\.", b"//.") {
        return true;
    }
    if ns(br"\\?", b"//?") {
        let is_unc =
            b.len() >= 8 && b[4..7].eq_ignore_ascii_case(b"UNC") && matches!(b[7], b'\\' | b'/');
        let is_drive = b.len() >= 6
            && b[4].is_ascii_alphabetic()
            && b[5] == b':'
            && (b.len() == 6 || matches!(b[6], b'\\' | b'/'));
        if !is_unc && !is_drive {
            return true;
        }
    }
    false
}

/// Validate an OS file or folder path supplied via CLI flags (`--claims-file`,
/// `ingest-report --file`) or environment variables (`TRAMMEL_DB_PATH`,
/// `CHISEL_STORAGE_DIR`) before touching the filesystem.
///
/// Rejects empty paths, NUL bytes, Windows device prefixes (`\\?\CON`,
/// `\\.\CONIN$`), NTFS ADS (`:stream`), reserved DOS device names (`CON`,
/// `CONIN$`, `NUL`, etc.), and NTFS trailing dots/spaces (`.sigillum.`).
pub fn validate_external_path(raw: &str, label: &str) -> Result<(), String> {
    if raw.trim().is_empty() {
        return Err(format!("{label}: path is empty"));
    }
    if raw.contains('\0') {
        return Err(format!("{label}: unsafe path rejected (contains NUL byte)"));
    }
    if has_windows_device_prefix(raw) {
        return Err(format!(
            "{label}: unsafe path rejected (Windows device path not allowed)"
        ));
    }
    let stripped = root::strip_verbatim_prefix(Path::new(raw));
    let text = stripped.to_string_lossy();
    let rest = strip_drive_or_unc(&text);
    if rest.contains(':') || root::has_ntfs_ads(Path::new(raw)) {
        return Err(format!(
            "{label}: unsafe path rejected (NTFS alternate data stream not allowed)"
        ));
    }
    for seg in rest.split(['/', '\\']) {
        if seg.is_empty() || seg == "." || seg == ".." {
            continue;
        }
        if has_ntfs_trailing_dot_or_space(seg) {
            return Err(format!(
                "{label}: unsafe path rejected (trailing dot or space in path segment)"
            ));
        }
        if is_reserved_dos_device_name(seg) {
            return Err(format!(
                "{label}: unsafe path rejected (reserved Windows device name)"
            ));
        }
    }
    Ok(())
}

fn strip_drive_or_unc(text: &str) -> &str {
    let b = text.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return &text[2..];
    }
    if let Some(after) = text.strip_prefix(r"\\").or_else(|| text.strip_prefix("//")) {
        let mut splits = after.splitn(3, ['\\', '/']);
        let _srv = splits.next();
        let _share = splits.next();
        return splits.next().unwrap_or("");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_devices_ads_and_trailing_dots() {
        for bad in [
            "CON",
            "CONIN$",
            "conout$.txt",
            "CLOCK$. ",
            r"\\?\CON",
            r"\\.\CONIN$",
            r"\\?\GLOBALROOT\Device\Harddisk0",
            "foo:ads",
            "sub/.sigillum./att.json",
            "sub/file ",
        ] {
            assert!(
                validate_external_path(bad, "test").is_err(),
                "accepted unsafe path {bad:?}"
            );
        }
        for ok in [
            "claims.json",
            "./.trammel/store",
            r"C:\Temp\claims.json",
            r"\\?\C:\Temp\claims.json",
            "/tmp/claims.json",
        ] {
            assert!(
                validate_external_path(ok, "test").is_ok(),
                "rejected valid path {ok:?}"
            );
        }
    }
}
