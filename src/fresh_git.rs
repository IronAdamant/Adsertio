//! Git provenance queries for `src/fresh.rs`: `HEAD` / `HEAD^{tree}`,
//! `--staged` index tree (`write-tree`), `diff-tree` tool-state filtering, and
//! tracked working-tree dirty detection (`status --porcelain -z --untracked-files=no`).
//!
//! Split out of `src/fresh.rs` so every module stays strictly under 500
//! executable LOC. All git invocations go strictly through `crate::git_exec`
//! (trusted system git binary, `GIT_*` scrubbed, `--no-optional-locks`).

use std::path::Path;

/// Tool state, not code: Adsertio's own store and the sibling IronAdamant
/// stores. Claims and tool state are often written after tests ran, so a
/// tested tree that differs from HEAD's (or staged) tree only here still
/// tested the committed/staged code. Aligned across `tool_state_only` and
/// untracked-file scans (`MR2-S-7`).
pub(crate) const TOOL_STATE: &[&str] = &[
    ".adsertio/",
    ".chisel/",
    ".trammel/",
    ".probatio/",
    ".libellus/",
    ".swarmnotes/",
    ".swarmwork/",
    ".sigillum/",
    ".certum/",
    ".limes/",
    ".bilanx/",
    ".praxis/",
    ".fabrica/",
    ".stele-context/",
    ".wikifier/",
    ".atlas/",
    ".legatus/",
    ".vigil/",
    ".coordinationhub/",
];

pub(crate) fn is_tool_state_path(path: &str) -> bool {
    TOOL_STATE.iter().any(|dir| path.starts_with(dir))
}

fn is_untracked_tool_state(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    TOOL_STATE
        .iter()
        .any(|dir| norm.starts_with(dir) || norm.as_str() == dir.trim_end_matches('/'))
}

/// True when an untracked path is a source, test, build, or project-manifest
/// file (as opposed to plain passive JSON/sig/txt receipts or notes).
fn is_source_or_test_file(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    let file_name = norm.rsplit('/').next().unwrap_or(&norm);
    if file_name.is_empty() {
        return false;
    }
    let lower_name = file_name.to_ascii_lowercase();
    if matches!(
        lower_name.as_str(),
        "makefile"
            | "gnumakefile"
            | "bsdmakefile"
            | "cmakelists.txt"
            | "dockerfile"
            | "containerfile"
            | "justfile"
            | "rakefile"
            | "gemfile"
            | "build"
            | "build.bazel"
            | "workspace"
            | "workspace.bazel"
            | "meson.build"
            | "sconstruct"
            | "sconscript"
            | "vagrantfile"
            | "procfile"
            | "go.mod"
            | "go.sum"
            | "cargo.lock"
            | "package.json"
            | "package-lock.json"
            | "tsconfig.json"
            | "jest.config.json"
            | "vitest.config.json"
            | "composer.json"
            | "phpunit.xml"
            | "pom.xml"
            | "build.xml"
            | "setup.cfg"
            | "pytest.ini"
            | "tox.ini"
            | "mypy.ini"
    ) {
        return true;
    }
    let Some((_, ext)) = lower_name.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext,
        "rs" | "c"
            | "h"
            | "cc"
            | "cpp"
            | "cxx"
            | "hh"
            | "hpp"
            | "hxx"
            | "m"
            | "mm"
            | "py"
            | "pyi"
            | "pyx"
            | "js"
            | "mjs"
            | "cjs"
            | "jsx"
            | "ts"
            | "mts"
            | "cts"
            | "tsx"
            | "go"
            | "java"
            | "kt"
            | "kts"
            | "scala"
            | "cs"
            | "fs"
            | "vb"
            | "groovy"
            | "gradle"
            | "rb"
            | "php"
            | "swift"
            | "zig"
            | "nim"
            | "lua"
            | "pl"
            | "pm"
            | "r"
            | "ex"
            | "exs"
            | "erl"
            | "hs"
            | "ml"
            | "mli"
            | "dart"
            | "sol"
            | "sql"
            | "proto"
            | "graphql"
            | "wasm"
            | "wat"
            | "sh"
            | "bash"
            | "zsh"
            | "fish"
            | "ps1"
            | "psm1"
            | "bat"
            | "cmd"
            | "cmake"
            | "mk"
            | "ninja"
            | "bzl"
            | "bazel"
            | "nix"
            | "tf"
            | "hcl"
            | "toml"
            | "csproj"
            | "fsproj"
            | "sln"
            | "vcxproj"
            | "props"
            | "targets"
    )
}

/// HEAD and HEAD's tree, from one `git rev-parse` per project per view.
pub(crate) fn head_commit(project: &Path) -> Result<(String, String), String> {
    crate::cache::head(project, || head_and_tree_uncached(project))
}

pub(crate) fn staged_tree_cached(project: &Path) -> Result<String, String> {
    crate::cache::staged_tree(project, || staged_tree_uncached(project))
}

/// Tracked working-tree or staged modifications outside [`TOOL_STATE`], cached
/// once per project per view.
pub(crate) fn dirty_tracked_paths(project: &Path) -> Result<Vec<String>, String> {
    crate::cache::dirty_tracked(project, || dirty_tracked_paths_uncached(project))
}

pub fn head_commit_uncached(project: &Path) -> Result<String, String> {
    head_and_tree_uncached(project).map(|(head, _)| head)
}

/// `git --no-optional-locks write-tree`: exact tree OID of the staged index.
pub fn staged_tree_uncached(project: &Path) -> Result<String, String> {
    let output = crate::git_exec::git_cmd(project)?
        .arg("write-tree")
        .output()
        .map_err(|error| format!("git is not available ({error})"))?;
    if !output.status.success() {
        return Err("not a git repository, or staged index could not be read".into());
    }
    let text = String::from_utf8(output.stdout)
        .map_err(|_| "staged tree is not valid UTF-8".to_string())?;
    let tree = text.trim();
    if (tree.len() == 40 || tree.len() == 64) && tree.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(tree.to_ascii_lowercase())
    } else {
        Err("staged index did not return a valid tree id".into())
    }
}

/// `git rev-parse HEAD HEAD^{tree}`: the commit and its tree id.
pub fn head_and_tree_uncached(project: &Path) -> Result<(String, String), String> {
    let output = crate::git_exec::git_cmd(project)?
        .args(["rev-parse", "HEAD", "HEAD^{tree}"])
        .output()
        .map_err(|error| format!("git is not available ({error})"))?;
    if !output.status.success() {
        return Err("not a git repository, or HEAD could not be read".into());
    }
    let text =
        String::from_utf8(output.stdout).map_err(|_| "HEAD is not valid UTF-8".to_string())?;
    let mut lines = text.lines().map(str::trim);
    let is_id = |text: &str| text.len() >= 7 && text.bytes().all(|byte| byte.is_ascii_hexdigit());
    let head = lines.next().unwrap_or("");
    if !is_id(head) {
        return Err("HEAD is not a commit id".into());
    }
    let tree = lines.next().unwrap_or("");
    if !is_id(tree) {
        return Err("HEAD has no tree id".into());
    }
    Ok((head.to_string(), tree.to_ascii_lowercase()))
}

/// True when `tree` and `target_tree` differ only under [`TOOL_STATE`].
/// One `git diff-tree` per tree pair per view. Both ids have been checked to
/// be full hex, so neither can be read as an option.
pub(crate) fn tool_state_only(
    project: &Path,
    tree: &str,
    target_tree: &str,
) -> Result<bool, String> {
    crate::cache::tree_diff(project, tree, target_tree, || {
        let output = crate::git_exec::git_cmd(project)?
            .args([
                "diff-tree",
                "-r",
                "--name-only",
                "-z",
                "--no-renames",
                tree,
                target_tree,
            ])
            .output()
            .map_err(|error| format!("git is not available ({error})"))?;
        if !output.status.success() {
            return Err("git does not have that tree".into());
        }
        let text = String::from_utf8_lossy(&output.stdout);
        Ok(text
            .split('\0')
            .filter(|path| !path.is_empty())
            .all(is_tool_state_path))
    })
}

/// Read uncommitted tracked/staged modifications AND untracked non-tool-state
/// source/test files relative to `HEAD` using
/// `git --no-optional-locks status --porcelain -z --untracked-files=normal`
/// (expanding non-tool-state untracked directories via `--untracked-files=all`
/// so `.gitignore` rules remain authoritative while tool-state directories stay
/// O(1) skipped).
pub fn dirty_tracked_paths_uncached(project: &Path) -> Result<Vec<String>, String> {
    let output = crate::git_exec::git_cmd(project)?
        .args(["status", "--porcelain", "-z", "--untracked-files=normal"])
        .output()
        .map_err(|error| format!("git is not available ({error})"))?;
    if !output.status.success() {
        return Err("not a git repository, or working-tree status could not be read".into());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut dirty = Vec::new();
    let mut untracked_dirs = Vec::new();
    let mut parts = text.split('\0');
    while let Some(entry) = parts.next() {
        if entry.len() < 4 {
            continue;
        }
        let bytes = entry.as_bytes();
        let (x, y) = (bytes[0], bytes[1]);
        let path = &entry[3..];
        if path.is_empty() {
            continue;
        }
        if x == b'?' && y == b'?' {
            if is_untracked_tool_state(path) {
                continue;
            }
            if path.ends_with('/') {
                if !path.starts_with('-') && !path.contains('\0') {
                    untracked_dirs.push(path.to_string());
                }
            } else if is_source_or_test_file(path) {
                dirty.push(path.to_string());
            }
            continue;
        }
        if !is_tool_state_path(path) {
            dirty.push(path.to_string());
        }
        if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
            if let Some(orig) = parts.next() {
                if !orig.is_empty() && !is_tool_state_path(orig) {
                    dirty.push(orig.to_string());
                }
            }
        }
    }
    if !untracked_dirs.is_empty() {
        let mut cmd = crate::git_exec::git_cmd(project)?;
        cmd.args(["status", "--porcelain", "-z", "--untracked-files=all", "--"]);
        for dir in &untracked_dirs {
            cmd.arg(dir);
        }
        let sub = cmd
            .output()
            .map_err(|error| format!("git is not available ({error})"))?;
        if !sub.status.success() {
            return Err("could not inspect untracked working-tree directories".into());
        }
        for entry in String::from_utf8_lossy(&sub.stdout).split('\0') {
            if entry.len() < 4 {
                continue;
            }
            let bytes = entry.as_bytes();
            let path = &entry[3..];
            if bytes[0] == b'?'
                && bytes[1] == b'?'
                && !path.is_empty()
                && !is_untracked_tool_state(path)
                && is_source_or_test_file(path)
            {
                dirty.push(path.to_string());
            }
        }
    }
    dirty.sort();
    dirty.dedup();
    Ok(dirty)
}
