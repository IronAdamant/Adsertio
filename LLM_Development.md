# Adsertio: LLM development log

## Project overview

**Adsertio** 1.2.0 is two binaries from one program (`adsertio`, `adsertio-mcp`) that give
one verified-or-unverified view per claim, read from the evidence Trammel, Chisel and
Probatio leave on disk. It does not call an LLM.

**Guidelines:** No third-party crates. `[dependencies]`, `[dev-dependencies]`, and
`[build-dependencies]` stay empty. No new TODO or FIXME markers in `src/`.

## Active context

- **Version:** 1.2.0. 1.0.0 and 1.1.1 stay the tags they are. 1.2.0 is the next tag. Not published to npm or crates.io.
- **1.2.0:** page-scoped views, indexed Trammel and Chisel lookups, a stable `after` cursor, and recovery of dead attach locks and temp files. See `docs/perf/1.2.0.md`.
- **Built:** claim, attach, view, ls; Trammel, Chisel, and Probatio readers;
  freshness; strict store; hostile-input tests.
- **Not built:** worktree overlays, a ledger re-catch verdict, Libellus id
  resolution, release binaries, npm. See SPEC.md section 8.
- **Next:** tag v1.2.0 on the merge commit. Do not move v1.0.0 or v1.1.1.

## Session log

---

## 1.8.0 Combined Suite #2 Defect Fixes (`C2-E2E-1`, `C2-RT-2`, `C2-RT-3`, `C2-RT-5`, `C2-RT-10`, `C2-CB-1`)

**Date:** 2026-12-25

- **`C2-E2E-1` (`src/git_exec.rs`):** Preserved safe non-executable Windows `core.autocrlf` (`true`/`false`/`input`) when `GIT_CONFIG_NOSYSTEM=1` is set: resolves local `.git/config` (including linked worktree `.git` `gitdir:` + `commondir` + `config.worktree`), and only when unset locally reads `core.autocrlf` in pure Rust from trusted `<GitInstallDir>/etc/gitconfig` (walking up from trusted `git.exe`, refusing symlinks/reparse points) to pass `-c core.autocrlf=<val>` alongside `-c core.fsmonitor=false` and full `GIT_*` scrubbing.
- **`C2-RT-2` (`src/gate_keep.rs`, `src/home.rs`, `src/passive_receipts.rs`, `src/probatio.rs`, `src/fresh.rs`, `src/verdict.rs`):** Honored `CHISEL_STORAGE_DIR` for `.chisel/runner-gate.json` (fixing allowlist verification root to `project`), rejected unsigned working-tree `.chisel/runner-gate.json` under `--gate-keep` (requiring verified `.sig` with `principal != author` or external `CHISEL_STORAGE_DIR` store-backed provenance), and required full `(git_commit, git_tree)` provenance + clean tree for ALL `probatio:` selectors (`#survivors` and `#mutant:<id>`) under `--gate-keep` and disproof authority.
- **`C2-RT-3` (`src/fresh_git.rs`, `src/probatio.rs`, `src/probatio_io.rs`):** Switched working-tree dirty detection to `--untracked-files=normal` (expanding non-tool-state untracked directories cleanly via git so `.gitignore` rules stay authoritative while tool-state dot-dirs stay skipped) to downgrade `git_tree`-bound receipts to `State::Stale` on untracked source/test/build files; cross-checked Probatio v2 `plan.json` against `generate/mutants.json` (when present) and verified all `results/*.json` IDs belong to the planned mutant set so tampered plans dropping unrun/`timeout`/`unviable`/`survived` mutants fail closed.
- **`C2-RT-5` (`src/certum_unlock.rs`, `src/certum_before.rs`, `src/defer.rs`, `src/defer_ledger.rs`, `src/tools_attach.rs`):** Verified `manifest_before` in `spec-unlock-v2` against live `.sigillum/spec-lock.manifest` (when present) instead of discarding it; added `nonce` validation and `.adsertio/applied-deferrals.jsonl` anti-replay ledger tracking applied `adsertio-defer-v2` canonical payload SHA-256, `nonce`, and per-claim reopen generations so signed deferral tokens cannot be replayed (or claim files reverted) after a `p2` finding regresses/reopens.
- **`C2-RT-10` (`src/fence.rs`, `src/redact.rs`, `src/redact_tokens.rs`, `src/redact_urls.rs`, `src/mcp.rs`):** Added `b"tool_output"` to `SENTINEL_TAGS` and added pure-`std` linear-time secret redaction (PEM private keys, AWS `AKIA`/`ASIA`/IAM keys, GitHub `ghp_`/`github_pat_`, OpenAI `sk-proj-`/`sk-`, Anthropic, Stripe, GitLab, Slack, Google, HF, npm, PyPI, and URL credentials including `\u0040`/`\x40`/`\@` escapes and Unicode 15.1.0 invisible-character splits) across MCP outputs and fenced hook wrappers.
- **`C2-CB-1` (`src/mcp.rs`):** Preserved a bounded 64 KiB prefix on oversized (`>4 MiB`) MCP JSON-RPC lines to extract and echo any complete top-level primitive `"id"` (string/number) in the `-32600` error response instead of `"id": null`.
- **Regression Suite:** Added `tests/c2_regressions.rs` (`<500` exec LOC), left `src/velum/` untouched at `0.3.4`, kept all modified/new `.rs` files `<500` exec LOC, and kept `Cargo.lock` strictly at 1 package (`adsertio`).

---

## 1.8.0 Velum 0.3.4 Verbatim Subset Sync

**Date:** 2026-12-25

- Synced all 7 embedded leaf modules in `src/velum/` (`compact.rs`, `crypto.rs`, `health.rs`, `json.rs`, `json_parse.rs`, `root.rs`, `stamp.rs`; custom subset `mod.rs` preserved) verbatim from verified `Velum 0.3.4` (`compact.rs` updated to `f921bdfe8708f3e95f95b5a8bdba7826728ecf39a0a60de7ac1661aedf40e82e` for `C1-E2E-1` recursive compaction; `root.rs` updated to `c9138164bc5ec53fd1afc2c1650a299052b50bad13e33e385c2aac2bc8d1163e` for `C1-RT-14`/`C1-CB-2` OS system-root & drive-relative refusal and UTF-8 char-boundary safety).
- Verified `velum embed-check src/velum` (`OK (release=0.3.4 kind=subset files=8 stamp=3245656a9a42c366320996204e4e0dce9a8c7b358cc59e3d4e5d3d67289315cb)`), updated pinned SHA-256 hashes in `tests/velum_copy.rs`, and refreshed `AGENTS.md`/`CHANGELOG.md`.

---

## 1.8.0 Combined Suite #1 Defect Fixes (`C1-RT-1`, `C1-RT-2`, `C1-RT-13`, `C1-E2E-3`, `C1-E2E-4`, `C1-E2E-5`, `C1-E2E-13`, `C1-CB-9`)

**Date:** 2026-12-25

- **`C1-RT-1` (`src/gate_keep.rs`, `src/sigillum_policy.rs`):** Required cryptographically verified `canonical_signers` + non-empty `principal` for `sigillum:spec-lock` and `sigillum:allowlist` under `--gate-keep` (absent/zero-entry/unsigned allowlists and unsigned spec-locks no longer satisfy `has_independent_verification`); validated `# repo-id:` header on `spec-lock.manifest` against live `repo_identity`.
- **`C1-RT-2` (`src/gate_keep.rs`, `src/host_oracle.rs`, `src/suite_receipts.rs`, `src/passive_receipts.rs`, `src/fresh.rs`, `src/fresh_git.rs`, `src/cache.rs`, `src/verdict.rs`):** Added cached `git --no-optional-locks status --porcelain -z --untracked-files=no` tracked-file dirty detection so uncommitted modifications to tracked files downgrade `git_tree`/commit-bound receipts to `State::Stale`; added optional detached `<receipt>.sig` verification (`Evidence.receipt_signed`) and restricted `--gate-keep` `has_independent_verification` to real tool-managed stores or cryptographically signed receipts so loose unsigned working-tree JSON cannot clear P0/P1 findings.
- **`C1-RT-13` (`src/repo_id.rs`, `src/certum_unlock.rs`, `src/defer.rs`):** Added `repo_identity` matching `Sigillum/src/spec_lock_repo.rs` (`git-root:` / `git-unborn:` / `dir:`); upgraded `certum_unlock` to parse `spec-unlock-v2` and `defer` to support `adsertio-defer-v2`, refusing cross-repo replay and rejecting `v1` payloads lacking `repo_id` on git repositories.
- **`C1-E2E-3` & `C1-E2E-4` (`src/host_oracle.rs`, `src/trammel.rs`):** Aligned `evaluate_host_oracle_doc` with real `Trammel v2` `verify_step`/`verify_fix` host-oracle receipts (`success`, `status: "completed"`, `host_oracle_failed`, `spec_lock_verified`, `timed_out`) and real `Praxis` `oracle run` Schema v2 receipts (`caught_defect`, `fixture_defect`, `quarantined`, `findings`, `host_checks.exit_code`, `host_checks.forbid_skips`).
- **`C1-E2E-5` (`src/probatio.rs`, `src/probatio_io.rs`):** Split `probatio_io.rs` (`<500` exec LOC) and added `plan.json` v2 (`mutantIds` / `mutants` / `mutantsTotal`) verification so completed `probatio mutate diff` runs verify as `Pass` while capped and legacy hash-only diff runs remain `Inconclusive`.
- **`C1-E2E-13` (`src/fresh.rs`):** Emitted tool-appropriate stale rerun hints for `limes:`, `bilanx:`, `certum:`, `praxis:`, `trammel:`, `sigillum:`, `probatio:`, `proof-cite:`, and `chisel:runner-gate`.
- **`C1-CB-9` (`src/claim_store.rs`, `src/claim.rs`, `src/tools_view.rs`):** Surfaced store-integrity `warnings[]`, `integrity_ok: false`, and `counts_complete: false` in MCP/CLI `adsertio_view` and `adsertio_ls` whenever non-canonical/corrupt entries exist in `.adsertio/claims/`.
- **Regression Suite:** Added `tests/c1_regressions.rs` (`<500` exec LOC); kept `src/velum/` untouched at `0.3.3` and all modified/new `.rs` files `<500` exec LOC.

---

## 1.8.0 Velum 0.3.3 Verbatim Subset Sync

**Date:** 2026-12-25

- Synced all 7 embedded leaf modules in `src/velum/` (`compact.rs`, `crypto.rs`, `health.rs`, `json.rs`, `json_parse.rs`, `root.rs`, `stamp.rs`; custom subset `mod.rs` preserved) verbatim from `Velum 0.3.3` (`root.rs` updated to `efe3c0ed07e782903e9db0c2011b25c2f1e80668aae5443aa608ffd78ce17973`).
- Verified `velum embed-check src/velum` (`OK (release=0.3.3 kind=subset files=8 stamp=53cc1cb8b5cff9e417ae51bf668f60ee07586c275b8dbfe32e94e521abaf76a2)`), updated pinned SHA-256 hash in `tests/velum_copy.rs`, and refreshed `AGENTS.md`/`CHANGELOG.md`.

---

## 1.8.0 Pass #2 Adversarial QA Hardening (`AD-P2-1`..`AD-P2-10`)

**Date:** 2026-12-25

- **`AD-P2-1` (`src/git_exec.rs`, `src/fresh.rs`, `src/trust.rs`):** Resolved `git` strictly from fixed trusted OS paths (never `PATH`), scrubbed all `GIT_*` environment variables (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_COMMON_DIR`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_CONFIG_*`, `GIT_EXEC_PATH`), sanitized `PATH`, and disabled system/global git config and fsmonitor.
- **`AD-P2-2` (`src/host_oracle.rs`, `src/passive_receipts.rs`, `src/attestation.rs`):** Accepted both `[]` empty array and `0u64` for `unused_allowlist_entries` (refuting non-empty arrays or `> 0`), and required `"tool": "chisel"`, `"kind": "runner_gate"`, and `"passed" != false`.
- **`AD-P2-3` (`src/host_oracle.rs`, `src/passive_receipts.rs`, `src/suite_receipts.rs`, `src/certum_unlock.rs`, `src/certum_before.rs`):** Enforced exact `"tool"` and `"receipt_kind": "host_oracle"` while rejecting `"gate"` in `evaluate_host_oracle_doc`; enforced `"tool": "chisel"`, `"kind": "proof_citation"`, and `"passed" != false` in `proof-cite:`; refuted non-empty `"violations"` on `certum:` `"contract_guard": "clean"`; bound `spec-unlock-v1` strictly to selected/violated goal files and verified `before` stamps against receipt fields, `.sigillum/spec-lock.manifest`, and git `HEAD`/`HEAD~1`.
- **`AD-P2-4` (`src/store.rs`, `src/cli.rs`, `src/claim_store.rs`, `src/cli_cmd.rs`):** Failed closed in `find_store_above` on `.adsertio` symlinks/junctions/non-dirs; changed `--if-store` to `open_if_any_at` so errors are never swallowed; enforced `load_all_strict` under `--gate-keep` and `ready` rejecting symlinks, dotfiles, and uppercase `.MD` claim files.
- **`AD-P2-5` (`src/fresh.rs`, `src/chisel.rs`, `src/chisel_idx.rs`):** Required `git_tree` matching `HEAD^{tree}` on vNext passive/suite receipts inside git repos (downgrading absent tree to `State::Stale`), and stopped treating Chisel empty `"commit": ""` as unconditionally fresh when `HEAD` is readable.
- **`AD-P2-6` (`src/gate_keep.rs`, `src/tools_view.rs`, `src/cli.rs`):** Required independent verification authority (excluding self-authored `relatum:` notes) for `resolved` and P2 `disproven` under `--gate-keep`; evaluated `view` and `--gate-keep` from one shared strict snapshot; preserved `--wrap` when combined with `--gate-keep`.
- **`AD-P2-7` (`src/fence.rs`, `src/hook.rs`, `src/mcp.rs`):** Defanged prompt-injection sentinels (`</stored-data>`, `<system>`, `<instructions>`, `<untrusted_source>`, including invisible-char splits) and fenced hook injections in `<stored-data>` while keeping MCP JSON outputs valid and defanged (`src/velum/` untouched at `0.3.2`).
- **`AD-P2-8` (`src/cli.rs`):** Handled `-h`/`--help` (exit `0`), `-V`/`--version` (exit `0`), and unknown args (exit `2`) on `adsertio-mcp` and `adsertio mcp` without blocking on stdin.
- **`AD-P2-9` (`src/path_guard.rs`, `src/claim_validate.rs`, `src/cli.rs`, `src/ingest.rs`, `src/home.rs`, `src/read.rs`, `src/doctor.rs`, `src/doctor_probes.rs`):** Rejected Windows DOS devices, device prefixes, NTFS ADS, and trailing dots/spaces across pointers, `--claims-file`, `ingest-report --file`, `TRAMMEL_DB_PATH`/`CHISEL_STORAGE_DIR`, and short-circuited `doctor` probes on invalid roots.
- **`AD-P2-10` (`src/compact_shape.rs`, `src/defer.rs`):** Trimmed nested `claims[].evidence` before dropping claims in `shape_compact` and synchronized `"truncated": true` whenever truncation occurs.
- **Modularity & Tests:** Split oversized modified modules (`tools.rs`, `claim.rs`, `doctor.rs`, `chisel_idx.rs`, `section2.rs`) so all modified/new files stay strictly `< 500` exec LOC; added `tests/pass2_qa_p0.rs` and `tests/pass2_qa_p1_p2.rs`.

---

## 1.9.0-dev: passive receipt adapters, Law G2/G4/G7, human deferral, and standalone conventions

**Date:** 2026-12-25

- **Embedded `Velum v0.3.0` subset (`src/velum/`):** Added verbatim `compact.rs`, `health.rs`, `json.rs`, `json_parse.rs`, and `root.rs` alongside `crypto.rs` and `stamp.rs`; pinned exact SHA-256 hashes in `tests/velum_copy.rs` and verified with `velum embed-check src/velum`.
- **Passive read-only disk evidence adapters (`src/sigillum_policy.rs`, `src/passive_receipts.rs`, `src/suite_receipts.rs`, `src/host_oracle.rs`):** Added `sigillum:spec-lock[#require-sig]`, `sigillum:allowlist`, `chisel:runner-gate`, `proof-cite:`, `praxis:`, `certum:`, `limes:[#strict]`, and `bilanx:[#min:N]` while preserving Adsertio's read-only invariant (never spawning external tools beyond existing OS `ssh-keygen` and read-only `git --no-optional-locks`).
- **Law G2 & G4 hardening (`src/attestation.rs`):** Refutes claims on `scanned_file_count == 0`, `skipped_file_count > 0`, `skipped_rule_count > 0`, `exit_code != 0` / `subprocess_exit_code != 0`, nested `denominator` failures, self-asserted `approvedBy`/`approved_by`, or unsigned/unverified allowlist references.
- **Law G7 Schema v2 `host_checks` (`src/host_oracle.rs`, `src/trammel_idx.rs`, `src/trammel.rs`):** Validates `host_checks` fail-closed on `trammel:` (`#plan-N/step-M` and `#host-oracle`) and `praxis:` receipts, refuting `guest_summary_trusted_alone: true`, `DOWN`, `loopback_impostor_detected`, `stderr_clean: false`, target-count mismatch/zero, `skipped_target_count > 0`, or `raw_artifact_entropy_ok: false`.
- **Ideas 1.9 & 1.13 (`src/claim.rs`, `src/defer.rs`, `src/verdict.rs`, `src/cli.rs`):** Added `source: "smuggled_coordinator_prompt"` tagging, CLI-only `adsertio defer --id <claim> --ref <issue>` (enforcing interactive TTY + agent env refusal or detached Sigillum sig with `principal != author`; strictly refused over MCP with read-time tamper guard), and `adsertio view --gate-keep`.
- **4 Shared Standalone Conventions (`src/store.rs`, `src/cli_cmd.rs`, `src/mcp.rs`, `src/tools.rs`):** Per-call `project_root` (`$HOME`/fs-root refusal unless `allow_home_root: true`), compact-by-default MCP output (`<= 3584` B with `verbose: true`), and 5-state `health` in `adsertio ready --json`.

---

## 1.2.0: fourth stress test

**Date:** 2026-11-25

- A paged view judges the page, not the whole store. `counts_complete` says whether the count is the whole scope.
- Trammel and Chisel rows are indexed once per snapshot per call. `check` uses that cache and does not run git.
- `after` is a `created/id` cursor. The hint uses it. `offset` remains.
- A dead attach pid, a future-mtime lock that is not live, and a temp file whose pid is gone are removed. A live pid is left for 5 seconds, then the attach fails.
- Re-measured the overload cases from the fourth stress test before and after. Numbers are in `docs/perf/1.2.0.md`.

---

## 1.1.0: repeated reads, guide, paging

**Date:** 2026-11-25

- Recorded a release-mode baseline, then kept two changes that measured faster:
  one parse of a shared snapshot per view, and a direct read of ordinary
  Probatio result files. Listing claim files did not get faster.
- `adsertio_guide`, and `limit` / `offset` on `ls` and `view`. Counts still
  cover the whole store. Omit limit to return every claim.

---

## 1.1.1: third review

**Date:** 2026-11-25

- Page hints keep the view filters. A symlinked claims folder is refused.
- Bad claim names are skipped with a warning and flagged by check. Bad created
  times and malformed evidence timestamps are stale, and check names them.
- Caps: 50 pointers, 20000 byte body, 262144 byte claim file. Auto ids retry.
  `adsertio_check` mirrors `adsertio check`. `jsonrpc` must be `2.0`.

---

## 1.1.0 review fixes

**Date:** 2026-11-25

- Attach takes an exclusive lock file so parallel updates are not dropped.
- The guide lists Probatio `#survivors`. Attach returns the pointers it wrote
  as well as the new evidence count.
- Paging applies only when limit or offset is passed.
- Pointers that cannot resolve are rejected at write. Duplicate ids use a
  relative path. Ids sort by number. A missing claims directory warns.

---

## 1.0.0: readers, freshness, attach, list

**Date:** 2026-11-25

- Read the on-disk formats from the public Trammel, Chisel, and Probatio
  repositories. Adapters read those files and do not run the tools.
- A shared lock is taken only when the lock file already exists. SQLite is
  refused. A damaged snapshot is not treated as empty.
- Trammel selectors cover a step, a plan, a constraint, and a failure. Chisel
  selectors cover a test and a file, including compact tables and shards.
  Probatio passes a run only when something was killed and nothing survived.
- A pass older than the claim, or tied to another commit, is `stale`. A failure
  still refutes. `git rev-parse HEAD` is the only external program.
- `adsertio_attach` adds pointers and writes nothing on a bad one.
  `adsertio_ls` does not read evidence and does not report a verdict.

---

## 0.1.0: scaffold

**Date:** 2026-11-25

- Started as the 9th tool, split from the notepad idea because it reads Trammel, Chisel
  and Probatio rather than holding notes. Built by Grok Bot from the design agreed with
  Aron, to be reviewed and finished in Claude Code.
- The foundations were written to avoid the failure modes found across the seven earlier
  tools. Readable evidence was `no_adapter`, never `pass`, until the adapters existed.
