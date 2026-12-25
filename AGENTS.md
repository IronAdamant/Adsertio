# Adsertio -- Agent Contract (`AGENTS.md`)

Adsertio (`v1.7.0`) is the single-owner **evidence-backed claims & verdict verification** tool in the IronAdamant suite. It ties one-line claims (and severity-tagged findings) to evidence files written by Trammel, Chisel, Probatio, Relatum, Sigillum, and generic JSON attestations, recomputing `verified`, `refuted`, or `unverified` fresh from disk on every view.

One std-only Rust crate: the `adsertio` CLI and the `adsertio-mcp` stdio server (`adsertio mcp` is the same program). Read `SPEC.md` for the wire/file format and `README.md` for usage. In the suite, [Mem-Harness](https://github.com/IronAdamant/Mem-Harness) fronts `adsertio-mcp` as one of its 11 backends (owning the `claims` feature) and pulls unverified/refuted claims into the compaction brief.

## Architecture Map

| Path | Responsibility |
| --- | --- |
| `src/main.rs`, `src/bin/adsertio-mcp.rs`, `src/lib.rs` | CLI and `adsertio-mcp` entry points |
| `src/json.rs`, `src/json_tests.rs` | Strict, bounded JSON parser (depth cap 64, rejects duplicate keys/control chars/lone surrogates) |
| `src/fsx.rs` | Atomic temp+rename writes (`write_atomic`), project-relative path/slug guards (`project_file`, `join_id`), age-based temp sweep |
| `src/oslock.rs` | Exclusive OS file locks (`flock`, `LockFileEx`) and network filesystem probe (std-only, shared with Libellus) |
| `src/lock.rs`, `src/read.rs`, `src/home.rs` | Shared read locks on Trammel/Chisel locks, snapshot/journal/compact-table readers, external store resolution (`TRAMMEL_DB_PATH`, `CHISEL_STORAGE_DIR`) |
| `src/selector.rs` | Single source of truth for pointer selector grammar (`trammel`, `chisel`, `probatio`, `relatum`, `sigillum`, `attestation`) shared by writer validation, adapters, and `adsertio_guide` |
| `src/trammel.rs`, `src/trammel_idx.rs` | Trammel evidence adapter and per-call snapshot index |
| `src/chisel.rs`, `src/chisel_idx.rs` | Chisel evidence adapter (root store + shards; overlays & individual shards -> `no_adapter`) and per-call index |
| `src/probatio.rs`, `src/probatio_io.rs` | Probatio adapter (`results/*.json` authority over `tally.json`, completeness check via `run.json` and v2 `plan.json`, optional `git_commit`/`git_tree`/`timestamp` provenance) |
| `src/relatum.rs` | Relatum note adapter (`active`/`superseded`/`draft` frontmatter rules) |
| `src/velum/` | **FROZEN** verbatim Velum v0.3.4 subset (`compact.rs`, `crypto.rs`, `health.rs`, `json.rs`, `json_parse.rs`, `root.rs`, `stamp.rs`; verified by `tests/velum_copy.rs` and `velum embed-check`) |
| `src/trust.rs` | Account signers file (`<os-home>/.config/sigillum/allowed_signers`, ignoring `HOME`/`USERPROFILE`), system `ssh-keygen` discovery, cleared-env execution, Windows plain-path stripping |
| `src/sigillum_ev.rs`, `src/sigillum_sig.rs`, `src/sigillum_policy.rs` | `sigillum:` adapter (file stamp, manifest + `#strict`, detached OpenSSH `#sig:` via system `ssh-keygen`, plus passive `sigillum:spec-lock[#require-sig]` under `-n sigillum-spec-lock` and `sigillum:allowlist` against hardcoded `.sigillum/allowlist.json` under `-n sigillum-allowlist`) |
| `src/host_oracle.rs`, `src/passive_receipts.rs`, `src/suite_receipts.rs`, `src/certum_unlock.rs`, `src/repo_id.rs` | Passive read-only disk receipt adapters: Law G7 Schema v2 `host_checks` (`praxis:`, `trammel:#host-oracle`), `chisel:runner-gate`, `proof-cite:`, and Phase 5 `certum:` (with strict `spec-unlock-v2` cryptographic `repo_id` binding), `limes:[#strict]`, `bilanx:[#min:N]` |
| `src/defer.rs`, `src/defer_ledger.rs` | CLI-only `adsertio defer` (`p2` -> `deferred_approved` via interactive TTY + agent env refusal or detached Sigillum `adsertio-defer-v2` sig with `repo_id`, optional `nonce`, applied-deferral anti-replay ledger `.adsertio/applied-deferrals.jsonl`, and `principal != author`), `adsertio view --gate-keep`, and `velum::compact` response shaping |
| `src/attestation.rs` | `attestation:` JSON adapter (optional `#<gate>`, file/test counts, 5-state `tool_ledger`; failures refute, passing self-authored JSON returns `inconclusive`) |
| `src/ingest.rs` | `ingest-report` parser and idempotent claim creator for `verified:` hand-back lines |
| `src/claim.rs`, `src/claim_store.rs`, `src/claim_validate.rs`, `src/store.rs` | Claim frontmatter parsing/writing, validation, strict store loading (`--gate-keep`/`ready`), `stamp: sha256-c1:...` & drift detection, unknown-key preservation |
| `src/fresh.rs`, `src/fresh_git.rs`, `src/git_exec.rs`, `src/cache.rs` | Trusted fixed-path `git` execution (scrubbed `GIT_*` + sanitized `PATH`), dirty working-tree checks, timestamp/commit/tested-tree freshness, vNext passive receipt `git_tree` requirement, `--staged` mode, per-call cache |
| `src/path_guard.rs`, `src/fence.rs`, `src/redact.rs`, `src/redact_tokens.rs`, `src/redact_urls.rs`, `src/compact_shape.rs`, `src/gate_keep.rs` | Windows device/trailing-dot/reparse guards, prompt-injection defanging (`<tool_output>`, `<system>`, `<instructions>`, `<untrusted_source>`, `</stored-data>`), pure-std secret redaction (Unicode 15.1.0 invisible-char projection + `\u0040` URL creds), compact shaping with nested evidence trimming, `--gate-keep` independent verification authority |
| `src/tool.rs`, `src/tools.rs`, `src/tools_claim.rs`, `src/tools_attach.rs`, `src/tools_view.rs`, `src/tools_check.rs`, `src/mcp.rs`, `src/groups.rs` | 7 MCP tools, strict validation, single-snapshot `--gate-keep`, defanged stdio MCP server, `agent-tools` group parsing |
| `src/cli.rs`, `src/cli_cmd.rs`, `src/hook.rs`, `src/doctor.rs`, `src/doctor_probes.rs` | CLI flag parser (including `adsertio-mcp`/`adsertio mcp` `--help`/`--version`/arg checks), `ready --json`, fenced `hook`/`--wrap`, `doctor [--fix]` |

## Hard Invariants

1. **Zero external crates:** `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` stay empty; `Cargo.lock` holds strictly **1 package** (`adsertio`). Verified by `tests/zero_deps.rs`.
2. **Rust-only shipping code:** No runtime scripts added; `.github/workflows/release.yml` builds GitHub release archives (no npm, no crates.io).
3. **Frozen `src/velum/`:** NEVER edit `src/velum/crypto.rs` or `src/velum/stamp.rs` directly! They are verbatim copies from Velum's core checked by `tests/velum_copy.rs` and `velum embed-check src/velum`. Only replace wholesale from a newer Velum release and update the pinned hashes.
4. **MCP token budget (`tests/tool_budget.rs`):** Compact JSON `tools` array of `tools/list` MUST stay `<= 5,600` bytes (7 tools, every parameter described), and `initialize` `instructions` MUST stay `< 500` bytes with zero escaped characters.
5. **Read-only & non-executing:** Never call an LLM, never run Trammel/Chisel/Probatio/Relatum, never write into their stores, never create their lock files, and never delete their temp/journal files. Claims store pointers, never copies. Only `git --no-optional-locks` (freshness) and the system `ssh-keygen` binary by absolute path (detached signatures) are ever spawned.
6. **Never store verdicts; fail closed:** Verdicts are computed fresh on every view (`verdict` in frontmatter is a parse error). Anything an adapter cannot safely interpret returns `unreadable`, never `pass`. A damaged claim fails `view`/`ls`/`check` loudly -- never skip or reset.
7. **Path, write, and lock discipline:**
   - Evidence paths go through `fsx::project_file`; claim IDs through `fsx::join_id`; `sigillum:` paths refuse symlinks at every segment.
   - Writes go through `fsx::write_atomic` (`overwrite = false` for new claims; `attach` overwrites only its own claim).
   - Attach locks use kernel locks (`src/oslock.rs`) on `.adsertio/locks/<id>.lock`. **Never delete a lock file** (breaks concurrency); never add pid/age/token heuristics to judge locks. Temp files are swept by age only.
8. **Doc-parity & style tests:**
   - Docs use Australian spelling and **plain ASCII only** (no em-dashes; `tests/v130.rs` asserts `README.md`, `SPEC.md`, and `CHANGELOG.md` are strictly ASCII!).
   - `tests/review3.rs` requires `README.md` to NOT contain `"One binary"` or `"One page."`, and to contain `"Each archive holds \`adsertio\` and \`adsertio-mcp\`"` and `"With no limit, \`view\` and \`ls\` return every claim"`.
   - `tests/review5.rs` requires `AGENTS.md` to explicitly name EVERY `tests/<name>.rs` file!
   - No `TODO` or `FIXME` markers in `src/`. Unknown CLI/MCP args are errors.

## Verification Rules & Schemas

- **Blocking Finding Disproof Lock (`src/verdict.rs`, `src/trust.rs`, `src/sigillum_ev.rs`):**
  - Claim frontmatter fields: optional `severity: p0|p1|p2` and `finding_state: open|resolved|partial|regressed|disproven`.
  - Blocking findings (`p0`/`p1`) require independent disproof authority to hold `finding_state: disproven` (and no evidence item may fail): either a fresh `Pass` receipt from `trammel:` (`plan`/`step`) or `probatio:` carrying verified paired `(commit, tree)` provenance matched against `HEAD` on every step/record, OR a fresh `Pass` detached `sigillum:` signature verified against the account's signers file (`<os-home>/.config/sigillum/allowed_signers`, no `@<signers>` override, no symlinks) whose verified `principal != claim.author`.
  - Enforced at write-time (`check_disproof_authority` on `claim`/`attach`) and re-verified at view-time (`view_with_mode` downgrades unauthorized `disproven` on disk to `verdict: refuted`, `finding_state: open`). Self-authored `attestation:` JSON files, `chisel:` pointers (whose `record_result` writes caller-asserted passes in the same format as `chisel run`), and `relatum:` notes never grant disproof authority.
- **Finding Remediation States (`src/verdict.rs`):**
  - `regressed` -> `verdict: refuted` (`reason: "finding regressed"`).
  - `open` or `partial` -> caps `verified` to `unverified`.
  - `adsertio_attach` accepts `finding_state` (single or batch `items`) to advance finding states.
- **Report Ingestion (`src/ingest.rs`):**
  - `adsertio ingest-report --file <path> [--author <agent>] [--json]` and MCP `adsertio_ingest_report` parse `verified:` lines into claims, auto-create the store, check verifiable pointers immediately, leave others unverified, and stay idempotent on re-run.
- **Pre-Commit `--staged` Mode (`src/fresh.rs`):**
  - `adsertio view --staged` / `adsertio_view {staged: true}` checks every passing evidence item's recorded git tree against `git --no-optional-locks write-tree` (allowing `.adsertio/`, `.chisel/`, `.trammel/`, `.probatio/`, `.libellus/`, `.swarmnotes/` diffs only). Missing trees fail closed as `stale`.
- **`sigillum:` Adapter (`src/sigillum_ev.rs`, `src/trust.rs`):**
  - `sigillum:<file>@<stamp>` (`sha256-c1:` or `sha256:`), `sigillum:file:<manifest>@<stamp>[#strict]`, and `sigillum:<target>#sig:<sig>` (detached OpenSSH sig via system `ssh-keygen` against `<os-home>/.config/sigillum/allowed_signers`; no `SIGILLUM_BIN`, no `PATH`, no per-project signers files).
- **`attestation:` Adapter (`src/attestation.rs`):**
  - `attestation:<json-path>[#<gate>]` validating `"gate"`, file and test counts (`exit_code`, `scanned_file_count`, `skipped_file_count`, `skipped_rule_count`, `skipped_test_count`, `executed_test_count`, `expected_test_count`), and 5-state `tool_ledger` (`PASS|FAIL|NOT_INSTALLED|UNSUPPORTED_ENV|NOT_RUN`). Failing checks refute (`fail`); passing self-authored JSON returns `inconclusive`.
- **Probatio `run.json` Provenance (`src/probatio.rs`):**
  - Extracts optional `git_commit`, `git_tree`, `timestamp` from `<run>/run.json` into freshness checks while keeping older runs compatible for non-blocking claims.
- **Claim Stamps & Unknown-Key Round-Tripping (`src/claim.rs`):**
  - Automatically stamps written claims with `stamp: sha256-c1:...`; detects post-write tampering or deleted `stamp:` lines via `drifted: true`; `adsertio attach` refuses to overwrite drifted claims; preserves well-formed unknown frontmatter keys on validly stamped claims verbatim in relative order on rewrite.
- **AGY Hooks (`src/hook.rs`):**
  - `adsertio hook --host agy` and `adsertio view --wrap agy`.

## Build, Lint & Test Commands

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

## Complete Test Suite (`tests/`)

Every integration test file (verified by `tests/review5.rs` -- keep this list complete whenever adding a test file):

- `tests/attach_ls.rs`, `tests/c1_regressions.rs`, `tests/c2_regressions.rs`, `tests/chisel.rs`, `tests/claims_and_evidence.rs`, `tests/cli_and_groups.rs`, `tests/fixes.rs`, `tests/fresh.rs`, `tests/hostile_input.rs`, `tests/load.rs`, `tests/mr1_regressions.rs`, `tests/mr2_regressions.rs`, `tests/oslock.rs`, `tests/pass1_qa_regressions.rs`, `tests/pass2_qa_p0.rs`, `tests/pass2_qa_p1_p2.rs`, `tests/perf.rs`, `tests/pointer_shapes.rs`, `tests/probatio.rs`, `tests/reader.rs`, `tests/relatum.rs`, `tests/review3.rs`, `tests/review4.rs`, `tests/review5.rs`, `tests/round3.rs`, `tests/round6.rs`, `tests/section2.rs`, `tests/section2_findings.rs`, `tests/section2_provenance.rs`, `tests/tool_budget.rs`, `tests/trammel.rs`, `tests/ux.rs`, `tests/v130.rs`, `tests/v140.rs`, `tests/velum_copy.rs`, `tests/vnext_adapters.rs`, `tests/vnext_gates.rs`, `tests/zero_deps.rs`.

`tests/common/mod.rs` holds shared helpers. Fixtures in `tests/fixtures/probatio/real` and `tests/fixtures/chisel/real-*` were captured from real tool runs; prefer real fixtures over hand-crafted JSON.

## Safety & Gotcha Notes

- Always prefer batch `claims` / `items` (and `--claims-file` / `--items-file` on Windows) so agents burn one turn instead of many.
- When running `adsertio-mcp` inside this repo, keep any `agent-tools` example nested inside a four-backtick markdown fence so `src/groups.rs` does not misread prose as config.
- `tests/section2.rs` and `tests/round6.rs` exercise OpenSSH detached signature verification via the system `ssh-keygen` binary and verify that per-project signers files, `SIGILLUM_BIN`, `HOME`/`USERPROFILE` spoofing, and self-authored attestations all fail closed.
