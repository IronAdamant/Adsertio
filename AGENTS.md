# Adsertio

One verified-or-unverified view per claim, read from the evidence Trammel, Chisel
and Probatio leave on disk and the rules Relatum keeps. One std-only Rust crate: the `adsertio` CLI and the
`adsertio-mcp` stdio server (`adsertio mcp` is the same program). Read `SPEC.md`
for the format and `README.md` for what is built.

## Rules

- `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` stay empty;
  `tests/zero_deps.rs` checks it, and `Cargo.lock` holds one package. Do not add
  a crate.
- Never call a model, and never run Trammel, Chisel, Probatio or Relatum. Read
  their files.
- Read the other tools' files read-only. Never write into their stores. Do not
  create their lock files, and do not delete `store.tmp` or a journal.
- Do not duplicate what they hold. A claim carries pointers, not copies.
- Anything Adsertio cannot interpret is not proof. An adapter that does not
  understand a file returns `unreadable`, never `pass`.
- The verdict is computed on every view. Do not store it.
- No TODO or FIXME markers in `src/`.
- Docs use Australian spelling and plain ASCII: no em-dashes.
- A damaged claim is an error. Never skip it, never reset the store.
- Evidence paths go through `fsx::project_file`; ids through `fsx::join_id`.
- Writes go through `fsx::write_atomic`. New claims use `overwrite = false`.
  Attach overwrites only that claim file.
- Unknown arguments are errors. New tools go in the `tools::TOOLS` table.
- Attach locks are operating-system locks (`src/oslock.rs`) on
  `.adsertio/locks/<id>.lock`. Never delete a lock file: a writer that locks
  a new file at the same name while another holds the old one breaks the
  lock. Do not add pid, age or token checks to judge a lock; the kernel
  releases it when the holder dies. Temp files are judged by age only.

## Commands

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

## Layout

- `src/json.rs` bounded JSON. `src/json_tests.rs` parser tests.
- `src/fsx.rs` atomic writes, the attach lock, the temp sweep, path and slug guards.
- `src/oslock.rs` exclusive operating-system file locks (`flock`, `LockFileEx`)
  and the network file system probe, std only, shared with Libellus.
- `src/lock.rs` shared locks on Trammel's and Chisel's lock files.
  `src/read.rs` snapshots, the journal, compact tables.
- `src/trammel.rs`, `src/chisel.rs`, `src/probatio.rs`, `src/relatum.rs`,
  `src/sigillum_ev.rs`, `src/attestation.rs` the adapters. `src/sigillum_core.rs`
  the frozen Sigillum core copy. `src/selector.rs` the selector grammar, defined once: the
  adapters parse with it and claim and attach refuse a bad shape with it.
- `src/trammel_idx.rs`, `src/chisel_idx.rs` one index per snapshot per call.
- `src/paging.rs` view pages and the `after` cursor.
- `src/cache.rs` reuses one indexed snapshot, one `git rev-parse HEAD HEAD^{tree}`, and one `git diff-tree` per recorded tree, for every claim in a single view or check.
- `src/fresh.rs` timestamp, commit and tested-tree checks. `src/verdict.rs` states and `combine`.
- `src/tool.rs` tool table types and argument validation. `src/tools.rs` the tools.
- `src/mcp.rs` the server. `src/groups.rs` the `agent-tools` block.
- `src/claim.rs` claims and pointers. `src/store.rs` store lookup. `src/cli.rs`
  the command line and the flag parser.
- `src/home.rs` where the Trammel and Chisel stores are read (`TRAMMEL_DB_PATH`, `CHISEL_STORAGE_DIR`); `tests/round3.rs` covers it.
- `src/hook.rs` the `adsertio hook` snippets and `view --wrap`. `src/doctor.rs`
  the `adsertio doctor` checks.
- `.github/workflows/release.yml` builds the GitHub release when a `v*` tag is pushed. No npm, no crates.io.
- `tests/hostile_input.rs`, `tests/claims_and_evidence.rs`,
  `tests/cli_and_groups.rs`, `tests/reader.rs`, `tests/trammel.rs`,
  `tests/chisel.rs`, `tests/probatio.rs`, `tests/relatum.rs`, `tests/fresh.rs`, `tests/attach_ls.rs`,
  `tests/load.rs`, `tests/fixes.rs`, `tests/perf.rs`, `tests/ux.rs`,
  `tests/review3.rs`, `tests/review4.rs`, `tests/review5.rs`,
  `tests/v130.rs`, `tests/v140.rs`, `tests/oslock.rs`, `tests/pointer_shapes.rs`, `tests/tool_budget.rs`,
  `tests/sigillum_copy.rs`, `tests/section2.rs`, `tests/zero_deps.rs`:
  the failure modes the design avoids. Keep them passing. `tests/common/mod.rs`
  holds shared helpers. Fixtures in `tests/fixtures/probatio/real` and
  `tests/fixtures/chisel/real-*` were written by the real tools; prefer that
  to hand-written JSON when adding a fixture.
