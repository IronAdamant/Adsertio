# Adsertio

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Adsertio checks an AI coding assistant's claims against real proof already on disk, every single time you ask.**

## Why this matters (in plain words)

When AI coding assistants finish a task, they hand back confident statements: "the retry fix passes all tests", "no branch is untested", or "that critical reviewer finding is a false alarm." In long conversations -- especially after context compaction or a handoff between agents -- those statements easily get treated as fact, even if code changed afterwards, a rule was superseded, or the proof never existed.

Adsertio removes guesswork from AI hand-backs. Instead of trusting memory, an agent writes down a short claim pointing to the concrete files left behind by your engineering tools:

- [Trammel](https://github.com/IronAdamant/Trammel) (verified plan steps and constraints)
- [Chisel](https://github.com/IronAdamant/Chisel) (test runs and which tests cover which files)
- [Probatio](https://github.com/IronAdamant/Probatio) (mutation test runs showing whether tests catch deliberate bugs)
- [Relatum](https://github.com/IronAdamant/Relatum) (shared project rules and whether a rule has been superseded)
- [Sigillum](https://github.com/IronAdamant/Sigillum) (tamper-evident file stamps, manifests, and signed approvals)
- Generic JSON **attestations** (structured outputs from linters, security scanners, and custom quality gates)

Every time anyone views the claim, Adsertio re-reads those files fresh from disk and gives one of three plain answers:

- **verified:** real, up-to-date evidence exists, and all of it passes.
- **refuted:** at least one piece of evidence failed (or a critical finding regressed or was dismissed without proof).
- **unverified:** anything else -- missing files, outdated results from an older commit, incomplete runs, or files Adsertio cannot safely read.

The verdict is **never saved to disk**. It is recalculated on the spot every time you look, so an old "verified" label can never quietly go stale.

![Adsertio in a terminal: a malformed pointer refused with a suggested fix, then six claims judged verified, refuted or unverified from evidence on disk](docs/images/claims.png)

*Real output from a demo crate: test results recorded by Chisel, rules kept in Relatum, and a plan step with no evidence yet, which stays unverified.*

### Everyday examples

- **Honest task hand-backs:** A builder finishes a feature and records its claims in one call. When the reviewer opens the branch, Adsertio immediately confirms whether the tests actually passed on the exact code in `HEAD` (or currently staged for commit).
- **No hand-waving critical findings:** If a reviewer logs a blocking (`p0` or `p1`) defect, an assistant cannot dismiss it as "disproven" with prose alone. Adsertio refuses the dismissal unless a fresh mechanical test/probe passes or a separate, trusted signer signs off against the project's canonical `.agent/allowed_signers` file.
- **Tracking Round-2 review fixes:** Findings track their real remediation state (`open`, `partial`, `resolved`, `regressed`, `disproven`), so a partially fixed or regressed issue never sneaks through as "verified".
- **Surviving chat compaction:** A lightweight session hook shows the assistant every still-open or refuted claim at startup and after compaction so it never repeats outdated verdicts from memory.

### Key benefits -- and strict boundaries

- **Read-only toward other tools:** Adsertio never runs Trammel, Chisel, Probatio, or Relatum, never writes into their stores, and never copies their data (a claim holds pointers, not copies).
- **No LLM in the loop:** Pure deterministic verification -- never calls a model, never plans work, never edits your code.
- **Fails loudly:** Damaged claims, unreadable files, oversized files, or paths escaping the project never silently pass.
- **Zero dependencies:** Ships as small, self-contained Rust binaries (`adsertio` CLI and `adsertio-mcp` MCP server) using only the Rust standard library.

> Everything below this line is the **Technical Reference** for engineers. If you are an AI coding agent working in or with this repository, read [AGENTS.md](AGENTS.md) first.

---

## Technical Reference

### Architecture & Zero-Dependency Guarantee

Adsertio (`v1.7.0`) is a single std-only Rust crate (`Cargo.toml` has empty `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]`; `Cargo.lock` holds strictly 1 package, verified by `tests/zero_deps.rs`). It builds two binaries: `adsertio` (CLI + `adsertio mcp`) and `adsertio-mcp` (dedicated stdio MCP server).

The only external programs Adsertio invokes are:
- `git` (always with `--no-optional-locks`): `git rev-parse HEAD HEAD^{tree}`, `git diff-tree`, and `git write-tree` (for `--staged`).
- `sigillum verify-sig` (respecting `SIGILLUM_BIN`) with `ssh-keygen -Y` fallback exclusively when evaluating detached OpenSSH `sigillum:<target>#sig:...` pointers.

`SPEC.md` defines the exact storage and protocol format; [AGENTS.md](AGENTS.md) is the complete agent contract, module map, and invariant list.

### What's New in Section 2 (`v1.7.0`)

1. **`sigillum:` evidence adapter (`src/sigillum_ev.rs`) & frozen `src/sigillum_core.rs`:**
   - `sigillum:<file>@<stamp>`: verifies one project-relative file against a `sha256-c1:` or `sha256:` stamp via the embedded verbatim copy of Sigillum's core (`tests/sigillum_copy.rs` verifies its stamp and conformance vectors).
   - `sigillum:file:<manifest>@<stamp>[#strict]`: verifies the manifest stamp, checks every format-1 `<stamp>  <path>` entry on disk, and with `#strict` fails closed if unlisted regular files exist under the project root.
   - `sigillum:<target>#sig:<sig>[@<signers>]`: verifies a detached OpenSSH signature over `sha256-c1` canonical bytes via `sigillum verify-sig` (or `ssh-keygen -Y` fallback), refusing symlinks along every path component and failing closed if verification fails or tools are unavailable.
2. **Generic `attestation:` JSON adapter (`src/attestation.rs`):**
   - `attestation:<path>[#<gate>]`: validates a JSON attestation object (`<= 64 MiB`), optional top-level `"gate"` selector, denominator honesty (`exit_code`, `scanned_file_count`, `skipped_file_count`, `skipped_rule_count`, `skipped_test_count`, `executed_test_count`, `expected_test_count`), Contract 1 uniform 5-state `tool_ledger` (`PASS`, `FAIL`, `NOT_INSTALLED`, `UNSUPPORTED_ENV`, `NOT_RUN`), and optional provenance (`git_commit`, `git_tree`, `timestamp`) for freshness checks.
3. **PA-01 Trust-Anchor Lock (`src/verdict.rs`, `src/sigillum_ev.rs`):**
   - Claims accept optional `severity` (`p0` | `p1` | `p2`) and `finding_state` (`open` | `resolved` | `partial` | `regressed` | `disproven`).
   - Blocking findings (`p0`/`p1`) cannot enter `finding_state: disproven` (refused at write-time in `claim`/`attach`, and downgraded at view-time to `verdict: refuted`, `finding_state: open` if tampered on disk) without either:
     - a fresh passing mechanical probe (`trammel:`, `chisel:`, `probatio:`, or `attestation:`), OR
     - a fresh passing detached `sigillum:` signature verified strictly against the project's canonical `.agent/allowed_signers` trust anchor (no custom `@<signers>` override, no symlinks) whose verified signer `principal` differs from `claim.author`.
   - A `relatum:` note alone never grants disproof authority.
4. **PA-05 Round-2 Finding States (`src/verdict.rs`):**
   - `finding_state: regressed` forces `verdict: refuted` (`PA-05: finding regressed`).
   - `finding_state: open` or `partial` prevents a finding from reading `verified` (downgraded to `unverified`).
   - `adsertio attach` / `adsertio_attach` can update `finding_state` (single or batch `items`) alongside or without adding new pointers.
5. **Pre-commit `--staged` / `staged: true` freshness mode (`src/fresh.rs`):**
   - `adsertio view --staged` (MCP `adsertio_view {staged: true}`) verifies every passing evidence item's recorded git tree against the staged index tree (`git --no-optional-locks write-tree`), permitting tool-state-only diffs (`.adsertio/`, `.chisel/`, `.trammel/`, `.probatio/`). Evidence lacking a recorded tree becomes `stale`.
6. **Probatio `run.json` provenance freshness (`src/probatio.rs`):**
   - Reads Contract 3 provenance (`git_commit`, `git_tree`, `timestamp`) from Probatio 0.13.0+ `run.json` so mutation runs participate in commit, tree, and `--staged` freshness checks (legacy `run.json` files without provenance remain backwards compatible).
7. **Sigillum WIRING Rule 5 claim stamps & forward-compatible frontmatter (`src/claim.rs`):**
   - Written claims include `stamp: sha256-c1:...` covering the canonical claim minus the `stamp:` line. Manual tampering sets `drifted: true` in `view`.
   - Unknown frontmatter keys written by newer versions are preserved verbatim in original file order on rewrite with warnings instead of failing or dropping fields.
8. **Antigravity (AGY) hook & wrapper support (`src/hook.rs`):**
   - `adsertio hook --host agy` prints a `SessionStart` JSON snippet for `.agents/hooks.json` (or `~/.gemini/config/hooks.json`), and `adsertio view --wrap agy` emits AGY's native hook wrapper JSON.

### Install

Download the archive for your platform from the [latest release](https://github.com/IronAdamant/Adsertio/releases/latest):

| Platform | Archive |
| --- | --- |
| Linux x64 | `adsertio-<version>-x86_64-unknown-linux-gnu.tar.gz` |
| macOS Intel | `adsertio-<version>-x86_64-apple-darwin.tar.gz` |
| macOS Apple Silicon | `adsertio-<version>-aarch64-apple-darwin.tar.gz` |
| Windows x64 | `adsertio-<version>-x86_64-pc-windows-msvc.zip` |

Each archive holds `adsertio` and `adsertio-mcp`. Check the download against `SHA256SUMS` before you run it. Adsertio is not on crates.io or npm.

Or build from source (Rust 1.83 or newer):

```sh
git clone https://github.com/IronAdamant/Adsertio
cd Adsertio
cargo build --release --locked
```

Binaries land in `target/release/`.

### Quickstart (CLI)

There is nothing to set up: the first `adsertio_claim` creates `.adsertio/` (`adsertio init` does the same by hand). Until then `view` and `ls` answer `"no claims yet"`.

```sh
cd your-project
adsertio init

# Single claim or blocking finding
adsertio claim --summary "Retry step passed" \
  --evidence 'trammel:.trammel/store#plan-1/step-1'

adsertio claim --summary "Guard skips empty token check" \
  --severity p1 --finding-state open --author critic

# Attach proof or transition finding state (single or batch --items / --items-file)
adsertio attach --id retry-step-passed \
  --evidence 'chisel:.chisel/store#test:tests/a.rs:t1'

# View verdicts against HEAD or against staged index before commit
adsertio view --compact
adsertio view --compact --staged
```

Batch claims (up to 50 per call, all-or-nothing validation; on Windows prefer `--claims-file` / `--items-file` to avoid shell JSON quoting differences):

```sh
adsertio claim --claims '[{"summary":"Retry step passed","evidence":["trammel:.trammel/store#plan-1/step-1"]},{"summary":"Parser test passes","id":"parser","evidence":["chisel:.chisel/store#test:tests/a.rs:t1"]}]'
```

Hand-backs and predictions:
- Tag lane hand-back claims with your lane name and review via `adsertio view --tag <lane>`.
- Record a prediction before testing with `--tags prediction` and no evidence; attach tests later and score with `adsertio view --tag prediction --author me --score`.
- `adsertio ready --json` prints one-line readiness state for hosts (exit 0 either way).
- `adsertio ls`, `adsertio check` (CLI/CI integrity check), `adsertio guide`, `adsertio doctor [--fix]`, and `adsertio hook --host claude|cursor|agy|generic`.

External stores: when `TRAMMEL_DB_PATH` or `CHISEL_STORAGE_DIR` is set (for example by Mem-Harness), pointers still read `trammel:.trammel/store#...` and `chisel:.chisel/store#...` and Adsertio resolves them against those env vars (`adsertio doctor` reports where each was read).

A claim file in `.adsertio/claims/<id>.md` looks like:

```markdown
---
summary: The retry change passes its plan step
author: main
created: 2026-11-25T02:05:00Z
evidence: [trammel:.trammel/store#plan-1/step-1]
stamp: sha256-c1:...
---
```

There is no verdict field in the file; it is always computed fresh.

### Evidence Pointers & States

A pointer is `tool:path[#selector]`. Full grammar is in [SPEC.md](SPEC.md) and `src/selector.rs`. Invalid shapes are refused at write-time (`claim` / `attach`) with a one-line fix suggestion.

| Pointer | Passes when |
| --- | --- |
| `trammel:.trammel/store#plan-<id>/step-<id>` | that step was verified and passed |
| `trammel:.trammel/store#plan-<id>` | plan has >= 1 step and every step passed |
| `trammel:.trammel/store#constraint-<id>` | constraint exists and is active |
| `trammel:.trammel/store#failure-<id>` | failure record exists |
| `chisel:.chisel/store#test:<test_id>` | latest result for that test passed |
| `chisel:.chisel/store#file:<path>` | >= 1 test touches the file and all last passed |
| `probatio:<out>` or `probatio:<out>#survivors` | whole run finished (no `flaky`/`error`/`no coverage`, all planned mutants scored), >= 1 killed, 0 survived |
| `probatio:<out>#mutant:<id>` | that mutant outcome is `killed` |
| `probatio:<out>#ledger` | never (`inconclusive`: unchecked ledger is not proof) |
| `relatum:.swarmnotes#<note-id>` | note exists, frontmatter valid, status `active` (`superseded` fails; `draft` is `inconclusive`) |
| `sigillum:<file>@<stamp>` | regular file (no symlinks) matches `sha256-c1:` or `sha256:` stamp |
| `sigillum:file:<manifest>@<stamp>[#strict]` | manifest stamp + every listed file matches (`#strict` fails closed on unlisted files) |
| `sigillum:<target>#sig:<sig>[@<signers>]` | detached OpenSSH signature verifies over `sha256-c1` canonical bytes |
| `attestation:<json-path>[#<gate>]` | JSON gate passes with honest denominators (`exit_code == 0`, no zero-test/unexpected-skip failure) and valid 5-state `tool_ledger` |

Note: a `probatio mutate diff` run is always `inconclusive` as a whole-run pointer because diff runs do not record the full planned mutant set; point at `#mutant:<id>` or use `mutate generate` + `mutate run`.

#### Freshness Rules

- A pass recorded on `HEAD` (or whose recorded `git_tree` equals `HEAD^{tree}`, or differs only in `.adsertio`, `.chisel`, `.trammel`, `.probatio`) is fresh even if it ran before the claim ("ran before the claim"), supporting both test-then-claim hand-backs and claim-then-test workflows.
- A pass on a different commit (with no matching tree) or older than the claim with no commit/tree is downgraded to `stale`. Failures always refute regardless of age.
- Under `--staged` / `staged: true`, every passing evidence item MUST have a recorded git tree matching `git write-tree` (modulo tool-state dirs).
- Relatum rules and Trammel constraints are state (never stale). Legacy Probatio runs without `run.json` provenance remain `no timestamp` (not stale); Probatio 0.13.0+ runs with provenance follow the commit/tree freshness rules.

#### Pointer States

| State | Meaning |
| --- | --- |
| `pass` | Evidence holds and is fresh. |
| `fail` | Evidence refutes the claim. |
| `missing` | File, record, or step verification does not exist yet. |
| `stale` | Passed earlier or on another commit/tree (or missing tree under `--staged`). |
| `inconclusive` | Valid read, neither pass nor fail (e.g. Relatum draft, incomplete/diff Probatio run). |
| `unreadable` | Unsafe path, oversized, non-UTF-8, SQLite legacy file, or damaged format. |
| `no_adapter` | Recognised but intentionally not read (Chisel worktree overlays or individual shards). |

Only `pass` counts toward `verified`, and only `fail` refutes (plus PA-01 / PA-05 finding rules).

### Paging & Filtering

With no limit, `view` and `ls` return every claim. For large stores, pass `--limit N` (1..500) and follow the `next_after` cursor in `hint` (`--after`). Filter via `--id`, `--author`, `--tag`, `--score`, `--verdict`, or repeated `--states`.

### Using It from an Agent (MCP)

Direct registration (omit if fronted by [Mem-Harness](https://github.com/IronAdamant/Mem-Harness)):

```json
{
  "mcpServers": {
    "adsertio": {
      "command": "adsertio-mcp",
      "args": [],
      "env": { "ADSERTIO_DIR": "/absolute/path/to/project/.adsertio" }
    }
  }
}
```

| Tool | Role |
| --- | --- |
| `adsertio_claim` | Record single or batch (`claims`, up to 50) claims/findings (`severity`, `finding_state`). Creates store on first write. |
| `adsertio_attach` | Add pointers or update `finding_state` on existing claims (batch via `items`). Atomic per claim under OS file lock. |
| `adsertio_view` | Recompute verdicts (`id`, `author`, `tag`, `score`, `verdict`, `states`, `compact`, `staged`, paging). Read-only. |
| `adsertio_ls` | Cheap listing of claim ids, summaries, and pointer counts without reading evidence. Read-only. |
| `adsertio_doctor` | Diagnose store, claims, git, evidence stores, and optional `fix: true` for stale temp/1.3 lock cleanup. |
| `adsertio_guide` | Verdict rules, pointer shapes, findings, staged mode, paging, and post-compaction guidance. Read-only. |

Tool budget invariant (`tests/tool_budget.rs`): the compact `tools` array stays `<= 4,000` bytes and `initialize` `instructions` stay `< 500` bytes across all 6 tools.

The single tool group `core` is always on; optional `AGENTS.md` `agent-tools` snippet (see [AGENTS.snippet.md](AGENTS.snippet.md)):

````markdown
```agent-tools
adsertio: tools core
```
````

### Session Hooks (Claude Code, Cursor, AGY)

`adsertio hook --host claude|cursor|agy|generic` prints a ready-to-paste hook running:

```sh
adsertio view --compact --states unverified --states refuted --limit 50 --if-store
```

- `--host claude`: exec-form `SessionStart` (`startup|resume|clear|compact`) and `SubagentStart` (`--wrap claude-subagent`) JSON for `.claude/settings.json`.
- `--host cursor`: `sessionStart` JSON for `.cursor/hooks.json` using `--wrap cursor`.
- `--host agy`: `SessionStart` JSON for `.agents/hooks.json` (or `~/.gemini/config/hooks.json`) using `--wrap agy`.
- `--host generic`: plain command string.

`--if-store` stays completely silent (exit 0) in repositories without `.adsertio/`.

### Diagnostics (`adsertio doctor`)

`adsertio doctor [--fix]` (or `adsertio_doctor`) verifies version/platform, store path and writability, claim integrity and malformed timestamps/commits, abandoned temp or Adsertio 1.3 lock files, network filesystem lock safety, `git` + `HEAD`, Trammel/Chisel/Probatio/Relatum store readability and limits, sibling `adsertio-mcp`, and Windows 260-char path headroom. Exits 0 if all checks pass, 1 otherwise.

### Built to Fail Loudly

- **Damaged claims:** Any corrupt claim halts `view`/`ls` naming the file; never skipped or auto-reset.
- **Strict bounds:** Trammel/Chisel stores capped at 1 GiB; other evidence files at 64 MiB; UTF-8 enforced; paths escaping the project or symlinks in `sigillum:` paths refused.
- **OS-level attach locks:** Per-claim `.adsertio/locks/<id>.lock` via `flock` / `LockFileEx` (`src/oslock.rs`); kernel releases immediately if a writer dies. Never delete live lock files.
- **Hands off other stores:** Shared locks when Trammel/Chisel locks exist; zero writes into foreign stores.

### Performance

1.2.0+ indexes each Trammel/Chisel snapshot once per call and evaluates only the requested page (20,000 claims over 100k Trammel steps + 200k Chisel results: `view --limit 500` in 0.48 s / 72 MiB; full 20k `view` in 0.50 s; details in [docs/perf/1.2.0.md](docs/perf/1.2.0.md)).

### Build, Lint & Test

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

Pushing a `v*` tag builds the four release archives + `SHA256SUMS` via GitHub Actions.

For AI agents: read [AGENTS.md](AGENTS.md). Licence: MIT ([LICENSE](LICENSE)).
