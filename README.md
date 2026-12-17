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
- **No hand-waving critical findings:** If a reviewer logs a blocking (`p0` or `p1`) defect, an assistant cannot dismiss it as "disproven" with prose, a self-authored JSON file, or a Chisel `record_result` entry. Adsertio refuses the dismissal unless a fresh Trammel or Probatio receipt tied to `HEAD` passes (with no failing evidence), or a separate trusted signer signs off against your signers file (`~/.config/sigillum/allowed_signers`).
- **Ingesting hand-back reports:** `adsertio ingest-report --file <report> --author <agent>` (or MCP `adsertio_ingest_report`) reads `verified:` lines from a report, turns each into a claim, checks verifiable pointers immediately, and leaves everything else unverified.
- **Tracking review fixes:** Findings track their real remediation state (`open`, `partial`, `resolved`, `regressed`, `disproven`), so a partially fixed or regressed issue never sneaks through as "verified".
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
- The operating system's `ssh-keygen` binary by absolute path with a cleared environment (plus `SystemRoot` and `ProgramData` derived from the system directory on Windows), exclusively when evaluating detached OpenSSH `sigillum:<target>#sig:<sig>` pointers.

`SPEC.md` defines the exact storage and protocol format; [AGENTS.md](AGENTS.md) is the complete agent contract, module map, and invariant list.

### Verification, Findings & Report Ingestion

1. **Report ingestion (`src/ingest.rs`):**
   - `adsertio ingest-report --file <path> [--author <agent>] [--json]` and MCP `adsertio_ingest_report` parse `verified: <statement> [| evidence: <pointer>]` lines outside fenced code blocks (any case, optional list marker), validate and read the report before creating the store on first use (MCP restricts paths to regular non-symlink files inside the project), attach valid pointers and check them immediately, leave missing or non-pointer evidence unverified, and skip already-ingested lines on re-run.
2. **`sigillum:` evidence adapter (`src/sigillum_ev.rs`, `src/sigillum_sig.rs`, `src/trust.rs`) & embedded `src/velum/`:**
   - `sigillum:<file>@<stamp>`: verifies one project-relative file against a `sha256-c1:` or `sha256:` stamp via the embedded verbatim Velum core subset (`src/velum/crypto.rs` + `src/velum/stamp.rs`; `tests/velum_copy.rs` verifies its pinned hashes and conformance vectors).
   - `sigillum:file:<manifest>@<stamp>[#strict]`: verifies the manifest stamp, checks every format-1 `<stamp>  <path>` entry on disk, and with `#strict` fails closed if unlisted regular files exist under the project root.
   - `sigillum:<target>#sig:<sig>`: verifies a detached OpenSSH signature over `sha256-c1` canonical bytes against the account's shared signers file (`<os-home>/.config/sigillum/allowed_signers`, ignoring `HOME`/`USERPROFILE`, refusing symlinks and per-project `@<signers>` overrides) using the system's `ssh-keygen` binary by absolute path (never `PATH`, never `SIGILLUM_BIN`, stripping `\\?\` on Windows). Fails closed if verification fails, the signers file is missing/unusable, or `ssh-keygen` cannot run.
3. **Self-authored `attestation:` JSON files (`src/attestation.rs`):**
   - `attestation:<path>[#<gate>]`: validates a JSON attestation object (`<= 64 MiB`), optional `"gate"` selector, file and test counts (`exit_code`, `scanned_file_count`, `skipped_file_count`, `skipped_rule_count`, `skipped_test_count`, `executed_test_count`, `expected_test_count`), and 5-state `tool_ledger` (`PASS`, `FAIL`, `NOT_INSTALLED`, `UNSUPPORTED_ENV`, `NOT_RUN`). Failures still refute a claim (`fail`), while an unsigned self-authored JSON file never produces `pass` (`inconclusive`, leaving the claim `unverified`).
4. **Blocking finding disproof lock (`src/verdict.rs`, `src/trust.rs`):**
   - Claims accept optional `severity` (`p0` | `p1` | `p2`) and `finding_state` (`open` | `resolved` | `partial` | `regressed` | `disproven`).
   - Blocking findings (`p0`/`p1`) cannot enter `finding_state: disproven` (refused at write-time in `claim`/`attach`, and downgraded at view-time to `verdict: refuted`, `finding_state: open` if edited on disk) when any evidence item fails, or without either:
     - a fresh passing receipt from `trammel:` (`plan`/`step`) or `probatio:` carrying a paired git commit/tree matched against `HEAD` on every step/record, OR
     - a fresh passing detached `sigillum:` signature verified against your signers file (`<os-home>/.config/sigillum/allowed_signers`) whose verified signer `principal` differs from `claim.author`.
   - Self-authored `attestation:` JSON files, `chisel:` pointers (because Chisel's `record_result` writes caller-asserted passes in the same format as `chisel run`), `relatum:` notes, and file hashes alone never unlock `disproven`.
   - Limits: an agent with a shell can still write a file itself or run another program; the lock covers what the installed Adsertio tool does regardless of arguments, environment variables, and store contents. Protecting `<os-home>/.config/sigillum/` from agent writes is enforced by the host harness's protected-files gate.
5. **Finding remediation states (`src/verdict.rs`):**
   - `finding_state: regressed` forces `verdict: refuted` (`finding regressed`).
   - `finding_state: open` or `partial` prevents a finding from reading `verified` (downgraded to `unverified`).
   - `adsertio attach` / `adsertio_attach` can update `finding_state` (single or batch `items`) alongside or without adding new pointers.
6. **Pre-commit `--staged` / `staged: true` freshness mode (`src/fresh.rs`):**
   - `adsertio view --staged` (MCP `adsertio_view {staged: true}`) verifies every passing evidence item's recorded git tree against the staged index tree (`git --no-optional-locks write-tree`), permitting tool-state-only diffs (`.adsertio/`, `.chisel/`, `.trammel/`, `.probatio/`, `.libellus/`, `.swarmnotes/`). Evidence lacking a recorded tree becomes `stale`.
7. **Probatio `run.json` provenance freshness (`src/probatio.rs`):**
   - Reads optional provenance (`git_commit`, `git_tree`, `timestamp`) from Probatio 0.13.0+ `run.json` so mutation runs participate in commit, tree, and `--staged` freshness checks (older `run.json` files without provenance remain compatible for non-blocking claims).
8. **Claim stamps & forward-compatible frontmatter (`src/claim.rs`):**
   - Written claims include `stamp: sha256-c1:...` covering the canonical claim minus the `stamp:` line. Manual edits or deleting the `stamp:` line set `drifted: true` in `view`, `ls`, and `check`, and `adsertio attach` refuses to overwrite or re-seal a drifted claim.
   - Unknown frontmatter keys written by newer versions (with a valid stamp) are preserved verbatim in original file order on rewrite with warnings instead of failing or dropping fields.
9. **Antigravity (AGY) hook & wrapper support (`src/hook.rs`):**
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
| `sigillum:<target>#sig:<sig>` | detached OpenSSH signature verifies over `sha256-c1` canonical bytes against your signers file (`~/.config/sigillum/allowed_signers`) |
| `attestation:<json-path>[#<gate>]` | never (`fail` if counts/exit/ledger fail; otherwise `inconclusive` because a self-authored JSON file is not independent proof) |

Note: a `probatio mutate diff` run is always `inconclusive` as a whole-run pointer because diff runs do not record the full planned mutant set; point at `#mutant:<id>` or use `mutate generate` + `mutate run`.

#### Freshness Rules

- A pass recorded on `HEAD` (or whose recorded `git_tree` equals `HEAD^{tree}`, or differs only in `.adsertio`, `.chisel`, `.trammel`, `.probatio`, `.libellus`, `.swarmnotes`) is fresh even if it ran before the claim ("ran before the claim"), supporting both test-then-claim hand-backs and claim-then-test workflows.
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
| `inconclusive` | Valid read, neither pass nor fail (e.g. Relatum draft, incomplete/diff Probatio run, unsigned self-authored attestation). |
| `unreadable` | Unsafe path, oversized, non-UTF-8, or damaged format. |
| `no_adapter` | Recognised but intentionally not read (Chisel worktree overlays or individual shards). |

Only `pass` counts toward `verified`, and only `fail` refutes (plus finding state rules).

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
| `adsertio_attach` | Add `tool:path#selector` pointers or update `finding_state` on existing claims (batch via `items`). Atomic per claim under OS file lock. |
| `adsertio_ingest_report` | Parse `verified:` lines from a report file into claims, check verifiable pointers now, leave others unverified. Creates store; idempotent. |
| `adsertio_view` | Recompute verdicts (`id`, `author`, `tag`, `score`, `verdict`, `states`, `compact`, `staged`, paging). Read-only. |
| `adsertio_ls` | Cheap listing of claim ids, summaries, and pointer counts without reading evidence. Read-only. |
| `adsertio_doctor` | Diagnose store, claims, git, signers file, evidence stores, and optional `fix: true` for stale temp/1.3 lock cleanup. |
| `adsertio_guide` | Verdict rules, `tool:path#selector` pointer shapes, findings, staged mode, paging, and post-compaction guidance. Read-only. |

Tool budget invariant (`tests/tool_budget.rs`): the compact `tools` array stays `<= 5,600` bytes and `initialize` `instructions` stay `< 500` bytes across all 7 tools with every parameter described.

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
