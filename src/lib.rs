//! Adsertio: one verified-or-unverified view per claim, read from the evidence
//! that Trammel, Chisel and Probatio left on disk, and the rules Relatum keeps.
//! Standard library only. See basis.md for the design and SPEC.md for the format.

pub mod attestation;
pub mod cache;
pub(crate) mod certum_before;
pub(crate) mod certum_unlock;
pub mod chisel;
pub mod chisel_idx;
pub(crate) mod chisel_parse;
pub mod claim;
pub(crate) mod claim_store;
pub(crate) mod claim_validate;
pub mod cli;
pub(crate) mod cli_cmd;
pub(crate) mod compact_shape;
pub mod defer;
pub mod defer_ledger;
pub mod doctor;
pub(crate) mod doctor_probes;
pub mod fence;
pub mod fresh;
pub(crate) mod fresh_git;
pub mod fsx;
pub(crate) mod gate_keep;
pub mod git_exec;
pub mod groups;
pub mod home;
pub mod hook;
pub mod host_oracle;
pub mod ingest;
pub mod json;
pub mod lock;
pub mod mcp;
pub mod oslock;
pub mod paging;
pub mod passive_receipts;
pub mod path_guard;
pub mod probatio;
pub(crate) mod probatio_io;
pub mod read;
pub mod redact;
pub(crate) mod redact_tokens;
pub(crate) mod redact_urls;
pub mod relatum;
pub mod repo_id;
pub mod selector;
pub mod sigillum_ev;
pub mod sigillum_policy;
pub(crate) mod sigillum_sig;
pub mod store;
pub mod suite_receipts;
pub mod tool;
pub mod tools;
pub(crate) mod tools_attach;
pub(crate) mod tools_check;
pub(crate) mod tools_claim;
pub(crate) mod tools_view;
pub mod trammel;
pub mod trammel_idx;
pub mod trust;
pub mod velum;
pub mod verdict;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub static SERVER: mcp::Server = mcp::Server {
    name: "adsertio",
    version: VERSION,
    instructions: "State checkable results with adsertio_claim (claims: [{summary, evidence}], first call creates store) or adsertio_ingest_report (from verified: lines). Evidence pointers use tool:path#selector (trammel, chisel, probatio, relatum, sigillum). adsertio_attach adds pointers or finding_state; adsertio_view computes verified, refuted or unverified; adsertio_guide explains rules; adsertio_doctor checks store health.",
    tools: tools::TOOLS,
    groups: tools::GROUPS,
    project: store::project_dir,
};
