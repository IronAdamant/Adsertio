//! Adsertio: one verified-or-unverified view per claim, read from the evidence
//! that Trammel, Chisel and Probatio left on disk, and the rules Relatum keeps.
//! Standard library only. See basis.md for the design and SPEC.md for the format.

pub mod attestation;
pub mod cache;
pub mod chisel;
pub mod chisel_idx;
pub mod claim;
pub mod cli;
pub(crate) mod cli_cmd;
pub mod doctor;
pub mod fresh;
pub mod fsx;
pub mod groups;
pub mod home;
pub mod hook;
pub mod ingest;
pub mod json;
pub mod lock;
pub mod mcp;
pub mod oslock;
pub mod paging;
pub mod probatio;
pub mod read;
pub mod relatum;
pub mod selector;
pub mod sigillum_core;
pub mod sigillum_ev;
pub(crate) mod sigillum_sig;
pub mod store;
pub mod tool;
pub mod tools;
pub mod trammel;
pub mod trammel_idx;
pub mod trust;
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
