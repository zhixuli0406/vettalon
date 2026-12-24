//! vettalon: multi-model security audit for your own code.
//!
//! OSS scanners plus an AI audit where modules are split between finder
//! models and every candidate is challenged by a verifier of a different
//! model family. Every model reply is checked against a strict contract
//! (`vettalon-contract`); a reply that breaks it is discarded, never
//! repaired.

pub mod attest;
pub mod audit;
pub mod budget;
pub mod config;
pub mod deps_check;
pub mod disclose;
pub mod explain;
pub mod guard;
pub mod hunt;
#[doc(hidden)]
pub mod inbound;
pub mod joern;
pub mod kb;
pub mod lang;
pub mod llm;
pub mod sandbox;
pub mod toolchain;
pub mod util;

pub mod mcp;
pub mod mcp_verify;
pub mod policy;
pub mod remediation;
