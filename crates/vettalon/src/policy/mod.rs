//! Declarative, repository-scoped audit policy.

mod load;
mod resolve;
mod schema;

pub use load::{PolicyArgs, load, parse};
pub use resolve::{Audit, Command, Decision, Effective, Overrides, audit_json, canonical_digest};
pub use schema::{Allowlist, McpIdentity, PackageIdentity, RepoPolicy, Thresholds};

#[cfg(test)]
mod tests;

pub(crate) use load::contained;
pub(crate) mod registry;

/// Package intelligence can be incomplete while the configured identity remains known.
pub(crate) fn package_intel_issue(reason: &str) -> bool {
    reason == "mc002:mal_index_absent"
        || reason.starts_with("mal_index_")
        || reason.starts_with("typosquat_unavailable:")
}
