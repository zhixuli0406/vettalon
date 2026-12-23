use std::collections::BTreeSet;

use serde::Serialize;

use super::manifest::Site;
use crate::audit::schema::Severity;
use crate::hunt::{Ecosystem, mal_index::MalIndexInfo, popular};
use crate::toolchain::message;

pub const SCHEMA: &str = "vettalon.deps-check/1";
pub const RULES_VERSION: &str = "dc-rules-1";

pub(super) const RULES: &[(&str, &str, &str)] = &[
    (
        "DC001",
        "Known malicious package",
        "Remove the dependency and review prior executions. Choose a verified replacement.",
    ),
    (
        "DC002",
        "Possible package-name impersonation",
        "Verify the intended package spelling, publisher and repository before resolving it.",
    ),
    (
        "DC003",
        "Undeclared external import",
        "Declare the verified package in the owning manifest or correct the import.",
    ),
    (
        "DC004",
        "Public package name absent",
        "Confirm the package identity and registry before installing. Correct generated names or configure the intended private registry.",
    ),
    (
        "DC005",
        "Recently registered public package",
        "Verify the publisher, source repository and intended release before pinning a version.",
    ),
];

#[derive(Serialize)]
pub struct Finding {
    pub rule: &'static str,
    pub severity: Severity,
    pub path: String,
    pub line: usize,
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: Option<String>,
    pub evidence: String,
    pub remediation: &'static str,
}

#[derive(Serialize)]
pub struct Report {
    pub schema: &'static str,
    pub rules_version: &'static str,
    pub online: bool,
    pub files_scanned: usize,
    pub findings: Vec<Finding>,
    pub incomplete_reasons: BTreeSet<String>,
    pub private_packages: BTreeSet<String>,
    pub mal_indexes: Vec<MalIndexInfo>,
    #[serde(skip)]
    pub(super) io_error: bool,
}

impl Report {
    pub(super) fn new(online: bool, files_scanned: usize) -> Self {
        Self {
            schema: SCHEMA,
            rules_version: RULES_VERSION,
            online,
            files_scanned,
            findings: Vec::new(),
            incomplete_reasons: BTreeSet::new(),
            private_packages: BTreeSet::new(),
            mal_indexes: Vec::new(),
            io_error: false,
        }
    }

    pub(super) fn issue(&mut self, issue: &str, path: &std::path::Path) {
        self.incomplete_reasons
            .insert(format!("{issue}:{}", display(path)));
    }

    pub(super) fn add(
        &mut self,
        rule: &'static str,
        severity: Severity,
        site: &Site,
        evidence: &str,
    ) {
        let package = &site.package;
        self.findings.push(Finding {
            rule,
            severity,
            path: display(&site.path),
            line: site.line,
            ecosystem: package.ecosystem,
            name: message(&popular::normalize(package.ecosystem, &package.name)),
            version: package.version.as_deref().map(message),
            evidence: message(evidence),
            remediation: RULES
                .iter()
                .find(|row| row.0 == rule)
                .expect("registered rule")
                .2,
        });
    }

    pub(super) fn render_text(&self) -> String {
        use std::fmt::Write;
        let mut output = format!("Dependency check ({})\n", self.rules_version);
        for f in &self.findings {
            let _ = writeln!(
                output,
                "{}:{}: {} {} {} / {}: {}\n  {}",
                f.path,
                f.line,
                f.rule,
                f.severity.as_str(),
                f.ecosystem.as_str(),
                f.name,
                f.evidence,
                f.remediation
            );
        }
        for reason in &self.incomplete_reasons {
            let _ = writeln!(output, "Incomplete: {reason}");
        }
        let _ = writeln!(
            output,
            "{} candidate files, {} findings, {} private packages",
            self.files_scanned,
            self.findings.len(),
            self.private_packages.len()
        );
        output
    }

    pub fn exit_code(&self, threshold: Option<Severity>) -> i32 {
        if self.io_error {
            2
        } else {
            i32::from(threshold.is_some_and(|s| self.findings.iter().any(|f| f.severity >= s)))
        }
    }
}

pub(super) fn display(path: &std::path::Path) -> String {
    path.iter()
        .map(|component| message(&component.to_string_lossy()))
        .collect::<Vec<_>>()
        .join("/")
}
