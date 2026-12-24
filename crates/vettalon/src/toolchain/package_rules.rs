use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};

use super::{RawFinding, mcp};
use crate::audit::schema::Severity;
use crate::hunt::package_intel::{Package, PackageIntel, PrivateRegistries};
use crate::hunt::registry::{
    HttpGet,
    names::{self, PackageNameStatus, PackageNames},
};
use crate::hunt::{DependencyTarget, osv, popular};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct Use {
    pub item: usize,
    pub file: PathBuf,
    pub line: Option<usize>,
    pub package: Package,
    pub mcp: bool,
    pub private: bool,
    pub secret: bool,
    pub negated: bool,
}

pub(super) fn invalid(file: &Path, line: Option<usize>, spec: &str) -> RawFinding {
    let shown = mcp::display_spec(spec);
    RawFinding::new(
        "MC006",
        Severity::Medium,
        Some(file),
        line,
        &format!(
            "unparseable npm package spec {shown:?}; not looked up, so MC002 was not evaluated for it"
        ),
        &shown,
    )
}

struct Assessed<'a> {
    use_site: &'a Use,
    evidence: Vec<String>,
    severity: Option<Severity>,
    status: Option<PackageNameStatus>,
    osv_key: Option<usize>,
}

impl Assessed<'_> {
    fn signal(&mut self, severity: Severity, evidence: String) {
        self.severity = self.severity.max(Some(severity));
        self.evidence.push(evidence);
    }

    fn finding(&self, rule: &'static str, severity: Severity, evidence: &str) -> RawFinding {
        let site = self.use_site;
        let p = &site.package;
        let name = popular::normalize(p.ecosystem, &p.name);
        let label = p
            .version
            .as_ref()
            .map_or_else(|| name.clone(), |v| format!("{name}@{v}"));
        let mut finding = RawFinding::new(
            rule,
            severity,
            Some(&site.file),
            site.line,
            &format!("{} package {label}: {evidence}", p.ecosystem.as_str()),
            &label,
        );
        if crate::hunt::registry::names::valid_name(p.ecosystem, &name) {
            finding.package = Some(name);
        }
        finding
    }
}

#[derive(Default)]
pub(super) struct Outcome {
    pub incomplete: Vec<String>,
    pub private_packages: BTreeSet<String>,
}

pub(super) async fn check(
    uses: &[Use],
    private: &PrivateRegistries,
    mal_dir: &Path,
    online: Option<(&dyn HttpGet, &impl osv::OsvClient)>,
    now: DateTime<Utc>,
    mut emit: impl FnMut(&Use, RawFinding),
) -> Outcome {
    let mut outcome = Outcome::default();
    if uses.is_empty() {
        return outcome;
    }
    let mut intel = PackageIntel::load(mal_dir);
    let mut names = online.map(|(http, _)| PackageNames::new(http));
    let mut seen = HashSet::new();
    let mut exact = Vec::new();
    let mut exact_keys = HashMap::new();
    let mut assessed = Vec::new();
    for site in uses.iter().filter(|site| seen.insert(*site)) {
        let p = &site.package;
        let excluded = site.private || private.contains(p.ecosystem, &p.name);
        if excluded && !site.secret {
            outcome.private_packages.insert(super::message(&format!(
                "{}:{}",
                p.ecosystem.as_str(),
                popular::normalize(p.ecosystem, &p.name)
            )));
        }
        let signals = intel.signals(p);
        let mut row = Assessed {
            use_site: site,
            evidence: Vec::new(),
            severity: None,
            status: None,
            osv_key: None,
        };
        if !signals.mal_ids.is_empty() {
            let severity = if p.version.is_some() || signals.all_versions {
                Severity::Critical
            } else {
                Severity::High
            };
            row.signal(
                severity,
                format!(
                    "local malicious-package index: {}",
                    signals.mal_ids.join(", ")
                ),
            );
        }
        if !site.negated
            && let Some(typo) = signals.typo
        {
            row.signal(Severity::Medium, typo.evidence);
        }
        if let Some(names) = &mut names {
            let status = names.lookup(p.ecosystem, &p.name, None, excluded).await;
            match &status {
                PackageNameStatus::Unknown { reason } => {
                    intel
                        .incomplete
                        .insert(format!("package_registry:{reason}"));
                }
                PackageNameStatus::Exists {
                    is_security_placeholder: true,
                    ..
                } => {
                    row.signal(
                        Severity::Critical,
                        "registry security holding package".into(),
                    );
                }
                _ => {}
            }
            if site.mcp
                && !excluded
                && let Some(version) = &p.version
            {
                let name = popular::normalize(p.ecosystem, &p.name);
                let key = (p.ecosystem, name.clone(), version.clone());
                if let Some(&index) = exact_keys.get(&key) {
                    row.osv_key = Some(index);
                } else if exact.len() < names::MAX_NAME_LOOKUPS {
                    let index = exact.len();
                    exact_keys.insert(key, index);
                    exact.push(DependencyTarget {
                        ecosystem: p.ecosystem,
                        name,
                        version: version.clone(),
                        direct: true,
                    });
                    row.osv_key = Some(index);
                } else {
                    intel.incomplete.insert("mc002:osv_lookup_limit".into());
                }
                if matches!(status, PackageNameStatus::Exists { .. }) {
                    match names
                        .lookup(p.ecosystem, &p.name, Some(version), false)
                        .await
                    {
                        PackageNameStatus::VersionAbsent => {
                            intel
                                .incomplete
                                .insert("mc002:registry_version_absent".into());
                        }
                        PackageNameStatus::Unknown { reason } => {
                            intel.incomplete.insert(format!("mc002:{reason}"));
                        }
                        _ => {}
                    }
                }
            }
            row.status = Some(status);
        }
        assessed.push(row);
    }
    let advisories = match online {
        Some((_, client)) if !exact.is_empty() => osv::scan_known(&exact, client).await,
        _ => Vec::new(),
    };
    for mut row in assessed {
        let site = row.use_site;
        if let Some(key) = row.osv_key {
            let advisory = &advisories[key];
            if advisory.osv.status == osv::OsvStatus::Failed {
                intel.incomplete.insert("mc002:osv_unavailable".into());
            }
            for known in &advisory.known {
                row.signal(
                    if known.id.starts_with("MAL-") {
                        Severity::Critical
                    } else {
                        Severity::High
                    },
                    format!("OSV advisory {}", known.id),
                );
            }
        }
        let registry_signal = match &row.status {
            Some(PackageNameStatus::PackageAbsent) if !site.negated => Some((
                Severity::High,
                "public registry package name does not exist; possible AI-generated name, slopsquatting candidate, or removed package",
            )),
            Some(PackageNameStatus::Exists {
                created_at,
                is_security_placeholder: false,
                ..
            }) if names::is_new(*created_at, now) => Some((
                Severity::Medium,
                "public package registered within the last 14 days; verify its publisher before executing it",
            )),
            _ => None,
        };
        if site.mcp {
            if let Some((severity, reason)) = registry_signal {
                emit(site, row.finding("MC008", severity, reason));
            }
        } else if let Some((severity, reason)) = registry_signal {
            row.signal(severity, reason.into());
        }
        if let Some(mut severity) = row.severity {
            if !site.mcp && row.evidence.len() > 1 {
                severity = severity.max(Severity::High);
            }
            let code = if site.mcp { "MC002" } else { "TC015" };
            let evidence = format!(
                "{}. Verify the package identity and publisher, and use a reviewed exact version.",
                row.evidence.join("; ")
            );
            emit(site, row.finding(code, severity, &evidence));
        }
    }
    outcome.incomplete = intel
        .incomplete
        .into_iter()
        .map(|r| {
            if r.starts_with("mal_index_absent:") && uses.iter().any(|site| site.mcp) {
                "mc002:mal_index_absent".into()
            } else {
                r
            }
        })
        .collect();
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mc006_redacts_the_spec() {
        let secret = "sk-test-AAAAAAAAAAAAAAAAAAAAAAAA"; // gitleaks:allow (fake test value)
        let f = invalid(Path::new("cfg.json"), Some(1), secret);
        assert_eq!(f.rule, "MC006");
        assert_eq!(f.severity, Severity::Medium);
        assert!(!f.message.contains("AAAAAAAA") && !f.excerpt.contains("AAAAAAAA"));
    }
}
