use std::{
    collections::BTreeMap,
    path::{Component, Path},
};

use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Thresholds {
    pub fail_on: Option<String>,
    pub min_severity: Option<String>,
    pub min_evidence: Option<String>,
    pub allow_maintainer_confirmed: Option<bool>,
    pub require_signed: Option<bool>,
    pub rules: BTreeMap<String, Rule>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Rule {
    pub disabled: bool,
    pub severity: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Allowlist {
    pub mcp: Option<Vec<McpIdentity>>,
    pub packages: Option<Vec<PackageIdentity>>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct McpIdentity {
    pub name: String,
    pub executable: String,
    pub executable_sha256: String,
    #[serde(default)]
    pub args_sha256: Option<String>,
    pub target: Option<String>,
    pub target_sha256: Option<String>,
    pub package: Option<PackageIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageIdentity {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Registries {
    pub private_npm_scopes: Vec<String>,
    pub allowed_registries: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Waiver {
    pub id: String,
    pub rule_id: String,
    pub reason: String,
    pub expires_at: String,
    pub path_prefix: Option<String>,
    pub package: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepoPolicy {
    pub schema_version: u32,
    #[serde(default)]
    pub defaults: Thresholds,
    #[serde(default)]
    pub scan: Thresholds,
    #[serde(default)]
    pub toolchain: Thresholds,
    #[serde(default)]
    pub deps_check: Thresholds,
    #[serde(default)]
    pub verification_gate: Thresholds,
    #[serde(default)]
    pub allowlist: Allowlist,
    #[serde(default)]
    pub denylist: Allowlist,
    #[serde(default)]
    pub registries: Registries,
    #[serde(default)]
    pub waivers: Vec<Waiver>,
}

pub(super) fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 200
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

pub(super) fn relative(value: &str) -> bool {
    !value.is_empty()
        && !value.contains(['\\', ':'])
        && !value.chars().any(char::is_control)
        && Path::new(value)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
        && value
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".."))
}

pub(super) fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) fn rfc3339(value: &str) -> Result<DateTime<FixedOffset>, String> {
    if !value.is_ascii()
        || value.len() < 20
        || !matches!(value.as_bytes()[10], b'T' | b't')
        || value.as_bytes()[17..19] == *b"60"
    {
        return Err("expected an RFC 3339 timestamp".into());
    }
    DateTime::parse_from_rfc3339(value).map_err(|_| "expected an RFC 3339 timestamp".into())
}

impl Allowlist {
    pub fn normalize(&mut self) -> Result<(), String> {
        if let Some(entries) = &mut self.mcp {
            for identity in entries.iter_mut() {
                identity.validate()?;
                if let Some(package) = &mut identity.package {
                    package.normalize()?;
                }
            }
            entries.sort();
            entries.dedup();
        }
        if let Some(entries) = &mut self.packages {
            for identity in entries.iter_mut() {
                identity.normalize()?;
            }
            entries.sort();
            entries.dedup();
        }
        Ok(())
    }
}

impl PackageIdentity {
    pub(super) fn normalized_name(ecosystem: &str, name: &str) -> Option<String> {
        use crate::hunt::{Ecosystem, popular, registry::names::valid_name};
        let ecosystem = match ecosystem {
            "npm" => Ecosystem::Npm,
            "pypi" => Ecosystem::PyPi,
            "cargo" => Ecosystem::Cargo,
            "go" | "golang" => Ecosystem::Go,
            _ => return None,
        };
        let valid = if ecosystem == Ecosystem::Go {
            relative(name)
                && name.len() <= 240
                && !name.split('/').any(crate::toolchain::is_secret_shaped)
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
        } else {
            valid_name(ecosystem, name)
        };
        valid.then(|| popular::normalize(ecosystem, name))
    }

    pub fn normalize(&mut self) -> Result<(), String> {
        self.validate()?;
        self.name =
            Self::normalized_name(&self.ecosystem, &self.name).ok_or("invalid package identity")?;
        Ok(())
    }
}

impl PackageIdentity {
    pub fn validate(&self) -> Result<(), String> {
        use crate::hunt::{Ecosystem, package_intel::spec::exact_version};
        let valid = match self.ecosystem.as_str() {
            "npm" | "pypi" | "cargo" => {
                let ecosystem = match self.ecosystem.as_str() {
                    "npm" => Ecosystem::Npm,
                    "pypi" => Ecosystem::PyPi,
                    _ => Ecosystem::Cargo,
                };
                exact_version(ecosystem, &self.version).as_deref() == Some(&self.version)
            }
            "go" => self.version.strip_prefix('v').is_some_and(|version| {
                exact_version(Ecosystem::Cargo, version).as_deref() == Some(version)
            }),
            _ => false,
        };
        if !valid || Self::normalized_name(&self.ecosystem, &self.name).is_none() {
            return Err("invalid package identity".into());
        }
        Ok(())
    }
}

impl McpIdentity {
    pub fn validate(&self) -> Result<(), String> {
        if !identifier(&self.name)
            || !relative(&self.executable)
            || !digest(&self.executable_sha256)
            || self
                .args_sha256
                .as_deref()
                .is_some_and(|value| !digest(value))
            || self.target.is_some() != self.target_sha256.is_some()
            || self.target.as_deref().is_some_and(|value| !relative(value))
            || self
                .target_sha256
                .as_deref()
                .is_some_and(|value| !digest(value))
            || (self.target.is_some() && self.package.is_some())
        {
            return Err("invalid MCP identity".into());
        }
        if let Some(package) = &self.package {
            package.validate()?;
        }
        Ok(())
    }
}

impl Thresholds {
    pub fn validate(&self) -> Result<(), String> {
        let severity = |v: &str| matches!(v, "info" | "low" | "medium" | "high" | "critical");
        if self
            .fail_on
            .as_deref()
            .is_some_and(|v| v != "none" && !severity(v))
            || self
                .min_severity
                .as_deref()
                .is_some_and(|v| !severity(v) || v == "info")
            || self
                .min_evidence
                .as_deref()
                .is_some_and(|v| !matches!(v, "target" | "differential" | "confirmed"))
            || self.rules.iter().any(|(id, rule)| {
                !identifier(id)
                    || rule.severity.as_deref().is_some_and(|v| !severity(v))
                    || (rule.disabled && rule.severity.is_some())
            })
        {
            return Err("invalid policy thresholds or rule settings".into());
        }
        Ok(())
    }
}

impl RepoPolicy {
    pub fn validate(&mut self) -> Result<(), String> {
        if self.schema_version != 1 {
            return Err("unsupported repository policy schema_version".into());
        }
        for section in [
            &self.defaults,
            &self.scan,
            &self.toolchain,
            &self.deps_check,
            &self.verification_gate,
        ] {
            section.validate()?;
        }
        self.allowlist.normalize()?;
        self.denylist.normalize()?;
        for scope in &self.registries.private_npm_scopes {
            if !scope.strip_prefix('@').is_some_and(identifier) {
                return Err("invalid private npm scope".into());
            }
        }
        self.registries.private_npm_scopes.sort();
        self.registries.private_npm_scopes.dedup();
        if let Some(registries) = self.registries.allowed_registries.as_mut() {
            for registry in registries.iter_mut() {
                let url = reqwest::Url::parse(registry).map_err(|_| "invalid registry origin")?;
                if url.scheme() != "https"
                    || url.host_str().is_none()
                    || !url.username().is_empty()
                    || url.password().is_some()
                    || url.query().is_some()
                    || url.fragment().is_some()
                    || url.path() != "/"
                {
                    return Err("allowed registries must be HTTPS origins".into());
                }
                *registry = url.origin().ascii_serialization();
            }
            registries.sort();
            registries.dedup();
        }
        self.waivers.sort_by(|a, b| a.id.cmp(&b.id));
        if self.waivers.windows(2).any(|pair| pair[0].id == pair[1].id) {
            return Err("duplicate waiver id".into());
        }
        for waiver in &mut self.waivers {
            if !identifier(&waiver.id)
                || !identifier(&waiver.rule_id)
                || !vettalon_contract::visible_text::is_visible_text(&waiver.reason, 1024)
                || waiver
                    .path_prefix
                    .as_deref()
                    .is_some_and(|path| !relative(path))
                || waiver.package.as_deref().is_some_and(|name| {
                    name.is_empty()
                        || !name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"@/._-".contains(&b))
                })
            {
                return Err("invalid waiver".into());
            }
            waiver.expires_at = rfc3339(&waiver.expires_at)?.to_utc().to_rfc3339();
        }
        Ok(())
    }
}
