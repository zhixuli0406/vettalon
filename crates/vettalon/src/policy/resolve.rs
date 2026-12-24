use std::{collections::BTreeSet, path::Path};

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;

use crate::audit::schema::Severity;

use super::{RepoPolicy, Thresholds, schema};

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Command {
    Scan,
    Toolchain,
    DepsCheck,
    VerificationGate,
}

#[derive(Default)]
pub struct Overrides {
    pub fail_on: Option<String>,
    pub min_severity: Option<String>,
    pub min_evidence: Option<String>,
    pub allow_maintainer_confirmed: Option<bool>,
    pub require_signed: Option<bool>,
    pub scan_verified: bool,
    pub exclude_scopes: Option<Vec<String>>,
    pub context: Value,
}

#[derive(Clone)]
pub struct Effective {
    pub repo: RepoPolicy,
    pub thresholds: Thresholds,
    pub audit: Audit,
    now: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Decision {
    pub subject: String,
    pub outcome: &'static str,
    pub rationale: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Audit {
    pub policy_source: &'static str,
    pub policy_digest: String,
    pub applied_waivers: BTreeSet<String>,
    pub expired_waivers: BTreeSet<String>,
    pub decisions: Vec<Decision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_result: Option<PolicyResult>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyResult {
    pub thresholds: Thresholds,
    pub verdict: &'static str,
    pub exit_code: i32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub gate_conditions: Vec<crate::audit::gate::GateResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_gate: Option<crate::audit::verified_gate::Verdict>,
}

impl Audit {
    pub fn render_result(&self) -> String {
        let Some(result) = &self.policy_result else {
            return String::new();
        };
        let mut text = format!(
            "Policy verdict: {} (exit {})\n",
            result.verdict, result.exit_code
        );
        if let Some(fail_on) = &result.thresholds.fail_on {
            use std::fmt::Write as _;
            let _ = writeln!(text, "Policy fail-on threshold: {fail_on}");
        }
        if let Some(verdict) = result.evidence_gate {
            use std::fmt::Write as _;
            let _ = writeln!(
                text,
                "Evidence gate: {verdict:?}, minimum severity {}, evidence {}, signed receipts {}",
                result.thresholds.min_severity.as_deref().unwrap_or("high"),
                result
                    .thresholds
                    .min_evidence
                    .as_deref()
                    .unwrap_or("differential"),
                result.thresholds.require_signed.unwrap_or_default()
            );
        }
        text
    }
}

pub fn canonical_digest(value: &impl Serialize) -> Result<String, String> {
    let value = serde_json::to_value(value).map_err(|error| error.to_string())?;
    let json = crate::toolchain::mcp::canonical(&value);
    Ok(crate::audit::schema::sha256_hex(json.as_bytes()))
}

impl Effective {
    pub fn new(
        mut repo: RepoPolicy,
        command: Command,
        cli: Overrides,
        default_fail_on: &str,
        now: DateTime<Utc>,
    ) -> Result<Self, String> {
        if let Some(scopes) = cli.exclude_scopes {
            repo.registries.private_npm_scopes = scopes;
        }
        let scopes = &mut repo.registries.private_npm_scopes;
        for scope in scopes.iter_mut() {
            *scope = scope.trim_end_matches('/').to_ascii_lowercase();
        }
        scopes.sort();
        scopes.dedup();
        let mut scan_section = repo.scan.clone();
        let scan_command = matches!(command, Command::Scan);
        let gate = &repo.verification_gate;
        scan_section.require_signed = gate.require_signed.or(scan_section.require_signed);
        let scan_verifies = scan_command
            && (cli.scan_verified
                || cli
                    .require_signed
                    .or(scan_section.require_signed)
                    .or(repo.defaults.require_signed)
                    == Some(true));
        if scan_verifies {
            scan_section.min_severity = gate.min_severity.clone().or(scan_section.min_severity);
            scan_section.min_evidence = gate.min_evidence.clone().or(scan_section.min_evidence);
            scan_section.allow_maintainer_confirmed = gate
                .allow_maintainer_confirmed
                .or(scan_section.allow_maintainer_confirmed);
            scan_section.rules.extend(gate.rules.clone());
        }
        let section = match command {
            Command::Scan => &scan_section,
            Command::Toolchain => &repo.toolchain,
            Command::DepsCheck => &repo.deps_check,
            Command::VerificationGate => &repo.verification_gate,
        };
        let base = &repo.defaults;
        let mut rules = base.rules.clone();
        rules.extend(section.rules.clone());
        let mut decisions = Vec::new();
        fn choose<T: Clone>(
            decisions: &mut Vec<Decision>,
            name: &str,
            cli: Option<T>,
            section: &Option<T>,
            base: &Option<T>,
            default: T,
        ) -> Option<T> {
            let (value, source) = if let Some(value) = cli {
                (value, "explicit CLI flag")
            } else if let Some(value) = section {
                (value.clone(), "command policy")
            } else if let Some(value) = base {
                (value.clone(), "policy defaults")
            } else {
                (default, "CLI default")
            };
            decisions.push(Decision {
                subject: name.into(),
                outcome: "resolved",
                rationale: source.into(),
            });
            Some(value)
        }
        let thresholds = Thresholds {
            fail_on: choose(
                &mut decisions,
                "fail_on",
                cli.fail_on,
                &section.fail_on,
                &base.fail_on,
                if scan_verifies {
                    "none"
                } else {
                    default_fail_on
                }
                .into(),
            ),
            min_severity: choose(
                &mut decisions,
                "min_severity",
                cli.min_severity,
                &section.min_severity,
                &base.min_severity,
                "high".into(),
            ),
            min_evidence: choose(
                &mut decisions,
                "min_evidence",
                cli.min_evidence,
                &section.min_evidence,
                &base.min_evidence,
                "differential".into(),
            ),
            allow_maintainer_confirmed: choose(
                &mut decisions,
                "allow_maintainer_confirmed",
                cli.allow_maintainer_confirmed,
                &section.allow_maintainer_confirmed,
                &base.allow_maintainer_confirmed,
                false,
            ),
            require_signed: choose(
                &mut decisions,
                "require_signed",
                cli.require_signed,
                &section.require_signed,
                &base.require_signed,
                false,
            ),
            rules,
        };
        thresholds.validate()?;
        if thresholds.min_evidence.as_deref() == Some("confirmed")
            && thresholds.allow_maintainer_confirmed != Some(true)
        {
            return Err("confirmed evidence requires maintainer confirmation to be enabled".into());
        }
        let expired_waivers = repo
            .waivers
            .iter()
            .filter(|waiver| schema::rfc3339(&waiver.expires_at).is_ok_and(|expiry| expiry <= now))
            .map(|waiver| waiver.id.clone())
            .collect();
        let policy_digest = canonical_digest(&serde_json::json!({
            "schema_version": repo.schema_version, "command": command, "thresholds": thresholds,
            "scan_verified": scan_verifies, "context": cli.context,
            "allowlist": repo.allowlist, "denylist": repo.denylist, "registries": repo.registries, "waivers": repo.waivers,
        }))?;
        Ok(Self {
            repo,
            thresholds,
            now,
            audit: Audit {
                policy_source: "repository",
                policy_digest,
                applied_waivers: BTreeSet::new(),
                expired_waivers,
                decisions,
                policy_result: None,
            },
        })
    }

    pub fn finish(
        &mut self,
        exit_code: i32,
        evidence_gate: Option<crate::audit::verified_gate::Verdict>,
    ) -> &mut PolicyResult {
        self.audit.policy_result.insert(PolicyResult {
            thresholds: self.thresholds.clone(),
            verdict: match exit_code {
                0 => "passed",
                1 => "blocked",
                _ => "incomplete",
            },
            exit_code,
            gate_conditions: Vec::new(),
            evidence_gate,
        })
    }

    /// Return the severity eligible for the blocking decision.
    pub fn finding(
        &mut self,
        subject: &str,
        rule: &str,
        path: Option<&str>,
        package: Option<&str>,
        severity: Severity,
    ) -> Option<Severity> {
        let mut effective = severity;
        if let Some(setting) = self.thresholds.rules.get(rule) {
            if setting.disabled {
                self.record(subject, "disabled", "rule disabled by repository policy");
                return None;
            }
            if let Some(level) = setting
                .severity
                .as_deref()
                .and_then(|v| v.parse::<Severity>().ok())
            {
                effective = severity.max(level);
            }
        }
        let mut waived = false;
        for waiver in &self.repo.waivers {
            if waiver.rule_id == rule
                && schema::rfc3339(&waiver.expires_at).is_ok_and(|expiry| expiry > self.now)
                && waiver.path_prefix.as_deref().is_none_or(|prefix| {
                    path.is_some_and(|path| {
                        schema::relative(path) && Path::new(path).starts_with(prefix)
                    })
                })
                && waiver
                    .package
                    .as_deref()
                    .is_none_or(|name| package == Some(name))
            {
                self.audit.applied_waivers.insert(waiver.id.clone());
                self.audit.decisions.push(Decision {
                    subject: subject.into(),
                    outcome: "waived",
                    rationale: format!("active waiver {}", waiver.id),
                });
                waived = true;
            }
        }
        if waived {
            None
        } else {
            let rationale = if effective > severity {
                "rule severity raised by repository policy"
            } else {
                "finding remains eligible for the configured gate"
            };
            self.record(subject, "eligible", rationale);
            Some(effective)
        }
    }

    pub fn record(&mut self, subject: &str, outcome: &'static str, rationale: &str) {
        self.audit.decisions.push(Decision {
            subject: subject.into(),
            outcome,
            rationale: rationale.into(),
        });
    }

    pub fn permits_registry(&self, origin: &str) -> bool {
        self.repo
            .registries
            .allowed_registries
            .as_ref()
            .is_none_or(|reg| reg.iter().any(|allowed| allowed == origin))
    }
}

pub fn audit_json(mut value: Value, audit: Option<&Audit>, sarif: bool) -> Value {
    if let Some(audit) = audit {
        let target = if sarif {
            &mut value["runs"][0]["properties"]
        } else {
            &mut value
        };
        if let Value::Object(properties) = serde_json::to_value(audit).expect("serializable audit")
        {
            for (key, value) in properties {
                target[key] = value;
            }
        }
    }
    value
}

impl Effective {
    pub fn package(&mut self, ecosystem: &str, name: &str, version: Option<&str>) -> i32 {
        let allowed = self.repo.allowlist.packages.as_deref();
        let denied = self.repo.denylist.packages.as_deref().unwrap_or_default();
        if allowed.is_none() && denied.is_empty() {
            return 0;
        }
        let safe_name = super::PackageIdentity::normalized_name(ecosystem, name);
        let subject = safe_name.as_ref().map_or_else(
            || format!("{ecosystem}:<unresolved>"),
            |name| format!("{ecosystem}:{name}"),
        );
        let identity = safe_name
            .zip(version)
            .map(|(name, version)| super::PackageIdentity {
                ecosystem: ecosystem.into(),
                name,
                version: version.into(),
            })
            .filter(|value| value.validate().is_ok());
        let (exit, outcome, rationale) = match identity {
            None => (
                2,
                "unresolved_identity",
                "exact package identity could not be resolved",
            ),
            Some(identity) if denied.contains(&identity) => {
                (1, "blocked", "exact package identity is denied")
            }
            Some(_) if allowed.is_none() => (
                0,
                "not_denied",
                "exact package identity is absent from the denylist",
            ),
            Some(identity) if allowed.is_some_and(|list| list.contains(&identity)) => {
                (0, "allowlisted", "exact package identity is allowlisted")
            }
            Some(_) => (
                1,
                "blocked",
                "exact package identity is absent from the allowlist",
            ),
        };
        self.record(&subject, outcome, rationale);
        exit
    }
}
