use serde_json::{Value, json};

use super::Report;
use super::report::RULES;
use crate::audit::schema::Severity;
use crate::toolchain::sarif::uri;

pub(super) fn render(report: &Report) -> Value {
    let rules: Vec<_> = RULES
        .iter()
        .map(|(id, name, help)| {
            json!({
                "id": id, "shortDescription": { "text": name }, "help": { "text": help }
            })
        })
        .collect();
    let results: Vec<_> = report.findings.iter().map(|f| {
        let level = match f.severity {
            Severity::Critical | Severity::High => "error",
            Severity::Medium | Severity::Low => "warning",
            Severity::Info => "note",
        };
        json!({
            "ruleId": f.rule, "level": level,
            "message": { "text": format!("{}: {}. {}", f.name, f.evidence, f.remediation) },
            "locations": [{ "physicalLocation": {
                "artifactLocation": { "uri": uri(&f.path) },
                "region": { "startLine": f.line }
            } }],
            "properties": { "severity": f.severity, "ecosystem": f.ecosystem, "package": f.name }
        })
    }).collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": "vettalon deps-check", "version": env!("CARGO_PKG_VERSION"), "rules": rules } },
            "results": results,
            "invocations": [{
                "executionSuccessful": !report.io_error,
                "properties": {
                    "rules_version": report.rules_version,
                    "complete": report.incomplete_reasons.is_empty(),
                    "incomplete_reasons": report.incomplete_reasons,
                    "private_packages": report.private_packages,
                    "online": report.online
                }
            }]
        }]
    })
}
