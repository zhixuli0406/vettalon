use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;
use serde_json::json;

use super::{McpTransport, local_docker_endpoint_policy, protocol};
use crate::{
    audit::{
        retest_package::mcp_receipt::{
            self, Check, EffectiveMcpSettings, NetworkMode, Observation, Outcome, RECORD_SCHEMA,
            REVERIFY_TRIGGER, Record, SANDBOX_PROFILE, VERIFIER_VERSION,
        },
        schema::sha256_hex,
        verification_context::is_sha256,
    },
    sandbox::{DEFAULT_POC_IMAGE, EXECUTION_TIMEOUT_PREFIX, LocalMcpSandbox},
    util::read_regular_file,
};

const HARNESS: &str = include_str!("harness.py");
const ARTIFACT_LIMIT: u64 = 128 * 1024;

#[derive(clap::Args, Clone, Debug)]
pub struct RunOptions {
    /// A bounded local Python MCP server file.
    #[arg(long)]
    pub target: PathBuf,
    /// Optionally require this lowercase SHA-256 for the local file.
    #[arg(long)]
    pub artifact_sha256: Option<String>,
    /// Exact local OCI image configuration bytes used to derive the image ID.
    #[arg(long)]
    pub image_config: PathBuf,
    /// A local tag or image ID. The runner never pulls images.
    #[arg(long, default_value = DEFAULT_POC_IMAGE)]
    pub image: String,
    #[arg(long)]
    pub repo_id: String,
    #[arg(long, value_enum)]
    pub transport: McpTransport,
    /// Guest loopback port for HTTP. Defaults to 8765.
    #[arg(long, value_parser = clap::value_parser!(u16).range(1024..))]
    pub port: Option<u16>,
    /// Hard host execution deadline in seconds.
    #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u64).range(1..=120))]
    pub timeout_secs: u64,
}

#[derive(Serialize)]
pub struct Coverage {
    pub n: usize,
    pub v: usize,
    pub u: usize,
}

#[derive(Serialize)]
pub struct Report {
    pub schema: &'static str,
    pub transport: McpTransport,
    pub status: &'static str,
    pub reason: &'static str,
    pub target_immutable_digest: String,
    pub enabled_verifier_classes: Vec<Check>,
    pub sandbox_isolation_profile: &'static str,
    pub reverify_trigger: &'static str,
    pub coverage: Coverage,
    pub observations: Vec<Observation>,
    pub container_exit_code: Option<i64>,
    pub stderr_bytes: Option<usize>,
    pub http_statuses: Vec<u16>,
}

pub struct AssessmentRun {
    pub report: Report,
    settings: Vec<u8>,
}

impl Report {
    fn finish(&mut self, reason: &'static str) {
        let n = self.observations.len();
        let v = self
            .observations
            .iter()
            .filter(|item| item.outcome == Outcome::Observed)
            .count();
        self.coverage = Coverage { n, v, u: n - v };
        self.status = if v == n {
            "compliant"
        } else if self
            .observations
            .iter()
            .any(|item| item.outcome == Outcome::Incomplete)
        {
            "incomplete"
        } else {
            "noncompliant"
        };
        self.reason = reason;
    }

    fn record(&mut self, class: Check, outcome: Outcome) {
        if let Some(observation) = self
            .observations
            .iter_mut()
            .find(|entry| entry.class == class)
        {
            observation.outcome = outcome;
        }
    }

    fn observe_capture(&mut self, capture: &[u8]) -> &'static str {
        match protocol::assess(self.transport, capture) {
            Ok(conformance) => {
                self.record(Check::ProtocolConformance, conformance.protocol);
                if let Some(origin) = conformance.origin {
                    self.record(Check::OriginValidation, origin);
                }
                self.http_statuses = conformance.http_statuses;
                conformance.reason
            }
            Err(reason) => reason,
        }
    }

    pub fn exit_code(&self) -> i32 {
        if self.status == "compliant" { 0 } else { 2 }
    }

    pub fn sarif(&self) -> serde_json::Value {
        json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "Vettalon MCP conformance"}},
                "results": [],
                "properties": {"mcp_verification": self}
            }]
        })
    }
}

impl AssessmentRun {
    pub fn effective_settings(&self) -> &[u8] {
        &self.settings
    }

    pub fn write_bundle(
        &self,
        out: &Path,
        options: &RunOptions,
        now: DateTime<Utc>,
    ) -> Result<(), &'static str> {
        if !self.report.observations.iter().any(|entry| {
            entry.class == Check::CleanupConfirmation && entry.outcome == Outcome::Observed
        }) {
            return Err("MCP receipt withheld because cleanup is unconfirmed");
        }
        mcp_receipt::write_unsigned_package(
            out,
            &Record {
                schema: RECORD_SCHEMA.into(),
                repo_id: options.repo_id.clone(),
                transport: self.report.transport,
                affected_version: None,
                cwe: Vec::new(),
                verifier_version: VERIFIER_VERSION.into(),
                target_immutable_digest: self.report.target_immutable_digest.clone(),
                sandbox_isolation_profile: SANDBOX_PROFILE.into(),
                network_mode: NetworkMode::None,
                reverify_trigger: REVERIFY_TRIGGER.into(),
                expires_at: now + TimeDelta::days(7),
                observations: self.report.observations.clone(),
            },
            now,
        )
    }
}

fn explicit_local_file(path: &Path) -> Result<PathBuf, &'static str> {
    let text = path.to_str().ok_or("MCP input path must be UTF-8")?;
    if text.is_empty()
        || text.starts_with("//")
        || text.contains([':', '\\'])
        || text.chars().any(char::is_control)
    {
        return Err("MCP inputs must identify local regular files");
    }
    let metadata = path
        .symlink_metadata()
        .map_err(|_| "MCP input file is unavailable")?;
    if !metadata.file_type().is_file() {
        return Err("MCP inputs must identify local regular files");
    }
    path.canonicalize()
        .map_err(|_| "MCP input path cannot be resolved")
}

pub async fn run(options: &RunOptions) -> Result<AssessmentRun, String> {
    if !mcp_receipt::valid_repo_id(&options.repo_id)
        || !(1..=120).contains(&options.timeout_secs)
        || options
            .port
            .is_some_and(|port| port < 1024 || options.transport == McpTransport::Stdio)
    {
        return Err("invalid MCP repository, port or timeout".into());
    }
    let target = explicit_local_file(&options.target)?;
    if target.extension().is_none_or(|extension| extension != "py") {
        return Err("MCP target must be a local Python server file".into());
    }
    let artifact = read_regular_file(&target, ARTIFACT_LIMIT)
        .map_err(|_| "MCP artifact unreadable or exceeds its size limit")?;
    if let Some(pin) = &options.artifact_sha256
        && (!is_sha256(pin) || sha256_hex(&artifact) != *pin)
    {
        return Err("MCP artifact digest does not match".into());
    }
    let image_config = explicit_local_file(&options.image_config)?;
    let config = read_regular_file(&image_config, 1024 * 1024)
        .map_err(|_| "MCP image configuration unreadable or exceeds its size limit")?;
    let local_image_id = format!("sha256:{}", sha256_hex(&config));
    let port =
        (options.transport == McpTransport::LoopbackHttp).then_some(options.port.unwrap_or(8765));
    let effective_settings = EffectiveMcpSettings::new(
        options.repo_id.clone(),
        options.transport,
        sha256_hex(HARNESS.as_bytes()),
        port,
        options.timeout_secs,
    )?;
    let settings = serde_json::to_vec_pretty(&effective_settings)
        .map_err(|_| "cannot serialize MCP candidate settings")?;
    let mut classes = vec![
        Check::IsolationConfiguration,
        Check::ProtocolConformance,
        Check::CleanupConfirmation,
    ];
    if port.is_some() {
        classes.push(Check::OriginValidation);
    }
    classes.sort_unstable();
    let mut report = Report {
        schema: "vettalon.mcp-verify/1",
        transport: options.transport,
        status: "incomplete",
        reason: "not_started",
        target_immutable_digest: mcp_receipt::candidate_digest(
            &local_image_id,
            &artifact,
            &settings,
        ),
        enabled_verifier_classes: classes.clone(),
        sandbox_isolation_profile: SANDBOX_PROFILE,
        reverify_trigger: REVERIFY_TRIGGER,
        coverage: Coverage {
            n: classes.len(),
            v: 0,
            u: classes.len(),
        },
        observations: classes
            .into_iter()
            .map(|class| Observation {
                class,
                outcome: Outcome::Incomplete,
            })
            .collect(),
        container_exit_code: None,
        stderr_bytes: None,
        http_statuses: Vec::new(),
    };

    let run_result = run_isolated(options, &target, &local_image_id, &artifact, port).await;
    let reason = match run_result {
        Ok(result) => {
            report.container_exit_code = Some(result.exit_code);
            report.stderr_bytes = Some(result.stderr_bytes);
            report.record(Check::IsolationConfiguration, Outcome::Observed);
            report.record(Check::CleanupConfirmation, Outcome::Observed);
            if result.exit_code != 0 {
                "container_process_nonzero_exit"
            } else {
                report.observe_capture(&result.stdout)
            }
        }
        Err(reason) => reason,
    };
    report.finish(reason);
    Ok(AssessmentRun { report, settings })
}

async fn run_isolated(
    options: &RunOptions,
    target: &Path,
    image_id: &str,
    artifact: &[u8],
    port: Option<u16>,
) -> Result<crate::sandbox::McpProcess, &'static str> {
    let host = local_docker_endpoint_policy()?;
    let root = target
        .parent()
        .ok_or("MCP artifact must have a local parent")?;
    let sandbox = LocalMcpSandbox::detect(&options.image, host, root)
        .await
        .map_err(|_| "local_docker_or_image_unavailable")?;
    if sandbox.image() != image_id {
        return Err("local_image_configuration_digest_mismatch");
    }
    let input = format!(
        "{HARNESS}\nmain(bytes.fromhex('{}'), '{}', {})\n",
        hex::encode(artifact),
        options.transport.as_str(),
        port.unwrap_or_default()
    );
    sandbox
        .run(&input, Duration::from_secs(options.timeout_secs))
        .await
        .map_err(|error| {
            if error.contains("cleanup unconfirmed") {
                "sandbox_cleanup_unconfirmed"
            } else if error.contains("Docker client exited before isolation") {
                "docker_client_early_exit"
            } else if error.starts_with(EXECUTION_TIMEOUT_PREFIX) {
                "container_hard_timeout"
            } else {
                "sandbox_execution_incomplete"
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_wire_failures_remain_incomplete_and_earn_no_protocol_credit() {
        const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}}"#;
        const TOOLS: &str = r#"{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}"#;

        for invalid in [
            format!("noise {TOOLS}"),
            format!("{TOOLS} trailing"),
            format!("```json\n{TOOLS}\n```"),
            format!("\u{00a0}{TOOLS}"),
            format!("{TOOLS}\u{00a0}"),
        ] {
            let event = format!("data: {}\n\n", invalid.replace('\n', "\ndata: "));
            for (transport, capture) in [
                (
                    McpTransport::Stdio,
                    json!({
                        "stdout": hex::encode(format!("{INITIALIZE}\n{invalid}\n")), "server_exit": 0,
                    }),
                ),
                (
                    McpTransport::LoopbackHttp,
                    json!({
                        "replies":[
                            {"status":200,"kind":"application/json","body":hex::encode(INITIALIZE)},
                            {"status":202,"kind":"text/plain","body":""},
                            {"status":200,"kind":"application/json","body":hex::encode(&invalid)}
                        ],
                        "invalid_origin_status":403,"server_exit":null
                    }),
                ),
                (
                    McpTransport::LoopbackHttp,
                    json!({
                        "replies":[
                            {"status":200,"kind":"application/json","body":hex::encode(INITIALIZE)},
                            {"status":202,"kind":"text/plain","body":""},
                            {"status":200,"kind":"text/event-stream","body":hex::encode(event)}
                        ],
                        "invalid_origin_status":403,"server_exit":null
                    }),
                ),
            ] {
                let mut report = Report {
                    schema: "vettalon.mcp-verify/1",
                    transport,
                    status: "",
                    reason: "",
                    target_immutable_digest: format!("sha256:{}", "0".repeat(64)),
                    enabled_verifier_classes: vec![Check::ProtocolConformance],
                    sandbox_isolation_profile: SANDBOX_PROFILE,
                    reverify_trigger: REVERIFY_TRIGGER,
                    coverage: Coverage { n: 0, v: 0, u: 0 },
                    observations: vec![Observation {
                        class: Check::ProtocolConformance,
                        outcome: Outcome::Incomplete,
                    }],
                    container_exit_code: Some(0),
                    stderr_bytes: Some(0),
                    http_statuses: Vec::new(),
                };
                let reason = report.observe_capture(format!("{capture}\n").as_bytes());
                report.finish(reason);
                assert_eq!(report.status, "incomplete", "{transport:?}: {invalid:?}");
                assert_eq!(report.exit_code(), 2);
                assert_eq!(
                    (report.coverage.n, report.coverage.v, report.coverage.u),
                    (1, 0, 1)
                );
            }
        }
    }

    #[test]
    fn coverage_keeps_every_class_in_the_sarif_denominator() {
        let mut report = Report {
            schema: "vettalon.mcp-verify/1",
            transport: McpTransport::Stdio,
            status: "",
            reason: "",
            target_immutable_digest: format!("sha256:{}", "0".repeat(64)),
            enabled_verifier_classes: vec![Check::ProtocolConformance, Check::CleanupConfirmation],
            sandbox_isolation_profile: SANDBOX_PROFILE,
            reverify_trigger: REVERIFY_TRIGGER,
            coverage: Coverage { n: 0, v: 0, u: 0 },
            observations: vec![
                Observation {
                    class: Check::ProtocolConformance,
                    outcome: Outcome::Incomplete,
                },
                Observation {
                    class: Check::CleanupConfirmation,
                    outcome: Outcome::Observed,
                },
            ],
            container_exit_code: Some(0),
            stderr_bytes: Some(0),
            http_statuses: Vec::new(),
        };
        report.finish("invalid_stdio_framing");
        let sarif = report.sarif();
        let embedded = &sarif["runs"][0]["properties"]["mcp_verification"];
        assert_eq!(embedded["coverage"], json!({"n": 2, "v": 1, "u": 1}));
        assert_eq!(embedded["status"], "incomplete");
        assert_eq!(report.exit_code(), 2);
    }
}
