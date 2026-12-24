//! Offline-by-default manifest and source import reconciliation.

use std::path::PathBuf;

use crate::hunt::registry::{HttpGet, HttpRegistryGet};
use crate::policy::{self, Command, Effective, Overrides, PolicyArgs, registry::RegistryHttp};

mod analyze;
mod builtins;
mod files;
mod manifest;
mod project_files;
mod report;
mod sarif;
mod source;

pub use analyze::check;
pub use report::{Finding, RULES_VERSION, Report, SCHEMA};

#[derive(clap::Args)]
pub struct Args {
    #[command(flatten)]
    policy: PolicyArgs,
    /// Project directory.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Report format.
    #[arg(long, default_value = "text", value_parser = ["text", "json", "sarif"])]
    format: String,
    /// Write the report to a new file.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Exit 1 at or above this severity.
    #[arg(long, value_parser = ["none", "low", "medium", "high", "critical"])]
    fail_on: Option<String>,
    /// Query allowlisted public registries for package existence and age.
    #[arg(long)]
    online: bool,
    /// Local malicious-package index directory.
    #[arg(long)]
    mal_index_dir: Option<PathBuf>,
    /// Treat this npm scope as private (repeatable).
    #[arg(long = "exclude-scope")]
    exclude_scopes: Vec<String>,
    /// Maximum number of eligible project files to consider.
    #[arg(long, default_value_t = 2000, value_parser = clap::value_parser!(u32).range(1..=20_000))]
    max_files: u32,
}

pub async fn run(args: Args) -> i32 {
    fn fail(error: &str) -> i32 {
        eprintln!("[vettalon] {}", crate::toolchain::message(error));
        2
    }
    let now = chrono::Utc::now();
    let mut policy = match policy::load(&args.path, &args.policy).and_then(|repo| {
        repo.map(|repo| {
            Effective::new(
                repo,
                Command::DepsCheck,
                Overrides {
                    fail_on: args.fail_on.clone(),
                    exclude_scopes: (!args.exclude_scopes.is_empty()).then(|| args.exclude_scopes.clone()),
                    context: serde_json::json!({"online": args.online, "max_files": args.max_files}),
                    ..Default::default()
                },
                "high",
                now,
            )
        })
        .transpose()
    }) {
        Ok(policy) => policy,
        Err(error) => return fail(&error),
    };
    let mut scopes = args.exclude_scopes;
    if let Some(policy) = &policy {
        scopes.clone_from(&policy.repo.registries.private_npm_scopes);
    }
    let allowed = policy
        .as_ref()
        .and_then(|policy| policy.repo.registries.allowed_registries.clone());
    let output = match args
        .out
        .as_deref()
        .map(crate::remediation::preflight_new_output)
        .transpose()
    {
        Ok(output) => output,
        Err(error) => return fail(&error),
    };
    let threshold = match crate::toolchain::parse_fail_on(
        policy
            .as_ref()
            .and_then(|p| p.thresholds.fail_on.as_deref())
            .or(args.fail_on.as_deref())
            .unwrap_or("high"),
    ) {
        Ok(severity) => severity,
        Err(error) => return fail(&error),
    };
    let client = args.online.then(HttpRegistryGet::for_package_names);
    let registry = client
        .as_ref()
        .zip(allowed.as_deref())
        .map(|(client, allowed)| RegistryHttp {
            client,
            allowed,
            blocked: Default::default(),
        });
    let http = registry
        .as_ref()
        .map(|client| client as &dyn HttpGet)
        .or_else(|| client.as_ref().map(|client| client as &dyn HttpGet));
    let mal_dir = args
        .mal_index_dir
        .unwrap_or_else(|| crate::util::vettalon_home().join("mal-index"));
    let (report, mut policy_exit) = match analyze::check_with_policy(
        &args.path,
        &mal_dir,
        &scopes,
        args.max_files as usize,
        http,
        now,
        policy.as_mut(),
    )
    .await
    {
        Ok(report) => report,
        Err(error) => return fail(&error.to_string()),
    };
    if let Some(policy) = &mut policy {
        if registry.is_some_and(|client| client.blocked.load(std::sync::atomic::Ordering::Relaxed))
        {
            policy.record(
                "registry",
                "blocked",
                "registry origin is absent from the allowlist",
            );
            policy_exit = policy_exit.max(1);
        }
        let mut gates = false;
        for (index, finding) in report.findings.iter().enumerate() {
            let severity = policy.finding(
                &format!("finding:{}", index + 1),
                finding.rule,
                Some(&finding.path),
                Some(&finding.name),
                finding.severity,
            );
            gates |= threshold
                .zip(severity)
                .is_some_and(|(threshold, severity)| severity >= threshold);
        }
        policy_exit = policy_exit.max(i32::from(gates));
        if report.io_error
            || ((policy.repo.allowlist.packages.is_some()
                || policy.repo.denylist.packages.is_some())
                && report
                    .incomplete_reasons
                    .iter()
                    .any(|reason| !crate::policy::package_intel_issue(reason)))
        {
            policy_exit = 2;
        }
        policy.finish(policy_exit, None);
    }
    let audit = policy.as_ref().map(|policy| &policy.audit);
    let text = match args.format.as_str() {
        "json" if audit.is_none() => serde_json::to_string_pretty(&report),
        "json" => serde_json::to_value(&report).and_then(|value| {
            serde_json::to_string_pretty(&policy::audit_json(value, audit, false))
        }),
        "sarif" => {
            serde_json::to_string_pretty(&policy::audit_json(sarif::render(&report), audit, true))
        }
        _ => Ok(
            report.render_text() + &audit.map_or_else(String::new, policy::Audit::render_result)
        ),
    };
    let mut text = match text {
        Ok(text) => text,
        Err(error) => return fail(&error.to_string()),
    };
    if !text.ends_with('\n') {
        text.push('\n');
    }
    if let Some(output) = output {
        if let Err(error) = output.write_text(&text) {
            return fail(&error);
        }
    } else {
        use std::io::Write;
        if let Err(error) = std::io::stdout().lock().write_all(text.as_bytes()) {
            return fail(&error.to_string());
        }
    }
    if audit.is_some() {
        policy_exit
    } else {
        report.exit_code(threshold)
    }
}
