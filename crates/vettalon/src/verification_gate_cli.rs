use std::path::PathBuf;

use clap::{Args as ClapArgs, ValueEnum};
use vettalon::audit::{
    sarif,
    schema::Severity,
    verified_gate::{self as gate, MinimumEvidence, Policy},
};
use vettalon::policy::{self, Command, Effective, Overrides, PolicyArgs};

#[derive(Clone, Copy, ValueEnum)]
enum Threshold {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Copy, ValueEnum)]
enum Evidence {
    Differential,
    Target,
    Confirmed,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
}

#[derive(ClapArgs)]
pub(super) struct Args {
    #[command(flatten)]
    policy: PolicyArgs,
    #[arg(long, value_name = "AUDIT_REPORT_JSON")]
    report: PathBuf,
    #[arg(long, value_name = "PATH")]
    receipts: Vec<PathBuf>,
    #[arg(long, value_enum)]
    min_severity: Option<Threshold>,
    #[arg(long, value_enum)]
    min_evidence: Option<Evidence>,
    #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, default_missing_value = "true")]
    allow_maintainer_confirmed: Option<bool>,
    #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, default_missing_value = "true")]
    require_signed: Option<bool>,
    #[arg(long, value_name = "PATH")]
    pubkey: Option<PathBuf>,
    #[arg(long)]
    allow_incomplete: bool,
    #[arg(long, value_enum, default_value = "text")]
    format: Format,
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
}

pub(super) async fn run(args: Args) -> i32 {
    match execute(args).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("[vettalon] verification gate: {}", gate::printable(&error));
            2
        }
    }
}

async fn execute(args: Args) -> Result<i32, String> {
    use std::io::Write;
    let report = gate::read_report(&args.report)?;
    let severity = args.min_severity.map(|value| match value {
        Threshold::Low => "low",
        Threshold::Medium => "medium",
        Threshold::High => "high",
        Threshold::Critical => "critical",
    });
    let evidence = args.min_evidence.map(|value| match value {
        Evidence::Differential => "differential",
        Evidence::Target => "target",
        Evidence::Confirmed => "confirmed",
    });
    let mut repository = policy::load(std::path::Path::new(&report.repo), &args.policy)?
        .map(|repo| {
            Effective::new(
                repo,
                Command::VerificationGate,
                Overrides {
                    min_severity: severity.map(str::to_owned),
                    min_evidence: evidence.map(str::to_owned),
                    allow_maintainer_confirmed: args.allow_maintainer_confirmed,
                    require_signed: args.require_signed,
                    context: serde_json::json!({"allow_incomplete": args.allow_incomplete}),
                    ..Default::default()
                },
                "high",
                chrono::Utc::now(),
            )
        })
        .transpose()?;
    let thresholds = repository.as_ref().map(|value| &value.thresholds);
    let require_signed = thresholds
        .and_then(|value| value.require_signed)
        .or(args.require_signed)
        .unwrap_or(false);
    if require_signed != args.pubkey.is_some() {
        return Err(
            "signed receipt verification requires both --pubkey and effective require_signed"
                .into(),
        );
    }
    let policy = Policy {
        severity: thresholds
            .and_then(|value| value.min_severity.as_deref())
            .or(severity)
            .unwrap_or("high")
            .parse::<Severity>()?,
        evidence: match thresholds
            .and_then(|value| value.min_evidence.as_deref())
            .or(evidence)
        {
            Some("target") => MinimumEvidence::Target,
            Some("confirmed") => MinimumEvidence::Confirmed,
            _ => MinimumEvidence::Differential,
        },
        allow_maintainer_confirmed: thresholds
            .and_then(|value| value.allow_maintainer_confirmed)
            .or(args.allow_maintainer_confirmed)
            .unwrap_or(false),
        allow_incomplete: args.allow_incomplete,
    };
    if policy.evidence == MinimumEvidence::Confirmed && !policy.allow_maintainer_confirmed {
        return Err("--min-evidence confirmed requires --allow-maintainer-confirmed".into());
    }
    let result = gate::evaluate_with_policy(
        &report,
        &policy,
        &args.receipts,
        args.pubkey.as_deref(),
        repository.as_mut(),
    )
    .await?;
    if let Some(repository) = &mut repository {
        repository.finish(result.exit_code(), Some(result.gate_verdict));
    }
    let audit = repository.as_ref().map(|policy| &policy.audit);
    let mut output = match args.format {
        Format::Text => {
            result.render_text() + &audit.map_or_else(String::new, policy::Audit::render_result)
        }
        Format::Json if audit.is_none() => {
            serde_json::to_string_pretty(&result).map_err(|error| error.to_string())?
        }
        Format::Json => serde_json::to_value(&result)
            .and_then(|value| {
                serde_json::to_string_pretty(&policy::audit_json(value, audit, false))
            })
            .map_err(|error| error.to_string())?,
        Format::Sarif => serde_json::to_string_pretty(&policy::audit_json(
            sarif::to_sarif_with_gate(&report, &result),
            audit,
            true,
        ))
        .map_err(|error| error.to_string())?,
    };
    output.push('\n');
    match args.out {
        Some(path) => gate::write_atomic(&path, output.as_bytes())?,
        None => std::io::stdout()
            .lock()
            .write_all(output.as_bytes())
            .map_err(|error| format!("cannot write gate result: {error}"))?,
    }
    Ok(result.exit_code())
}
