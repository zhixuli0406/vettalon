use std::path::PathBuf;

use clap::{Args as ClapArgs, ValueEnum};
use vettalon::audit::{
    sarif,
    schema::Severity,
    verified_gate::{self as gate, MinimumEvidence, Policy},
};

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
    #[arg(long, value_name = "AUDIT_REPORT_JSON")]
    report: PathBuf,
    #[arg(long, value_name = "PATH")]
    receipts: Vec<PathBuf>,
    #[arg(long, value_enum, default_value = "high")]
    min_severity: Threshold,
    #[arg(long, value_enum, default_value = "differential")]
    min_evidence: Evidence,
    #[arg(long)]
    allow_maintainer_confirmed: bool,
    #[arg(long, requires = "pubkey")]
    require_signed: bool,
    #[arg(long, requires = "require_signed", value_name = "PATH")]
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
    if matches!(args.min_evidence, Evidence::Confirmed) && !args.allow_maintainer_confirmed {
        return Err("--min-evidence confirmed requires --allow-maintainer-confirmed".into());
    }
    let report = gate::read_report(&args.report)?;
    let policy = Policy {
        severity: match args.min_severity {
            Threshold::Low => Severity::Low,
            Threshold::Medium => Severity::Medium,
            Threshold::High => Severity::High,
            Threshold::Critical => Severity::Critical,
        },
        evidence: match args.min_evidence {
            Evidence::Differential => MinimumEvidence::Differential,
            Evidence::Target => MinimumEvidence::Target,
            Evidence::Confirmed => MinimumEvidence::Confirmed,
        },
        allow_maintainer_confirmed: args.allow_maintainer_confirmed,
        allow_incomplete: args.allow_incomplete,
    };
    let result = gate::evaluate(&report, &policy, &args.receipts, args.pubkey.as_deref()).await?;
    let mut output = match args.format {
        Format::Text => result.render_text(),
        Format::Json => serde_json::to_string_pretty(&result).map_err(|error| error.to_string())?,
        Format::Sarif => serde_json::to_string_pretty(&sarif::to_sarif_with_gate(&report, &result))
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
