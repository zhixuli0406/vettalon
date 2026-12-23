//! Offline-by-default manifest and source import reconciliation.

use std::path::PathBuf;

use crate::hunt::registry::{HttpGet, HttpRegistryGet};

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
    #[arg(long, default_value = "high", value_parser = ["none", "low", "medium", "high", "critical"])]
    fail_on: String,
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
    let output = match args
        .out
        .as_deref()
        .map(crate::remediation::preflight_new_output)
        .transpose()
    {
        Ok(output) => output,
        Err(error) => return fail(&error),
    };
    let threshold = match crate::toolchain::parse_fail_on(&args.fail_on) {
        Ok(severity) => severity,
        Err(error) => return fail(&error),
    };
    let client = args.online.then(HttpRegistryGet::for_package_names);
    let mal_dir = args
        .mal_index_dir
        .unwrap_or_else(|| crate::util::vettalon_home().join("mal-index"));
    let report = match check(
        &args.path,
        &mal_dir,
        &args.exclude_scopes,
        args.max_files as usize,
        client.as_ref().map(|c| c as &dyn HttpGet),
        chrono::Utc::now(),
    )
    .await
    {
        Ok(report) => report,
        Err(error) => return fail(&error.to_string()),
    };
    let text = match args.format.as_str() {
        "json" => serde_json::to_string_pretty(&report),
        "sarif" => serde_json::to_string_pretty(&sarif::render(&report)),
        _ => Ok(report.render_text()),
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
    report.exit_code(threshold)
}
