use std::path::{Path, PathBuf};

use super::RepoPolicy;

const FILE: &str = "vettalon.policy.toml";
const MAX_BYTES: u64 = 256 * 1024;

#[derive(Debug, Default, Clone, clap::Args)]
pub struct PolicyArgs {
    /// Read a policy file relative to the project root.
    #[arg(long, conflicts_with = "no_policy", value_name = "PATH")]
    pub policy: Option<PathBuf>,
    /// Skip discovery of repository policy.
    #[arg(long)]
    pub no_policy: bool,
}

pub fn parse(raw: &str) -> Result<RepoPolicy, String> {
    if raw.len() as u64 > MAX_BYTES {
        return Err("repository policy exceeds the size limit".into());
    }
    let mut policy: RepoPolicy = toml::from_str(raw).map_err(|error| {
        let location = error.span().map(|span| span.start).unwrap_or_default();
        format!("invalid repository policy TOML at byte {location}")
    })?;
    policy.validate()?;
    Ok(policy)
}

pub fn load(root: &Path, args: &PolicyArgs) -> Result<Option<RepoPolicy>, String> {
    if args.no_policy {
        return Ok(None);
    }
    let Some(root) = ({
        match root.canonicalize() {
            Ok(path) if path.is_dir() => Some(path),
            _ if args.policy.is_none() => None,
            _ => return Err("cannot resolve the policy working root".into()),
        }
    }) else {
        return Ok(None);
    };
    let path = root.join(args.policy.as_deref().unwrap_or_else(|| Path::new(FILE)));
    match std::fs::symlink_metadata(&path) {
        Err(error) if args.policy.is_none() && error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(_) => return Err("cannot access repository policy".into()),
        Ok(_) => {}
    }
    let resolved = contained(&root, &path)?;
    let raw = crate::remediation::read_canonical_regular_capped(
        &resolved,
        MAX_BYTES,
        "repository policy",
    )?;
    if contained(&root, &path)? != resolved {
        return Err("repository policy path changed while reading".into());
    }
    parse(&raw).map(Some)
}

pub(crate) fn contained(root: &Path, path: &Path) -> Result<PathBuf, String> {
    let resolved = path
        .canonicalize()
        .map_err(|_| "cannot resolve policy input")?;
    if !resolved.starts_with(root) {
        return Err("policy input is outside the working root".into());
    }
    Ok(resolved)
}
