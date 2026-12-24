use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::{Candidate, active, in_scope, printable, proof};
use crate::audit::{
    schema::{AuditReport, Finding},
    target_poc::TargetPocReceipt,
    verification::{VERIFICATION_EVENT_SCHEMA, VerificationEvent},
};

const MAX_REPORT: u64 = 32 * 1024 * 1024;
const MAX_RECEIPT: u64 = 1024 * 1024;
const MAX_TOTAL_RECEIPTS: u64 = 32 * 1024 * 1024;
const MAX_ENTRIES: usize = 1024;
const MAX_FILES: usize = 128;
const MAX_DEPTH: usize = 8;

pub fn read_report(path: &Path) -> Result<AuditReport, String> {
    let raw = crate::remediation::read_regular_capped(path, MAX_REPORT, "audit report")?;
    parse_report(raw.as_bytes())
}

pub fn parse_report(raw: &[u8]) -> Result<AuditReport, String> {
    if raw.len() as u64 > MAX_REPORT {
        return Err("audit report exceeds the size limit".into());
    }
    crate::audit::parse_saved_evidence_report(raw)
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let name = path.file_name().ok_or("output needs a file name")?;
    let parent = path
        .parent()
        .filter(|part| !part.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent
        .canonicalize()
        .map_err(|error| format!("cannot resolve output parent: {error}"))?;
    let output = crate::remediation::preflight_new_output(&parent.join(name))?;
    output.write_atomic(bytes)
}

fn receipt_paths(paths: &[PathBuf]) -> Result<BTreeSet<PathBuf>, String> {
    let mut files = BTreeSet::new();
    let mut pending = Vec::new();
    let mut entries = 0;
    if paths.len() > MAX_FILES {
        return Err("too many receipt inputs".into());
    }
    for path in paths {
        if path
            .components()
            .any(|part| part == std::path::Component::ParentDir)
        {
            return Err("receipt input paths cannot contain parent components".into());
        }
        let rooted = if let Some(name) = path.file_name() {
            let parent = path
                .parent()
                .filter(|part| !part.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let parent = parent
                .canonicalize()
                .map_err(|error| format!("cannot resolve receipt input parent: {error}"))?;
            parent.join(name)
        } else {
            let metadata = fs::symlink_metadata(path)
                .map_err(|error| format!("cannot inspect receipt input directory: {error}"))?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err("receipt input root must be a real directory".into());
            }
            path.canonicalize()
                .map_err(|error| format!("cannot resolve receipt input directory: {error}"))?
        };
        pending.push((rooted, 0));
    }
    while let Some((path, depth)) = pending.pop() {
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| format!("cannot inspect receipt input {}: {error}", path.display()))?;
        if metadata.file_type().is_symlink() {
            return Err(format!("receipt input is a symlink: {}", path.display()));
        }
        if metadata.is_dir() {
            if depth >= MAX_DEPTH || path.canonicalize().ok().as_ref() != Some(&path) {
                return Err("receipt directory exceeds depth or leaves its input root".into());
            }
            for entry in
                fs::read_dir(&path).map_err(|error| format!("cannot list receipts: {error}"))?
            {
                let entry = entry.map_err(|error| format!("cannot list receipt entry: {error}"))?;
                entries += 1;
                if entries > MAX_ENTRIES {
                    return Err("receipt directory entry limit exceeded".into());
                }
                let kind = entry
                    .file_type()
                    .map_err(|error| format!("cannot inspect receipt entry: {error}"))?;
                if kind.is_symlink() {
                    return Err(format!(
                        "receipt directory contains a symlink: {}",
                        entry.path().display()
                    ));
                }
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if kind.is_dir() || (name.ends_with(".json") && !name.ends_with(".sigstore.json")) {
                    pending.push((entry.path(), depth + 1));
                }
            }
        } else if metadata.is_file() {
            files.insert(path);
            if files.len() > MAX_FILES {
                return Err("receipt file limit exceeded".into());
            }
        } else {
            return Err(format!(
                "receipt input is not a regular file: {}",
                path.display()
            ));
        }
    }
    Ok(files)
}

fn read(path: &Path, cap: u64) -> Result<Option<String>, String> {
    #[cfg(unix)]
    let file = {
        use std::os::fd::{AsRawFd, FromRawFd};
        let (dir, name) = crate::remediation::absolute_output_parent(path)?;
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        // The directory descriptor pins all ancestors and the final component is not followed.
        let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        unsafe { fs::File::from_raw_fd(fd) }
    };
    #[cfg(not(unix))]
    let file = {
        let parent = path.parent().ok_or("receipt file needs a parent")?;
        if parent.canonicalize().ok().as_deref() != Some(parent)
            || !fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file())
        {
            return Err("receipt path changed or contains a link".into());
        }
        fs::File::open(path).map_err(|error| error.to_string())?
    };
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file() {
        return Err("receipt input is not a regular file".into());
    }
    if metadata.len() > cap {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    file.take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > cap {
        return Ok(None);
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| "receipt must be UTF-8".into())
}

enum Receipt {
    Event(Box<VerificationEvent>),
    Target(Box<TargetPocReceipt>),
}

impl Receipt {
    fn parse(raw: &str, value: &Value) -> Result<Self, &'static str> {
        // Known structs consume the original bytes to reject duplicate fields.
        // The optional completeness marker is outside the historical schemas.
        let event = value["schema"].as_str() == Some(VERIFICATION_EVENT_SCHEMA);
        if event {
            serde_json::from_str(raw)
                .map(|event| Self::Event(Box::new(event)))
                .map_err(|_| "invalid_verification_event")
        } else if value.get("target_file").is_some() {
            serde_json::from_str(raw)
                .map(|receipt| Self::Target(Box::new(receipt)))
                .map_err(|_| "invalid_target_receipt")
        } else if value["level"] == "pattern_demo" || value["proof_level"] == "pattern_demo" {
            Err("pattern_demo")
        } else {
            Err("unsupported_receipt")
        }
    }

    fn event(&self) -> Option<&VerificationEvent> {
        match self {
            Self::Event(event) => Some(event),
            Self::Target(target) => target.verification_event.as_ref(),
        }
    }

    fn id(&self) -> Option<&str> {
        match self {
            Self::Event(event) => Some(&event.ir.binding.finding_id),
            Self::Target(target) => target
                .verification_event
                .as_ref()
                .map(|event| event.ir.binding.finding_id.as_str()),
        }
    }

    fn file(&self) -> Option<&str> {
        match self {
            Self::Event(_) => None,
            Self::Target(target) => Some(&target.target_file),
        }
    }

    fn incomplete(&self) -> bool {
        match self {
            Self::Event(_) => false,
            Self::Target(target) => target
                .replays
                .as_ref()
                .is_some_and(|replay| replay.completed < replay.requested),
        }
    }
}

pub(super) async fn load_candidates(
    report: &AuditReport,
    inputs: &[PathBuf],
    key: Option<&Path>,
    mut source_digests: Option<&mut BTreeSet<String>>,
    repo_id: Option<&str>,
) -> Result<Vec<Candidate>, String> {
    let key = match key {
        Some(key) => Some(crate::attest::prepare_gate_key(key)?),
        None => None,
    };
    let ids: HashMap<_, _> = report
        .findings
        .iter()
        .map(|finding| (finding.id.as_str(), finding))
        .collect();
    let mut paths = HashMap::<&str, Option<&Finding>>::new();
    for finding in &report.findings {
        paths
            .entry(finding.file.as_str())
            .and_modify(|entry| *entry = None)
            .or_insert(Some(finding));
    }
    let mut total = 0u64;
    let mut candidates = Vec::new();
    for path in receipt_paths(inputs)? {
        let raw = read(&path, MAX_RECEIPT).map_err(|error| {
            format!(
                "cannot read receipt {}: {error}",
                printable(&path.to_string_lossy())
            )
        })?;
        let mut candidate = Candidate {
            path,
            finding: None,
            tier: None,
            reasons: Vec::new(),
            incomplete: false,
            binding: None,
            conflicting_verdict: false,
        };
        if let Some(raw) = raw {
            total += raw.len() as u64;
            if total > MAX_TOTAL_RECEIPTS {
                return Err("total receipt size limit exceeded".into());
            }
            if let Some(digests) = source_digests.as_deref_mut() {
                digests.insert(crate::audit::schema::sha256_hex(raw.as_bytes()));
            }
            inspect(&raw, &ids, &paths, report, &mut candidate, repo_id);
            if let Some(key) = &key {
                let bundle = crate::attest::default_bundle_path(&candidate.path);
                let rejection = match fs::symlink_metadata(&bundle) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        Some("signature_missing")
                    }
                    Ok(metadata) if metadata.is_file() => {
                        match read(&bundle, crate::attest::statement::BUNDLE_MAX_BYTES as u64) {
                            Ok(Some(bundle)) => (!crate::attest::verify_gate_bytes(
                                &candidate.path,
                                &raw,
                                key,
                                &bundle,
                            )
                            .await?)
                                .then_some("signature_invalid"),
                            _ => Some("signature_invalid"),
                        }
                    }
                    _ => Some("signature_invalid"),
                };
                if let Some(reason) = rejection {
                    candidate.reasons.push(reason);
                    candidate.tier = None;
                    candidate.conflicting_verdict = false;
                }
            }
        } else {
            candidate.reasons.push("receipt_too_large");
        }
        candidate.reasons.sort_unstable();
        candidate.reasons.dedup();
        candidates.push(candidate);
    }
    Ok(candidates)
}

fn inspect(
    raw: &str,
    ids: &HashMap<&str, &Finding>,
    paths: &HashMap<&str, Option<&Finding>>,
    report: &AuditReport,
    candidate: &mut Candidate,
    repo_id: Option<&str>,
) {
    // serde_json enforces its nesting limit even for unknown input shapes.
    let Ok(value) = serde_json::from_str::<Value>(raw) else {
        candidate.reasons.push("invalid_receipt_json");
        return;
    };
    candidate.incomplete = value["incomplete"] == true || value["run_status"] == "incomplete";
    let receipt = match Receipt::parse(raw, &value) {
        Ok(receipt) => receipt,
        Err(reason) => {
            candidate.finding = value["finding_id"].as_str().map(str::to_owned);
            candidate.reasons.push(if candidate.incomplete {
                "receipt_incomplete"
            } else {
                reason
            });
            return;
        }
    };
    candidate.incomplete |= receipt.incomplete();
    if candidate.incomplete {
        candidate.reasons.push("receipt_incomplete");
    }
    if let Some(repo_id) = repo_id {
        let bound = receipt.event().is_some_and(|event| {
            event.ir.binding.repo_id.as_deref() == Some(repo_id)
                && report.repo_commit.is_some()
                && event.ir.binding.repo_commit == report.repo_commit
        });
        if !bound {
            candidate.finding = receipt.id().map(str::to_owned);
            candidate
                .reasons
                .push("receipt_repository_attribution_missing_or_mismatched");
            return;
        }
    }
    let finding = if let Some(id) = receipt.id() {
        ids.get(id).copied()
    } else {
        receipt
            .file()
            .and_then(|path| paths.get(path).copied().flatten())
    };
    let Some(finding) = finding else {
        candidate.finding = receipt.id().map(str::to_owned);
        candidate.reasons.push("finding_binding_mismatch");
        return;
    };
    candidate.finding = Some(finding.id.clone());
    if !active(finding) {
        candidate.reasons.push("finding_inactive");
    } else if !in_scope(report, finding) {
        candidate.reasons.push("outside_diff_scope");
    } else if !candidate.incomplete {
        candidate.tier = match &receipt {
            Receipt::Event(event) => proof::event(event, finding, &mut candidate.reasons),
            Receipt::Target(target) => proof::target(target, finding, &mut candidate.reasons),
        };
        if let Some(event) = receipt.event() {
            if let (Some(expected), Some(recorded)) =
                (&report.repo_commit, &event.ir.binding.repo_commit)
                && expected != recorded
            {
                candidate.reasons.push("source_commit_mismatch");
                candidate.tier = None;
                return;
            }
            let invalid_binding = candidate.reasons.iter().any(|reason| {
                matches!(
                    *reason,
                    "finding_binding_mismatch"
                        | "source_hash_mismatch"
                        | "missing_finding_source_identity"
                        | "invalid_verification_binding"
                        | "invalid_receipt_manifest"
                        | "sandbox_policy_mismatch"
                )
            });
            if !invalid_binding {
                use vettalon_contract::verification::DerivedVerdict;
                candidate.conflicting_verdict = !event.envelope.tampering.is_empty()
                    || (event.decision.verdict == DerivedVerdict::EffectAbsent
                        && candidate.reasons.iter().all(|reason| {
                            matches!(*reason, "effect_not_observed" | "missing_fresh_nonce_rerun")
                        }));
            }
            if candidate.tier.is_some() {
                let mut binding = super::batch::Binding::new(event);
                if let Receipt::Target(target) = &receipt {
                    for phase in target
                        .replay_summary()
                        .runs
                        .iter()
                        .flat_map(|run| &run.phases)
                    {
                        binding.include_phase(phase);
                    }
                }
                candidate.binding = Some(binding);
            }
        }
    }
}
