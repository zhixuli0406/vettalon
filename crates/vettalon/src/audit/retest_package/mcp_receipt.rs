//! Offline validation of typed MCP assessment records.

mod settings;

pub use settings::{EffectiveMcpSettings, MCP_PROTOCOL_VERSION};

use std::{collections::BTreeSet, path::Path};

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey, pkcs8::DecodePublicKey};
use serde::{Deserialize, Serialize};

use super::{verify, write};
use crate::audit::{schema::sha256_hex, verification_context::is_sha256};

pub const CONFIDENTIAL_NOTICE: &str = "CONFIDENTIAL \u{2014} EMBARGOED DO NOT PUBLISH";
pub const SCHEMA: &str = "vettalon.mcp-receipt-bundle/1";
pub const RECORD_SCHEMA: &str = "vettalon.mcp-receipt/1";
pub const VERIFIER_VERSION: &str = "1";
pub const SANDBOX_PROFILE: &str = "offline-container/1";
pub const REVERIFY_TRIGGER: &str = "image_artifact_configuration_or_policy_change";
const MAX_RECORD: usize = 16 * 1024;
const RECORD: &str = "record.json";
const MANIFEST: &str = "manifest.json";
const SIGNATURE: &str = "signature.ed25519";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Stdio,
    LoopbackHttp,
}

impl Transport {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stdio => "stdio",
            Self::LoopbackHttp => "loopback_http",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Check {
    IsolationConfiguration,
    ProtocolConformance,
    OriginValidation,
    CleanupConfirmation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Observed,
    NotObserved,
    Incomplete,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub class: Check,
    pub outcome: Outcome,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub schema: String,
    pub repo_id: String,
    pub transport: Transport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affected_version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cwe: Vec<u16>,
    pub verifier_version: String,
    pub target_immutable_digest: String,
    pub sandbox_isolation_profile: String,
    pub network_mode: NetworkMode,
    pub reverify_trigger: String,
    pub expires_at: DateTime<Utc>,
    pub observations: Vec<Observation>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    None,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Member {
    path: String,
    bytes: usize,
    sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    files: [Member; 1],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Assurance {
    IntegrityOnly,
    SignatureVerified,
}

#[derive(Debug, Serialize)]
pub struct Verification {
    pub status: &'static str,
    pub assurance: Assurance,
    pub package_sha256: String,
    pub record: Record,
}

pub fn valid_repo_id(repo: &str) -> bool {
    repo.split_once('/').is_some_and(|(owner, name)| {
        [owner, name].into_iter().all(|part| {
            !matches!(part, "" | "." | "..")
                && part.len() <= 100
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        })
    })
}

pub fn parse_record(bytes: &[u8], now: DateTime<Utc>) -> Result<Record, &'static str> {
    if bytes.len() > MAX_RECORD {
        return Err("mcp_receipt_record_too_large");
    }
    let record: Record =
        verify::parse_raw(bytes, MAX_RECORD).map_err(|_| "mcp_receipt_invalid_record")?;
    if record.verifier_version != VERIFIER_VERSION
        || record.sandbox_isolation_profile != SANDBOX_PROFILE
    {
        return Err("mcp_receipt_unsupported_version");
    }
    let classes: BTreeSet<_> = record
        .observations
        .iter()
        .map(|entry| entry.class)
        .collect();
    if record.schema != RECORD_SCHEMA
        || !valid_repo_id(&record.repo_id)
        || !record
            .target_immutable_digest
            .strip_prefix("sha256:")
            .is_some_and(is_sha256)
        || record.affected_version.as_ref().is_some_and(|version| {
            version.is_empty()
                || version.len() > 64
                || !version
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".+-_".contains(&byte))
        })
        || record.cwe.len() > 8
        || record.cwe.contains(&0)
        || record.cwe.windows(2).any(|ids| ids[0] >= ids[1])
        || record.reverify_trigger != REVERIFY_TRIGGER
        || classes.is_empty()
        || classes.len() != record.observations.len()
        || (record.transport == Transport::Stdio && classes.contains(&Check::OriginValidation))
    {
        return Err("mcp_receipt_invalid_record");
    }
    if record.expires_at <= now {
        return Err("mcp_receipt_expired");
    }
    Ok(record)
}

pub fn signature_message(manifest: &[u8]) -> Vec<u8> {
    [RECORD_SCHEMA.as_bytes(), b"\0", manifest].concat()
}

pub fn candidate_digest(image_id: &str, artifact: &[u8], settings: &[u8]) -> String {
    let identity = format!(
        "vettalon.mcp-candidate/1\n{image_id}\n{}\n{}\n",
        sha256_hex(artifact),
        sha256_hex(settings)
    );
    format!("sha256:{}", sha256_hex(identity.as_bytes()))
}

fn unsigned_files(record: &[u8], now: DateTime<Utc>) -> Result<write::Files, &'static str> {
    parse_record(record, now)?;
    let manifest = serde_json::to_vec(&Manifest {
        schema: SCHEMA.into(),
        files: [Member {
            path: RECORD.into(),
            bytes: record.len(),
            sha256: sha256_hex(record),
        }],
    })
    .map_err(|_| "mcp_receipt_invalid_manifest")?;
    Ok(write::Files::from([
        (MANIFEST.into(), manifest),
        (RECORD.into(), record.to_vec()),
    ]))
}

pub fn write_unsigned_package(
    out: &Path,
    record: &Record,
    now: DateTime<Utc>,
) -> Result<(), &'static str> {
    let bytes = serde_json::to_vec(record).map_err(|_| "mcp_receipt_invalid_record")?;
    let files = unsigned_files(&bytes, now)?;
    let zip = (out.extension().and_then(|extension| extension.to_str()) == Some("zip"))
        .then(|| write::zip_bytes(&files))
        .transpose()
        .map_err(|error| error.token)?;
    write::io::publish(out, &files, zip.as_deref()).map_err(|error| error.token)
}

/// Read the exact manifest-bound record before the operator signs a new bundle.
pub fn unsigned_record_from_package(
    package: &Path,
    now: DateTime<Utc>,
) -> Result<Vec<u8>, &'static str> {
    let mut files = verify::read_package(package).map_err(|error| error.token)?;
    if files.contains_key(SIGNATURE) {
        return Err("mcp_receipt_bundle_already_signed");
    }
    verify_files(&files, package, None, now)?;
    files.remove(RECORD).ok_or("mcp_receipt_record_missing")
}

/// Build the deterministic archive around a validated record and detached signature.
pub fn encode_signed_package(
    record: &[u8],
    now: DateTime<Utc>,
    sign: impl FnOnce(&[u8]) -> Result<[u8; 64], &'static str>,
) -> Result<Vec<u8>, &'static str> {
    let mut files = unsigned_files(record, now)?;
    let signature = sign(&signature_message(&files[MANIFEST]))?;
    files.insert(SIGNATURE.into(), signature.to_vec());
    write::zip_bytes(&files).map_err(|_| "mcp_receipt_archive_failed")
}

pub fn verify_package(
    package: &Path,
    key: Option<&Path>,
    now: DateTime<Utc>,
) -> Result<Verification, &'static str> {
    let files = verify::read_package(package).map_err(|error| error.token)?;
    verify_files(&files, package, key, now)
}

pub(super) fn verify_files(
    files: &write::Files,
    package: &Path,
    key: Option<&Path>,
    now: DateTime<Utc>,
) -> Result<Verification, &'static str> {
    let manifest = files.get(MANIFEST).ok_or("mcp_receipt_manifest_missing")?;
    let record = files.get(RECORD).ok_or("mcp_receipt_record_missing")?;
    if manifest.len() > 1024 || files.len() != 2 + usize::from(files.contains_key(SIGNATURE)) {
        return Err("mcp_receipt_invalid_file_set");
    }
    let declaration: Manifest =
        verify::parse_raw(manifest, 1024).map_err(|_| "mcp_receipt_invalid_manifest")?;
    let [member] = declaration.files;
    if declaration.schema != SCHEMA || member.path != RECORD {
        return Err("mcp_receipt_invalid_manifest");
    }
    if member.bytes != record.len() || member.sha256 != sha256_hex(record) {
        return Err("mcp_receipt_hash_mismatch");
    }
    let record = parse_record(record, now)?;
    let signature = files
        .get(SIGNATURE)
        .map(|bytes| Signature::from_slice(bytes).map_err(|_| "mcp_receipt_invalid_signature"))
        .transpose()?;
    let assurance = if let Some(key_path) = key {
        let key_path = key_path
            .canonicalize()
            .map_err(|_| "mcp_receipt_key_unreadable")?;
        let package = package
            .canonicalize()
            .map_err(|_| "mcp_receipt_package_unreadable")?;
        if key_path.starts_with(package) {
            return Err("mcp_receipt_external_key_required");
        }
        let pem = crate::remediation::read_canonical_regular_capped(
            &key_path,
            4096,
            "MCP receipt public key",
        )
        .map_err(|_| "mcp_receipt_key_unreadable")?;
        let key = VerifyingKey::from_public_key_pem(&pem).map_err(|_| "mcp_receipt_invalid_key")?;
        key.verify_strict(
            &signature_message(manifest),
            &signature.ok_or("mcp_receipt_signature_missing")?,
        )
        .map_err(|_| "mcp_receipt_invalid_signature")?;
        Assurance::SignatureVerified
    } else {
        Assurance::IntegrityOnly
    };
    Ok(Verification {
        status: "record_verifiable",
        assurance,
        package_sha256: sha256_hex(manifest),
        record,
    })
}

pub fn write_disclosure_draft(verified: &Verification, markdown_path: &Path) -> Result<(), String> {
    use std::fmt::Write as _;

    let record = &verified.record;
    let json_path = markdown_path.with_extension("json");
    if markdown_path.extension().and_then(|ext| ext.to_str()) != Some("md") {
        return Err("disclosure draft output must end in .md".into());
    }
    let markdown_output = crate::remediation::preflight_new_output(markdown_path)?;
    let json_output = crate::remediation::preflight_new_output(&json_path)?;
    let notice = CONFIDENTIAL_NOTICE;
    let draft = serde_json::json!({
        "notice": notice,
        "title": "MCP assessment record for coordinated review",
        "repository": record.repo_id,
        "affected_version": record.affected_version,
        "target_immutable_digest": record.target_immutable_digest,
        "cwe": record.cwe,
        "cvss_hint": "Pending independent impact assessment",
        "network_mode": record.network_mode,
        "status": verified.status,
        "assurance": verified.assurance,
        "assessment_summary": record.observations,
    });
    let cwe = record
        .cwe
        .iter()
        .map(|id| format!("CWE-{id}"))
        .collect::<Vec<_>>()
        .join(", ");
    let cwe = if cwe.is_empty() {
        "Pending review"
    } else {
        cwe.as_str()
    };
    let mut markdown = format!(
        "# {notice}\n\n## MCP assessment record for coordinated review\n\n\
         - Repository `{}`\n- Candidate `{}`\n- Network mode `none`\n\
         - Affected version `{}`\n- CWE {cwe}\n- CVSS pending independent impact assessment\n\n\
         ## Recorded observations\n\n",
        record.repo_id,
        record.target_immutable_digest,
        record
            .affected_version
            .as_deref()
            .unwrap_or("Pending review")
    );
    for observation in &record.observations {
        writeln!(
            markdown,
            "- {:?} ({:?})",
            observation.class, observation.outcome
        )
        .map_err(|_| "cannot render disclosure summary")?;
    }
    let json = serde_json::to_vec_pretty(&draft).map_err(|_| "cannot render disclosure summary")?;
    markdown_output.write_atomic(markdown.as_bytes())?;
    json_output.write_atomic(&json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey, pkcs8::EncodePublicKey};
    use serde_json::json;
    use std::fs;

    #[test]
    fn mcp_receipt_v2_golden() {
        // Synthetic receipt and key captured with ed25519-dalek 2.2.0.
        const RECORD_V2: &[u8] = br#"{"schema":"vettalon.mcp-receipt/1","repo_id":"example/project","transport":"stdio","affected_version":"1.2.3","cwe":[345],"verifier_version":"1","target_immutable_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","sandbox_isolation_profile":"offline-container/1","network_mode":"none","reverify_trigger":"image_artifact_configuration_or_policy_change","expires_at":"2026-01-02T00:00:00Z","observations":[{"class":"protocol_conformance","outcome":"observed"}]}"#;
        const MANIFEST_V2: &[u8] = br#"{"schema":"vettalon.mcp-receipt-bundle/1","files":[{"path":"record.json","bytes":491,"sha256":"17b3314480362f78ccde67bcb7cb3e9976b51f8879cfcde3b8e1ed5fbffc71bb"}]}"#;
        const SIGNATURE_V2: [u8; 64] = [
            0x0a, 0xb8, 0x2a, 0xe0, 0xc3, 0x22, 0xed, 0x3e, 0x17, 0x0f, 0xa9, 0x22, 0xb0, 0x20,
            0x02, 0x70, 0xe8, 0x55, 0x85, 0x97, 0x80, 0xce, 0xd0, 0xb7, 0x98, 0xb4, 0x46, 0xac,
            0xfc, 0x67, 0x34, 0xb6, 0xbf, 0x42, 0x39, 0x0d, 0x39, 0x96, 0xec, 0x34, 0xd7, 0x95,
            0xc3, 0x99, 0xa5, 0xf6, 0x9e, 0xda, 0x42, 0x55, 0xd8, 0x83, 0xd9, 0xe2, 0x57, 0xa6,
            0x80, 0x23, 0x66, 0xdd, 0x51, 0xe5, 0x27, 0x0e,
        ];
        const PUBLIC_V2: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA4oqJcHUzMr1y/vQT5rCy7xtKrdp6osFB8jNxKmh2s1E=\n-----END PUBLIC KEY-----\n";

        let now = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .to_utc();
        let home = tempfile::tempdir().unwrap();
        let root = home.path().canonicalize().unwrap();
        let package = root.join("receipt.zip");
        let public = root.join("public.pem");
        fs::write(&public, PUBLIC_V2).unwrap();

        let mut frozen = write::Files::from([
            (MANIFEST.into(), MANIFEST_V2.to_vec()),
            (RECORD.into(), RECORD_V2.to_vec()),
        ]);
        fs::write(&package, write::zip_bytes(&frozen).unwrap()).unwrap();
        assert_eq!(
            verify_package(&package, None, now).unwrap().assurance,
            Assurance::IntegrityOnly
        );

        frozen.insert(SIGNATURE.into(), SIGNATURE_V2.to_vec());
        fs::write(&package, write::zip_bytes(&frozen).unwrap()).unwrap();
        assert_eq!(
            verify_package(&package, Some(&public), now)
                .unwrap()
                .assurance,
            Assurance::SignatureVerified
        );

        let key = SigningKey::from_bytes(&[71; 32]);
        let actual =
            encode_signed_package(RECORD_V2, now, |bytes| Ok(key.sign(bytes).to_bytes())).unwrap();
        assert_eq!(verify::read_zip(&actual).unwrap(), frozen);
        assert_eq!(
            key.verifying_key()
                .to_public_key_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
                .unwrap(),
            PUBLIC_V2
        );

        frozen.get_mut(SIGNATURE).unwrap()[0] ^= 1;
        fs::write(&package, write::zip_bytes(&frozen).unwrap()).unwrap();
        assert_eq!(
            verify_package(&package, Some(&public), now).unwrap_err(),
            "mcp_receipt_invalid_signature"
        );
    }

    #[test]
    fn receipt_schema_integrity_signature_expiry_and_drafts() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let now = Utc::now();
        let expires = now + chrono::Duration::days(1);
        let record = serde_json::to_vec(&json!({
            "schema": RECORD_SCHEMA,
            "repo_id": "example/project",
            "transport": "stdio",
            "affected_version": "1.2.3",
            "cwe": [345],
            "verifier_version": VERIFIER_VERSION,
            "target_immutable_digest": format!("sha256:{}", "a".repeat(64)),
            "sandbox_isolation_profile": SANDBOX_PROFILE,
            "network_mode": "none",
            "reverify_trigger": REVERIFY_TRIGGER,
            "expires_at": expires,
            "observations": [{"class":"protocol_conformance", "outcome":"observed"}]
        }))
        .unwrap();
        let raw = std::str::from_utf8(&record).unwrap();
        for invalid in [
            format!("```json\n{raw}\n```"),
            format!("\u{00a0}{raw}"),
            format!("{raw} trailing"),
        ] {
            let mut files = unsigned_files(&record, now).unwrap();
            let mut manifest: Manifest = verify::parse_raw(&files[MANIFEST], 1024).unwrap();
            manifest.files[0].bytes = invalid.len();
            manifest.files[0].sha256 = sha256_hex(invalid.as_bytes());
            files.insert(MANIFEST.into(), serde_json::to_vec(&manifest).unwrap());
            files.insert(RECORD.into(), invalid.into_bytes());
            assert_eq!(
                verify_files(&files, &root, None, now).unwrap_err(),
                "mcp_receipt_invalid_record"
            );
        }
        let mut files = unsigned_files(&record, now).unwrap();
        let manifest = std::str::from_utf8(&files[MANIFEST]).unwrap();
        files.insert(
            MANIFEST.into(),
            format!("```json\n{manifest}\n```").into_bytes(),
        );
        assert_eq!(
            verify_files(&files, &root, None, now).unwrap_err(),
            "mcp_receipt_invalid_manifest"
        );
        let fenced_package = root.join("fenced-manifest.zip");
        fs::write(&fenced_package, write::zip_bytes(&files).unwrap()).unwrap();
        assert!(verify::verify_by_schema(&fenced_package, None, None, None).is_err());

        let signer = SigningKey::from_bytes(&[31; 32]);
        let archive =
            encode_signed_package(&record, now, |message| Ok(signer.sign(message).to_bytes()))
                .unwrap();
        let package = root.join("receipt.zip");
        fs::write(&package, &archive).unwrap();
        let key = root.join("public.pem");
        let pem = signer
            .verifying_key()
            .to_public_key_pem(Default::default())
            .unwrap();
        fs::write(&key, pem).unwrap();

        let integrity = verify_package(&package, None, now).unwrap();
        assert_eq!(integrity.assurance, Assurance::IntegrityOnly);
        assert_eq!(integrity.status, "record_verifiable");
        let verified = verify_package(&package, Some(&key), now).unwrap();
        assert_eq!(verified.assurance, Assurance::SignatureVerified);
        let dispatched = verify::verify_by_schema(&package, None, None, Some(&key)).unwrap();
        assert!(matches!(
            dispatched,
            verify::PackageVerification::Mcp(result)
                if result.assurance == Assurance::SignatureVerified
        ));
        assert_eq!(
            verify_package(&package, Some(&key), expires).unwrap_err(),
            "mcp_receipt_expired"
        );
        let path = root.join("draft.md");
        write_disclosure_draft(&verified, &path).unwrap();
        assert!(
            fs::read_to_string(path)
                .unwrap()
                .contains("EMBARGOED DO NOT PUBLISH")
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(
                &fs::read(root.join("draft.json")).unwrap()
            )
            .unwrap()["network_mode"],
            "none"
        );

        let other = SigningKey::from_bytes(&[42; 32])
            .verifying_key()
            .to_public_key_pem(Default::default())
            .unwrap();
        fs::write(&key, other).unwrap();
        assert_eq!(
            verify_package(&package, Some(&key), now).unwrap_err(),
            "mcp_receipt_invalid_signature"
        );
        let mut files = verify::read_zip(&archive).unwrap();
        files.remove(SIGNATURE);
        assert_eq!(
            verify_files(&files, &package, Some(&key), now).unwrap_err(),
            "mcp_receipt_signature_missing"
        );
        files.get_mut(RECORD).unwrap().push(b' ');
        assert_eq!(
            verify_files(&files, &package, None, now).unwrap_err(),
            "mcp_receipt_hash_mismatch"
        );
        files.remove(RECORD);
        assert_eq!(
            verify_files(&files, &package, None, now).unwrap_err(),
            "mcp_receipt_record_missing"
        );
    }
}
