use super::*;
use chrono::{TimeZone, Utc};

#[test]
fn strict_data_and_explicit_override() {
    let repo = parse("schema_version = 1\n[defaults]\nfail_on = 'low'\n[scan]\nfail_on = 'medium'")
        .unwrap();
    let now = Utc.timestamp_opt(1_800_000_000, 0).unwrap();
    let resolved = Effective::new(
        repo.clone(),
        Command::Scan,
        Overrides::default(),
        "high",
        now,
    )
    .unwrap();
    assert_eq!(resolved.thresholds.fail_on.as_deref(), Some("medium"));
    let overridden = Effective::new(
        repo,
        Command::Scan,
        Overrides {
            fail_on: Some("critical".into()),
            ..Default::default()
        },
        "high",
        now,
    )
    .unwrap();
    assert_eq!(overridden.thresholds.fail_on.as_deref(), Some("critical"));
    assert_ne!(overridden.audit.policy_digest, resolved.audit.policy_digest);
    for input in [
        "schema_version = 2",
        "schema_version = 1\n[scan]\nonline = true",
        "schema_version = 1\n[scan]\nmodel = 'external'",
        "schema_version = 1\n[scan]\nfail_on = 'wrong'",
        "schema_version = 1\n[verification_gate]\npubkey = '/outside'",
    ] {
        assert!(parse(input).is_err(), "{input}");
    }
}

#[test]
fn expiry_scope_and_normalization() {
    let input = |time| {
        format!(
            r#"
schema_version = 1
[registries]
private_npm_scopes = ["@test", "@example"]
[[waivers]]
id = "w-1"
rule_id = "RULE"
reason = "Approved maintenance window"
expires_at = "{time}"
path_prefix = "src/app"
"#
        )
    };
    assert!(parse(&input("2027-01-01 00:00:00Z")).is_err());
    let clean = parse(&input("2027-01-01T00:00:00Z")).unwrap();
    let offset = parse(&input("2027-01-01T08:00:00+08:00")).unwrap();
    assert_eq!(
        canonical_digest(&clean).unwrap(),
        canonical_digest(&offset).unwrap()
    );
    let now = Utc.with_ymd_and_hms(2026, 12, 31, 0, 0, 0).unwrap();
    let mut policy = Effective::new(
        clean.clone(),
        Command::Scan,
        Overrides::default(),
        "high",
        now,
    )
    .unwrap();
    use crate::audit::schema::Severity::High;
    assert_eq!(
        policy.finding("a", "RULE", Some("src/apple/x.rs"), None, High),
        Some(High)
    );
    assert_eq!(
        policy.finding("b", "RULE", Some("src/app/x.rs"), None, High),
        None
    );
    assert!(policy.audit.applied_waivers.contains("w-1"));
    let mut expired = Effective::new(
        clean,
        Command::Scan,
        Overrides::default(),
        "high",
        now + chrono::Duration::days(1),
    )
    .unwrap();
    assert_eq!(
        expired.finding("c", "RULE", Some("src/app/x.rs"), None, High),
        Some(High)
    );
    assert!(expired.audit.expired_waivers.contains("w-1"));
}

#[test]
fn absent_inferred_policy_and_missing_explicit_policy() {
    let project = tempfile::tempdir().unwrap();
    assert!(
        load(project.path(), &PolicyArgs::default())
            .unwrap()
            .is_none()
    );
    let args = PolicyArgs {
        policy: Some("absent.toml".into()),
        no_policy: false,
    };
    assert!(load(project.path(), &args).is_err());
}

#[cfg(unix)]
#[test]
fn escaped_symlink_and_oversized_policy_fail_closed() {
    let project = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let policy = project.path().join("vettalon.policy.toml");
    let outside = other.path().join("policy.toml");
    std::fs::write(&outside, "schema_version = 1").unwrap();
    std::os::unix::fs::symlink(&outside, &policy).unwrap();
    assert!(load(project.path(), &PolicyArgs::default()).is_err());
    std::fs::remove_file(&policy).unwrap();
    std::fs::write(&policy, " ".repeat(256 * 1024 + 1)).unwrap();
    assert!(load(project.path(), &PolicyArgs::default()).is_err());
}

#[test]
fn denylist_and_digest_use_effective_semantics() {
    let repo = parse(
        r#"
schema_version = 1
[defaults]
min_severity = "high"
[verification_gate]
min_severity = "medium"
require_signed = true
[[denylist.packages]]
ecosystem = "pypi"
name = "Evil.Pkg"
version = "1.2.3"
[[denylist.packages]]
ecosystem = "cargo"
name = "Evil_Crate"
version = "1.2.3"
[[denylist.packages]]
ecosystem = "go"
name = "Example.org/Team/Module"
version = "v1.2.3"
"#,
    )
    .unwrap();
    let now = Utc.timestamp_opt(1_800_000_000, 0).unwrap();
    let resolve = |scopes: &[&str], signed| {
        Effective::new(
            repo.clone(),
            Command::Scan,
            Overrides {
                exclude_scopes: Some(scopes.iter().map(|scope| (*scope).into()).collect()),
                require_signed: signed,
                scan_verified: true,
                ..Default::default()
            },
            "high",
            now,
        )
        .unwrap()
    };
    let mut a = resolve(&["@other", "@example"], None);
    let b = resolve(&["@EXAMPLE/", "@other", "@example"], None);
    assert_eq!(a.audit.policy_digest, b.audit.policy_digest);
    assert_ne!(
        a.audit.policy_digest,
        resolve(&["@example"], None).audit.policy_digest
    );
    assert_ne!(
        a.audit.policy_digest,
        resolve(&["@other", "@example"], Some(false))
            .audit
            .policy_digest
    );
    assert_eq!(a.thresholds.fail_on.as_deref(), Some("none"));
    assert_eq!(a.thresholds.min_severity.as_deref(), Some("medium"));
    assert_eq!(a.thresholds.require_signed, Some(true));
    for (ecosystem, name, version) in [
        ("pypi", "evil-pkg", "1.2.3"),
        ("cargo", "evil-crate", "1.2.3"),
        ("go", "example.org/team/module", "v1.2.3"),
    ] {
        assert_eq!(a.package(ecosystem, name, Some(version)), 1);
    }
}

#[test]
fn automatic_signature_gate_uses_the_resolved_signature_requirement() {
    let now = Utc.timestamp_opt(1_800_000_000, 0).unwrap();
    for (signed, expected_fail_on) in [(true, "none"), (false, "high")] {
        let input = format!(
            "schema_version = 1\n[scan]\nrequire_signed = true\n[verification_gate]\nrequire_signed = {signed}"
        );
        let policy = Effective::new(
            parse(&input).unwrap(),
            Command::Scan,
            Overrides::default(),
            "high",
            now,
        )
        .unwrap();
        assert_eq!(policy.thresholds.require_signed, Some(signed));
        assert_eq!(policy.thresholds.fail_on.as_deref(), Some(expected_fail_on));
    }
}

#[test]
fn scan_policy_digest_uses_parsed_gate_semantics() {
    use crate::audit::gate::{canonical_expressions, parse_all};

    let repo = parse("schema_version = 1").unwrap();
    let now = Utc.timestamp_opt(1_800_000_000, 0).unwrap();
    let digest = |expressions: &[&str], scope, signed| {
        let input: Vec<_> = expressions
            .iter()
            .map(|value| (*value).to_owned())
            .collect();
        let gates = parse_all(&input).unwrap();
        Effective::new(
            repo.clone(),
            Command::Scan,
            Overrides {
                context: serde_json::json!({"gates": canonical_expressions(&gates), "scope": scope}),
                scan_verified: true,
                require_signed: Some(signed),
                ..Default::default()
            },
            "none",
            now,
        )
        .unwrap()
        .audit
        .policy_digest
    };
    let high = "severity>=high count>0";
    let reordered_high = "count>0 severity>=high";
    let second = "status=confirmed,needs_human severity>=medium count>=2";
    assert_eq!(
        digest(&[high], "repository", false),
        digest(&[reordered_high], "repository", false)
    );
    let base = digest(&[high, second], "repository", false);
    assert_eq!(
        base,
        digest(
            &[
                "COUNT>=2 STATUS=needs-human,confirmed SEV>=Medium",
                reordered_high,
                high,
            ],
            "repository",
            false,
        )
    );
    assert_ne!(
        base,
        digest(&["severity>=high count>1", second], "repository", false)
    );
    assert_ne!(base, digest(&[high, second], "diff", false));
    assert_ne!(base, digest(&[high, second], "repository", true));
}
