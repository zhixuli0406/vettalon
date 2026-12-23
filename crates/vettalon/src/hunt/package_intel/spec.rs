//! Literal package specifications shared by manifests and static commands.

use std::sync::LazyLock;

use regex::Regex;

use super::Package;
use crate::hunt::{Ecosystem, registry::names::valid_name};

static SEMVER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$").expect("static semver")
});
static PEP440: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^v?(?:\d+!)?\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+)*(?:\+[a-z0-9.]+)?$")
        .expect("static PEP 440")
});
static REQUIREMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([a-zA-Z0-9][a-zA-Z0-9._-]*)(?:\[[a-zA-Z0-9._, -]+\])?\s*(.*)$")
        .expect("static requirement")
});

pub fn exact_version(eco: Ecosystem, value: &str) -> Option<String> {
    let value = value.trim();
    if value.len() > 64 {
        return None;
    }
    let exact = match eco {
        Ecosystem::PyPi => PEP440.is_match(value),
        Ecosystem::Npm | Ecosystem::Cargo => SEMVER.is_match(value),
        Ecosystem::Go => false,
    };
    exact.then(|| value.to_owned())
}

pub fn split_npm_spec(spec: &str) -> (&str, Option<&str>) {
    let offset = usize::from(spec.starts_with('@'));
    match spec[offset..].find('@').map(|i| i + offset) {
        Some(i) => (&spec[..i], Some(&spec[i + 1..])),
        None => (spec, None),
    }
}

pub fn direct_reference(text: &str) -> bool {
    text.starts_with(['.', '/', '~', '$', '<', '['])
        || text.contains("://")
        || text.contains('\\')
        || [
            "file:",
            "git+",
            "git:",
            "github:",
            "gitlab:",
            "bitbucket:",
            "workspace:",
            "link:",
            "portal:",
            "npm:",
            "patch:",
        ]
        .iter()
        .any(|prefix| text.starts_with(prefix))
}

/// A manifest may declare a direct reference. Command scanning drops those references.
pub fn python_requirement(spec: &str) -> Option<(Package, bool)> {
    if spec.len() > 4096 || spec.starts_with('-') {
        return None;
    }
    let spec = spec.split(';').next()?.trim();
    let caps = REQUIREMENT.captures(spec)?;
    let name = &caps[1];
    let rest = caps[2].trim().trim_matches(['(', ')']).trim();
    let reference = rest
        .strip_prefix('@')
        .is_some_and(|s| direct_reference(s.trim()));
    if !valid_name(Ecosystem::PyPi, name)
        || (!rest.is_empty() && !reference && !rest.starts_with(['=', '!', '>', '<', '~', '@']))
    {
        return None;
    }
    let version = rest
        .strip_prefix("===")
        .or_else(|| rest.strip_prefix("=="))
        .or_else(|| rest.strip_prefix('@'))
        .and_then(|v| exact_version(Ecosystem::PyPi, v));
    if rest.starts_with('@') && !reference && version.is_none() {
        return None;
    }
    Some((
        Package {
            ecosystem: Ecosystem::PyPi,
            name: crate::hunt::popular::normalize(Ecosystem::PyPi, name),
            version,
        },
        reference,
    ))
}

pub fn command_spec(eco: Ecosystem, spec: &str) -> Option<Package> {
    if direct_reference(spec) || spec.len() > 4096 {
        return None;
    }
    if eco == Ecosystem::PyPi {
        let (package, reference) = python_requirement(spec)?;
        return (!reference).then_some(package);
    }
    let (name, version) = split_npm_spec(spec);
    if !valid_name(eco, name)
        || version.is_some_and(|v| {
            v.is_empty()
                || v.len() > 128
                || !v
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".+_^-~*<>=| ".contains(&b))
        })
    {
        return None;
    }
    Some(Package {
        ecosystem: eco,
        name: name.into(),
        version: version.and_then(|v| exact_version(eco, v)),
    })
}
