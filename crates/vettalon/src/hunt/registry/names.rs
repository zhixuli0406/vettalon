//! Bounded public registry metadata lookups. No package contents are fetched.

use std::collections::HashMap;

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;

use super::{HttpGet, parse_time};
use crate::hunt::{Ecosystem, popular};

pub const NEW_PACKAGE_DAYS: i64 = 14;
pub const MAX_NAME_LOOKUPS: usize = 100;
pub(super) const MAX_NAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageNameStatus {
    Exists {
        created_at: Option<DateTime<Utc>>,
        latest_version: Option<String>,
        is_security_placeholder: bool,
    },
    PackageAbsent,
    VersionAbsent,
    PrivateScoped,
    Unknown {
        reason: String,
    },
}

pub fn is_new(created: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    created.is_some_and(|date| date <= now && now - date <= TimeDelta::days(NEW_PACKAGE_DAYS))
}

pub fn valid_name(ecosystem: Ecosystem, name: &str) -> bool {
    fn segment(part: &str, extra: &[u8], end_alnum: bool) -> bool {
        part.as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
            && (!end_alnum
                || part
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric))
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
    }
    if name.is_empty()
        || name.len() > 214
        || name.contains("..")
        || name.ends_with('.')
        || crate::toolchain::is_secret_shaped(name)
        || matches!(name, "your-package" | "my-package" | "example-pkg")
    {
        return false;
    }
    match ecosystem {
        Ecosystem::Npm => {
            !name.bytes().any(|b| b.is_ascii_uppercase())
                && match name.strip_prefix('@') {
                    Some(scoped) => scoped.split_once('/').is_some_and(|(scope, pkg)| {
                        segment(scope, b"._~-", false) && segment(pkg, b"._~-", false)
                    }),
                    None => segment(name, b"._~-", false),
                }
        }
        Ecosystem::PyPi => segment(name, b"._-", true),
        Ecosystem::Cargo => name.len() <= 64 && segment(name, b"_-", false),
        Ecosystem::Go => false,
    }
}

fn url(ecosystem: Ecosystem, name: &str) -> String {
    match ecosystem {
        Ecosystem::Npm => format!("https://registry.npmjs.org/{}", name.replace('/', "%2F")),
        Ecosystem::PyPi => format!("https://pypi.org/pypi/{name}/json"),
        Ecosystem::Cargo => format!("https://crates.io/api/v1/crates/{name}"),
        Ecosystem::Go => unreachable!(),
    }
}

struct Metadata {
    status: PackageNameStatus,
    versions: Option<Vec<String>>,
}

fn metadata(ecosystem: Ecosystem, doc: &Value) -> Option<Metadata> {
    let time = |value: &Value| value.as_str().and_then(parse_time);
    let upload = |files: &Value| {
        files
            .as_array()?
            .iter()
            .filter_map(|f| time(f.get("upload_time_iso_8601")?))
            .min()
    };
    let (created_at, latest, versions, is_security_placeholder) = match ecosystem {
        Ecosystem::Npm => {
            let versions = doc.get("versions")?.as_object()?;
            let latest = doc.pointer("/dist-tags/latest").and_then(Value::as_str);
            let created = doc
                .get("time")
                .and_then(Value::as_object)
                .and_then(|times| {
                    times.get("created").and_then(time).or_else(|| {
                        times
                            .iter()
                            .filter(|(key, _)| *key != "modified")
                            .filter_map(|(_, value)| time(value))
                            .min()
                    })
                });
            (
                created,
                latest,
                Some(versions.keys().cloned().collect()),
                super::npm_security_placeholder(doc),
            )
        }
        Ecosystem::PyPi => {
            let latest = doc.pointer("/info/version")?.as_str()?;
            let releases = doc.get("releases").and_then(Value::as_object);
            let created = releases
                .and_then(|r| r.values().filter_map(upload).min())
                .or_else(|| doc.get("urls").and_then(upload));
            (
                created,
                Some(latest),
                releases.map(|r| r.keys().cloned().collect()),
                false,
            )
        }
        Ecosystem::Cargo => {
            let krate = doc.get("crate")?.as_object()?;
            let latest = krate.get("max_version")?.as_str()?;
            let versions = match doc.get("versions") {
                Some(vs) => Some(
                    vs.as_array()?
                        .iter()
                        .map(|v| Some(v.get("num")?.as_str()?.to_owned()))
                        .collect::<Option<Vec<_>>>()?,
                ),
                None => None,
            };
            (
                krate.get("created_at").and_then(time),
                Some(latest),
                versions,
                false,
            )
        }
        Ecosystem::Go => return None,
    };
    // Retain bounded version keys across lookups. An oversized version
    // catalog still establishes name existence; exact-version checks are unknown.
    let versions = versions.filter(|items| {
        items.len() <= 20_000 && items.iter().map(String::len).sum::<usize>() <= 256 * 1024
    });
    Some(Metadata {
        status: PackageNameStatus::Exists {
            created_at,
            latest_version: latest.map(str::to_owned),
            is_security_placeholder,
        },
        versions,
    })
}

fn unknown(reason: &str) -> PackageNameStatus {
    PackageNameStatus::Unknown {
        reason: reason.into(),
    }
}

pub struct PackageNames<'a> {
    http: &'a dyn HttpGet,
    cache: HashMap<(Ecosystem, String), Result<Metadata, PackageNameStatus>>,
}

impl<'a> PackageNames<'a> {
    pub fn new(http: &'a dyn HttpGet) -> Self {
        Self {
            http,
            cache: HashMap::new(),
        }
    }

    pub async fn lookup(
        &mut self,
        ecosystem: Ecosystem,
        name: &str,
        version: Option<&str>,
        private: bool,
    ) -> PackageNameStatus {
        if private {
            return PackageNameStatus::PrivateScoped;
        }
        if !valid_name(ecosystem, name) {
            return unknown("invalid_public_package_name");
        }
        let key = (ecosystem, popular::normalize(ecosystem, name));
        if !self.cache.contains_key(&key) {
            if self.cache.len() >= MAX_NAME_LOOKUPS {
                return unknown("package_name_lookup_limit");
            }
            let public_name = if ecosystem == Ecosystem::Cargo {
                name
            } else {
                &key.1
            };
            let response = self.http.get(&url(ecosystem, public_name)).await;
            let result = match response {
                Ok((_, body)) if body.len() > MAX_NAME_BYTES => {
                    Err(unknown("registry_response_limit"))
                }
                Ok((404 | 410, _)) => Err(PackageNameStatus::PackageAbsent),
                Ok((200, body)) => serde_json::from_slice(&body)
                    .ok()
                    .and_then(|doc| metadata(ecosystem, &doc))
                    .ok_or_else(|| unknown("invalid_registry_metadata")),
                Ok((status, _)) => Err(unknown(&format!("registry_http_{status}"))),
                Err(_) => Err(unknown("registry_request_failed")),
            };
            self.cache.insert(key.clone(), result);
        }
        match &self.cache[&key] {
            Ok(meta) => match (version, &meta.versions) {
                (Some(v), Some(versions)) if !versions.iter().any(|known| known == v) => {
                    PackageNameStatus::VersionAbsent
                }
                (Some(_), None) => unknown("registry_version_metadata_unavailable"),
                _ => meta.status.clone(),
            },
            Err(status) => status.clone(),
        }
    }
}
