//! The shared wire contract for identity-bound MCP conformance settings.

use serde::{Deserialize, Serialize};

use super::{
    NetworkMode, Record, SANDBOX_PROFILE, Transport, VERIFIER_VERSION, is_sha256, valid_repo_id,
};

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const SETTINGS_SCHEMA: &str = "vettalon.mcp-candidate-settings/1";
const SETTINGS_LIMIT: usize = 16 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EffectiveMcpSettings {
    schema: String,
    pub repo_id: String,
    pub transport: Transport,
    verifier_version: String,
    sandbox_isolation_profile: String,
    effective_configuration: EffectiveConfiguration,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct EffectiveConfiguration {
    network_mode: NetworkMode,
    protocol_version: String,
    harness_sha256: String,
    #[serde(deserialize_with = "Option::<u16>::deserialize")]
    loopback_port: Option<u16>,
    timeout_secs: u64,
}

impl EffectiveMcpSettings {
    pub fn new(
        repo_id: String,
        transport: Transport,
        harness_sha256: String,
        loopback_port: Option<u16>,
        timeout_secs: u64,
    ) -> Result<Self, &'static str> {
        let settings = Self {
            schema: SETTINGS_SCHEMA.into(),
            repo_id,
            transport,
            verifier_version: VERIFIER_VERSION.into(),
            sandbox_isolation_profile: SANDBOX_PROFILE.into(),
            effective_configuration: EffectiveConfiguration {
                network_mode: NetworkMode::None,
                protocol_version: MCP_PROTOCOL_VERSION.into(),
                harness_sha256,
                loopback_port,
                timeout_secs,
            },
        };
        settings.validate()?;
        Ok(settings)
    }

    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let settings: Self =
            vettalon_contract::strict_json::parse_raw_with_limit(raw, SETTINGS_LIMIT)
                .map_err(|_| "candidate_settings_invalid")?;
        settings.validate()?;
        Ok(settings)
    }

    fn validate(&self) -> Result<(), &'static str> {
        let config = &self.effective_configuration;
        let port_matches = match self.transport {
            Transport::Stdio => config.loopback_port.is_none(),
            Transport::LoopbackHttp => config.loopback_port.is_some_and(|port| port >= 1024),
        };
        if self.schema != SETTINGS_SCHEMA
            || !valid_repo_id(&self.repo_id)
            || self.verifier_version != VERIFIER_VERSION
            || self.sandbox_isolation_profile != SANDBOX_PROFILE
            || config.protocol_version != MCP_PROTOCOL_VERSION
            || !is_sha256(&config.harness_sha256)
            || !port_matches
            || !(1..=120).contains(&config.timeout_secs)
        {
            return Err("candidate_settings_invalid");
        }
        Ok(())
    }

    pub fn matches_record(&self, record: &Record) -> bool {
        self.repo_id == record.repo_id
            && self.transport == record.transport
            && self.verifier_version == record.verifier_version
            && self.sandbox_isolation_profile == record.sandbox_isolation_profile
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn settings_reject_missing_unknown_and_invalid_configuration_fields() {
        let settings = EffectiveMcpSettings::new(
            "example/project".into(),
            Transport::Stdio,
            "a".repeat(64),
            None,
            20,
        )
        .unwrap();
        let value = serde_json::to_value(&settings).unwrap();
        assert!(EffectiveMcpSettings::parse(&value.to_string()).is_ok());
        let mut missing = value.clone();
        missing["effective_configuration"]
            .as_object_mut()
            .unwrap()
            .remove("loopback_port");
        assert!(EffectiveMcpSettings::parse(&missing.to_string()).is_err());
        for (field, invalid) in [
            ("network_mode", json!("bridge")),
            ("protocol_version", json!("2024-11-05")),
            ("harness_sha256", json!("A".repeat(64))),
            ("loopback_port", json!(8765)),
            ("timeout_secs", json!(121)),
            ("unexpected", json!(true)),
        ] {
            let mut changed = value.clone();
            changed["effective_configuration"][field] = invalid;
            assert!(
                EffectiveMcpSettings::parse(&changed.to_string()).is_err(),
                "{field}"
            );
        }
        let mut http = value;
        http["transport"] = json!("loopback_http");
        assert!(EffectiveMcpSettings::parse(&http.to_string()).is_err());
        http["effective_configuration"]["loopback_port"] = json!(8765);
        assert!(EffectiveMcpSettings::parse(&http.to_string()).is_ok());
    }
}
