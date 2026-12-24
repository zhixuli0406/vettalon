use std::ffi::{OsStr, OsString};
use tokio::process::Command;

const FORWARDED: &[&str] = &[
    "PATH",
    "HOME",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "DOCKER_TLS_VERIFY",
    "DOCKER_CERT_PATH",
    "XDG_RUNTIME_DIR",
    "TMPDIR",
    "USER",
    "LOGNAME",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

#[cfg(windows)]
const PLATFORM: &[&str] = &[
    "SystemRoot",
    "WINDIR",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "TEMP",
    "TMP",
    "COMSPEC",
    "PATHEXT",
];
#[cfg(not(windows))]
const PLATFORM: &[&str] = &[];

pub(crate) fn docker_command(bin: &str) -> Command {
    Command::from(docker_std_command(bin))
}

pub(crate) fn docker_std_command(bin: &str) -> std::process::Command {
    let mut command = std::process::Command::new(bin);
    apply_environment(&mut command, |key| std::env::var_os(key));
    command
}

fn apply_environment(
    command: &mut std::process::Command,
    lookup: impl Fn(&OsStr) -> Option<OsString>,
) {
    command.env_clear();
    for key in FORWARDED.iter().chain(PLATFORM) {
        if let Some(value) = lookup(OsStr::new(key)) {
            command.env(key, value);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn docker_environment_only_contains_present_allowlisted_values() {
        let mut command = std::process::Command::new("/usr/bin/env");
        for secret in [
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "GH_TOKEN",
            "NPM_TOKEN",
        ] {
            command.env(secret, "forbidden");
        }
        apply_environment(&mut command, |key| {
            (key != "DOCKER_CONTEXT").then(|| key.to_owned())
        });
        let output = command.output().unwrap();
        assert!(output.status.success());
        let output = String::from_utf8(output.stdout).unwrap();
        let mut entries: Vec<_> = output.lines().map(str::to_owned).collect();
        entries.sort();
        let mut expected: Vec<_> = FORWARDED
            .iter()
            .filter(|key| **key != "DOCKER_CONTEXT")
            .map(|key| format!("{key}={key}"))
            .collect();
        expected.sort();
        assert_eq!(entries, expected);
    }
}

#[cfg(all(test, windows))]
#[test]
fn docker_environment_preserves_windows_system_variables() {
    let mut command = std::process::Command::new("docker");
    command.env("GH_TOKEN", "forbidden");
    apply_environment(&mut command, |key| Some(key.to_owned()));
    let keys: std::collections::HashSet<_> = command.get_envs().map(|(key, _)| key).collect();
    assert!(!keys.contains(OsStr::new("GH_TOKEN")));
    for name in PLATFORM {
        assert!(keys.contains(OsStr::new(name)));
    }
}
