//! Exact process and TCP listener inventory shared by live Docker acceptance.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};
#[cfg(unix)]
use std::{process, time::Duration};
#[cfg(unix)]
use tokio::process::Command;

#[cfg(unix)]
pub(super) async fn descendants() -> Vec<String> {
    let output = Command::new("ps")
        .args(["-axo", "pid=,ppid=,comm="])
        .output()
        .await
        .unwrap();
    assert!(output.status.success(), "cannot inspect host process table");
    let output = String::from_utf8(output.stdout).unwrap();
    let mut family = BTreeSet::from([process::id()]);
    let mut lines = BTreeSet::new();
    loop {
        let start = family.len();
        for line in output.lines() {
            let cols: Vec<_> = line.split_whitespace().collect();
            if cols.len() >= 3
                && cols[0].parse::<u32>().is_ok_and(|pid| pid != process::id())
                && cols[1]
                    .parse::<u32>()
                    .is_ok_and(|parent| family.contains(&parent))
                && std::path::Path::new(cols[2])
                    .file_name()
                    .is_none_or(|name| name != "ps")
            {
                family.insert(cols[0].parse::<u32>().unwrap());
                lines.insert(line.trim().into());
            }
        }
        if family.len() == start {
            return lines.into_iter().collect();
        }
    }
}

#[cfg(not(unix))]
pub(super) async fn descendants() -> Vec<String> {
    Vec::new()
}

#[cfg(unix)]
async fn listener_query(program: &str, args: &[&str]) -> std::io::Result<process::Output> {
    tokio::time::timeout(
        Duration::from_secs(5),
        Command::new(program).args(args).kill_on_drop(true).output(),
    )
    .await
    .map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "listener inventory timed out")
    })?
}

#[cfg(unix)]
pub(super) fn listener_stdout(program: &str, output: process::Output) -> Result<String, String> {
    let no_matches =
        program == "lsof" && output.status.code() == Some(1) && output.stdout.is_empty();
    if output.stderr.is_empty() && (output.status.success() || no_matches) {
        String::from_utf8(output.stdout)
            .map(|text| text.trim().into())
            .map_err(|error| format!("invalid {program} listener output: {error}"))
    } else {
        Err(format!(
            "{program} listener inventory failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[cfg(unix)]
pub(super) fn owned_ss_listeners(output: &str, pids: &[String]) -> String {
    output
        .lines()
        .filter(|line| {
            line.split_once("users:(").is_some_and(|(_, owners)| {
                owners
                    .split(',')
                    .filter_map(|field| field.strip_prefix("pid="))
                    .any(|pid| pids.iter().any(|owned| owned == pid))
            })
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(unix)]
pub(super) async fn listeners(processes: &[String]) -> Result<String, String> {
    let mut pids = vec![process::id().to_string()];
    pids.extend(
        processes
            .iter()
            .filter_map(|line| line.split_whitespace().next().map(str::to_owned)),
    );
    if cfg!(target_os = "linux") {
        match listener_query("ss", &["-ltnHp"]).await {
            Ok(output) => {
                return listener_stdout("ss", output)
                    .map(|output| owned_ss_listeners(&output, &pids));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("ss listener query failed: {error}")),
        }
    }
    let output = listener_query(
        "lsof",
        &["-nP", "-a", "-p", &pids.join(","), "-iTCP", "-sTCP:LISTEN"],
    )
    .await
    .map_err(|error| format!("lsof listener query failed: {error}"))?;
    listener_stdout("lsof", output)
}

#[cfg(not(unix))]
pub(super) async fn listeners(_: &[String]) -> Result<String, String> {
    Err("listener inventory requires Unix".into())
}

pub(super) fn owned_sandbox_temp_paths(root: &Path) -> BTreeSet<PathBuf> {
    let prefix = vettalon::sandbox::sandbox_temp_prefix();
    std::fs::read_dir(root)
        .unwrap()
        .map(Result::unwrap)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
        .map(|entry| entry.path())
        .collect()
}

#[test]
fn sandbox_inventory_excludes_other_owners_and_leaves_their_paths_alone() {
    let root = tempfile::tempdir().unwrap();
    let pid = std::process::id();
    let own = root
        .path()
        .join(format!("vettalon-sandbox-{pid}-poc-fixture"));
    let other = root
        .path()
        .join(format!("vettalon-sandbox-{pid}0-poc-fixture"));
    let legacy = root.path().join("vettalon-poc-unowned");
    for path in [&own, &other, &legacy] {
        std::fs::create_dir(path).unwrap();
    }
    assert_eq!(owned_sandbox_temp_paths(root.path()), BTreeSet::from([own]));
    assert!(other.is_dir() && legacy.is_dir());
}
