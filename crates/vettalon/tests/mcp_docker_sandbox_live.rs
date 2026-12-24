//! Opt-in Linux acceptance using only clean-room MCP discovery fixtures.
#![cfg(target_os = "linux")]

#[path = "support/docker_live_inventory.rs"]
mod docker_live_inventory;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, Permissions},
    io::Read as _,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process,
    time::Duration,
};

use docker_live_inventory::{descendants, listeners};
use futures::FutureExt as _;
use serde::Deserialize;
use serde_json::Value;
use tokio::{
    process::Command,
    time::{Instant, sleep, timeout},
};
use vettalon::{
    audit::{retest_package::mcp_receipt, schema::sha256_hex},
    mcp_verify::{AssessmentRun, McpTransport, RunOptions, local_docker_endpoint_policy, run},
    sandbox::DEFAULT_POC_IMAGE,
};

const LIVE_LIMIT: Duration = Duration::from_secs(15);
const STDIO: &str = include_str!("fixtures/mcp-verification/stdio_compliant.py");
const HTTP: &str = include_str!("fixtures/mcp-verification/http_compliant.py");
const FIXTURES: &str = "tests/fixtures/mcp-verification";
const SLEEPER: &str = "import subprocess, sys, time\nsubprocess.Popen([sys.executable, '-I', '-B', '-c', 'import time; time.sleep(60)'])\n";

struct LiveDocker {
    host: String,
    config: PathBuf,
}

impl LiveDocker {
    async fn command(&self, args: &[&str], deadline: Duration) -> String {
        let output = timeout(
            deadline,
            Command::new("docker")
                .env_clear()
                .arg("--config")
                .arg(&self.config)
                .args(["--host", &self.host])
                .args(args)
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("Docker metadata command timed out")
        .expect("Docker CLI could not start");
        assert!(
            output.status.success(),
            "Docker {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().into()
    }

    async fn inventory(&self, running: bool) -> Vec<String> {
        let owner = format!("label=vettalon.poc.owner={}", process::id());
        let mut args = vec![
            "ps",
            "--filter",
            "label=vettalon.poc=1",
            "--filter",
            &owner,
            "--format",
            "{{.Names}}",
        ];
        if !running {
            args.push("-a");
        }
        self.command(&args, LIVE_LIMIT)
            .await
            .lines()
            .map(str::to_owned)
            .collect()
    }

    async fn active(&self, count: usize) -> Vec<String> {
        let deadline = Instant::now() + LIVE_LIMIT;
        loop {
            let running = self.inventory(true).await;
            if running.len() == count {
                return running;
            }
            assert!(
                Instant::now() < deadline,
                "expected {count} live containers: {running:?}"
            );
            sleep(Duration::from_millis(75)).await;
        }
    }

    async fn inspect(&self, name: &str) {
        let result = self
            .command(&["inspect", "--type", "container", name], LIVE_LIMIT)
            .await;
        let info: Vec<Value> = serde_json::from_str(&result).unwrap();
        let [container] = info.as_slice() else {
            panic!("expected one container")
        };
        let settings = &container["HostConfig"];
        assert_eq!(settings["NetworkMode"], "none");
        assert_eq!(settings["ReadonlyRootfs"], true);
        assert_eq!(settings["Privileged"], false);
        assert_eq!(settings["PublishAllPorts"], false);
        assert_eq!(container["Config"]["User"], "65534:65534");
        assert_eq!(settings["CapDrop"], serde_json::json!(["ALL"]));
        assert!(
            settings["PortBindings"].is_null()
                || settings["PortBindings"].as_object().unwrap().is_empty()
        );
        assert!(
            container["Mounts"]
                .as_array()
                .unwrap()
                .iter()
                .all(|mount| mount["Type"] == "tmpfs" && mount["Destination"] == "/tmp")
        );
        assert!(settings["Binds"].is_null() || settings["Binds"].as_array().unwrap().is_empty());
        assert!(
            settings["Memory"].as_u64().unwrap() > 0 && settings["PidsLimit"].as_u64().unwrap() > 0
        );
        assert_eq!(
            container["Config"]["Entrypoint"],
            serde_json::json!(["/usr/bin/env"])
        );
        assert_eq!(
            container["Config"]["Cmd"],
            serde_json::json!([
                "-i",
                "PATH=/usr/local/bin:/usr/bin:/bin",
                "HOME=/tmp",
                "python3",
                "-I",
                "-B",
                "-"
            ])
        );
    }

    async fn guest_pids(&self, name: &str) -> BTreeMap<u32, String> {
        let deadline = Instant::now() + LIVE_LIMIT;
        loop {
            let text = self
                .command(&["top", name, "-eo", "pid,ppid,args"], LIVE_LIMIT)
                .await;
            if text
                .lines()
                .any(|line| line.contains("-c import time; time.sleep(60)"))
            {
                return text
                    .lines()
                    .skip(1)
                    .filter_map(|line| {
                        let pid = line.split_whitespace().next()?.parse().ok()?;
                        Some((
                            pid,
                            process_start_time(pid)
                                .expect("Docker guest PID is not visible on the Linux host"),
                        ))
                    })
                    .collect();
            }
            assert!(Instant::now() < deadline, "fixture child did not start");
            sleep(Duration::from_millis(75)).await;
        }
    }

    async fn confirm_clean(&self, pids: &BTreeMap<u32, String>) {
        let deadline = Instant::now() + LIVE_LIMIT;
        loop {
            let containers = self.inventory(false).await;
            let host = descendants().await;
            let scratch = temporary_client_directories();
            let surviving: Vec<_> = pids
                .iter()
                .filter(|(pid, start)| process_start_time(**pid).as_ref() == Some(*start))
                .collect();
            let mut monitored = host.clone();
            monitored.extend(surviving.iter().map(|(pid, _)| pid.to_string()));
            let ports = listeners(&monitored)
                .await
                .expect("listener inventory unavailable");
            if containers.is_empty()
                && host.is_empty()
                && scratch.is_empty()
                && surviving.is_empty()
                && ports.is_empty()
            {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "residual resources: containers={containers:?}, descendants={host:?}, dirs={scratch:?}, guest PIDs={surviving:?}, listeners={ports:?}"
            );
            sleep(Duration::from_millis(75)).await;
        }
    }

    async fn image_configuration(&self, scratch: &Path) -> PathBuf {
        let id = self
            .command(
                &["image", "inspect", "--format", "{{.Id}}", DEFAULT_POC_IMAGE],
                LIVE_LIMIT,
            )
            .await;
        let digest = id.strip_prefix("sha256:").unwrap();
        let tar = scratch.join("local-image.tar");
        self.command(
            &["image", "save", "--output", tar.to_str().unwrap(), &id],
            Duration::from_secs(120),
        )
        .await;
        let mut archive = tar::Archive::new(File::open(&tar).unwrap());
        let named = format!("{digest}.json");
        let blob = format!("blobs/sha256/{digest}");
        for entry in archive.entries().unwrap() {
            let entry = entry.unwrap();
            let name = entry.path().unwrap();
            let name: &Path = &name;
            if name != Path::new(&named) && name != Path::new(&blob) {
                continue;
            }
            let mut config = Vec::new();
            entry
                .take(1024 * 1024 + 1)
                .read_to_end(&mut config)
                .unwrap();
            assert!(config.len() <= 1024 * 1024);
            assert_eq!(sha256_hex(&config), digest);
            let out = scratch.join("image-config.json");
            std::fs::write(&out, config).unwrap();
            std::fs::remove_file(tar).unwrap();
            return out;
        }
        panic!("Docker image archive did not contain its exact configuration");
    }
}

fn temporary_client_directories() -> BTreeSet<PathBuf> {
    docker_live_inventory::owned_sandbox_temp_paths(&std::env::temp_dir())
}

fn process_start_time(pid: u32) -> Option<String> {
    let state = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(state) => state,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => panic!("guest process inventory failed: {error}"),
    };
    Some(
        state
            .rsplit_once(") ")
            .unwrap()
            .1
            .split_whitespace()
            .nth(19)
            .unwrap()
            .to_owned(),
    )
}

fn options(config: &Path, target: PathBuf, transport: McpTransport) -> RunOptions {
    RunOptions {
        target,
        artifact_sha256: None,
        image_config: config.into(),
        image: DEFAULT_POC_IMAGE.into(),
        repo_id: "example/conformance-fixtures".into(),
        transport,
        port: None,
        timeout_secs: 20,
    }
}

fn script(root: &Path, name: &str, content: &str) -> PathBuf {
    let path = root.join(name);
    std::fs::write(&path, content).unwrap();
    path
}

struct LiveTask(tokio::task::JoinHandle<Result<AssessmentRun, String>>);

impl LiveTask {
    fn launch(options: RunOptions) -> Self {
        Self(tokio::spawn(async move { run(&options).await }))
    }

    async fn result(&mut self) -> AssessmentRun {
        (&mut self.0).await.unwrap().unwrap()
    }

    async fn cancel(&mut self) {
        self.0.abort();
        match (&mut self.0).await {
            Err(error) => assert!(error.is_cancelled()),
            Ok(_) => panic!("expected the ongoing assessment to be cancelled"),
        }
    }
}

impl Drop for LiveTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Deserialize)]
struct Fixtures {
    fixtures: Vec<Fixture>,
}

#[derive(Deserialize)]
struct Fixture {
    path: String,
    sha256: String,
    transport: McpTransport,
    status: String,
    reason: String,
}

fn report_json(result: &AssessmentRun) -> String {
    serde_json::to_string_pretty(&result.report).expect("MCP report must serialize")
}

async fn protocol_fixtures(docker: &LiveDocker, root: &Path, config: &Path) {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURES);
    let manifest: Fixtures =
        serde_json::from_slice(&std::fs::read(fixtures.join("MANIFEST.json")).unwrap()).unwrap();
    assert_eq!(manifest.fixtures.len(), 5);
    for (index, fixture) in manifest.fixtures.into_iter().enumerate() {
        let options = RunOptions {
            artifact_sha256: Some(fixture.sha256),
            ..options(config, fixtures.join(&fixture.path), fixture.transport)
        };
        let result = run(&options).await.unwrap();
        assert_eq!(
            (result.report.status, result.report.reason),
            (fixture.status.as_str(), fixture.reason.as_str()),
            "fixture {} report: {}",
            fixture.path,
            report_json(&result)
        );
        if result.report.status == "compliant" {
            if fixture.transport == McpTransport::LoopbackHttp {
                assert_eq!(
                    result.report.http_statuses,
                    [200, 202, 200, 403],
                    "fixture {} report: {}",
                    fixture.path,
                    report_json(&result)
                );
            }
            let now = chrono::Utc::now();
            let out = root.join(if index == 0 {
                "receipt.zip"
            } else {
                "receipt-dir"
            });
            result.write_bundle(&out, &options, now).unwrap();
            let record = mcp_receipt::verify_package(&out, None, now).unwrap();
            assert_eq!(record.assurance, mcp_receipt::Assurance::IntegrityOnly);
            assert_eq!(
                record.record.target_immutable_digest,
                result.report.target_immutable_digest
            );
            assert_eq!(
                result.report.coverage.n,
                result.report.coverage.v + result.report.coverage.u
            );
        }
        if result.report.reason == "http_redirect_refused" {
            assert!(result.report.http_statuses.contains(&302));
            assert!(!result.report.http_statuses.contains(&418));
        }
        docker.confirm_clean(&BTreeMap::new()).await;
    }
}

async fn lifecycle(docker: &LiveDocker, root: &Path, config: &Path, transport: McpTransport) {
    let source = if transport == McpTransport::Stdio {
        STDIO
    } else {
        HTTP
    };
    let success = run(&options(
        config,
        script(root, "normal.py", source),
        transport,
    ))
    .await
    .unwrap();
    assert_eq!(
        (success.report.status, success.report.container_exit_code),
        ("compliant", Some(0)),
        "normal exit report: {}",
        report_json(&success)
    );
    let nonzero = run(&options(
        config,
        script(root, "nonzero.py", "raise SystemExit(7)\n"),
        transport,
    ))
    .await
    .unwrap();
    assert!(
        nonzero.report.status == "incomplete"
            && nonzero
                .report
                .container_exit_code
                .is_some_and(|code| code != 0),
        "nonzero exit report: {}",
        report_json(&nonzero)
    );
    docker.confirm_clean(&BTreeMap::new()).await;

    let slow = if transport == McpTransport::Stdio {
        format!("{SLEEPER}time.sleep(60)\n{source}")
    } else {
        format!(
            "{SLEEPER}{}",
            source.replace(
                "    def do_POST(self):\n",
                "    def do_POST(self):\n        time.sleep(60)\n"
            )
        )
    };
    let slow_target = script(root, "sleeping.py", &slow);
    let mut deadline = options(config, slow_target.clone(), transport);
    deadline.timeout_secs = 8;
    let mut running = LiveTask::launch(deadline);
    let names = docker.active(1).await;
    docker.inspect(&names[0]).await;
    let pids = docker.guest_pids(&names[0]).await;
    let expired = running.result().await;
    assert_eq!(
        (expired.report.reason, expired.report.exit_code()),
        ("container_hard_timeout", 2),
        "timeout report: {}",
        report_json(&expired)
    );
    docker.confirm_clean(&pids).await;

    let mut running = LiveTask::launch(options(config, slow_target.clone(), transport));
    let names = docker.active(1).await;
    docker.inspect(&names[0]).await;
    let pids = docker.guest_pids(&names[0]).await;
    running.cancel().await;
    docker.confirm_clean(&pids).await;

    let mut running = LiveTask::launch(options(config, slow_target, transport));
    let names = docker.active(1).await;
    docker.inspect(&names[0]).await;
    let pids = docker.guest_pids(&names[0]).await;
    docker
        .command(&["kill", "--signal", "KILL", &names[0]], LIVE_LIMIT)
        .await;
    let killed = running.result().await;
    assert_eq!(
        (killed.report.status, killed.report.container_exit_code),
        ("incomplete", Some(137)),
        "external kill report: {}",
        report_json(&killed)
    );
    docker.confirm_clean(&pids).await;

    let concurrent = script(
        root,
        "parallel.py",
        &format!("import time\ntime.sleep(5)\n{source}"),
    );
    let mut left = LiveTask::launch(options(config, concurrent.clone(), transport));
    let mut right = LiveTask::launch(options(config, concurrent, transport));
    let names = docker.active(2).await;
    assert_ne!(names[0], names[1]);
    for name in names {
        docker.inspect(&name).await;
    }
    for (instance, task) in [("left", &mut left), ("right", &mut right)] {
        let result = task.result().await;
        assert_eq!(
            result.report.status,
            "compliant",
            "concurrent {instance} report: {}",
            report_json(&result)
        );
    }
    docker.confirm_clean(&BTreeMap::new()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_docker_sandbox_live() {
    if std::env::var("VETTALON_LIVE_DOCKER_TEST").as_deref() != Ok("1") {
        return;
    }
    // Receipt publication requires an owned parent with no group or other writes.
    let scratch = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let config_dir = scratch.path().join("docker-cli");
    std::fs::create_dir(&config_dir).unwrap();
    let docker = LiveDocker {
        host: local_docker_endpoint_policy().unwrap(),
        config: config_dir,
    };
    docker.confirm_clean(&BTreeMap::new()).await;
    let config = docker.image_configuration(scratch.path()).await;
    let target = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(FIXTURES)
        .join("stdio_compliant.py");
    let refusal = timeout(
        LIVE_LIMIT,
        Command::new(env!("CARGO_BIN_EXE_vettalon"))
            .env_clear()
            .env("DOCKER_HOST", "tcp://127.0.0.1:1")
            .args([
                "verification",
                "mcp",
                "run",
                "--repo-id",
                "example/conformance-fixtures",
                "--transport",
                "stdio",
                "--target",
                target.to_str().unwrap(),
                "--image-config",
                config.to_str().unwrap(),
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(refusal.status.code(), Some(2));
    let refusal: Value = serde_json::from_slice(&refusal.stdout).unwrap();
    assert_eq!(refusal["reason"], "remote Docker hosts are refused");
    docker.confirm_clean(&BTreeMap::new()).await;
    let assessment = std::panic::AssertUnwindSafe(async {
        protocol_fixtures(&docker, scratch.path(), &config).await;
        for transport in [McpTransport::Stdio, McpTransport::LoopbackHttp] {
            lifecycle(&docker, scratch.path(), &config, transport).await;
        }
    })
    .catch_unwind()
    .await;
    let final_check = std::panic::AssertUnwindSafe(docker.confirm_clean(&BTreeMap::new()))
        .catch_unwind()
        .await;
    scratch.close().unwrap();
    if let Err(error) = assessment.and(final_check) {
        std::panic::resume_unwind(error);
    }
}
