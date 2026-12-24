//! Opt-in acceptance against a local Docker daemon using only benign scripts.

use futures::FutureExt;
use std::{collections::BTreeSet, path::PathBuf, process, time::Duration};
use tokio::{
    process::Command,
    time::{Instant, sleep},
};
use vettalon::sandbox::{DEFAULT_POC_IMAGE, DockerSandbox, EXECUTION_TIMEOUT_PREFIX};

const LABEL: &str = "label=vettalon.poc=1";
const LONG_RUN: Duration = Duration::from_secs(25);
const SLEEPER: &str = "import subprocess, sys, time\nchild = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\ntry: time.sleep(60)\nfinally: child.terminate()\n";

async fn docker(args: &[&str]) -> String {
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        Command::new("docker")
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("docker command timed out")
    .expect("docker command could not start");
    assert!(
        result.status.success(),
        "docker {args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap().trim().into()
}

async fn inventory(running: bool) -> String {
    let owner = format!("label=vettalon.poc.owner={}", process::id());
    let mut args = vec![
        "ps",
        "--filter",
        LABEL,
        "--filter",
        &owner,
        "--format",
        "{{.Names}}",
    ];
    if !running {
        args.push("-a");
    }
    docker(&args).await
}

fn temp_inventory() -> BTreeSet<PathBuf> {
    std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name();
            [
                "vettalon-poc-",
                "vettalon-node-install-",
                "vettalon-node-deps-",
            ]
            .iter()
            .any(|prefix| name.to_string_lossy().starts_with(prefix))
            .then(|| entry.path())
        })
        .collect()
}

#[cfg(unix)]
async fn descendants() -> Vec<String> {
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
async fn descendants() -> Vec<String> {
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
fn listener_stdout(program: &str, output: process::Output) -> Result<String, String> {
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
fn owned_ss_listeners(output: &str, pids: &[String]) -> String {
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
async fn listeners(processes: &[String]) -> Result<String, String> {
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
async fn listeners(_: &[String]) -> Result<String, String> {
    Err("listener inventory requires Unix".into())
}

#[cfg(unix)]
#[test]
fn listener_inventory_distinguishes_empty_results_from_errors() {
    use std::os::unix::process::ExitStatusExt;

    let output = |code, stdout: &[u8], stderr: &[u8]| process::Output {
        status: process::ExitStatus::from_raw(code << 8),
        stdout: stdout.to_vec(),
        stderr: stderr.to_vec(),
    };
    assert_eq!(
        listener_stdout("lsof", output(1, b"", b"")),
        Ok(String::new())
    );
    assert!(listener_stdout("lsof", output(1, b"", b"permission denied")).is_err());
    assert!(listener_stdout("lsof", output(1, b"partial results", b"")).is_err());
    assert!(listener_stdout("lsof", output(0, b"", b"warning")).is_err());
    assert!(listener_stdout("lsof", output(2, b"", b"")).is_err());
    assert!(listener_stdout("ss", output(1, b"", b"")).is_err());

    let pids = ["42".into()];
    let unrelated = r#"LISTEN 0 8 127.0.0.1:8000 0.0.0.0:* users:(("other",pid=142,fd=4))"#;
    let owned = r#"LISTEN 0 8 127.0.0.1:8001 0.0.0.0:* users:(("other",pid=141,fd=4),("test",pid=42,fd=3))"#;
    assert!(owned_ss_listeners(unrelated, &pids).is_empty());
    let rows = format!("{unrelated}\n{owned}\n");
    let stdout = listener_stdout("ss", output(0, rows.as_bytes(), b"")).unwrap();
    assert_eq!(owned_ss_listeners(&stdout, &pids), owned);
}

#[derive(Default)]
struct LiveTasks(Vec<tokio::task::AbortHandle>);

impl LiveTasks {
    fn spawn<F>(&mut self, future: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let task = tokio::spawn(future);
        self.0.push(task.abort_handle());
        task
    }
}

impl Drop for LiveTasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

async fn wait_for(count: usize) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let names: Vec<_> = inventory(true).await.lines().map(str::to_owned).collect();
        if names.len() == count {
            return names;
        }
        assert!(
            Instant::now() < deadline,
            "expected {count} running containers, saw {names:?}"
        );
        sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_for_child(name: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let processes = docker(&["top", name, "-eo", "pid,ppid,args"]).await;
        if processes
            .lines()
            .any(|line| line.contains("-c import time; time.sleep(60)"))
        {
            return processes;
        }
        assert!(
            Instant::now() < deadline,
            "benign container child did not start: {processes}"
        );
        sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_clean() {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let containers = inventory(false).await;
        let processes = descendants().await;
        if containers.is_empty() && processes.is_empty() && temp_inventory().is_empty() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "residual containers {containers:?}, descendants {processes:?}, temp {:?}",
            temp_inventory()
        );
        sleep(Duration::from_millis(100)).await;
    }
}

async fn snapshot(phase: &str) -> bool {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let labeled = AssertUnwindSafe(inventory(false))
        .catch_unwind()
        .await
        .map_err(|_| "container inventory failed");
    let processes = AssertUnwindSafe(descendants())
        .catch_unwind()
        .await
        .map_err(|_| "process inventory failed");
    let temps = catch_unwind(temp_inventory).map_err(|_| "temporary directory inventory failed");
    let ports = match &processes {
        Ok(processes) => listeners(processes).await,
        Err(error) => Err((*error).into()),
    };
    println!(
        "{phase}: test-owned labeled containers={labeled:?}; process descendants={processes:?}; sandbox temp directories={temps:?}; TCP listeners={ports:?}"
    );
    labeled.is_ok_and(|items| items.is_empty())
        && processes.is_ok_and(|items| items.is_empty())
        && temps.is_ok_and(|items| items.is_empty())
        && (!cfg!(unix) || ports.is_ok_and(|items| items.is_empty()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn docker_sandbox_live() {
    if std::env::var("VETTALON_LIVE_DOCKER_TEST").as_deref() != Ok("1") {
        println!("Live Docker acceptance disabled.");
        return;
    }
    let clean = finalize_inventory(run_scenarios(), |failed| async move {
        if failed {
            let _ = std::panic::AssertUnwindSafe(wait_clean())
                .catch_unwind()
                .await;
        }
        snapshot("after").await
    })
    .await;
    assert!(
        clean,
        "final Docker lifecycle inventory is incomplete or contains residual resources"
    );
}

async fn finalize_inventory(
    scenarios: impl std::future::Future<Output = ()>,
    inspect: impl AsyncFnOnce(bool) -> bool,
) -> bool {
    let completed = std::panic::AssertUnwindSafe(scenarios).catch_unwind().await;
    let final_snapshot = std::panic::AssertUnwindSafe(inspect(completed.is_err()))
        .catch_unwind()
        .await;
    if let Err(first_failure) = completed {
        std::panic::resume_unwind(first_failure);
    }
    final_snapshot.unwrap_or(false)
}

#[tokio::test]
async fn inventory_on_failure_preserves_the_original_panic() {
    let inspected = std::sync::atomic::AtomicBool::new(false);
    let result = std::panic::AssertUnwindSafe(finalize_inventory(
        async { panic!("primary fixture failure") },
        async |failed| {
            assert!(failed);
            inspected.store(true, std::sync::atomic::Ordering::Relaxed);
            panic!("secondary inventory failure");
        },
    ))
    .catch_unwind()
    .await
    .unwrap_err();
    assert!(inspected.load(std::sync::atomic::Ordering::Relaxed));
    assert_eq!(
        result.downcast_ref::<&str>(),
        Some(&"primary fixture failure")
    );
}

async fn run_scenarios() {
    let mut tasks = LiveTasks::default();
    let version = docker(&["version", "--format", "{{.Server.Version}}"]).await;
    let image = docker(&["image", "inspect", "--format", "{{.Id}}", DEFAULT_POC_IMAGE]).await;
    println!("Docker server {version}; local image {DEFAULT_POC_IMAGE} {image}");
    assert!(snapshot("before").await);
    let sandbox = DockerSandbox::detect(DEFAULT_POC_IMAGE).await.unwrap();
    assert_eq!(sandbox.image, image);

    let (exit, out) = sandbox
        .run_script(
            "import os\nassert os.getuid() == 65534\nprint('benign success')",
            "python",
            LONG_RUN,
        )
        .await
        .unwrap();
    assert_eq!(exit, 0);
    assert!(out.contains("benign success"));
    let (exit, _) = sandbox
        .run_script("raise SystemExit(7)", "python", LONG_RUN)
        .await
        .unwrap();
    assert_eq!(exit, 7);
    println!("normal exits: 0 and 7");
    wait_clean().await;

    let timeout = sandbox
        .run_script(SLEEPER, "python", Duration::from_secs(2))
        .await
        .unwrap_err();
    assert!(
        timeout.starts_with(EXECUTION_TIMEOUT_PREFIX) && !timeout.contains("cleanup unconfirmed")
    );
    println!("host timeout: {timeout}");
    wait_clean().await;

    let harness = sandbox.clone();
    let task = tasks.spawn(async move {
        let args = vec!["python3".into(), "/workspace/lifecycle.py".into()];
        harness
            .run_workspace(&[("lifecycle.py", SLEEPER)], &args, None, LONG_RUN)
            .await
    });
    let running = wait_for(1).await;
    let settings = docker(&["inspect", "--format", "{{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.Config.User}} {{len .Mounts}} {{(index .Mounts 0).RW}}", &running[0]]).await;
    assert_eq!(settings, "none true 65534:65534 1 false");
    assert_eq!(temp_inventory().len(), 1);
    let container_processes = wait_for_child(&running[0]).await;
    println!(
        "cancellation before abort: isolation={settings:?}; scratch={:?}; container process table:\n{container_processes}",
        temp_inventory()
    );
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    wait_clean().await;
    println!("cancellation: Drop guard confirmed clean daemon inventory");

    let harness = sandbox.clone();
    let task = tasks.spawn(async move { harness.run_script(SLEEPER, "python", LONG_RUN).await });
    let running = wait_for(1).await;
    let settings = docker(&["inspect", "--format", "{{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.Config.User}} {{len .Mounts}}", &running[0]]).await;
    assert_eq!(settings, "none true 65534:65534 0");
    let processes = wait_for_child(&running[0]).await;
    println!("external stop before kill: container process table:\n{processes}");
    let killed = docker(&["kill", "--signal", "KILL", &running[0]]).await;
    let (exit, _) = task.await.unwrap().unwrap();
    assert_eq!(exit, 137);
    println!("external forced stop: {killed}; exit={exit}; isolation={settings:?}");
    wait_clean().await;

    let script = "import time\ntime.sleep(3)\nprint('benign parallel')\n";
    let harness = sandbox.clone();
    let first = tasks.spawn(async move { harness.run_script(script, "python", LONG_RUN).await });
    let second = tasks.spawn(async move { sandbox.run_script(script, "python", LONG_RUN).await });
    let running = wait_for(2).await;
    assert_ne!(running[0], running[1]);
    println!("bounded concurrency: {running:?}");
    for task in [first, second] {
        let (exit, output) = task.await.unwrap().unwrap();
        assert_eq!(exit, 0);
        assert!(output.contains("benign parallel"));
    }
    wait_clean().await;
}
