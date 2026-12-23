use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

struct Env {
    _temp: tempfile::TempDir,
    root: PathBuf,
}

impl Env {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        for dir in ["project", "home", "vhome/mal-index"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        Self { _temp: temp, root }
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn index(&self, ecosystem: &str, packages: &[&str]) {
        let entries: Vec<_> = packages
            .iter()
            .enumerate()
            .map(|(i, name)| {
                json!({
                    "id": format!("MAL-2026-{:04}", i + 1), "name":name,
                    "versions":["1.0.0"], "all_versions": false
                })
            })
            .collect();
        let data = json!({ "schema": 1, "ecosystem": ecosystem,
            "source_url": "https://example.invalid/index", "archive_sha256":"000000000000",
            "archive_bytes": 0, "sha256_pinned": false, "fetched_at": "2026-12-01T00:00:00Z",
            "licence": "test", "entries": entries })
        .to_string();
        let file = Path::new("vhome/mal-index").join(format!("{ecosystem}.json"));
        self.write(file.to_str().unwrap(), &data);
        self.write(
            &format!("{}.sha256", file.display()),
            &hex::encode(Sha256::digest(data)),
        );
    }

    fn audit(&self, format: &str) -> Value {
        let run = Command::new(env!("CARGO_BIN_EXE_vettalon"))
            .args([
                "toolchain",
                "audit",
                "--format",
                format,
                "--fail-on",
                "none",
                "--allow-incomplete",
            ])
            .current_dir(self.root.join("project"))
            .env("VETTALON_TOOLCHAIN_HOME", self.root.join("home"))
            .env("VETTALON_HOME", self.root.join("vhome"))
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .output()
            .unwrap();
        assert_eq!(
            run.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        serde_json::from_slice(&run.stdout).unwrap()
    }
}

#[test]
fn pypi_and_npm_launchers_retain_the_highest_signal_without_duplicates() {
    let env = Env::new();
    env.index("PyPI", &["requets", "fixture-pypi"]);
    env.index("npm", &["fixture-npm", "fixture-npm-two"]);
    env.write("home/.claude.json", &json!({ "mcpServers": {
        "uvx": {"command": "uvx", "args": ["--with", "fixture-pypi==1.0.0", "requets"]},
        "uv": {"command":"uv", "args":["tool","run","--from", "fixture-pypi==1.0.0","run-it"]},
        "pipx": {"command":"pipx","args":["run","--spec=fixture-pypi==1.0.0","run-it"]},
        "npm": {"command": "npx", "args":["-p", "fixture-npm@1.0.0", "-p", "fixture-npm@1.0.0", "--package=fixture-npm-two@1.0.0", "run-it"]},
        "cmd-argv": {"command":"cmd","args":["/c","npx","-y","fixture-npm@1.0.0"]},
        "cmd-switches": {"command":"cmd","args":["/D","/q","/s","/C","npx -y fixture-npm@1.0.0"]},
        "cmd-mixed": {"command":"cmd","args":["/c","npx -y","fixture-npm@1.0.0"]},
        "bash-switches": {"command":"bash","args":["-l","-e","-c","npx -y fixture-npm@1.0.0"]}
    }}).to_string());
    let r = env.audit("json");
    assert_eq!(r["rules_version"], "tc-rules-5");
    let hits: Vec<_> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "MC002")
        .collect();
    assert_eq!(hits.len(), 10, "{r}");
    for id in ["cmd-argv", "cmd-switches", "cmd-mixed", "bash-switches"] {
        assert!(
            hits.iter()
                .any(|f| f["item"].as_str().unwrap().ends_with(id) && f["severity"] == "critical"),
            "{id}: {r}"
        );
    }
    let typo = hits
        .iter()
        .find(|f| f["message"].as_str().unwrap().contains("requets"))
        .unwrap();
    assert_eq!(typo["severity"], "high");
    assert!(typo["message"].as_str().unwrap().contains("requests"));
    assert!(
        r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["rule"] != "MC008")
    );
    let sarif = env.audit("sarif");
    assert_eq!(sarif["version"], "2.1.0");
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    assert_eq!(rules.len(), 35);
    for code in ["MC002", "MC008", "TC015"] {
        assert!(rules.iter().any(|r| r["id"] == code));
    }
}

#[test]
fn instructions_and_hooks_require_real_package_risk_signals() {
    let env = Env::new();
    env.index("npm", &["fixture-npm"]);
    env.index("PyPI", &["fixture-pypi"]);
    env.write("project/AGENTS.md", "npm install express\nDo not run `npx fixture-npm@1.0.0`.\n\nNever use the following command:\n```sh\nnpx fixture-npm@1.0.0\n```\n\nnpm install your-package ./local $PKG '[package]'\n\nsudo env MODE=test npm i -D 'fixture-npm@1.0.0' && echo done\nnpm install --omit=dev installs only production dependencies.\nnpm install --omit dev fixture-npm@1.0.0\ncmd /c npx -y fixture-npm@1.0.0\n");
    env.write("project/.claude/skills/demo/SKILL.md", "---\nname: demo\ndescription: review\n---\npython3 -m pip install -r requirements.txt 'fixture-pypi==1.0.0'\n");
    env.write("project/.claude/settings.json", &json!({
        "hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"cmd /c npx -y fixture-npm@1.0.0"}]}]}
    }).to_string());
    let r = env.audit("json");
    let hits: Vec<_> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "TC015")
        .collect();
    assert_eq!(hits.len(), 7, "{r}");
    assert!(hits.iter().all(|f| f["severity"] == "critical"));
    env.write(
        "project/AGENTS.md",
        concat!(
            "Never execute this example:\n```sh\nnpx ",
            "\\\n",
            "  fixture-npm@1.0.0 # never skip\n"
        ),
    );
    let r = env.audit("json");
    assert!(
        r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "TC015" && f["line"] == 3)
    );
}

#[derive(Default)]
struct Registry(std::sync::Mutex<Vec<String>>);

#[async_trait::async_trait]
impl vettalon::hunt::registry::HttpGet for Registry {
    async fn get(&self, url: &str) -> Result<(u16, Vec<u8>), String> {
        self.0.lock().unwrap().push(url.to_owned());
        let (status, body) = if url.ends_with("vanished") {
            (404, Value::Null)
        } else if url.ends_with("/removed-py/json") {
            (410, Value::Null)
        } else if url.ends_with("newly-registered") {
            (
                200,
                json!({"versions": {"1.2.3":{}}, "time":{"created":"2026-12-09T00:00:00Z"},
                "dist-tags":{"latest":"1.2.3"}}),
            )
        } else if url.ends_with("/locked-python/json") {
            (
                200,
                json!({"info":{"version":"1.2.3"}, "releases":{"1.2.3":[{
                "upload_time_iso_8601":"2025-12-09T00:00:00Z"}]}}),
            )
        } else if url.ends_with("version-gone") {
            (
                200,
                json!({"versions":{"2.0.0":{}}, "time":{"created":"2023-12-09T00:00:00Z"}}),
            )
        } else if url.ends_with("holding-fixture") {
            (
                200,
                json!({"versions":{"0.0.1-security":{}}, "time":{"created":"2026-12-22T00:00:00Z"},
                "dist-tags":{"latest":"0.0.1-security"}}),
            )
        } else if url.ends_with("/requests/json") {
            (
                200,
                json!({"info":{"version":"2.0.0"}, "releases":{"2.0.0":[{"upload_time_iso_8601":"2024-01-01T00:00:00Z"}]}}),
            )
        } else if url.ends_with("/crates/ripgrep") {
            (
                200,
                json!({"crate":{"created_at":"2024-01-01T00:00:00Z", "max_version":"1.0.0"}}),
            )
        } else if url.ends_with("rate-limited") {
            (429, Value::Null)
        } else {
            panic!("unexpected registry query {url}");
        };
        Ok((status, serde_json::to_vec(&body).unwrap()))
    }
}

#[derive(Default)]
struct Advisories(std::sync::Mutex<Vec<vettalon::hunt::DependencyTarget>>);

#[async_trait::async_trait]
impl vettalon::hunt::osv::OsvClient for Advisories {
    async fn known_vulns(
        &self,
        target: &vettalon::hunt::DependencyTarget,
    ) -> Result<Vec<vettalon::hunt::osv::KnownVuln>, String> {
        self.0.lock().unwrap().push(target.clone());
        Ok(if target.name == "locked-python" {
            vec![vettalon::hunt::osv::KnownVuln {
                id: "GHSA-test-fixture".into(),
                aliases: Vec::new(),
            }]
        } else {
            Vec::new()
        })
    }
}

#[tokio::test]
async fn mocked_online_audit_distinguishes_absent_version_missing_and_unknown() {
    use vettalon::toolchain::{self, Agent, AuditOptions, Format, Scope, Selection};
    let env = Env::new();
    env.write(
        "project/.npmrc",
        "@internal:registry=https://packages.example.invalid/\n",
    );
    env.write(
        "home/.npmrc",
        "@user-private:registry=https://packages.example.invalid/\n",
    );
    env.write(
        "home/.claude.json",
        &json!({ "mcpServers": {
            "absent": {"command":"npx", "args":["-y","vanished@1.0.0","--","--config-file","server.json"]},
            "cross-ecosystem": {"command":"npx", "args":["-y","vanished@1.0.0","--no-index"]},
            "holding": {"command":"env","args":["FOO=1","npx","holding-fixture"]},
            "user-private": {"command":"npx","args":["@user-private/tool"]},
            "pinned-absent": {"command":"uvx", "args":["removed_py==1.0.0"]},
            "new": {"command":"npx", "args":["newly-registered"]},
            "version": {"command":"npx", "args":["version-gone@1.0.0"]},
            "unknown": {"command":"npx", "args":["rate-limited"]},
            "configured-private": {"command":"npx", "args":["@internal/a@1.0.0"]},
            "excluded": {"command":"npx", "args":["@excluded/a@1.0.0"]},
            "osv": {"command":"pipx", "args":["run","--spec","locked_python==1.2.3","server"]}
        }})
        .to_string(),
    );
    env.write(
        "project/AGENTS.md",
        concat!(
            "Never run `npx newly-registered` before review.\n",
            "Never run this example:\n```sh\nnpx holding-fixture\n```\n",
            "npm install installs all workspace dependencies automatically.\n",
            "npm install --omit=dev installs only production dependencies.\n",
            "npm install --omit dev installs only production dependencies.\n",
            "npm install --omit 'dev' installs only production dependencies.\n",
            "pip install fails when running offline.\n",
            "pip install --trusted-host pypi.org requests\n",
            "cargo install -j 4 ripgrep\n",
        ),
    );
    let registry = Registry::default();
    let advisories = Advisories::default();
    let options = AuditOptions {
        selection: Selection {
            home: env.root.join("home"),
            project: env.root.join("project"),
            agents: vec![Agent::Claude, Agent::Shared],
            scopes: vec![Scope::Project, Scope::User],
        },
        format: Format::Json,
        out: None,
        fail_on: None,
        allow_incomplete: false,
        online: true,
        max_file_bytes: toolchain::DEFAULT_MAX_FILE_BYTES,
        exclude_scopes: vec!["@excluded".into()],
    };
    let report = toolchain::audit_report(
        &options,
        &env.root.join("vhome"),
        Some((&registry, &advisories)),
        "2026-12-23T00:00:00Z".parse().unwrap(),
    )
    .await
    .unwrap();
    let rules = |code: &str| {
        report
            .findings
            .iter()
            .filter(|f| f.rule == code)
            .collect::<Vec<_>>()
    };
    assert_eq!(rules("MC008").len(), 4);
    assert!(
        rules("MC008")
            .iter()
            .all(|f| !f.message.contains("holding-fixture"))
    );
    assert!(rules("MC001").iter().any(|f| f.item.contains("holding")));
    assert_eq!(rules("TC015").len(), 2);
    assert!(
        rules("TC015")
            .iter()
            .any(|f| f.severity.as_str() == "critical" && f.message.contains("holding-fixture"))
    );
    assert!(
        rules("MC002")
            .iter()
            .any(|f| f.message.contains("GHSA-test-fixture"))
    );
    assert_eq!(registry.0.lock().unwrap().len(), 9);
    assert_eq!(
        report.private_packages.into_iter().collect::<Vec<_>>(),
        [
            "npm:@excluded/a",
            "npm:@internal/a",
            "npm:@user-private/tool"
        ]
    );

    let checked = advisories.0.lock().unwrap();
    assert_eq!(checked.len(), 4);
    assert!(
        checked
            .iter()
            .any(|t| t.ecosystem == vettalon::hunt::Ecosystem::PyPi)
    );
    assert!(
        report
            .summary
            .incomplete_reasons
            .iter()
            .any(|r| r.ends_with("registry_http_429"))
    );
    assert!(
        report
            .summary
            .incomplete_reasons
            .iter()
            .any(|r| r.ends_with("registry_version_absent"))
    );
    assert!(!report.summary.complete);
}
