use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use vettalon::deps_check;
use vettalon::hunt::{Ecosystem, registry::HttpGet};

struct Project {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    mal: PathBuf,
}

impl Project {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let root = base.join("project");
        let mal = base.join("mal-index");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&mal).unwrap();
        Self {
            _tmp: tmp,
            root,
            mal,
        }
    }

    fn write(&self, file: &str, text: &str) {
        let path = self.root.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_vettalon"))
            .args(["deps-check", "--mal-index-dir", self.mal.to_str().unwrap()])
            .args(args)
            .current_dir(&self.root)
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .env("HTTP_PROXY", "http://127.0.0.1:1")
            .output()
            .unwrap()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.run(&["--format", "json", "--fail-on", "none"]).stdout)
            .unwrap()
    }

    fn index(&self, ecosystem: &str, file: &str, package: &str) {
        let data = serde_json::to_vec(&json!({
            "schema": 1, "ecosystem": ecosystem, "source_url": "https://example.invalid/index",
            "archive_sha256": "000000000000", "archive_bytes": 0, "sha256_pinned": false,
            "fetched_at": "2026-12-01T00:00:00Z", "licence": "test",
            "entries": [{ "id": "MAL-2026-0001", "name": package, "versions": ["1.0.0"], "all_versions": false }]
        })).unwrap();
        fs::write(self.mal.join(file), &data).unwrap();
        fs::write(
            self.mal.join(format!("{file}.sha256")),
            hex::encode(Sha256::digest(data)),
        )
        .unwrap();
    }
}

#[test]
fn javascript_workspaces_literals_aliases_and_builtins() {
    let p = Project::new();
    p.write(
        "package.json",
        r##"{
        "name": "root-demo", "workspaces": {"packages":["packages/*"]},
        "imports": {"#config": "./config.js"},
        "dependencies": {"express": "^4.0.0", "@private/one": "latest"}
    }"##,
    );
    p.write(
        ".npmrc",
        "@private:registry=https://packages.example.invalid/\n",
    );
    p.write(
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"@app/*":["src/*"], "my.alias":["src/x"]}}}"#,
    );
    p.write(
        "packages/local/package.json",
        r#"{"name":"@demo/local","dependencies":{"react":"latest","linked":"file:../local"}}"#,
    );
    p.write(
        "packages/local/source.ts",
        r#"import x from 'react';
import y from 'linked';
import z from 'some-ghost/sub';
import './local';
"#,
    );
    p.write(
        "main.ts",
        r##"// import 'ignored-one'
const s = "import 'ignored-two'";
const regex = /import 'ignored-three'/;
import express from 'express';
import config from '#config';
import '@demo/local/feature';
import '@private/one';
export { x } from '@app/internal';
import 'my.alias';
const read = require('fs/promises');
const node = require('node:test');
require('literal-ghost');
import('dynamic-literal');
import('computed-' + suffix);
"##,
    );
    let report = p.json();
    assert_eq!(report["schema"], "vettalon.deps-check/1");
    assert_eq!(report["online"], false);
    assert_eq!(report["private_packages"], json!(["npm:@private/one"]));
    let findings: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["name"].as_str().unwrap(), f["line"].as_u64().unwrap()))
        .collect();
    assert_eq!(
        findings,
        [
            ("literal-ghost", 12),
            ("dynamic-literal", 13),
            ("some-ghost", 3)
        ]
    );
}

#[test]
fn nearest_node_manifest_defines_each_source_boundary() {
    for rooted in [false, true] {
        let p = Project::new();
        if rooted {
            p.write(
                "package.json",
                r#"{"dependencies":{"fixture-root-only":"^1"}}"#,
            );
        }
        p.write(
            "modules/unit/package.json",
            r#"{"name":"@fixture/unit","devDependencies":{"fixture-dev":"^1"},"peerDependencies":{"fixture-peer":"^1"},"optionalDependencies":{"fixture-opt":"^1"}}"#,
        );
        p.write(
            "modules/sibling/package.json",
            r#"{"name":"fixture-sibling"}"#,
        );
        p.write(
            "modules/unit/src/main.ts",
            "import '@fixture/unit/feature';
import 'fixture-dev';
import 'fixture-peer';
import 'fixture-opt';
import 'fixture-transitive';
import 'fixture-root-only';
import 'fixture-sibling';
",
        );
        p.write(
            "modules/unit/package-lock.json",
            r#"{"packages":{"node_modules/fixture-transitive":{"version":"1.0.0"}}}"#,
        );
        p.write("modules/unit/bad/package.json", "{");
        p.write(
            "modules/unit/bad/source.js",
            "import 'fixture-unreadable';
",
        );
        #[cfg(unix)]
        {
            p.write(
                "modules/unit/linked/source.js",
                "import 'fixture-linked';\n",
            );
            std::os::unix::fs::symlink(
                "../package.json",
                p.root.join("modules/unit/linked/package.json"),
            )
            .unwrap();
        }
        let report = p.json();
        let facts: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| {
                assert_eq!(finding["rule"], "DC003");
                assert_eq!(finding["path"], "modules/unit/src/main.ts");
                finding["name"].as_str().unwrap()
            })
            .collect();
        assert_eq!(
            facts,
            ["fixture-transitive", "fixture-root-only", "fixture-sibling"]
        );
        assert!(
            report["incomplete_reasons"]
                .to_string()
                .contains("manifest_unreadable:modules/unit/bad/package.json")
        );
    }
}

#[test]
fn file_limit_preserves_the_nearest_manifest_boundary() {
    let p = Project::new();
    p.write("package.json", "{}");
    p.write(
        "child/z.js",
        "require('fixture-direct'); require('fixture-transitive');",
    );
    p.write(
        "child/package.json",
        r#"{"dependencies":{"fixture-direct":"1.0.0"}}"#,
    );

    let limited = p.run(&["--max-files", "2", "--format", "json", "--fail-on", "none"]);
    let limited: Value = serde_json::from_slice(&limited.stdout).unwrap();
    assert!(
        limited["incomplete_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reason| reason == "file_limit")
    );
    assert!(
        limited["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|finding| finding["rule"] != "DC003")
    );

    let complete = p.json();
    let ghosts: Vec<_> = complete["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["rule"] == "DC003")
        .map(|finding| finding["name"].as_str().unwrap())
        .collect();
    assert_eq!(ghosts, ["fixture-transitive"]);
}

#[test]
fn file_limit_preserves_parent_manifest_when_child_has_no_manifest() {
    let p = Project::new();
    p.write("package.json", "{}");
    p.write("src/z.js", "require('fixture-retained');");
    p.write("src/a.js", "require('fixture-omitted');");

    let limited = p.run(&["--max-files", "2", "--format", "json", "--fail-on", "none"]);
    let report: Value = serde_json::from_slice(&limited.stdout).unwrap();
    let reasons = report["incomplete_reasons"].as_array().unwrap();
    assert!(reasons.iter().any(|reason| reason == "file_limit"));
    assert!(
        reasons
            .iter()
            .all(|reason| !reason.as_str().unwrap().starts_with("manifest_unreadable"))
    );
    let ghosts: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["rule"] == "DC003")
        .map(|finding| {
            (
                finding["path"].as_str().unwrap(),
                finding["name"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(ghosts, [("src/z.js", "fixture-retained")]);
}

#[test]
fn python_and_cargo_manifests_use_real_lines() {
    let p = Project::new();
    p.index("crates.io", "crates_io.json", "fixture-crate");
    p.index("PyPI", "PyPI.json", "fixture-py");
    p.write(
        "requirements-dev.txt",
        "Pillow[extra] >= 1 # comment\npyyaml \\\n  >= 6\n-e ./ignored\n",
    );
    p.write("pyproject.toml", "[project]\ndependencies = [\n  'fixture_py==1.0.0',\n]\n[project.optional-dependencies]\nextra = ['python-dotenv']\n[dependency-groups]\ndev = ['scikit-learn', {include-group = 'lint'}]\n[tool.poetry.dependencies]\npython = '^3.12'\npyopenssl = '1.0.0'\n");
    p.write("Cargo.toml", "[dev-dependencies]\ncrate_alias = { package = 'fixture-crate', version = '=1.0.0' }\nlocal = { path = '../local' }\n");
    p.write("src/project_mod/helper.py", "");
    p.write("own.py", "");
    p.write("main.py", "'''\nimport ignored_string\n'''\nimport os, yaml\nimport OpenSSL as ssl_module\nfrom PIL import Image\nfrom dotenv import load_dotenv\nimport sklearn\nimport project_mod\nimport own\nfrom . import relative\nfrom entirely_missing.feature import thing\n");
    let r = p.json();
    let findings = r["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 3, "{r}");
    assert_eq!(findings[0]["rule"], "DC001");
    assert_eq!(findings[0]["line"], 2);
    assert_eq!(findings[0]["name"], "fixture-crate");
    assert_eq!(findings[1]["rule"], "DC003");
    assert_eq!(findings[1]["line"], 12);
    assert_eq!(findings[2]["line"], 3);
    assert_eq!(findings[2]["severity"], "critical");
    assert_eq!(p.run(&[]).status.code(), Some(1));
    assert_eq!(p.run(&["--fail-on", "none"]).status.code(), Some(0));
    assert_eq!(p.run(&["missing-dir"]).status.code(), Some(2));
    let output = p.root.join("report.sarif");
    let run = p.run(&[
        "--format",
        "sarif",
        "--out",
        output.to_str().unwrap(),
        "--fail-on",
        "none",
    ]);
    assert_eq!(run.status.code(), Some(0));
    assert!(run.stdout.is_empty());
    let sarif: Value = serde_json::from_slice(&fs::read(output).unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    assert_eq!(
        sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "Cargo.toml"
    );
}

#[cfg(unix)]
#[test]
fn external_symlinks_and_generated_directories_are_skipped() {
    let p = Project::new();
    let outside = p.root.parent().unwrap().join("outside.js");
    fs::write(&outside, "import 'outside-package';").unwrap();
    std::os::unix::fs::symlink(&outside, p.root.join("escape.js")).unwrap();
    p.write("package.json", "{}");
    p.write("node_modules/local/index.js", "import 'generated-package';");
    p.write(".git/hidden.js", "import 'git-package';");
    assert_eq!(p.json()["findings"], json!([]));
    let run = p.run(&["--max-files", "1", "--format", "json"]);
    assert_eq!(run.status.code(), Some(0));
}

#[derive(Default)]
struct Registry(Mutex<Vec<String>>);

#[async_trait]
impl HttpGet for Registry {
    async fn get(&self, url: &str) -> Result<(u16, Vec<u8>), String> {
        self.0.lock().unwrap().push(url.into());
        let (code, body) = if url.ends_with("missing-probe") {
            (404, Value::Null)
        } else if url.ends_with("unknown-probe") {
            (429, Value::Null)
        } else if url.ends_with("holding-probe") {
            (
                200,
                json!({"versions":{"0.0.1-security":{}}, "time":{"created":"2026-12-22T00:00:00Z"},
                "dist-tags":{"latest":"0.0.1-security"}}),
            )
        } else if url.ends_with("new-probe") {
            (
                200,
                json!({"time":{"created":"2026-12-09T00:00:00Z"},
                "versions":{"1.0.0":{}}, "dist-tags":{"latest":"1.0.0"}}),
            )
        } else {
            panic!("unexpected query {url}")
        };
        Ok((code, serde_json::to_vec(&body).unwrap()))
    }
}

fn now() -> DateTime<Utc> {
    "2026-12-23T00:00:00Z".parse().unwrap()
}

#[tokio::test]
async fn mocked_online_name_status_cache_and_private_index() {
    let p = Project::new();
    p.write("package.json", r#"{"dependencies":{"new-probe":"1.0.0","holding-probe":"latest","unknown-probe":"latest","@private/local":"1.0.0","@excluded/manual":"latest"}}"#);
    p.write(
        "main.js",
        "import 'missing-probe';\nrequire('missing-probe/sub');\n",
    );
    p.write(
        ".npmrc",
        "@private:registry=https://packages.example.invalid/\n",
    );
    p.write(
        "requirements.txt",
        "--extra-index-url https://packages.example.invalid/simple\nprivate-python\n",
    );
    let http = Registry::default();
    let r = deps_check::check(
        &p.root,
        &p.mal,
        &["@excluded".into()],
        2000,
        Some(&http),
        now(),
    )
    .await
    .unwrap();
    assert_eq!(http.0.lock().unwrap().len(), 4);
    assert_eq!(r.private_packages.len(), 3);
    assert!(
        r.incomplete_reasons
            .iter()
            .any(|r| r.ends_with("registry_http_429"))
    );
    assert_eq!(r.findings.iter().filter(|f| f.rule == "DC004").count(), 2);
    assert_eq!(r.findings.iter().filter(|f| f.rule == "DC005").count(), 1);
    assert_eq!(
        r.findings
            .iter()
            .filter(|f| f.name == "holding-probe"
                && f.rule == "DC001"
                && f.severity.as_str() == "critical")
            .count(),
        1
    );
    assert!(
        r.findings
            .iter()
            .all(|f| f.name != "holding-probe" || f.rule != "DC005")
    );
    assert!(r.findings.iter().all(|f| f.name != "unknown-probe"));
    assert_eq!(
        r.exit_code(Some(vettalon::audit::schema::Severity::High)),
        1
    );
    let offline = deps_check::check(&p.root, &p.mal, &[], 2000, None, now())
        .await
        .unwrap();
    assert!(
        offline
            .findings
            .iter()
            .all(|f| matches!(f.rule, "DC002" | "DC003"))
    );
    assert_eq!(http.0.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn benign_ecosystem_corpora_do_not_alert_offline() {
    let p = Project::new();
    let npm = include_str!("../src/hunt/testdata/benign-npm.txt");
    let pypi = include_str!("../src/hunt/testdata/benign-pypi.txt");
    let cargo = include_str!("../src/hunt/testdata/benign-crates.txt");
    fn names(text: &str) -> impl Iterator<Item = &str> {
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
    }
    let deps: serde_json::Map<String, Value> = names(npm)
        .map(|name| (name.into(), json!("latest")))
        .collect();
    p.write("package.json", &json!({"dependencies": deps}).to_string());
    p.write(
        "requirements.txt",
        &names(pypi).collect::<Vec<_>>().join("\n"),
    );
    p.write(
        "Cargo.toml",
        &format!(
            "[dependencies]\n{}",
            names(cargo)
                .map(|name| format!("{name} = \"*\"\n"))
                .collect::<String>()
        ),
    );
    let r = deps_check::check(&p.root, Path::new(&p.mal), &[], 2000, None, now())
        .await
        .unwrap();
    let expected: std::collections::HashSet<_> = [
        (Ecosystem::Npm, npm),
        (Ecosystem::PyPi, pypi),
        (Ecosystem::Cargo, cargo),
    ]
    .into_iter()
    .flat_map(|(eco, text)| {
        names(text)
            .filter(move |name| {
                vettalon::hunt::registry::names::valid_name(eco, name)
                    && vettalon::hunt::malicious::typosquat(eco, name)
                        .unwrap()
                        .is_some()
            })
            .map(move |name| (eco, vettalon::hunt::popular::normalize(eco, name)))
    })
    .collect();
    assert!(
        r.findings
            .iter()
            .all(|f| f.rule == "DC002" && f.severity == vettalon::audit::schema::Severity::Medium)
    );
    let actual: std::collections::HashSet<_> = r
        .findings
        .iter()
        .map(|f| (f.ecosystem, f.name.clone()))
        .collect();
    assert_eq!(actual, expected);
    assert_eq!(
        r.exit_code(Some(vettalon::audit::schema::Severity::High)),
        0
    );
    for eco in [Ecosystem::Npm, Ecosystem::PyPi, Ecosystem::Cargo] {
        assert!(
            r.incomplete_reasons
                .contains(&format!("mal_index_absent:{}", eco.as_str()))
        );
    }
}

#[derive(Default)]
struct NameEndpoints(Mutex<Vec<String>>);

#[async_trait]
impl HttpGet for NameEndpoints {
    async fn get(&self, url: &str) -> Result<(u16, Vec<u8>), String> {
        self.0.lock().unwrap().push(url.into());
        let body = if url.ends_with("/@scope%2Fpackage") {
            json!({"versions":{"0.0.1-security":{}}, "dist-tags":{"latest":"0.0.1-security"},
                "time":{"modified":"2026-12-22T00:00:00Z","0.0.1-security":"2026-12-19T00:00:00Z"}})
        } else if url.ends_with("/foo-bar/json") {
            json!({"info":{"version":"2"}, "releases":{
                "1":[{"upload_time_iso_8601":"2023-01-01T00:00:00Z"}],
                "2":[{"upload_time_iso_8601":"2026-12-22T00:00:00Z"}]
            }})
        } else if url.ends_with("/crates/fixture_crate") {
            json!({"crate":{"created_at":"2026-12-23T00:00:00Z","max_version":"1.0.0"},
                "versions":[{"num":"1.0.0"}]})
        } else if url.ends_with("invalid-metadata") {
            return Ok((200, b"<html>".to_vec()));
        } else if url.ends_with("tls-failure") {
            return Err("fake transport failure".into());
        } else {
            return Ok((410, Vec::new()));
        };
        Ok((200, serde_json::to_vec(&body).unwrap()))
    }
}

#[tokio::test]
async fn name_endpoints_distinguish_version_absence_and_bound_queries() {
    use vettalon::hunt::registry::names::{
        MAX_NAME_LOOKUPS, PackageNameStatus as Status, PackageNames, is_new,
    };
    let http = NameEndpoints::default();
    let mut names = PackageNames::new(&http);
    assert!(
        matches!(names.lookup(Ecosystem::Npm, "@scope/package", None, false).await,
        Status::Exists { is_security_placeholder: true, created_at, .. } if is_new(created_at, now()))
    );
    assert_eq!(
        names
            .lookup(Ecosystem::Npm, "@scope/package", Some("9.0.0"), false)
            .await,
        Status::VersionAbsent
    );
    assert!(
        matches!(names.lookup(Ecosystem::PyPi, "Foo_.Bar", Some("1"), false).await,
        Status::Exists { created_at, .. } if !is_new(created_at, now()))
    );
    assert!(
        matches!(names.lookup(Ecosystem::Cargo, "fixture_crate", Some("1.0.0"), false).await,
        Status::Exists { created_at, .. } if is_new(created_at, now()))
    );
    assert_eq!(
        names
            .lookup(Ecosystem::Npm, "@scope/private", None, true)
            .await,
        Status::PrivateScoped
    );
    for bad in [
        "pkg/../x",
        "https://example.invalid",
        "pkg\n",
        " pkg",
        "${PACKAGE}",
    ] {
        assert!(matches!(
            names.lookup(Ecosystem::Npm, bad, None, false).await,
            Status::Unknown { .. }
        ));
    }
    for bad in ["invalid-metadata", "tls-failure"] {
        assert!(matches!(
            names.lookup(Ecosystem::Npm, bad, None, false).await,
            Status::Unknown { .. }
        ));
    }
    assert_eq!(http.0.lock().unwrap().len(), 5);
    for i in 5..MAX_NAME_LOOKUPS {
        assert_eq!(
            names
                .lookup(Ecosystem::Npm, &format!("absent-{i}"), None, false)
                .await,
            Status::PackageAbsent
        );
    }
    assert_eq!(
        names
            .lookup(Ecosystem::Npm, "over-budget", None, false)
            .await,
        Status::Unknown {
            reason: "package_name_lookup_limit".into()
        }
    );
    assert_eq!(http.0.lock().unwrap().len(), MAX_NAME_LOOKUPS);
}

#[test]
fn nested_imports_templates_and_namespace_paths_stay_synchronized() {
    let p = Project::new();
    p.write("requirements.txt", "");
    p.write("package.json", "{}");
    p.write("acme_widgets/tools.py", "");
    p.write("acme_widgets/nested/__init__.py", "");
    p.write("empty_namespace/readme.txt", "");
    p.write("src/source_widgets/tools.py", "");
    p.write(
        "main.py",
        concat!(
            "from acme_widgets.tools import foo\n",
            "import acme_widgets.nested\n",
            "from source_widgets.tools import bar\n",
            "def run():\n    import fixture_function\n",
            "if __name__ == '__main__':\n\timport fixture_guard\n",
            "try:\n    import fixture_try\nexcept ImportError: pass\n",
            "import os; from fixture_semicolon.inner import thing\n",
            "import os, ",
            "\\\n",
            "    fixture_continuation\n",
            "from empty_namespace.missing import thing\n",
            "print('import ignored_by_string')\n",
        ),
    );
    p.write(
        "main.ts",
        concat!(
            "const s = `${\"`\"}\"`; import 'fixture-after-template';\n",
            "const n = `${({ nested: `${\"`\"}`, re: /[}]/ }).nested}`;\n",
            "import(`fixture-import`); require(`fixture-require`); require('fixture-comma',);\n",
            "require(`ignored-${dynamic}`); require('ignored-two-args', extra);\n",
        ),
    );
    let report = p.json();
    let findings = report["findings"].as_array().unwrap();
    let ghosts: Vec<_> = findings
        .iter()
        .filter(|f| f["rule"] == "DC003")
        .map(|f| (f["name"].as_str().unwrap(), f["line"].as_u64().unwrap()))
        .collect();
    assert_eq!(
        ghosts,
        [
            ("fixture-function", 5),
            ("fixture-guard", 7),
            ("fixture-try", 9),
            ("fixture-semicolon", 11),
            ("fixture-continuation", 13),
            ("empty-namespace", 14),
            ("fixture-after-template", 1),
            ("fixture-comma", 3),
            ("fixture-import", 3),
            ("fixture-require", 3),
        ]
    );
}

#[test]
fn included_requirements_poetry_groups_and_cargo_workspace_are_declared_once() {
    let p = Project::new();
    p.index("PyPI", "PyPI.json", "fixture-included");
    p.index("crates.io", "crates_io.json", "fixture-workspace");
    p.write(
        "requirements.txt",
        "-r nested/base.txt\n--requirement=nested/other.txt\n-c limits.txt\n-e ./editable\n",
    );
    p.write(
        "nested/base.txt",
        "# dependency\nfixture-included==1.0.0\n--requirement ../requirements.txt\n",
    );
    p.write("nested/other.txt", "fixture-other\n");
    p.write("limits.txt", "fixture-constraint==1.0.0\n");
    p.write(
        "pyproject.toml",
        concat!(
            "[tool.poetry.group.dev.dependencies]\nfixture_group = '1.0.0'\n",
            "[tool.poetry.dev-dependencies]\nfixture_legacy = '1.0.0'\n",
        ),
    );
    p.write("main.py", "import fixture_included, fixture_other, fixture_group, fixture_legacy, fixture_constraint\n");
    p.write("Cargo.toml", "[workspace]\nmembers=['crates/*']\n[workspace.dependencies]\nfixture-alias = { package = 'fixture_workspace', version = '=1.0.0' }\n");
    p.write(
        "crates/member/Cargo.toml",
        "[dependencies]\nfixture-alias.workspace = true\nfixture-workspace = '=1.0.0'\n",
    );
    let report = p.json();
    let findings = report["findings"].as_array().unwrap();
    let ghosts: Vec<_> = findings.iter().filter(|f| f["rule"] == "DC003").collect();
    assert_eq!(ghosts.len(), 1, "{report}");
    assert_eq!(ghosts[0]["name"], "fixture-constraint");
    let malicious: Vec<_> = findings.iter().filter(|f| f["rule"] == "DC001").collect();
    assert_eq!(malicious.len(), 2, "{report}");
    assert_eq!(malicious[0]["path"], "Cargo.toml");
    assert_eq!(malicious[1]["path"], "nested/base.txt");
    assert_eq!(malicious[1]["line"], 2);
    assert!(
        report["incomplete_reasons"]
            .to_string()
            .contains("requirements_include_cycle")
    );
}

#[test]
fn workspace_tsconfig_inherits_overrides_and_rejects_wildcard() {
    let p = Project::new();
    p.write("package.json", r#"{"workspaces":["packages/*"]}"#);
    p.write(
        "tsconfig.base.json",
        r#"{"compilerOptions":{"paths":{"fixture-alias/*":["src/*"],"*":["fallback/*"]}}}"#,
    );
    for name in ["inherited", "override", "cycle"] {
        p.write(&format!("packages/{name}/package.json"), "{}");
        p.write(
            &format!("packages/{name}/main.ts"),
            "import 'fixture-alias/file';\nimport 'fixture-unknown';\n",
        );
    }
    p.write(
        "packages/inherited/tsconfig.json",
        r#"{"extends":"../../tsconfig.base"}"#,
    );
    p.write(
        "packages/override/tsconfig.json",
        r#"{"extends":"../../tsconfig.base","compilerOptions":{"paths":{}}}"#,
    );
    p.write(
        "packages/cycle/tsconfig.json",
        r#"{"extends":"./tsconfig"}"#,
    );
    let report = p.json();
    let ghosts: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "DC003")
        .collect();
    assert_eq!(ghosts.len(), 5, "{report}");
    assert_eq!(
        ghosts
            .iter()
            .filter(|f| f["path"] == "packages/inherited/main.ts")
            .count(),
        1
    );
    assert!(
        report["incomplete_reasons"]
            .to_string()
            .contains("tsconfig_wildcard_paths_ignored")
    );
    assert!(
        report["incomplete_reasons"]
            .to_string()
            .contains("tsconfig_extends_cycle")
    );
}

#[cfg(unix)]
#[test]
fn reference_and_inventory_symlinks_are_reported_without_reading_targets() {
    let p = Project::new();
    let outside = p.root.parent().unwrap().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("deps.txt"), "fixture-external\n").unwrap();
    std::os::unix::fs::symlink(&outside, p.root.join("linked")).unwrap();
    p.write(
        "requirements.txt",
        "-r linked/deps.txt\n-r ../outside/deps.txt\n",
    );
    p.write("main.py", "import fixture_external\n");
    let report = p.json();
    let reasons = report["incomplete_reasons"].to_string();
    assert!(reasons.contains("symlink_skipped"));
    assert!(reasons.contains("unsafe_local_manifest_reference"));
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "DC003")
    );
}

#[tokio::test]
async fn private_pip_configuration_and_unreadable_workspace_prevent_public_queries() {
    for (config, content) in [
        ("pip.conf", "[GLOBAL]\nNO-INDEX = YeS\n"),
        ("pip.conf", "[global]\nFind-Links = /local/packages\n"),
        (
            "requirements-dev.txt",
            "--no-index --find-links /local/packages\n",
        ),
        ("requirements-dev.txt", "-f /local/packages\n"),
        (
            "pyproject.toml",
            "[tool.uv.pip]\nindex-url = 'https://packages.example.invalid/simple'\n",
        ),
        ("pyproject.toml", "[tool.uv.pip]\nno-index = true\n"),
        ("pyproject.toml", "[tool.uv]\nno-index = true\n"),
    ] {
        let p = Project::new();
        p.write("package.json", r#"{"workspaces":["packages/*"]}"#);
        p.write("packages/bad/package.json", "{");
        p.write(
            "packages/bad/.npmrc",
            "@private:registry=https://packages.example.invalid/\n",
        );
        p.write(
            "packages/bad/main.js",
            "import 'fixture-workspace-private';\n",
        );
        p.write("requirements.txt", "fixture-python-private\n");
        p.write(config, content);
        let http = Registry::default();
        let r = deps_check::check(&p.root, &p.mal, &[], 2000, Some(&http), now())
            .await
            .unwrap();
        assert!(http.0.lock().unwrap().is_empty(), "{config}");
        assert!(r.private_packages.contains("pypi:fixture-python-private"));
        assert!(!r.findings.iter().any(|f| f.path == "packages/bad/main.js"));
        assert!(
            r.incomplete_reasons
                .iter()
                .any(|r| r.starts_with("manifest_unreadable:"))
        );
    }
}

#[test]
fn tsconfig_extends_arrays_preserve_overrides_priority_and_shared_ancestors() {
    let p = Project::new();
    p.write("package.json", r#"{"workspaces":["packages/*"]}"#);
    p.write(
        "base.json",
        r#"{"compilerOptions":{"paths":{"base/*":["src/*"]}}}"#,
    );
    p.write(
        "strict.json",
        r#"{"compilerOptions":{"paths":{"strict/*":["src/*"]}}}"#,
    );
    p.write(
        "common.json",
        r#"{"compilerOptions":{"paths":{"shared/*":["src/*"]}}}"#,
    );
    p.write("left.json", r#"{"extends":"./common"}"#);
    p.write("right.json", r#"{"extends":["./common.json"]}"#);
    for project in ["own", "priority", "diamond", "empty"] {
        p.write(&format!("packages/{project}/package.json"), "{}");
    }
    p.write("packages/own/tsconfig.json", r#"{"extends":["../../base","../../strict.json"],"compilerOptions":{"paths":{"app/*":["./src/*"]}}}"#);
    p.write(
        "packages/own/source.ts",
        "import 'app/module';
import 'strict/module';
",
    );
    p.write(
        "packages/priority/tsconfig.json",
        r#"{"extends":["../../base","../../strict.json"]}"#,
    );
    p.write(
        "packages/priority/source.ts",
        "import 'strict/module';
import 'base/module';
",
    );
    p.write(
        "packages/diamond/tsconfig.json",
        r#"{"extends":["../../left","../../right.json"]}"#,
    );
    p.write(
        "packages/diamond/source.ts",
        "import 'shared/module';
",
    );
    p.write(
        "packages/empty/tsconfig.json",
        r#"{"extends":["../../strict.json"],"compilerOptions":{"paths":{}}}"#,
    );
    p.write(
        "packages/empty/source.ts",
        "import 'strict/module';
",
    );
    let report = p.json();
    let findings = report["findings"].as_array().unwrap();
    let ghosts: Vec<_> = findings
        .iter()
        .filter(|f| f["rule"] == "DC003")
        .map(|f| (f["path"].as_str().unwrap(), f["name"].as_str().unwrap()))
        .collect();
    assert_eq!(
        ghosts,
        [
            ("packages/empty/source.ts", "strict"),
            ("packages/own/source.ts", "strict"),
            ("packages/priority/source.ts", "base"),
        ],
        "{report}"
    );
    let reasons = report["incomplete_reasons"].to_string();
    assert!(
        !reasons.contains("invalid_tsconfig") && !reasons.contains("tsconfig_extends_cycle"),
        "{report}"
    );
}

#[tokio::test]
async fn editable_local_project_resolves_declared_and_source_imports_without_registry_queries() {
    let p = Project::new();
    p.write(
        "requirements.txt",
        "-e ./libs/widget[dev]
--editable=./libs/other
",
    );
    p.write(
        "libs/widget/pyproject.toml",
        "[project]
name = 'widget-kit'
",
    );
    p.write("libs/widget/src/widget_kit/__init__.py", "");
    p.write("libs/widget/src/local_backend.py", "");
    p.write(
        "libs/other/pyproject.toml",
        "[tool.poetry]
name = 'other-kit'
",
    );
    p.write("libs/other/top_level.py", "");
    p.write(
        "main.py",
        "import widget_kit, other_kit, local_backend, top_level
",
    );
    let http = Registry::default();
    let report = deps_check::check(&p.root, &p.mal, &[], 2000, Some(&http), now())
        .await
        .unwrap();
    assert!(report.findings.iter().all(|f| f.rule != "DC003"));
    assert!(
        report
            .incomplete_reasons
            .iter()
            .all(|r| !r.starts_with("editable_project_unresolved"))
    );
    assert!(http.0.lock().unwrap().is_empty());

    p.write(
        "requirements.txt",
        "-e ../outside[dev]
-e ./libs/missing
",
    );
    let report = deps_check::check(&p.root, &p.mal, &[], 2000, Some(&http), now())
        .await
        .unwrap();
    assert!(
        report
            .incomplete_reasons
            .iter()
            .any(|r| r.starts_with("editable_project_unresolved"))
    );
    assert!(
        report
            .incomplete_reasons
            .iter()
            .any(|r| r.starts_with("unsafe_local_manifest_reference"))
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == "DC003" && f.name == "local-backend")
    );
    assert!(http.0.lock().unwrap().is_empty());
}

#[test]
fn auto_discovery_does_not_promote_explicit_constraints_to_requirements() {
    let p = Project::new();
    p.write(
        "requirements.txt",
        "-c requirements-constraints.txt
",
    );
    p.write(
        "requirements-constraints.txt",
        "requests==2.32.3
-r nested-constraints.txt
",
    );
    p.write(
        "nested-constraints.txt",
        "pytest==8.3.4
",
    );
    p.write(
        "main.py",
        "import requests, pytest
",
    );
    let report = p.json();
    let is_ghost = |name: &str| {
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "DC003" && f["name"] == name)
    };
    assert!(is_ghost("requests"), "{report}");
    assert!(is_ghost("pytest"), "{report}");
    p.write(
        "requirements.txt",
        "-c requirements-constraints.txt
-r requirements-constraints.txt
",
    );
    let report = p.json();
    assert!(
        !report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "DC003"),
        "{report}"
    );
}
