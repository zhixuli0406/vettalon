use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};

use super::{Report, builtins, files, manifest, project_files::Project, source};
use crate::audit::schema::Severity::{Critical, High, Medium};
use crate::hunt::package_intel::{Package, PackageIntel, PrivateRegistries};
use crate::hunt::registry::{
    HttpGet,
    names::{self, PackageNameStatus, PackageNames},
};
use crate::hunt::{Ecosystem, popular};

const MAX_SITES: usize = 20_000;
fn node_ignore(spec: &str, project: &manifest::NodeProject, aliases: &[String]) -> bool {
    builtins::node_builtin(spec)
        || spec.starts_with('#')
        || project
            .imports
            .iter()
            .chain(aliases)
            .any(|pattern| manifest::alias_matches(pattern, spec))
}

pub async fn check(
    root: &Path,
    mal_dir: &Path,
    scopes: &[String],
    max_files: usize,
    http: Option<&dyn HttpGet>,
    now: DateTime<Utc>,
) -> std::io::Result<Report> {
    check_with_policy(root, mal_dir, scopes, max_files, http, now, None)
        .await
        .map(|(report, _)| report)
}

pub(super) async fn check_with_policy(
    root: &Path,
    mal_dir: &Path,
    scopes: &[String],
    max_files: usize,
    http: Option<&dyn HttpGet>,
    now: DateTime<Utc>,
    mut policy: Option<&mut crate::policy::Effective>,
) -> std::io::Result<(Report, i32)> {
    let root = root.canonicalize()?;
    if !root.is_dir() {
        return Err(std::io::Error::other("project path must be a directory"));
    }
    let mut files = files::inventory(&root, max_files);
    let mut project = Project::new(&root, &files.paths, max_files, http.is_some());
    project.report.io_error = files.io_error;
    project
        .report
        .incomplete_reasons
        .append(&mut files.incomplete);
    let mut private = PrivateRegistries::project(&root, scopes);
    let mut declarations = Vec::new();
    let mut nodes = BTreeMap::new();
    let mut workspace_names = HashSet::new();
    let mut workspace_dirs = HashSet::new();
    for path in files.paths.iter().filter(|p| p.ends_with("package.json")) {
        let dir = path.parent().expect("relative manifest has a parent");
        let node = read_node(&mut project, path, &mut declarations);
        if declarations.len() > MAX_SITES {
            declarations.truncate(MAX_SITES);
            project
                .report
                .incomplete_reasons
                .insert("dependency_site_limit".into());
        }
        nodes.insert(dir.to_path_buf(), node);
    }
    for path in &files.blocked_node_manifests {
        let dir = path.parent().expect("relative manifest has a parent");
        project.report.issue("manifest_unreadable", path);
        nodes.insert(
            dir.to_path_buf(),
            manifest::NodeProject {
                manifest_unreadable: true,
                ..Default::default()
            },
        );
    }
    if let Some(root_node) = nodes.get(Path::new("")) {
        private.npm |= root_node.manifest_unreadable;
        for (dir, node) in &nodes {
            if dir.as_os_str().is_empty() || member(dir, &root_node.workspaces, &[]) {
                workspace_dirs.insert(dir.clone());
                workspace_names.extend(node.name.iter().cloned());
            }
        }
    }
    let requirement_roots: Vec<_> = files
        .paths
        .iter()
        .filter(|p| p.components().count() == 1 && p.to_str().is_some_and(files::requirements))
        .cloned()
        .collect();
    let pyproject = Path::new("pyproject.toml");
    let py_manifest = !requirement_roots.is_empty() || files.paths.contains(pyproject);
    let editable_roots = project.requirements(
        requirement_roots.into_iter(),
        &mut private,
        &mut declarations,
    );
    if files.paths.contains(pyproject) {
        if let Some(text) = project.read(pyproject) {
            if let Err(reason) = manifest::pyproject(pyproject, &text, &mut declarations) {
                project.report.issue(reason, pyproject);
                private.pypi = true;
            }
        } else {
            private.pypi = true;
        }
    }
    let cargo = Path::new("Cargo.toml");
    if files.paths.contains(cargo)
        && let Some(workspace) = read_cargo(&mut project, cargo, &mut declarations)
    {
        for path in files
            .paths
            .iter()
            .filter(|p| *p != cargo && p.ends_with(cargo))
        {
            if path
                .parent()
                .is_some_and(|dir| member(dir, &workspace.members, &workspace.exclude))
            {
                read_cargo(&mut project, path, &mut declarations);
                if declarations.len() >= MAX_SITES {
                    break;
                }
            }
        }
    }
    for site in &mut declarations {
        if site.package.ecosystem == Ecosystem::Npm
            && site
                .path
                .parent()
                .is_some_and(|dir| workspace_dirs.contains(dir))
            && workspace_names.contains(&site.package.name)
        {
            site.local = true;
        }
    }
    let py_names: HashSet<_> = declarations
        .iter()
        .filter(|s| s.package.ecosystem == Ecosystem::PyPi)
        .map(|s| popular::normalize(Ecosystem::PyPi, &s.package.name))
        .collect();
    let mut aliases = BTreeMap::new();
    for path in files
        .paths
        .iter()
        .filter(|path| path.ends_with("tsconfig.json"))
    {
        let dir = path.parent().expect("relative config has a parent");
        if !nodes.contains_key(dir) {
            continue;
        }
        aliases.insert(
            dir.to_path_buf(),
            project.ts_paths(path).unwrap_or_default(),
        );
    }
    for path in &files.paths {
        if declarations.len() >= MAX_SITES || project.remaining_bytes == 0 {
            project
                .report
                .incomplete_reasons
                .insert("dependency_site_or_project_byte_limit".into());
            break;
        }
        let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        if py_manifest && ext == "py" {
            let Some(text) = project.read(path) else {
                continue;
            };
            for (dotted, line) in source::python(&text) {
                let name = dotted.split('.').next().expect("module has a root");
                if builtins::python_stdlib(name)
                    || builtins::python_declared(name, &py_names)
                    || local_python(&dotted, path, &files, &editable_roots)
                {
                    continue;
                }
                let candidate = builtins::python_distributions(name)
                    .first()
                    .copied()
                    .unwrap_or(name);
                add_ghost(&mut declarations, Ecosystem::PyPi, candidate, path, line);
            }
        } else if matches!(
            ext,
            "js" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "jsx" | "tsx"
        ) && let Some((dir, node)) = path
            .ancestors()
            .skip(1)
            .find_map(|d| nodes.get_key_value(d))
            && !node.manifest_unreadable
        {
            let Some(text) = project.read(path) else {
                continue;
            };
            let aliases = aliases
                .get(dir)
                .or_else(|| aliases.get(Path::new("")))
                .map_or(&[][..], Vec::as_slice);
            for (spec, line) in source::javascript(&text) {
                if node_ignore(spec, node, aliases) {
                    continue;
                }
                if let Some(name) = source::npm_root(spec)
                    && !node.names.contains(name)
                    && node.name.as_deref() != Some(name)
                    && !(workspace_dirs.contains(dir) && workspace_names.contains(name))
                {
                    add_ghost(&mut declarations, Ecosystem::Npm, name, path, line);
                }
            }
        }
    }
    if declarations.len() > MAX_SITES {
        declarations.truncate(MAX_SITES);
        project
            .report
            .incomplete_reasons
            .insert("dependency_site_limit".into());
    }
    project
        .report
        .incomplete_reasons
        .extend(private.uncertain.iter().cloned());
    let mut intel = PackageIntel::load(mal_dir);
    project.report.mal_indexes = intel.index_info();
    let mut lookups = http.map(PackageNames::new);
    let mut seen = HashSet::new();
    let mut cargo_seen = HashSet::new();
    let mut policy_exit = 0;
    for site in declarations
        .iter()
        .filter(|site| seen.insert((&site.path, site.line, &site.package, site.ghost)))
    {
        if site.local
            || (site.package.ecosystem == Ecosystem::Cargo
                && !cargo_seen.insert((
                    popular::normalize(Ecosystem::Cargo, &site.package.name),
                    site.package.version.clone(),
                )))
        {
            continue;
        }
        if let Some(policy) = policy.as_deref_mut() {
            policy_exit = policy_exit.max(policy.package(
                site.package.ecosystem.as_str(),
                &popular::normalize(site.package.ecosystem, &site.package.name),
                site.package.version.as_deref(),
            ));
        }
        let namespace = site.path.ancestors().skip(1).find_map(|dir| nodes.get(dir));
        let excluded = private.contains(site.package.ecosystem, &site.package.name)
            || namespace.is_some_and(|node| {
                node.private
                    .contains(site.package.ecosystem, &site.package.name)
            });
        assess(
            &mut project.report,
            &mut intel,
            lookups.as_mut(),
            site,
            excluded,
            now,
        )
        .await;
    }
    project.report.incomplete_reasons.extend(intel.incomplete);
    project.report.findings.sort_by(|a, b| {
        (&a.path, a.line, a.rule, &a.name).cmp(&(&b.path, b.line, b.rule, &b.name))
    });
    Ok((project.report, policy_exit))
}

fn member(dir: &Path, includes: &[String], excludes: &[String]) -> bool {
    includes
        .iter()
        .any(|p| !p.starts_with('!') && manifest::workspace_matches(p, dir))
        && !excludes
            .iter()
            .map(String::as_str)
            .chain(includes.iter().filter_map(|p| p.strip_prefix('!')))
            .any(|p| manifest::workspace_matches(p, dir))
}

fn read_cargo(
    project: &mut Project<'_>,
    path: &Path,
    sites: &mut Vec<manifest::Site>,
) -> Option<manifest::CargoWorkspace> {
    let text = project.read(path)?;
    match manifest::cargo(path, &text, sites) {
        Ok(workspace) => Some(workspace),
        Err(reason) => {
            project.report.issue(reason, path);
            None
        }
    }
}

fn read_node(
    project: &mut Project<'_>,
    path: &Path,
    sites: &mut Vec<manifest::Site>,
) -> manifest::NodeProject {
    let start = sites.len();
    let mut node = project
        .read(path)
        .and_then(|text| match manifest::node(path, &text, sites) {
            Ok(node) => Some(node),
            Err(reason) => {
                project.report.issue(reason, path);
                None
            }
        })
        .unwrap_or_else(|| {
            sites.truncate(start);
            project.report.issue("manifest_unreadable", path);
            manifest::NodeProject {
                manifest_unreadable: true,
                ..Default::default()
            }
        });
    let dir = path.parent().expect("manifest has a parent");
    node.private = PrivateRegistries::project(&project.root.join(dir), &[]);
    node.private.npm |= node.manifest_unreadable;
    project
        .report
        .incomplete_reasons
        .extend(node.private.uncertain.iter().cloned());
    node
}

fn local_python(
    dotted: &str,
    path: &Path,
    files: &files::Files,
    editable_roots: &BTreeSet<PathBuf>,
) -> bool {
    let module: PathBuf = dotted.split('.').collect();
    path.ancestors()
        .skip(1)
        .chain(std::iter::once(Path::new("src")))
        .chain(editable_roots.iter().map(PathBuf::as_path))
        .any(|dir| {
            let candidate = dir.join(&module);
            files.paths.contains(&candidate.with_extension("py"))
                || files.paths.contains(&candidate.join("__init__.py"))
                || files
                    .paths
                    .range(candidate.clone()..)
                    .take_while(|child| child.starts_with(&candidate))
                    .any(|child| {
                        child != &candidate && child.extension().is_some_and(|ext| ext == "py")
                    })
        })
}

fn add_ghost(
    sites: &mut Vec<manifest::Site>,
    ecosystem: Ecosystem,
    name: &str,
    path: &Path,
    line: usize,
) {
    if sites.len() <= MAX_SITES {
        let mut site = manifest::Site::new(
            Package {
                ecosystem,
                name: name.into(),
                version: None,
            },
            path,
            line,
            false,
        );
        site.ghost = true;
        sites.push(site);
    }
}

async fn assess(
    report: &mut Report,
    intel: &mut PackageIntel,
    lookups: Option<&mut PackageNames<'_>>,
    site: &manifest::Site,
    private: bool,
    now: DateTime<Utc>,
) {
    let p = &site.package;
    let signals = intel.signals(p);
    let status = match lookups {
        Some(names) => Some(names.lookup(p.ecosystem, &p.name, None, private).await),
        None if private => Some(PackageNameStatus::PrivateScoped),
        None => None,
    };
    let mut index_evidence = signals.mal_ids;
    let placeholder = matches!(
        status,
        Some(PackageNameStatus::Exists {
            is_security_placeholder: true,
            ..
        })
    );
    if placeholder {
        index_evidence.push("registry security holding package".into());
    }
    if !index_evidence.is_empty() {
        let severity = if p.version.is_some() || signals.all_versions || placeholder {
            Critical
        } else {
            High
        };
        report.add("DC001", severity, site, &index_evidence.join(", "));
    }
    let typo = signals.typo.is_some();
    if let Some(typo) = signals.typo {
        report.add("DC002", Medium, site, &typo.evidence);
    }
    let absent = status == Some(PackageNameStatus::PackageAbsent);
    if site.ghost {
        report.add(
            "DC003",
            if typo || absent { High } else { Medium },
            site,
            "External import has no matching manifest declaration",
        );
    }
    match status {
        Some(PackageNameStatus::PackageAbsent) => report.add("DC004", High, site,
            "The package name is absent from the public registry. It may be an AI-generated name or a removed package"),
        Some(PackageNameStatus::Exists { created_at, is_security_placeholder: false, .. }) if names::is_new(created_at, now) =>
            report.add("DC005", Medium, site, "Public package registered within the last 14 days"),
        Some(PackageNameStatus::Unknown { reason }) => {
            report.incomplete_reasons.insert(format!("package_registry:{}:{reason}", p.ecosystem.as_str()));
        }
        Some(PackageNameStatus::PrivateScoped) => {
            report.private_packages.insert(format!("{}:{}", p.ecosystem.as_str(),
                crate::toolchain::message(&popular::normalize(p.ecosystem, &p.name))));
        }
        _ => {}
    }
}
