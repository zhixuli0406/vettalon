//! Project-contained manifest references with shared file and byte budgets.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Component, Path, PathBuf};

use super::{
    Report,
    manifest::{self, RequirementRefKind},
};
use crate::hunt::{
    Ecosystem,
    package_intel::{Package, PrivateRegistries, read_config},
};

const MAX_SOURCE_BYTES: usize = 64 * 1024 * 1024;
const MAX_REFERENCE_DEPTH: usize = 8;

pub(super) struct Project<'a> {
    pub root: &'a Path,
    pub report: Report,
    pub remaining_bytes: usize,
    inventory: &'a BTreeSet<PathBuf>,
    max_files: usize,
    extra: HashSet<PathBuf>,
}

impl<'a> Project<'a> {
    pub fn new(
        root: &'a Path,
        inventory: &'a BTreeSet<PathBuf>,
        max_files: usize,
        online: bool,
    ) -> Self {
        Self {
            root,
            report: Report::new(online, inventory.len()),
            remaining_bytes: MAX_SOURCE_BYTES,
            inventory,
            max_files,
            extra: HashSet::new(),
        }
    }

    pub fn read(&mut self, path: &Path) -> Option<String> {
        let full = self.root.join(path);
        if !full
            .canonicalize()
            .is_ok_and(|resolved| resolved.starts_with(self.root))
        {
            self.report
                .issue("file_unavailable_or_outside_project", path);
            return None;
        }
        if !self.inventory.contains(path) && !self.extra.contains(path) {
            if self.inventory.len() + self.extra.len() >= self.max_files {
                self.report.issue("referenced_file_limit", path);
                return None;
            }
            self.extra.insert(path.to_path_buf());
            self.report.files_scanned += 1;
        }
        match read_config(&full) {
            Ok(text) if text.len() <= self.remaining_bytes => {
                self.remaining_bytes -= text.len();
                Some(text)
            }
            Ok(_) => {
                self.remaining_bytes = 0;
                self.report.issue("project_byte_limit", path);
                None
            }
            Err(e) => {
                self.report.issue("file_unreadable", path);
                self.report.io_error |= e.kind() != std::io::ErrorKind::Other;
                None
            }
        }
    }

    fn reference(&mut self, source: &Path, reference: &str) -> Option<PathBuf> {
        let resolve = || {
            if reference.is_empty() || reference.contains([':', '\\', '$', '\0']) {
                return None;
            }
            let mut path = source.parent()?.to_path_buf();
            for part in Path::new(reference).components() {
                match part {
                    Component::CurDir => {}
                    Component::ParentDir if path.pop() => {}
                    Component::Normal(part) => {
                        path.push(part);
                        if self
                            .root
                            .join(&path)
                            .symlink_metadata()
                            .is_ok_and(|m| m.is_symlink())
                        {
                            return None;
                        }
                    }
                    _ => return None,
                }
            }
            Some(path)
        };
        let path = resolve();
        if path.is_none() {
            self.report.issue("unsafe_local_manifest_reference", source);
        }
        path
    }

    pub fn ts_paths(&mut self, path: &Path) -> Option<Vec<String>> {
        let budget = self.max_files.saturating_mul(MAX_REFERENCE_DEPTH + 1);
        TsScan {
            project: self,
            active: HashSet::new(),
            parsed: HashMap::new(),
            budget,
        }
        .paths(path, 0)
    }

    pub fn requirements(
        &mut self,
        roots: impl Iterator<Item = PathBuf>,
        private: &mut PrivateRegistries,
        sites: &mut Vec<manifest::Site>,
    ) -> BTreeSet<PathBuf> {
        let roots: BTreeSet<_> = roots.collect();
        let mut scan = RequirementsScan {
            project: self,
            loaded: BTreeMap::new(),
            shortest: HashMap::new(),
            active: HashSet::new(),
            constraints: HashSet::new(),
            private,
        };
        for path in &roots {
            scan.read(path, 0);
        }
        scan.declarations(&roots, sites)
    }
}

struct TsScan<'a, 'root> {
    project: &'a mut Project<'root>,
    active: HashSet<PathBuf>,
    parsed: HashMap<PathBuf, Option<manifest::TsPaths>>,
    budget: usize,
}

impl TsScan<'_, '_> {
    fn paths(&mut self, path: &Path, depth: usize) -> Option<Vec<String>> {
        if depth > MAX_REFERENCE_DEPTH {
            self.project
                .report
                .issue("tsconfig_extends_depth_limit", path);
            return None;
        }
        if self.budget == 0 {
            self.project
                .report
                .issue("tsconfig_extends_visit_limit", path);
            return None;
        }
        self.budget -= 1;
        if !self.active.insert(path.to_path_buf()) {
            self.project.report.issue("tsconfig_extends_cycle", path);
            return None;
        }
        let aliases = self.resolve(path, depth);
        self.active.remove(path);
        aliases
    }

    fn resolve(&mut self, path: &Path, depth: usize) -> Option<Vec<String>> {
        let config = self
            .parsed
            .entry(path.to_path_buf())
            .or_insert_with(|| {
                let text = self.project.read(path)?;
                match manifest::ts_config(&text) {
                    Ok(config) => Some(config),
                    Err(reason) => {
                        self.project.report.issue(reason, path);
                        None
                    }
                }
            })
            .clone()?;
        if let Some(mut aliases) = config.aliases {
            if aliases.iter().any(|a| a == "*") {
                aliases.retain(|a| a != "*");
                self.project
                    .report
                    .incomplete_reasons
                    .insert("tsconfig_wildcard_paths_ignored".into());
            }
            return Some(aliases);
        }
        let mut aliases = None;
        for parent in config.parents {
            let Some(candidate) = self.project.reference(path, &parent) else {
                continue;
            };
            let candidate =
                if !parent.ends_with(".json") && !self.project.root.join(&candidate).is_file() {
                    let Some(candidate) = self.project.reference(path, &format!("{parent}.json"))
                    else {
                        continue;
                    };
                    candidate
                } else {
                    candidate
                };
            // An absent paths table inherits. An explicitly empty table still overrides.
            if let Some(inherited) = self.paths(&candidate, depth + 1) {
                aliases = Some(inherited);
            }
        }
        aliases
    }
}

struct RequirementFile {
    sites: Vec<manifest::Site>,
    includes: Vec<(PathBuf, RequirementRefKind)>,
    editables: Vec<manifest::RequirementRef>,
}

struct RequirementsScan<'a, 'root> {
    project: &'a mut Project<'root>,
    loaded: BTreeMap<PathBuf, RequirementFile>,
    shortest: HashMap<PathBuf, usize>,
    active: HashSet<PathBuf>,
    constraints: HashSet<PathBuf>,
    private: &'a mut PrivateRegistries,
}

impl RequirementsScan<'_, '_> {
    fn read(&mut self, path: &Path, depth: usize) {
        if self.active.contains(path) {
            self.project
                .report
                .issue("requirements_include_cycle", path);
            return;
        }
        if depth > MAX_REFERENCE_DEPTH {
            self.project
                .report
                .issue("requirements_include_depth_limit", path);
            self.private.pypi = true;
            return;
        }
        if self.shortest.get(path).is_some_and(|prior| *prior <= depth) {
            return;
        }
        self.shortest.insert(path.to_path_buf(), depth);
        if !self.loaded.contains_key(path) {
            let Some(text) = self.project.read(path) else {
                self.private.pypi = true;
                return;
            };
            let parsed = manifest::requirements(path, &text, self.private);
            let mut file = RequirementFile {
                sites: parsed.sites,
                includes: Vec::new(),
                editables: Vec::new(),
            };
            for reference in parsed.includes {
                if reference.kind == RequirementRefKind::Editable {
                    file.editables.push(reference);
                } else if let Some(child) = self.project.reference(path, &reference.value) {
                    if reference.kind == RequirementRefKind::Constraint {
                        self.constraints.insert(child.clone());
                    }
                    file.includes.push((child, reference.kind));
                } else {
                    self.private.pypi = true;
                }
            }
            self.loaded.insert(path.to_path_buf(), file);
        }
        self.active.insert(path.to_path_buf());
        for (child, _) in self.loaded[path].includes.clone() {
            self.read(&child, depth + 1);
        }
        self.active.remove(path);
    }

    fn declarations(
        mut self,
        roots: &BTreeSet<PathBuf>,
        sites: &mut Vec<manifest::Site>,
    ) -> BTreeSet<PathBuf> {
        // Apply declaration roles only after every root and reference has been read.
        // A requirement reached through a constraint-only route stays a constraint.
        let mut pending: VecDeque<_> = roots
            .iter()
            .filter(|p| !self.constraints.contains(*p))
            .cloned()
            .map(|path| (path, 0))
            .collect();
        let mut declared = BTreeSet::new();
        while let Some((path, depth)) = pending.pop_front() {
            let Some(file) = self.loaded.get(&path) else {
                continue;
            };
            if depth > MAX_REFERENCE_DEPTH {
                if !declared.contains(&path) {
                    self.project
                        .report
                        .issue("requirements_include_depth_limit", &path);
                }
            } else if declared.insert(path) {
                pending.extend(
                    file.includes
                        .iter()
                        .filter(|(_, kind)| *kind == RequirementRefKind::Requirement)
                        .map(|(child, _)| (child.clone(), depth + 1)),
                );
            }
        }

        let mut source_roots = BTreeSet::new();
        for path in declared {
            let Some(file) = self.loaded.remove(&path) else {
                continue;
            };
            sites.extend(file.sites);
            for editable in file.editables {
                self.editable(&path, editable, sites, &mut source_roots);
            }
        }
        source_roots
    }

    fn editable(
        &mut self,
        path: &Path,
        editable: manifest::RequirementRef,
        sites: &mut Vec<manifest::Site>,
        source_roots: &mut BTreeSet<PathBuf>,
    ) {
        let dir = match editable.value.split_once('[') {
            Some((dir, extras)) if !dir.is_empty() && extras.ends_with(']') => Some(dir),
            Some(_) => None,
            None => Some(editable.value.as_str()),
        };
        let package = dir
            .and_then(|dir| self.project.reference(path, dir))
            .and_then(|dir| {
                if !self.project.root.join(&dir).is_dir() {
                    return None;
                }
                source_roots.insert(dir.join("src"));
                source_roots.insert(dir.clone());
                self.project
                    .read(&dir.join("pyproject.toml"))
                    .and_then(|text| manifest::editable_name(&text))
            });
        if let Some(name) = package {
            sites.push(manifest::Site::new(
                Package {
                    ecosystem: Ecosystem::PyPi,
                    name,
                    version: None,
                },
                path,
                editable.line,
                true,
            ));
        } else {
            self.project
                .report
                .issue("editable_project_unresolved", path);
            self.private.pypi = true;
        }
    }
}
