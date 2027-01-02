use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const MAX_ENTRIES: usize = 80_000;
const MAX_DEPTH: usize = 48;

#[derive(Default)]
pub(super) struct Files {
    pub paths: BTreeSet<PathBuf>,
    pub blocked_node_manifests: BTreeSet<PathBuf>,
    pub incomplete: BTreeSet<String>,
    pub io_error: bool,
}

impl Files {
    fn file_limit_reached(&mut self, max_files: usize) -> bool {
        if self.paths.len() + self.blocked_node_manifests.len() < max_files {
            return false;
        }
        self.incomplete.insert("file_limit".into());
        true
    }
}

pub(super) fn inventory(root: &Path, max_files: usize) -> Files {
    let mut result = Files::default();
    let mut pending = vec![(PathBuf::new(), 0)];
    let mut count = 0;
    while let Some((dir, depth)) = pending.pop() {
        if depth > MAX_DEPTH {
            result.incomplete.insert("directory_depth_limit".into());
            continue;
        }
        let Ok(entries) = root.join(&dir).read_dir() else {
            result.incomplete.insert(format!(
                "directory_unreadable:{}",
                super::report::display(&dir)
            ));
            result.io_error = true;
            continue;
        };
        let mut entries: Vec<_> = entries.take(MAX_ENTRIES - count + 1).collect();
        count += entries.len();
        if count > MAX_ENTRIES {
            result.incomplete.insert("directory_entry_limit".into());
            break;
        }
        // If the manifest does not fit, no source from this directory has been admitted.
        entries.sort_unstable_by_key(|entry| {
            entry.as_ref().ok().map(|entry| {
                let name = entry.file_name();
                (name == "package.json", name)
            })
        });
        for entry in entries.into_iter().rev() {
            let Ok(entry) = entry else {
                result
                    .incomplete
                    .insert("directory_entry_unreadable".into());
                result.io_error = true;
                continue;
            };
            let path = dir.join(entry.file_name());
            let Ok(kind) = entry.file_type() else {
                result.incomplete.insert("file_type_unavailable".into());
                result.io_error = true;
                if path.ends_with("package.json") {
                    if result.file_limit_reached(max_files) {
                        return result;
                    }
                    result.blocked_node_manifests.insert(path);
                }
                continue;
            };
            let ignored = matches!(
                entry.file_name().to_str(),
                Some(
                    "node_modules"
                        | ".git"
                        | "target"
                        | ".venv"
                        | "venv"
                        | "__pycache__"
                        | "dist"
                        | "build"
                        | "vendor"
                )
            );
            if path.ends_with("package.json") && !kind.is_file() && !kind.is_dir() {
                if result.file_limit_reached(max_files) {
                    return result;
                }
                result.blocked_node_manifests.insert(path.clone());
            }
            if kind.is_symlink() {
                if !ignored {
                    result.incomplete.insert("symlink_skipped".into());
                }
                continue;
            }
            if kind.is_dir() && !ignored {
                pending.push((path, depth + 1));
            } else if kind.is_file() && relevant(&path) {
                if result.file_limit_reached(max_files) {
                    return result;
                }
                result.paths.insert(path);
            }
        }
    }
    result
}

pub(super) fn requirements(name: &str) -> bool {
    name == "requirements.txt" || (name.starts_with("requirements-") && name.ends_with(".txt"))
}

fn relevant(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    matches!(
        name,
        "package.json" | "Cargo.toml" | "pyproject.toml" | "tsconfig.json" | ".npmrc" | "pip.conf"
    ) || requirements(name)
        || path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| {
                matches!(
                    ext,
                    "js" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "jsx" | "tsx" | "py"
                )
            })
}
