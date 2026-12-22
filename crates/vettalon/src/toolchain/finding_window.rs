//! Retain high-priority findings within global and per-file display limits.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use crate::audit::schema::Severity;

type Priority = (Severity, Reverse<usize>);

pub(super) enum Retention<T> {
    Kept,
    Rejected,
    Evicted(T),
}

pub(super) struct FindingWindow<T> {
    entries: BTreeMap<Priority, (Option<PathBuf>, T)>,
    files: HashMap<PathBuf, BTreeSet<Priority>>,
    serial: usize,
    per_file: usize,
    total: usize,
    pub limited: bool,
}

impl<T> FindingWindow<T> {
    pub fn new(per_file: usize, total: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            files: HashMap::new(),
            serial: 0,
            per_file,
            total,
            limited: false,
        }
    }

    pub fn push(
        &mut self,
        file: Option<&Path>,
        severity: Severity,
        create: impl FnOnce() -> T,
    ) -> Retention<T> {
        let priority = (severity, Reverse(self.serial));
        self.serial += 1;
        if self.total == 0 || (file.is_some() && self.per_file == 0) {
            self.limited = true;
            return Retention::Rejected;
        }
        let evict = file
            .and_then(|file| self.files.get(file))
            .filter(|group| group.len() == self.per_file)
            .and_then(|group| group.first())
            .or_else(|| {
                (self.entries.len() == self.total)
                    .then(|| self.entries.first_key_value().map(|(key, _)| key))
                    .flatten()
            })
            .copied();
        let retention = if let Some(old) = evict {
            self.limited = true;
            if old >= priority {
                return Retention::Rejected;
            }
            let (path, value) = self.entries.remove(&old).expect("indexed finding");
            if let Some(path) = path
                && let Some(group) = self.files.get_mut(&path)
            {
                group.remove(&old);
                if group.is_empty() {
                    self.files.remove(&path);
                }
            }
            Retention::Evicted(value)
        } else {
            Retention::Kept
        };
        if let Some(path) = file {
            self.files
                .entry(path.to_path_buf())
                .or_default()
                .insert(priority);
        }
        self.entries
            .insert(priority, (file.map(Path::to_path_buf), create()));
        retention
    }

    pub fn into_ordered(self) -> Vec<T> {
        let mut entries: Vec<_> = self.entries.into_iter().collect();
        entries.sort_unstable_by_key(|((_, sequence), _)| sequence.0);
        entries.into_iter().map(|(_, (_, value))| value).collect()
    }
}
