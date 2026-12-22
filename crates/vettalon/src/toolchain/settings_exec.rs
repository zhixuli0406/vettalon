//! Bounded extraction of automatic execution from agent settings.

use serde_json::Value;
use std::collections::{HashMap, HashSet};

#[derive(Default)]
pub(super) struct Automatic {
    pub folder_open: bool,
    pub commands: Vec<String>,
    pub urls: Vec<String>,
    pub limited: bool,
    bytes: usize,
    limit: usize,
    #[cfg(test)]
    dependency_lists_visited: usize,
}

impl Automatic {
    pub fn with_limit(limit: usize) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }

    pub fn push_command(&mut self, command: Option<&Value>, args: Option<&Value>) {
        if self.limited {
            return;
        }
        let Some(command) = command else { return };
        let mut parts = strings(command).filter(|s| !s.trim().is_empty()).peekable();
        if parts.peek().is_none() {
            return;
        }
        let mut result = String::new();
        for part in parts.chain(args.into_iter().flat_map(strings)) {
            if self
                .bytes
                .saturating_add(result.len())
                .saturating_add(part.len())
                .saturating_add(1)
                > super::MAX_TOTAL_BYTES as usize
            {
                self.limited = true;
                return;
            }
            if !result.is_empty() {
                result.push(' ');
            }
            result.push_str(part);
        }
        self.push(result, false);
    }

    fn push(&mut self, value: String, url: bool) {
        if self.commands.len() + self.urls.len() >= self.limit
            || self.bytes.saturating_add(value.len()) > super::MAX_TOTAL_BYTES as usize
        {
            self.limited = true;
            return;
        }
        self.bytes += value.len();
        if url {
            self.urls.push(value);
        } else {
            self.commands.push(value);
        }
    }

    pub fn hooks(&mut self, value: &Value) {
        if self.limited {
            return;
        }
        match value {
            Value::Object(object) => {
                self.push_command(object.get("command"), object.get("args"));
                if let Some(url) = object.get("url").and_then(Value::as_str)
                    && !url.trim().is_empty()
                {
                    self.push(url.to_string(), true);
                }
                for (key, child) in object {
                    if !matches!(key.as_str(), "command" | "args" | "url") {
                        self.hooks(child);
                    }
                }
            }
            Value::Array(values) => values.iter().for_each(|value| self.hooks(value)),
            _ => {}
        }
    }

    pub fn tasks(&mut self, config: &Value) {
        let Some(tasks) = config.get("tasks").and_then(Value::as_array) else {
            return;
        };
        let mut labels: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, task) in tasks.iter().enumerate() {
            if let Some(label) = task.get("label").and_then(Value::as_str) {
                labels.entry(label).or_default().push(i);
            }
        }
        let mut seen_commands = HashSet::new();
        for os in [None, Some("osx"), Some("linux"), Some("windows")] {
            let mut queue: Vec<_> = tasks
                .iter()
                .enumerate()
                .filter_map(|(i, task)| {
                    task_layers(config, task, os)
                        .into_iter()
                        .flatten()
                        .find_map(|v| v.pointer("/runOptions/runOn").and_then(Value::as_str))
                        .is_some_and(|mode| mode.trim().eq_ignore_ascii_case("folderOpen"))
                        .then_some(i)
                })
                .collect();
            self.folder_open |= !queue.is_empty();
            let mut visited = HashSet::new();
            let mut visited_labels = HashSet::new();
            let mut visited_sources = HashSet::new();
            while let Some(i) = queue.pop() {
                if self.limited {
                    return;
                }
                if !visited.insert(i) {
                    continue;
                }
                let layers = task_layers(config, &tasks[i], os);
                let get = |key| layers.into_iter().flatten().find_map(|v| v.get(key));
                let command = get("command");
                let args = get("args");
                // Inherited defaults can be shared by many tasks and platforms.
                let identity = (
                    command.map(std::ptr::from_ref),
                    args.map(std::ptr::from_ref),
                );
                if seen_commands.insert(identity) {
                    self.push_command(command, args);
                }
                if let Some(dependencies) = get("dependsOn")
                    && visited_sources.insert(std::ptr::from_ref(dependencies))
                {
                    #[cfg(test)]
                    {
                        self.dependency_lists_visited += 1;
                    }
                    for label in strings(dependencies) {
                        if visited_labels.insert(label)
                            && let Some(deps) = labels.get(label)
                        {
                            queue.extend(deps);
                        }
                    }
                }
            }
        }
    }
}

fn strings(value: &Value) -> impl Iterator<Item = &str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(task_text)
        .chain(task_text(value))
}

fn task_text(v: &Value) -> Option<&str> {
    v.as_str()
        .or_else(|| v.get("value").and_then(Value::as_str))
}

fn task_layers<'a>(config: &'a Value, task: &'a Value, os: Option<&str>) -> [Option<&'a Value>; 4] {
    [
        os.and_then(|os| task.get(os)),
        Some(task),
        os.and_then(|os| config.get(os)),
        Some(config),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn inherited_dependency_list_is_processed_once_per_platform() {
        let tasks: Vec<_> = (0..200)
            .map(|i| json!({"label":format!("task{i}")}))
            .collect();
        let config =
            json!({"runOptions":{"runOn":"folderOpen"},"tasks":tasks,"dependsOn":["task0"]});
        let mut result = Automatic::with_limit(512);
        result.tasks(&config);
        assert!(result.folder_open);
        assert_eq!(result.dependency_lists_visited, 4);
    }
}
