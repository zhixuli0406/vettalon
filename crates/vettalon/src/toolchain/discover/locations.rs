//! Best-effort, bounded source locations. Ambiguous names get no location.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;

#[derive(Default)]
pub(in crate::toolchain) struct LineIndex {
    keys: HashMap<String, Option<usize>>,
    strings: HashMap<String, Option<usize>>,
}

const MAX_LOCATIONS: usize = 16_384;
static JSON_STRING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""(?:[^"\\]|\\.)*""#).expect("static JSON string"));
static TOML_TABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*\[\s*mcp_servers\s*\.\s*("(?:[^"\\]|\\.)*"|'[^']*'|[A-Za-z0-9_-]+)\s*\]\s*(?:#.*)?$"#)
        .expect("static MCP table")
});

fn insert(map: &mut HashMap<String, Option<usize>>, name: String, line: usize) {
    map.entry(name)
        .and_modify(|old| {
            if *old != Some(line) {
                *old = None;
            }
        })
        .or_insert(Some(line));
}

impl LineIndex {
    pub(crate) fn json(text: &str) -> Self {
        let mut index = Self::default();
        let mut line = 1;
        let mut offset = 0;
        for token in JSON_STRING.find_iter(text) {
            let span = &text[offset..token.start()];
            line += span.bytes().filter(|&b| b == b'\n').count();
            offset = token.end();
            if index.keys.len() + index.strings.len() >= MAX_LOCATIONS {
                return Self::default();
            }
            let Ok(name) = serde_json::from_str::<String>(token.as_str()) else {
                continue;
            };
            let map = if text[token.end()..].trim_start().starts_with(':') {
                &mut index.keys
            } else {
                &mut index.strings
            };
            insert(map, name, line);
        }
        index
    }

    pub(super) fn toml(text: &str) -> Self {
        // A table-shaped line may occur inside a multiline TOML string.
        if text.contains("\"\"\"") || text.contains("'''") {
            return Self::default();
        }
        let mut index = Self::default();
        for (i, line) in text.lines().enumerate() {
            if index.keys.len() >= MAX_LOCATIONS {
                return Self::default();
            }
            if let Some(hit) = TOML_TABLE.captures(line) {
                let name = &hit[1];
                let decoded = if name.starts_with('"') {
                    serde_json::from_str(name).ok()
                } else {
                    Some(name.trim_matches('\'').to_string())
                };
                if let Some(name) = decoded {
                    insert(&mut index.keys, name, i + 1);
                }
            }
        }
        index
    }

    pub(crate) fn key(&self, name: &str) -> Option<usize> {
        self.keys.get(name).copied().flatten()
    }

    pub(super) fn string(&self, text: &str) -> Option<usize> {
        self.strings.get(text).copied().flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::LineIndex;

    #[test]
    fn source_locations_omit_ambiguous_keys() {
        let text = "{\n \"unique\": {},\n \"shared\": {},\n \"nested\": {\"shared\": {}}\n}";
        let index = LineIndex::json(text);
        assert_eq!(index.key("unique"), Some(2));
        assert_eq!(index.key("shared"), None);
        assert_eq!(
            LineIndex::toml("# [mcp_servers.x]\n[mcp_servers.x] # note").key("x"),
            Some(2)
        );
    }
}
