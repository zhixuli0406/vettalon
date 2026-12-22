//! Strip JSONC comments and trailing commas while preserving string bytes and lines.

pub(super) const MAX_DEPTH: usize = 32;

pub(super) fn strip(text: &str) -> Option<String> {
    let mut bytes = text
        .strip_prefix('\u{FEFF}')
        .unwrap_or(text)
        .as_bytes()
        .to_vec();
    let mut i = 0;
    let mut string = false;
    let mut comma = None;
    let mut last_non_ws = None;
    while i < bytes.len() {
        let byte = bytes[i];
        if string {
            match byte {
                b'\\' => i += 1,
                b'"' => {
                    string = false;
                    last_non_ws = Some(b'"');
                }
                _ => {}
            }
        } else if bytes.get(i..i + 2) == Some(b"//") {
            while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r') {
                bytes[i] = b' ';
                i += 1;
            }
            continue;
        } else if bytes.get(i..i + 2) == Some(b"/*") {
            bytes[i..i + 2].fill(b' ');
            i += 2;
            while bytes.get(i..i + 2)? != b"*/" {
                if !matches!(bytes[i], b'\n' | b'\r') {
                    bytes[i] = b' ';
                }
                i += 1;
            }
            bytes[i..i + 2].fill(b' ');
            i += 2;
            continue;
        } else if !byte.is_ascii_whitespace() {
            if matches!(byte, b']' | b'}')
                && let Some(index) = comma
            {
                bytes[index] = b' ';
            }
            // A comma is trailing only after a value. Keep double and leading
            // commas invalid so the JSON parser can reject them.
            if byte == b',' {
                comma = last_non_ws
                    .filter(|b| !matches!(b, b',' | b'[' | b'{' | b':'))
                    .map(|_| i);
            } else {
                comma = None;
            }
            last_non_ws = Some(byte);
            string = byte == b'"';
        }
        i += 1;
    }
    String::from_utf8(bytes).ok()
}

pub(super) fn within_depth(value: &serde_json::Value, depth: usize) -> bool {
    use serde_json::Value;
    match value {
        Value::Array(values) => {
            depth < MAX_DEPTH && values.iter().all(|v| within_depth(v, depth + 1))
        }
        Value::Object(values) => {
            depth < MAX_DEPTH && values.values().all(|v| within_depth(v, depth + 1))
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::strip;

    #[test]
    fn bom_and_comments_do_not_change_literal_values() {
        let raw = concat!(
            "\u{feff}",
            r#"{"url":"https://fixture.invalid/*q*/a//b","path":"C:\\Temp\\café","quote":"a\"//b",/* c */}"#
        );
        let value: serde_json::Value = serde_json::from_str(&strip(raw).unwrap()).unwrap();
        assert_eq!(value["url"], "https://fixture.invalid/*q*/a//b");
        assert_eq!(value["path"], "C:\\Temp\\café");
        assert_eq!(value["quote"], "a\"//b");
        for invalid in ["[,]", "[0,,]", "{,}", "{/**"] {
            assert!(
                strip(invalid)
                    .is_none_or(|s| serde_json::from_str::<serde_json::Value>(&s).is_err())
            );
        }
    }
}
