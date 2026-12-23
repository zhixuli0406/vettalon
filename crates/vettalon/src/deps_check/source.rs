//! Tokenize static source without loading a language runtime.

use crate::hunt::{Ecosystem, registry::names::valid_name};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Word,
    String,
    Symbol,
    Opaque,
}

pub(super) struct Token<'a> {
    pub kind: Kind,
    pub text: &'a str,
    pub line: usize,
    pub offset: usize,
}

enum TemplateFrame {
    Text,
    Expression { braces: usize, regex_allowed: bool },
}

/// Skip one complete template, including nested expression strings and templates.
/// Use an explicit stack to keep deeply nested source off the call stack.
fn template(bytes: &[u8], start: usize) -> (usize, bool) {
    let mut frames = vec![TemplateFrame::Text];
    let mut i = start + 1;
    let mut literal = true;
    while let Some(frame) = frames.last_mut() {
        let Some(&byte) = bytes.get(i) else {
            return (i, false);
        };
        match frame {
            TemplateFrame::Text => match byte {
                b'\\' => {
                    literal = false;
                    i = (i + 2).min(bytes.len());
                }
                b'`' => {
                    i += 1;
                    frames.pop();
                }
                b'$' if bytes.get(i + 1) == Some(&b'{') => {
                    literal = false;
                    i += 2;
                    frames.push(TemplateFrame::Expression {
                        braces: 1,
                        regex_allowed: true,
                    });
                }
                b'\n' | b'\r' => {
                    literal = false;
                    i += 1;
                }
                _ => i += 1,
            },
            TemplateFrame::Expression {
                braces,
                regex_allowed,
            } => match byte {
                b'`' => {
                    *regex_allowed = false;
                    frames.push(TemplateFrame::Text);
                    i += 1;
                }
                b'\'' | b'"' => {
                    i = js_delimited(bytes, i, byte);
                    *regex_allowed = false;
                }
                b'/' if bytes[i..].starts_with(b"//") => {
                    i += 2;
                    while bytes.get(i).is_some_and(|b| !matches!(b, b'\n' | b'\r')) {
                        i += 1;
                    }
                }
                b'/' if bytes[i..].starts_with(b"/*") => {
                    i += 2;
                    while i < bytes.len() && !bytes[i..].starts_with(b"*/") {
                        i += 1;
                    }
                    i = (i + 2).min(bytes.len());
                }
                b'/' if *regex_allowed => {
                    i = js_delimited(bytes, i, b'/');
                    *regex_allowed = false;
                }
                b'{' => {
                    *braces += 1;
                    *regex_allowed = true;
                    i += 1;
                }
                b'}' => {
                    *braces -= 1;
                    *regex_allowed = false;
                    if *braces == 0 {
                        frames.pop();
                    }
                    i += 1;
                }
                b if b.is_ascii_whitespace() => i += 1,
                b if b.is_ascii_alphabetic() || matches!(b, b'$' | b'_') => {
                    let begin = i;
                    i += 1;
                    while bytes
                        .get(i)
                        .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
                    {
                        i += 1;
                    }
                    *regex_allowed = matches!(
                        &bytes[begin..i],
                        b"return" | b"throw" | b"case" | b"yield" | b"await"
                    );
                }
                b => {
                    *regex_allowed = matches!(
                        b,
                        b'=' | b'('
                            | b'['
                            | b','
                            | b':'
                            | b'!'
                            | b';'
                            | b'?'
                            | b'+'
                            | b'-'
                            | b'&'
                            | b'|'
                            | b'*'
                            | b'%'
                    );
                    i += 1;
                }
            },
        }
    }
    (i, literal)
}

fn js_delimited(bytes: &[u8], start: usize, delimiter: u8) -> usize {
    let mut i = start + 1;
    let mut class = false;
    while let Some(&byte) = bytes.get(i) {
        match byte {
            b'\\' if i + 1 < bytes.len() => {
                i += 2;
                continue;
            }
            b'\n' | b'\r' => break,
            b'[' if delimiter == b'/' => class = true,
            b']' if delimiter == b'/' => class = false,
            b if b == delimiter && !class => {
                i += 1;
                break;
            }
            _ => {}
        }
        i += 1;
    }
    i
}

pub(super) fn tokenize(source: &str, python: bool) -> Vec<Token<'_>> {
    let bytes = source.as_bytes();
    let mut out: Vec<Token<'_>> = Vec::new();
    let (mut i, mut line) = (0, 1);
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            line += usize::from(b == b'\n');
            i += 1;
            continue;
        }
        let start = i;
        let start_line = line;
        let next = bytes.get(i + 1);
        if (python && b == b'#') || (!python && b == b'/' && next == Some(&b'/')) {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if !python && b == b'/' && next == Some(&b'*') {
            i += 2;
            while i < bytes.len() {
                if bytes[i..].starts_with(b"*/") {
                    i += 2;
                    break;
                }
                line += usize::from(bytes[i] == b'\n');
                i += 1;
            }
            continue;
        }
        let text;
        let kind;
        if !python && b == b'`' {
            let (end, literal) = template(bytes, i);
            line += bytes[i..end].iter().filter(|b| **b == b'\n').count();
            text = if literal {
                &source[i + 1..end - 1]
            } else {
                &source[i..end]
            };
            kind = if literal { Kind::String } else { Kind::Opaque };
            i = end;
        } else if matches!(b, b'\'' | b'"') {
            let triple = python && bytes.get(i + 1..i + 3).is_some_and(|s| s == [b, b]);
            let width = if triple { 3 } else { 1 };
            i += width;
            let content = i;
            let mut escaped = false;
            while i < bytes.len() {
                if bytes[i] == b && (!triple || bytes.get(i..i + 3) == Some(&[b, b, b])) {
                    break;
                }
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    escaped = true;
                    i += 1;
                }
                if bytes[i] == b'\n' {
                    if !triple && (i == content || bytes[i - 1] != b'\\') {
                        break;
                    }
                    line += 1;
                }
                i += 1;
            }
            text = &source[content..i];
            let closed = bytes.get(i) == Some(&b);
            if closed {
                i += width;
            }
            kind = if closed && !escaped && !triple {
                Kind::String
            } else {
                Kind::Opaque
            };
        } else if !python
            && b == b'/'
            && out.last().is_none_or(|prev| {
                matches!(
                    prev.text,
                    "=" | "(" | "[" | "," | ":" | "return" | "=>" | "!" | ";" | "{" | "?" | "case"
                )
            })
        {
            i = js_delimited(bytes, i, b'/');
            kind = Kind::Opaque;
            text = &source[start..i];
        } else if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') || b >= 128 {
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric()
                    || matches!(bytes[i], b'_' | b'$')
                    || bytes[i] >= 128)
            {
                i += 1;
            }
            kind = Kind::Word;
            text = &source[start..i];
        } else {
            i += 1;
            kind = Kind::Symbol;
            text = &source[start..i];
        }
        out.push(Token {
            kind,
            text,
            line: start_line,
            offset: start,
        });
    }
    out
}

fn has(token: Option<&Token<'_>>, kind: Kind, text: &str) -> bool {
    token.is_some_and(|t| t.kind == kind && t.text == text)
}

pub(super) fn javascript(source: &str) -> Vec<(&str, usize)> {
    let tokens = tokenize(source, false);
    let mut imports = Vec::new();
    for (i, token) in tokens.iter().enumerate() {
        if token.kind != Kind::Word
            || !matches!(token.text, "import" | "export" | "require")
            || i.checked_sub(1)
                .is_some_and(|prev| has(tokens.get(prev), Kind::Symbol, "."))
        {
            continue;
        }
        let next = tokens.get(i + 1);
        let candidate = if has(next, Kind::Symbol, "(") && token.text != "export" {
            let close = has(tokens.get(i + 3), Kind::Symbol, ")");
            let comma = has(tokens.get(i + 3), Kind::Symbol, ",")
                && (token.text == "import" || has(tokens.get(i + 4), Kind::Symbol, ")"));
            if !close && !comma {
                continue;
            }
            tokens.get(i + 2)
        } else if token.text == "import" && next.is_some_and(|t| t.kind == Kind::String) {
            next
        } else if token.text == "import"
            || (token.text == "export"
                && next.is_some_and(|t| matches!(t.text, "{" | "*" | "type")))
        {
            let words = tokens[i + 1..].iter().take(512);
            let mut from = None;
            for (j, t) in words.enumerate() {
                if has(Some(t), Kind::Word, "from")
                    && tokens
                        .get(i + j + 2)
                        .is_some_and(|s| s.kind == Kind::String)
                {
                    from = tokens.get(i + j + 2);
                    break;
                }
                if t.kind == Kind::Symbol && matches!(t.text, ";" | "(" | "=")
                    || t.kind == Kind::Word
                        && matches!(t.text, "import" | "export" | "const" | "function")
                {
                    break;
                }
            }
            from
        } else {
            None
        };
        if let Some(s) = candidate.filter(|s| s.kind == Kind::String) {
            imports.push((s.text, token.line));
        }
    }
    imports
}

pub(super) fn npm_root(spec: &str) -> Option<&str> {
    let mut slashes = spec.match_indices('/');
    let first = slashes.next();
    let end = if spec.starts_with('@') {
        slashes.next()
    } else {
        first
    };
    let name = end.map_or(spec, |(i, _)| &spec[..i]);
    valid_name(Ecosystem::Npm, name).then_some(name)
}

fn continuation(source: &str, token: &Token<'_>) -> bool {
    token.kind == Kind::Symbol
        && token.text == "\\"
        && source
            .as_bytes()
            .get(token.offset + 1)
            .is_some_and(|b| matches!(b, b'\n' | b'\r'))
}

pub(super) fn python(source: &str) -> Vec<(String, usize)> {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let tokens = tokenize(source, true);
    let mut imports = Vec::new();
    let mut depth: usize = 0;
    for (i, token) in tokens.iter().enumerate() {
        if token.kind == Kind::Symbol {
            match token.text {
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        if depth != 0 || token.kind != Kind::Word || !matches!(token.text, "import" | "from") {
            continue;
        }
        let prefix = source[..token.offset]
            .rsplit_once('\n')
            .map_or(&source[..token.offset], |(_, tail)| tail);
        let previous = i.checked_sub(1).and_then(|j| tokens.get(j));
        let new_statement = prefix.trim_matches([' ', '\t']).is_empty()
            && previous.is_none_or(|t| !continuation(source, t));
        let inline_statement = previous.is_some_and(|t| {
            t.line == token.line && t.kind == Kind::Symbol && matches!(t.text, ";" | ":")
        });
        if !new_statement && !inline_statement {
            continue;
        }
        let mut logical_line = token.line;
        let mut words = tokens[i + 1..]
            .iter()
            .map_while(|t| {
                if t.line != logical_line {
                    return None;
                }
                let continued = continuation(source, t);
                if continued {
                    logical_line += 1;
                }
                Some((t, continued))
            })
            .filter_map(|(t, continued)| (!continued).then_some(t))
            .peekable();
        while let Some(name) = words.next().filter(|t| t.kind == Kind::Word) {
            let mut dotted = name.text.to_owned();
            while has(words.peek().copied(), Kind::Symbol, ".") {
                words.next();
                let Some(part) = words.next().filter(|t| t.kind == Kind::Word) else {
                    break;
                };
                dotted.push('.');
                dotted.push_str(part.text);
            }
            if token.text == "from" {
                if valid_name(Ecosystem::PyPi, name.text)
                    && has(words.peek().copied(), Kind::Word, "import")
                {
                    imports.push((dotted, name.line));
                }
                break;
            }
            if valid_name(Ecosystem::PyPi, name.text) {
                imports.push((dotted, name.line));
            }
            if has(words.peek().copied(), Kind::Word, "as") {
                words.next();
                words.next();
            }
            if !has(words.next(), Kind::Symbol, ",") {
                break;
            }
        }
    }
    imports
}
