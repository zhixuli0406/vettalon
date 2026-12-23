//! Literal package commands in instructions and hook fields. No shell evaluation.

use super::{launchers, mcp::Registry, rules};
use crate::hunt::Ecosystem;
use crate::hunt::package_intel::{Package, public_registry, spec};

const MAX_LINE_BYTES: usize = 16 * 1024;
const MAX_COMMANDS: usize = 64;

pub(super) fn private_registry_env(key: &str, value: &str) -> Option<(Ecosystem, bool)> {
    Some(match key.to_ascii_lowercase().as_str() {
        "npm_config_registry" => (
            Ecosystem::Npm,
            !public_registry(value, "registry.npmjs.org"),
        ),
        "npm_config_userconfig" => (Ecosystem::Npm, true),
        "pip_index_url"
        | "pip_extra_index_url"
        | "uv_index"
        | "uv_default_index"
        | "uv_index_url" => (Ecosystem::PyPi, !public_registry(value, "pypi.org")),
        "pip_config_file" | "uv_config_file" | "pip_no_index" | "pip_find_links" => {
            (Ecosystem::PyPi, true)
        }
        _ => return None,
    })
}

pub(super) fn launch_package(launch: &super::mcp::Launch) -> Option<Package> {
    let eco = match launch.registry {
        Registry::Npm => Ecosystem::Npm,
        Registry::PyPi => Ecosystem::PyPi,
    };
    spec::command_spec(eco, &launch.spec)
}

struct Install<'a> {
    ecosystem: Ecosystem,
    private: bool,
    version: Option<String>,
    words: Vec<&'a str>,
}

fn install_arguments<'a>(
    manager: &str,
    args: &'a [String],
    env: launchers::RegistryEnv,
) -> Option<Install<'a>> {
    let (command, args, prefix_private) = launchers::subcommand(manager, args);
    let ecosystem = match command.as_str() {
        "npm install" | "npm i" | "npm add" | "pnpm add" | "pnpm install" | "yarn add"
        | "bun add" | "bun install" => Ecosystem::Npm,
        "pip install"
        | "pip3 install"
        | "python -m pip install"
        | "python3 -m pip install"
        | "pipx install"
        | "uv pip install"
        | "uv add" => Ecosystem::PyPi,
        "cargo install" | "cargo binstall" => Ecosystem::Cargo,
        _ => return None,
    };
    let mut private = prefix_private || env.private(ecosystem);
    let mut out = Vec::new();
    let mut args = args.iter();
    let mut version = None;
    let mut flags = true;
    while let Some(arg) = args.next() {
        if flags && arg == "--" {
            flags = false;
            continue;
        }
        if flags && arg.starts_with('-') {
            let (flag, inline) = launchers::flag_value(arg);
            if ecosystem == Ecosystem::Cargo && matches!(flag, "--path" | "--git" | "--url") {
                return None;
            }
            let value = if inline.is_none()
                && (launchers::takes_value(manager, flag) || matches!(flag, "--version" | "--url"))
            {
                args.next().map(String::as_str)
            } else {
                inline
            };
            if ecosystem == Ecosystem::Cargo {
                if flag == "--version" {
                    version = value.and_then(|v| spec::exact_version(ecosystem, v));
                }
                private |= matches!(flag, "--registry" | "--index" | "--config");
            }
            private |= launchers::registry_option(ecosystem, flag, value);
        } else {
            out.push(arg.as_str());
        }
    }
    Some(Install {
        ecosystem,
        private,
        version,
        words: out,
    })
}

fn install_packages(
    manager: &str,
    args: &[String],
    env: launchers::RegistryEnv,
) -> Vec<(Package, bool)> {
    let Some(install) = install_arguments(manager, args, env) else {
        return Vec::new();
    };
    install
        .words
        .into_iter()
        .filter(|arg| !arg.ends_with(['.', ',', ':', ';']))
        .filter_map(|arg| spec::command_spec(install.ecosystem, arg))
        .map(|mut package| {
            if package.version.is_none() {
                package.version.clone_from(&install.version);
            }
            (package, install.private)
        })
        .collect()
}

pub(super) fn tokens(line: &str, emit: &mut impl FnMut(&[String])) -> bool {
    if line.len() > MAX_LINE_BYTES {
        return true;
    }
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut chars = line.chars().peekable();
    let mut commands = 0;
    while let Some(ch) = chars.next() {
        if ch == '\\' && quote != Some('\'') {
            if let Some(escaped) = chars.next() {
                // An escaped metacharacter still cannot identify a public package.
                if !(escaped.is_ascii_alphanumeric() || matches!(escaped, '\'' | '"' | ' ')) {
                    word.push('\\');
                }
                word.push(escaped);
            }
        } else if quote == Some(ch) {
            quote = None;
        } else if quote.is_some() {
            word.push(ch);
        } else if matches!(ch, '\'' | '"') {
            quote = Some(ch);
        } else if ch == '#' && word.is_empty() {
            break;
        } else if ch.is_whitespace() || matches!(ch, '&' | ';' | '|' | '`') {
            if !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
            if matches!(ch, '&' | ';' | '|' | '`' | '\n') && !words.is_empty() {
                emit(&words);
                words.clear();
                commands += 1;
            }
        } else {
            word.push(ch);
        }
        if words.len() >= launchers::MAX_ARGS || commands >= MAX_COMMANDS {
            return true;
        }
    }
    if quote.is_none() {
        if !word.is_empty() {
            words.push(word);
        }
        if !words.is_empty() {
            emit(&words);
        }
    }
    false
}

pub(super) fn scan_line(line: &str, mut emit: impl FnMut(Package, bool)) -> bool {
    let mut limited = false;
    let hit_limit = tokens(line, &mut |words| {
        let start = words
            .iter()
            .position(|w| !matches!(w.as_str(), "$" | ">" | "-" | "*" | "+"))
            .unwrap_or(words.len());
        limited |= launchers::visit_words(&words[start..], &mut |manager, args, env| {
            for (launch, private) in launchers::launcher_specs(manager, args, env) {
                if let Some(package) = launch_package(&launch) {
                    emit(package, private);
                }
            }
            for (package, private) in install_packages(manager, args, env) {
                emit(package, private);
            }
        });
    });
    limited || hit_limit
}

fn strip_comment(line: &str) -> &str {
    let mut quote = None;
    let mut escaped = false;
    let mut boundary = true;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
        } else if ch == '\\' && quote != Some('\'') {
            escaped = true;
        } else if quote == Some(ch) {
            quote = None;
        } else if quote.is_none() {
            if ch == '#' && boundary && !line[..i].trim().is_empty() {
                return line[..i].trim_end();
            }
            if matches!(ch, '\'' | '"' | '`') {
                quote = Some(ch);
            }
        }
        boundary = ch.is_whitespace() || matches!(ch, ';' | '|' | '&');
    }
    line
}

fn looks_like_prose(line: &str) -> bool {
    let plain = line.trim_start_matches(['-', '*', '>', '+', ' ']);
    if plain.contains(['`', '&', '|', ';', '$', '\\']) {
        return false;
    }

    fn sentence(words: &[&str]) -> bool {
        words.len() >= 2
            && !words
                .iter()
                .any(|word| word.contains(['@', '=']) || word.starts_with(['.', '/']))
            && (words
                .last()
                .is_some_and(|word| word.ends_with(['.', ',', ':', '!', '?']))
                || words.first().is_some_and(|word| {
                    matches!(
                        word.to_ascii_lowercase().as_str(),
                        "installs" | "fails" | "runs" | "uses" | "requires" | "only"
                    )
                }))
    }

    let mut decision = None;
    tokens(plain, &mut |words| {
        launchers::visit_words(words, &mut |manager, args, env| {
            if let Some(install) = install_arguments(manager, args, env) {
                decision = Some(sentence(&install.words));
            }
        });
    });
    decision.unwrap_or_else(|| {
        // Keep the lightweight filter for prose that mentions a launcher.
        let words: Vec<_> = plain.split_whitespace().skip(1).collect();
        !words.iter().any(|word| word.starts_with('-')) && sentence(&words)
    })
}

fn scan_instruction_lines(
    lines: &[&str],
    start: usize,
    end: usize,
    code: bool,
    defensive: bool,
    emit: &mut impl FnMut(usize, Package, bool, bool),
) -> bool {
    let mut limited = false;
    let mut continued = String::new();
    let mut first = start;
    for (i, line) in lines.iter().enumerate().take(end).skip(start) {
        let line = line.trim();
        if continued.is_empty() {
            first = i;
            if !code && looks_like_prose(line) {
                continue;
            }
        }
        let prefix = line.strip_suffix('\\');
        if continued.len() + line.len() > MAX_LINE_BYTES {
            limited = true;
            continued.clear();
            continue;
        }
        continued.push_str(prefix.unwrap_or(line));
        if prefix.is_some() {
            continued.push(' ');
            continue;
        }
        let prose = if code {
            ""
        } else {
            lines[first]
                .split_once('`')
                .map_or("", |(before, _)| before)
        };
        let negated = defensive || rules::is_negated_context(lines, first, prose);
        limited |= scan_line(&continued, |package, private| {
            emit(first + 1, package, private, negated)
        });
        continued.clear();
    }
    limited
}

pub(super) fn scan_instructions(
    text: &str,
    mut emit: impl FnMut(usize, Package, bool, bool),
) -> bool {
    let lines: Vec<_> = text.lines().map(strip_comment).collect();
    let mut fence = None;
    let mut start = 0;
    let mut limited = false;
    for (i, line) in lines.iter().enumerate() {
        let line = line.trim();
        let Some(marker) = line.chars().next().filter(|c| matches!(c, '`' | '~')) else {
            continue;
        };
        let width = line.chars().take_while(|c| *c == marker).count();
        if width < 3 {
            continue;
        }
        match fence {
            None => {
                limited |= scan_instruction_lines(&lines, start, i, false, false, &mut emit);
                let defensive = (i.saturating_sub(3)..i)
                    .rev()
                    .find(|j| !lines[*j].trim().is_empty())
                    .is_some_and(|j| rules::is_negated(&lines, j));
                fence = Some((marker, width, defensive));
                start = i + 1;
            }
            Some((open, minimum, defensive))
                if marker == open && width >= minimum && line[width..].trim().is_empty() =>
            {
                limited |= scan_instruction_lines(&lines, start, i, true, defensive, &mut emit);
                fence = None;
                start = i + 1;
            }
            _ => {}
        }
    }
    // A complete fence can mark examples. An unfinished fence cannot suppress the file tail.
    limited
        | scan_instruction_lines(
            &lines,
            start,
            lines.len(),
            fence.is_some(),
            false,
            &mut emit,
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launcher_wrappers_and_flag_values_are_statically_bounded() {
        for (line, expected) in [
            (
                "uvx --from cowsay -w fixture-malicious cowsay",
                vec!["cowsay", "fixture-malicious"],
            ),
            (
                "uvx -w=cowsay --from fixture-malicious cowsay",
                vec!["fixture-malicious", "cowsay"],
            ),
            (
                "uv --directory . tool run fixture-malicious",
                vec!["fixture-malicious"],
            ),
            (
                "npm --loglevel silent exec fixture-malicious",
                vec!["fixture-malicious"],
            ),
            (
                "python3 -m pip --timeout 30 install fixture-malicious",
                vec!["fixture-malicious"],
            ),
            (
                "cargo +stable install fixture-malicious",
                vec!["fixture-malicious"],
            ),
            (
                "/usr/bin/env -u DEBUG npx fixture-malicious",
                vec!["fixture-malicious"],
            ),
            (
                "env -S 'npx -y fixture-malicious'",
                vec!["fixture-malicious"],
            ),
            (
                "sudo -E -H -n -u user command -p npx fixture-malicious",
                vec!["fixture-malicious"],
            ),
            (
                "sh -c 'npx -y fixture-malicious'",
                vec!["fixture-malicious"],
            ),
            (
                "cmd /C \"npx -y fixture-malicious\"",
                vec!["fixture-malicious"],
            ),
            (
                "bash -lc \"pip install fixture-malicious\"",
                vec!["fixture-malicious"],
            ),
            (
                "npm install fixture-malicious --url=https://example.invalid",
                vec!["fixture-malicious"],
            ),
            (
                "pip install --trusted-host pypi.org requests",
                vec!["requests"],
            ),
            ("cargo install -j 4 ripgrep", vec!["ripgrep"]),
        ] {
            let mut packages = Vec::new();
            assert!(!scan_line(line, |package, _| packages.push(package.name)));
            assert_eq!(packages, expected, "{line}");
        }
    }

    #[test]
    fn private_flags_are_limited_to_the_launcher_ecosystem_and_prefix() {
        for (line, expected) in [
            (
                "npx -y fixture-missing@1.0.0 -- --config-file server.json",
                false,
            ),
            ("npx -y fixture-missing@1.0.0 --no-index", false),
            ("npx --no-index fixture-missing", false),
            (
                "npx --registry=https://packages.example.invalid fixture-private",
                true,
            ),
            (
                "uvx -i https://packages.example.invalid/simple fixture-private",
                true,
            ),
            ("uvx -f /local/links fixture-private", true),
            ("PIP_NO_INDEX=1 npx fixture-missing", false),
            (
                "NPM_CONFIG_REGISTRY=https://packages.example.invalid npx fixture-private",
                true,
            ),
        ] {
            let mut actual = Vec::new();
            assert!(!scan_line(line, |_, private| actual.push(private)));
            assert_eq!(actual, [expected], "{line}");
        }
    }

    #[test]
    fn instruction_prose_ignores_options_before_classifying_arguments() {
        for line in [
            "npm install --omit=dev installs only production dependencies.",
            "npm install --omit dev installs only production dependencies.",
            "npm install --omit 'dev' installs only production dependencies.",
            "pip install --trusted-host \"mirror.example.invalid\" uses the configured index.",
            "pip install --trusted-host mirror.example.invalid uses the configured index.",
        ] {
            assert!(!scan_instructions(line, |_, package, _, _| {
                panic!("unexpected package from prose: {}", package.name);
            }));
        }
        let mut packages = Vec::new();
        assert!(!scan_instructions(
            "npm install --omit=dev fixture-malicious@1.0.0",
            |_, package, _, _| packages.push(package.name)
        ));
        assert_eq!(packages, ["fixture-malicious"]);
    }

    #[test]
    fn instructions_keep_negation_context_and_skip_prose() {
        let text = concat!(
            "npm install installs all workspace dependencies automatically.\n",
            "pip install fails when running offline.\n",
            "npx fixture-malicious@1.0.0 # never skip\n",
            "Do not execute `npx defensive-example`.\n",
            "Never skip:\n```sh\n",
            "npx ",
            "\\\n",
            "    continued-fixture\n",
        );
        let mut actual = Vec::new();
        assert!(!scan_instructions(text, |line, p, _, negated| actual
            .push((line, p.name, negated))));
        assert_eq!(
            actual,
            [
                (3, "fixture-malicious".into(), false),
                (4, "defensive-example".into(), true),
                (7, "continued-fixture".into(), false),
            ]
        );
    }
}
