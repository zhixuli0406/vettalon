//! Static, bounded parsing of package launcher arguments.

use super::mcp::{Launch, Registry};
use super::package_commands::tokens;
use crate::hunt::{Ecosystem, package_intel::public_registry};

pub const MAX_ARGS: usize = 256;

pub(super) fn base_name(command: &str) -> String {
    let base = command
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(command)
        .to_ascii_lowercase();
    for ext in [".cmd", ".exe", ".ps1", ".bat"] {
        if let Some(s) = base.strip_suffix(ext) {
            return s.to_owned();
        }
    }
    base
}

pub(super) fn flag_value(arg: &str) -> (&str, Option<&str>) {
    arg.split_once('=')
        .map_or((arg, None), |(key, value)| (key, Some(value)))
}

pub(super) fn takes_value(manager: &str, flag: &str) -> bool {
    match manager {
        "npm" | "npx" | "pnpm" | "pnpx" | "yarn" | "bun" | "bunx" => matches!(
            flag,
            "--loglevel"
                | "--registry"
                | "--cache"
                | "--userconfig"
                | "--prefix"
                | "-c"
                | "--call"
                | "--node-options"
                | "-w"
                | "--workspace"
                | "--dir"
                | "-C"
                | "--filter"
                | "--cwd"
                | "--shell"
                | "--store-dir"
                | "--omit"
                | "--include"
                | "--save-prefix"
                | "--tag"
                | "--access"
        ),
        "uv" | "uvx" | "pipx" | "pip" | "pip3" | "python" | "python3" => matches!(
            flag,
            "--with"
                | "-w"
                | "--with-editable"
                | "--with-requirements"
                | "--python"
                | "-p"
                | "--index"
                | "--index-url"
                | "-i"
                | "--extra-index-url"
                | "--default-index"
                | "--constraint"
                | "-c"
                | "--override"
                | "--cache-dir"
                | "--directory"
                | "--project"
                | "--config-file"
                | "--env-file"
                | "--exclude-newer"
                | "--index-strategy"
                | "--resolution"
                | "--prerelease"
                | "--python-preference"
                | "--pip-args"
                | "--timeout"
                | "--retries"
                | "--proxy"
                | "--trusted-host"
                | "--cert"
                | "--src"
                | "-f"
                | "--find-links"
                | "--optional"
                | "--bounds"
                | "--group"
                | "-r"
                | "--requirement"
                | "-e"
                | "--editable"
                | "-t"
                | "--target"
                | "--prefix"
                | "--root"
                | "--platform"
                | "--implementation"
                | "--abi"
                | "--python-version"
        ),
        "cargo" => matches!(
            flag,
            "-j" | "--jobs"
                | "--registry"
                | "--index"
                | "--root"
                | "--target"
                | "--target-dir"
                | "--features"
                | "--bin"
                | "--profile"
                | "--config"
                | "--path"
                | "--git"
                | "--url"
        ),
        _ => false,
    }
}

pub(super) fn registry_option(eco: Ecosystem, flag: &str, value: Option<&str>) -> bool {
    match (eco, flag) {
        (Ecosystem::Npm, "--registry") => {
            value.is_none_or(|v| !public_registry(v, "registry.npmjs.org"))
        }
        (Ecosystem::Npm, "--userconfig") => true,
        (
            Ecosystem::PyPi,
            "--index" | "--index-url" | "-i" | "--extra-index-url" | "--default-index",
        ) => value.is_none_or(|v| !public_registry(v, "pypi.org")),
        (
            Ecosystem::PyPi,
            "--config-file" | "--pip-args" | "--no-index" | "--find-links" | "-f",
        ) => true,
        _ => false,
    }
}

fn manager_eco(manager: &str) -> Option<Ecosystem> {
    match manager {
        "npm" | "npx" | "pnpm" | "pnpx" | "yarn" | "bun" | "bunx" => Some(Ecosystem::Npm),
        "uv" | "uvx" | "pip" | "pip3" | "pipx" | "python" | "python3" => Some(Ecosystem::PyPi),
        "cargo" => Some(Ecosystem::Cargo),
        _ => None,
    }
}

pub(super) fn subcommand<'a>(
    manager: &str,
    mut args: &'a [String],
) -> (String, &'a [String], bool) {
    let mut command = manager.to_owned();
    let mut remaining = match manager {
        "python" | "python3" => 3,
        "uv" => 2,
        "npm" | "pnpm" | "yarn" | "bun" | "pip" | "pip3" | "pipx" | "cargo" => 1,
        _ => 0,
    };
    let mut private = false;
    while remaining > 0 {
        let Some((arg, next)) = args.split_first() else {
            break;
        };
        args = next;
        if arg == "--" {
            break;
        }
        if manager == "cargo" && command == "cargo" && arg.starts_with('+') {
            continue;
        }
        if arg.starts_with('-') && !(remaining == 3 && arg == "-m") {
            let (flag, inline) = flag_value(arg);
            let value = if inline.is_none() && takes_value(manager, flag) {
                let next = args
                    .split_first()
                    .filter(|(value, _)| value.as_str() != "--");
                if let Some((value, rest)) = next {
                    args = rest;
                    Some(value.as_str())
                } else {
                    None
                }
            } else {
                inline
            };
            if let Some(eco) = manager_eco(manager) {
                private |= registry_option(eco, flag, value);
            }
        } else {
            command.push(' ');
            command.push_str(arg);
            remaining = if command == "uv add" {
                0
            } else {
                remaining - 1
            };
        }
    }
    (command, args, private)
}

#[derive(Clone, Copy, Default)]
pub(super) struct RegistryEnv {
    npm: bool,
    pypi: bool,
}

impl RegistryEnv {
    pub(super) fn private(self, eco: Ecosystem) -> bool {
        match eco {
            Ecosystem::Npm => self.npm,
            Ecosystem::PyPi => self.pypi,
            _ => false,
        }
    }

    pub(super) fn add(&mut self, key: &str, value: &str) {
        if let Some((eco, private)) = super::package_commands::private_registry_env(key, value) {
            match eco {
                Ecosystem::Npm => self.npm |= private,
                Ecosystem::PyPi => self.pypi |= private,
                _ => {}
            }
        }
    }
}

type CommandVisitor<'a> = dyn FnMut(&str, &[String], RegistryEnv) + 'a;

/// Remove literal wrappers without evaluating a shell or expanding environment values.
pub(super) fn visit(command: &str, args: &[String], emit: &mut CommandVisitor<'_>) -> bool {
    if args.len() > MAX_ARGS {
        return true;
    }
    visit_inner(command, args, RegistryEnv::default(), true, emit)
}

fn assignment(word: &str) -> Option<(&str, &str)> {
    word.split_once('=').filter(|(key, _)| {
        let mut bytes = key.bytes();
        bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

pub(super) fn visit_words(words: &[String], emit: &mut CommandVisitor<'_>) -> bool {
    visit_words_inner(words, RegistryEnv::default(), true, emit)
}

fn visit_words_inner(
    words: &[String],
    env: RegistryEnv,
    expand: bool,
    emit: &mut CommandVisitor<'_>,
) -> bool {
    let Some((cmd, args)) = words.split_first() else {
        return false;
    };
    if args.len() > MAX_ARGS {
        return true;
    }
    if assignment(cmd).is_some() {
        visit_inner("env", words, env, expand, emit)
    } else {
        visit_inner(cmd, args, env, expand, emit)
    }
}

fn visit_inner(
    command: &str,
    args: &[String],
    mut env: RegistryEnv,
    expand: bool,
    emit: &mut CommandVisitor<'_>,
) -> bool {
    let mut name = base_name(command);
    let mut rest = args;
    while matches!(name.as_str(), "env" | "sudo" | "command") {
        let wrapper = name.as_str();
        while let Some((arg, next)) = rest.split_first() {
            let (flag, inline) = flag_value(arg);
            if arg == "--" {
                rest = next;
                break;
            }
            if wrapper == "env" && matches!(flag, "-S" | "--split-string") {
                if !expand {
                    return false;
                }
                let (value, tail) = inline.map_or_else(
                    || {
                        next.split_first()
                            .map_or(("", &[][..]), |(v, r)| (v.as_str(), r))
                    },
                    |v| (v, next),
                );
                let mut limited = false;
                return tokens(value, &mut |words| {
                    if let Some((cmd, args)) = words.split_first() {
                        if args.len() + tail.len() > MAX_ARGS {
                            limited = true;
                            return;
                        }
                        let combined = args.iter().chain(tail).cloned().collect::<Vec<_>>();
                        // Re-enter env handling for assignments in the split string.
                        let mut invocation = vec![cmd.clone()];
                        invocation.extend(combined);
                        limited |= visit_inner("env", &invocation, env, false, emit);
                    }
                }) || limited;
            }
            if let Some((key, value)) = assignment(arg) {
                env.add(key, value);
                rest = next;
                continue;
            }
            if !arg.starts_with('-') {
                break;
            }
            // Query-only modes do not execute a wrapped command.
            if wrapper == "command" && matches!(flag, "-v" | "-V") {
                return false;
            }
            let consumes = match wrapper {
                "env" => matches!(flag, "-u" | "--unset" | "-C" | "--chdir"),
                "sudo" => matches!(
                    flag,
                    "-u" | "--user"
                        | "-g"
                        | "--group"
                        | "-h"
                        | "--host"
                        | "-p"
                        | "--prompt"
                        | "-r"
                        | "--role"
                        | "-t"
                        | "--type"
                        | "-C"
                        | "-D"
                        | "--chdir"
                ),
                _ => false,
            };
            rest = if consumes && inline.is_none() {
                next.get(1..).unwrap_or_default()
            } else {
                next
            };
        }
        let Some((cmd, args)) = rest.split_first() else {
            return false;
        };
        name = base_name(cmd);
        rest = args;
    }
    if matches!(name.as_str(), "sh" | "bash" | "zsh" | "cmd") {
        if !expand {
            return false;
        }
        if name == "cmd" {
            for (i, flag) in rest.iter().enumerate() {
                if flag.eq_ignore_ascii_case("/c") {
                    let tail = &rest[i + 1..];
                    let Some((command, extra)) = tail.split_first() else {
                        return false;
                    };
                    let split = extra.is_empty()
                        || command
                            .chars()
                            .any(|ch| ch.is_whitespace() || matches!(ch, '&' | '|' | ';'));
                    return if split {
                        shell_words(command, extra, env, emit)
                    } else {
                        visit_words_inner(tail, env, false, emit)
                    };
                }
                if !["/d", "/q", "/s", "/a", "/u"]
                    .iter()
                    .any(|option| flag.eq_ignore_ascii_case(option))
                {
                    break;
                }
            }
            return false;
        }
        for (i, flag) in rest.iter().enumerate() {
            if matches!(flag.as_str(), "-c" | "-lc" | "-cl") {
                // Later arguments bind shell positional parameters rather than extending the script.
                return rest
                    .get(i + 1)
                    .is_some_and(|script| shell_words(script, &[], env, emit));
            }
            if !matches!(flag.as_str(), "-l" | "-e" | "-u" | "-x" | "-p") {
                break;
            }
        }
        return false;
    }
    if !name.contains('$') {
        emit(&name, rest, env);
    }
    false
}

/// Append separately supplied cmd arguments to the final lexical command only.
fn shell_words(
    script: &str,
    extra: &[String],
    env: RegistryEnv,
    emit: &mut CommandVisitor<'_>,
) -> bool {
    if extra.is_empty() {
        let mut limited = false;
        return tokens(script, &mut |words| {
            limited |= visit_words_inner(words, env, false, emit);
        }) || limited;
    }
    let mut pending: Vec<String> = Vec::new();
    let mut limited = false;
    let truncated = tokens(script, &mut |words| {
        limited |= visit_words_inner(&pending, env, false, emit);
        pending.clear();
        pending.extend_from_slice(words);
    });
    if truncated || pending.len() + extra.len() > MAX_ARGS + 1 {
        return true;
    }
    if !pending.is_empty() {
        pending.extend_from_slice(extra);
        limited |= visit_words_inner(&pending, env, false, emit);
    }
    limited
}

pub(super) fn launcher_specs(
    manager: &str,
    args: &[String],
    env: RegistryEnv,
) -> Vec<(Launch, bool)> {
    let (command, args, prefix_private) = subcommand(manager, args);
    let (label, source, extra): (&str, &[&str], &[&str]) = match command.as_str() {
        "npx" => ("npx", &["-p", "--package"], &[]),
        "bunx" => ("bunx", &["-p", "--package"], &[]),
        "pnpx" | "pnpm dlx" => ("pnpm dlx", &["-p", "--package"], &[]),
        "yarn dlx" => ("yarn dlx", &["-p", "--package"], &[]),
        "npm exec" | "npm x" => ("npm exec", &["-p", "--package"], &[]),
        "uvx" => ("uvx", &["--from"], &["--with", "-w"]),
        "uv tool run" => ("uv tool run", &["--from"], &["--with", "-w"]),
        "pipx run" => ("pipx run", &["--spec"], &["--with"]),
        _ => return Vec::new(),
    };
    let eco = manager_eco(manager).expect("recognized launcher ecosystem");
    let registry = if eco == Ecosystem::Npm {
        Registry::Npm
    } else {
        Registry::PyPi
    };
    let mut private = prefix_private || env.private(eco);
    let mut sources = Vec::new();
    let mut extras = Vec::new();
    let mut positional = None;
    let mut args = args.iter().peekable();
    while let Some(arg) = args.next() {
        if arg == "--" {
            positional = args.next();
            break;
        }
        if !arg.starts_with('-') {
            positional = Some(arg);
            break;
        }
        let (flag, inline) = flag_value(arg);
        let value = if inline.is_none()
            && (source.contains(&flag) || extra.contains(&flag) || takes_value(manager, flag))
            && args.peek().is_some_and(|next| next.as_str() != "--")
        {
            args.next().map(String::as_str)
        } else {
            inline
        };
        if source.contains(&flag) {
            sources.extend(value);
        }
        if extra.contains(&flag) {
            extras.extend(value);
        }
        private |= registry_option(eco, flag, value);
    }
    if sources.is_empty() {
        sources.extend(positional.map(String::as_str));
    }
    sources
        .into_iter()
        .chain(extras)
        .map(|spec| {
            (
                Launch {
                    launcher: label,
                    registry,
                    spec: spec.to_owned(),
                },
                private,
            )
        })
        .collect()
}

pub(super) fn packages(command: &str, args: &[String]) -> (Vec<(Launch, bool)>, bool) {
    let mut found = Vec::new();
    let mut limited = false;
    let exhausted = visit(command, args, &mut |manager, args, env| {
        for item in launcher_specs(manager, args, env) {
            if found.len() == MAX_ARGS {
                limited = true;
                break;
            }
            found.push(item);
        }
    });
    (found, limited || exhausted)
}

pub fn launcher_package(command: &str, args: &[String]) -> Option<Launch> {
    packages(command, args)
        .0
        .into_iter()
        .next()
        .map(|(launch, _)| launch)
}
