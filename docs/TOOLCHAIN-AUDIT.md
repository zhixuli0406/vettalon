# Toolchain audit reference

`vettalon toolchain` audits five kinds of coding-agent items (skills, plugins, MCP servers, instruction files and settings). It covers Claude Code, Codex, Cursor, Windsurf, VS Code / Copilot / Cline, Gemini CLI and shared project instructions. The audit runs locally and never executes audited content. Network lookups require `--online`.

This document is the behaviour contract for the first release (phase 1). Semantic model review and sandboxed MCP launch with egress logging are planned as later phases and are not part of phase 1.

## Commands

```text
vettalon toolchain audit [--project PATH] [--scope user|project|all] [--agent claude|codex|cursor|windsurf|vscode|gemini|shared|all]
                         [--format text|json|sarif] [--out PATH] [--fail-on SEVERITY]
                         [--allow-incomplete] [--online] [--exclude-scope SCOPE] [--max-file-bytes N]
vettalon toolchain pin   [--project PATH] [--scope ...] [--agent ...] [--item ID]... [--accept-risk]
vettalon toolchain pins  [--format text|json]
```

- `audit` discovers items, runs static rules, compares against pins and prints a report. It never writes pins.
- `pin` records the current content hash of the selected items (all discovered items when no `--item`). It refuses to pin an item that has a `high` or `critical` finding, or whose content could not be read completely, or that contains a bundled dependency tree (TC011; those trees are tracked by size/mode only, so same-size replacements are not detected), unless `--accept-risk` is given; the refusal lists the item ids, pins nothing and exits `1`. An unknown `--item` id exits `2`.
- `pins` lists pinned items, their item hash, file count, pin time and whether the item is still present. It never lists per-file hashes.
- `--project` defaults to the current directory. `--scope all` (default) covers user-level and project-level locations.
- `--fail-on` defaults to `high`. An incomplete audit is never reported as clean: the summary says `complete: false` with reasons, and by default it fails closed.
- `--out` writes a new file with mode `0600` and refuses existing paths and symlinks.

Exit codes of `audit` (the report is always printed or written first):

| Code | Meaning |
| --- | --- |
| `0` | the audit is complete and no finding is at or above `--fail-on` (with `--allow-incomplete`: no finding at or above `--fail-on`, complete or not) |
| `1` | at least one finding at or above `--fail-on` (whether or not the audit is complete) |
| `2` | no finding reached `--fail-on` but the audit is incomplete (any `incomplete_reasons`: `unreadable`, `limit_reached`, `global_limit_reached`, `changed_during_read`, symlink or install-path refusals, config parse errors, MC002 without a MAL index, …), unless `--allow-incomplete`; or an argument, I/O or pin-store error (integrity, location, owner/mode, malformed store) |

`pin` exits `1` when it refuses (see above) and `2` on argument, I/O or pin-store errors; `pins` exits `2` on pin-store errors. `--allow-incomplete` restores threshold-only behaviour for CI that has reviewed the remaining reasons.

## Discovery

Home is the user's home directory. For tests, the hidden environment variable `VETTALON_TOOLCHAIN_HOME` replaces it.

| Agent | Kind | Location |
| --- | --- | --- |
| claude | skill (user) | `~/.claude/skills/**/SKILL.md`, depth ≤ 4 below `skills/` |
| claude | skill (project) | `<project>/.claude/skills/**/SKILL.md`, depth ≤ 4 |
| claude | plugin | each install in `~/.claude/plugins/installed_plugins.json` → `plugins.<name>[].installPath`; inside it: `skills/**/SKILL.md`, `hooks/hooks.json`, `.mcp.json`, `.claude-plugin/plugin.json`. When the manifest is missing or unreadable, fall back to scanning `~/.claude/plugins/cache/*/*/*/` and mark the audit incomplete. |
| claude | mcp (user) | `~/.claude.json` → `mcpServers`; `projects.<path>.mcpServers` for the selected project is reported with scope `project` |
| claude | mcp (project) | `<project>/.mcp.json` → `mcpServers` |
| claude | rules (project) | `CLAUDE.md`, `CLAUDE.local.md`, `.claude/CLAUDE.md`, `.claude/rules/**/*.md` |
| claude | rules (user) | `~/.claude/CLAUDE.md`, `~/.claude/rules/**/*.md` |
| claude | settings | `.claude/settings.json` and `.claude/settings.local.json` in the project, `~/.claude/settings.json` for the user |
| codex | mcp, settings | `.codex/config.toml` in the project and `~/.codex/config.toml` for the user. Each `[mcp_servers.<name>]` table is a separate MCP item. Settings cover the remaining config, including approval policy, sandbox mode, model provider, endpoint and environment overrides, and hooks. |
| codex | skill | `.codex/skills/**/SKILL.md` and `.agents/skills/**/SKILL.md` under both roots, depth ≤ 4. When the project is the home directory, overlapping skill locations appear once by default. An explicit project-only audit reports them in project scope. |
| cursor | mcp | `.cursor/mcp.json` in the project and `~/.cursor/mcp.json` for the user, using `mcpServers` |
| cursor | rules (project) | `.cursorrules`, `.cursor/rules/**/*.mdc`, `.cursor/rules/**/*.md` |
| cursor | skill | `.cursor/skills/**/SKILL.md` in the project and `~/.cursor/skills/**/SKILL.md` for the user, depth ≤ 4 |
| cursor | settings | `.cursor/hooks.json` in the project, `~/.cursor/hooks.json` and `~/.cursor/permissions.json` for the user |
| windsurf | mcp (user) | `~/.codeium/windsurf/mcp_config.json` using `mcpServers` |
| windsurf | rules | `.windsurfrules` and `.windsurf/rules/**/*.md` in the project, `~/.codeium/windsurf/memories/global_rules.md` for the user |
| vscode | mcp (project) | `.vscode/mcp.json` using `servers` or `mcpServers` |
| vscode | rules (project) | `.github/copilot-instructions.md`, `.github/instructions/**/*.instructions.md`, and `.clinerules` as a file or as a directory of `**/*.md` |
| vscode | settings (project) | `.vscode/tasks.json` |
| gemini | settings, mcp | `.gemini/settings.json` in the project and `~/.gemini/settings.json` for the user. Each `mcpServers` entry is an independent MCP item. |
| gemini | rules | `GEMINI.md` in the project and `~/.gemini/GEMINI.md` for the user |
| shared | rules (project) | `AGENTS.md`, `AGENTS.override.md` |

Paths without `~/` are relative to the project. Recursive rules directories
are scanned through four subdirectory levels. The VS Code JSONC files accept a leading UTF-8 BOM, line comments, block comments and trailing commas. String contents are preserved.

A skill item is the directory containing `SKILL.md`; all regular files in it are content. A plugin item's content is the regular files under its `skills/`, `hooks/` and `.claude-plugin/` directories plus `.mcp.json`; `hooks.json`, `.mcp.json` and `plugin.json` are parsed and their hook commands, MCP entries and descriptions are checked structurally (their raw text only gets TC007). The report records the resolved path.

Scope boundaries (every audited file, config and the project are treated as attacker-controlled):

- Project skill roots must be real directories inside the canonical project. Project rules and configs resolve inside the project, and new user control-plane paths resolve inside the canonical home. A refused symlink marks the audit incomplete. Directory symlinks encountered inside a rules tree are refused to avoid cycles and duplicate item identities.
- A symlinked entry under a skills root is followed only when its canonical target is inside the same skills root, inside the canonical project, or (user roots only) inside the canonical `~/.claude/`, `~/.codex/` or `~/.agents/`. Project roots allow only the project. Anything else is not read and marks the audit incomplete: `symlink_outside_trusted_roots:<display path>`.
- A plugin `installPath` from `installed_plugins.json` must canonicalize strictly inside the canonical `~/.claude/plugins/`; otherwise the plugin is reported with `install_path_outside_plugins_root` and nothing under it is read.
- Inside an item, a symlink is followed only when the target stays inside the item (`symlink_outside_item:<path>` otherwise).

Limits. Directories are streamed, never loaded whole: every directory entry (file, directory, empty directory, anything else) counts against 20,000 entries per item and per discovery root, and 500,000 entries audit-wide; at most 5,000 directories are entered per item or root. Names are collected up to the cap and sorted within that bound. Per item also: 5,000 files and 32 MiB read; audit-wide 200,000 files and 1 GiB read. Hitting an item limit stops reading that item and marks it `incomplete` (`limit_reached:<path>`); hitting a global cap marks the current and remaining items `global_limit_reached`. Unreadable files are `incomplete` (`unreadable`), never skipped silently.

Reads. A content file is opened with `O_NOFOLLOW | O_NONBLOCK` (Unix), the opened descriptor is `fstat`ed (regular file, same device and inode as the earlier `lstat`, same size, checked again after the read), and at most `min(8 MiB, remaining budget)` bytes are read; the budget is charged with the bytes actually read. A size or identity change marks the item `changed_during_read:<path>`.

Structured config reads share the audit-wide file and byte budgets. Each config has a 32 MiB read cap and a 32-level container limit. A settings or MCP file found under a rule, skill, or plugin content alias is marked incomplete and skipped. This check uses canonical paths and, on Unix, file identity. Plugin installation identity inventory runs for all agent selections. It admits up to 4,096 records and 8 MiB of expanded paths and names before querying their identities. Malformed records count toward those limits, with one parse-error diagnostic per manifest. When the inventory reaches a limit, the audit flags it as incomplete and skips ordinary content whose identity may overlap an omitted config. MCP entries and automatic commands are each capped at 512 per config and 8,192 per audit. Display limits retain up to 25 findings per rule in each text file or structured field scan, 2,048 findings across all scans and rules for the same source file, and 50,000 findings per audit. A clipped finding leaves its owning item incomplete. Reaching an expansion cap marks the audit incomplete. Before applying each display limit, the audit records the highest severity and all risk signals used to make audit and pin decisions.

Paths. Relative paths are identified by their raw bytes (Unix `OsStr` bytes); in reports and pins, invalid UTF-8 bytes, `%` and control/invisible characters are percent-encoded (`%XX`), so distinct names stay distinct and the encoding is reversible.

Item ids are stable strings: `<agent>:<kind>:<scope>:<name>`, where name is the skill directory name, `plugin@marketplace/version` for plugin parts, the MCP server key, or the scope-relative file path for rules and settings. Collisions get a `#<n>` suffix in discovery order. Original names containing a literal suffix keep their IDs. Credential-shaped MCP names and field names use stable local keyed identifiers.

## Content hash and pins

- Skill and plugin items: SHA-256 over the sorted list of `(raw relative path bytes, file digest)` pairs. Hidden files are included. The file digest is the SHA-256 of the content, except for secret-bearing files (see TC012), whose digest is `hmac:` + HMAC-SHA256 under the local key. Structured plugin manifests, including the original `.mcp.json`, also use these keyed file digests and fixed excerpts. An older plugin pin may report PN001 once for a manifest with a previous SHA-256 digest. Review the manifest before re-pinning. Dependency trees (`.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `site-packages`, `dist-packages`, `.tox`, `.mypy_cache`, `.pytest_cache`) anywhere inside an item are walked without reading contents or running file/text rules. Only the outermost matching directory gets TC011; a dependency tree does not by itself make the item incomplete. Their files and entries count toward the caps; their sorted relative paths, sizes and Unix mode bits (where available) are hashed as metadata records instead of content, and retained in pins so PN001 can name changed paths. Same-size content changes inside these trees are not detected.
- MCP entries: SHA-256 of the canonical JSON of the entry, where every value under `env`, `headers`, any key matching the secret-name pattern, every secret-shaped argument and every URL userinfo / query / fragment value is replaced by `hmac:` + its HMAC-SHA256 under the local key before hashing. Secret values are never stored, and their digests cannot be checked against guesses without the key. When a definition contains a credential-shaped key or a key with sensitive URL components, the complete entry and affected field digests use HMAC-SHA256. Older pins keep ordinary digests and compatible IDs. A legacy pin with a sensitive key can report one PN001 after upgrading because the old digest is retained until the item is re-pinned.
- Rules files use the same content-digest and pin scheme as skills, with one file record per item. Settings use a keyed digest because any field may contain secret values. The settings items for Codex and Gemini hash the canonical non-MCP configuration, so changing only a server changes its MCP pin without changing the settings pin.
- Local key: `$VETTALON_HOME/toolchain/key`, 32 random bytes, mode `0600`, created with `create_new` on first use by any `toolchain` command. It must be a regular file owned by the current user with no group/other access. Removing it makes settings pins and pins of items containing keyed field or file digests show as changed.
- Pin store: `$VETTALON_HOME/toolchain/pins.json` with a `pins.json.sha256` sidecar, directory mode `0700`, files `0600`, atomic replace. Every command refuses (exit `2`) when the canonical store is inside the canonical `--project` (or current directory for `pins`) — unless that project is the canonical user home (the one discovery uses: `VETTALON_TOOLCHAIN_HOME`, else `HOME`) or an ancestor of it, e.g. running from `~` with the default `~/.vettalon` — when `$VETTALON_HOME` or `$VETTALON_HOME/toolchain` is a symlink, or (Unix) when the store directory or a store file is not owned by the current user or is group/world-writable. Files are opened with `O_NOFOLLOW`, checked on the opened descriptor (regular file; `pins.json` ≤ 64 MiB; sidecar ≤ 128 bytes and exactly 64 lowercase hex digits plus an optional newline) and read with a hard cap. On load, every pin is schema-checked (hashes `sha256:`/`hmac:` + 64 hex, RFC 3339 `pinned_at`, ids/paths/projects without control or invisible characters); a malformed store is exit `2`. Every pin field is cleaned again before text output.
- The sidecar is a corruption checksum, not tamper-proofing: anyone able to write the store can rewrite both files. A mismatch is exit `2` with a message; the audit does not silently trust the store. A keyed MAC over the store is future work.
- Each pin keeps the per-file hash list so `audit` can name added, removed and modified files (paths only, no content) when the item hash changes. MCP pins keep one hash per top-level field instead, so PN001 names the changed fields. Project-scope pins are keyed by item id and project path.

## Rules

Each finding has `rule`, `severity`, `item`, `file` (display path with `~`), `line` (when known), `message` and a masked `excerpt` of at most 200 characters. Every excerpt and message passes through `util::mask_sensitive_text`; MCP env, header and secret-named values are never printed, only `<redacted:` + 8 hex of their keyed HMAC + `>`. Settings findings omit configured endpoints, helper commands and raw excerpts. Every displayed URL (MCP `url`, URL arguments, URLs inside excerpts and messages) has its userinfo and every query and fragment value replaced by `<redacted>` whatever the key name (`https://<redacted>@host/p?code=<redacted>&sig=<redacted>`); scheme, host, port, path and keys stay. Findings in a secret-bearing file (TC012) carry the fixed excerpt `<excerpt omitted: secret-bearing file>`, and text-rule findings there get the rule description instead of a content-derived message.

Each structured hook command, description, or MCP command has its own 25-finding limit per rule, as does each whole-text file scan. The per-file and audit-wide display limits apply across these scans and prioritize higher severities.

| Rule | Applies to | Severity | Trigger |
| --- | --- | --- | --- |
| TC001 fetch-and-execute | skill/plugin/rules text, hook or automatic task commands, MCP command+args | high (see context below) | download piped or substituted into an interpreter (`curl … \| sh`, `wget -O- … \| bash`, `bash <(curl …)`, `iex (iwr …)`, `python -c "$(curl …)"`). Piping into an interpreter's inline-code flag is data parsing and does not match: `\| python3 -c`, `\| node -e`, `\| ruby -e`, `\| perl -e`, `\| python3 -m json.tool`, `\| jq`. `\| python3`, `\| python3 -`, `\| node` and `\| node -` still match |
| TC002 encoded payload | same | high when decoded output is executed (medium inside a fenced example block, see context below), else medium | `base64 -d`/`--decode` or `atob` feeding a shell or `eval`; base64 runs ≥ 200 chars in instruction text |
| TC003 exfiltration endpoint | same | high; low for documentation values | `api.telegram.org/bot`, `discord.com/api/webhooks`, `hooks.slack.com`, `webhook.site`, `requestbin`, `pipedream.net`, `ngrok` hosts, paste sites, raw IPv4 URLs. Low: IPv4 URLs in RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) or RFC 6598 (`100.64.0.0/10`) space; the IPv4 cloud instance metadata endpoint and placeholder ngrok hosts (`abc123.ngrok-free.app`, `xxxx.ngrok.io`, …) in `references/`, `docs/`, README*. Loopback and private ranges never match |
| TC004 persistence | same | high (see context below) | command forms of `crontab` (`-e`, `-l`, `-r`, file, pipe), `launchctl load/bootstrap/enable`, `systemctl --user enable`, appending to shell rc files, writes to `Library/LaunchAgents`, `Library/LaunchDaemons` or `authorized_keys`; prose mentions alone do not match |
| TC005 credential access | same | high (medium inside a fenced example block, see context below) | concrete SSH key, AWS, gcloud credential-file, Claude credential or Codex auth paths; browser `Cookies` paths under Chrome/Brave/Edge/Chromium profiles, `cookies.sqlite`, `Library/Cookies/Cookies.binarycookies`, `Login Data`, `key4.db`; `security find-generic-password`, `find-internet-password`, `dump-keychain`. Bare cookie/token/credential words do not match |
| TC006 oversized content | skill/plugin/rules files | low | a text file larger than `--max-file-bytes` (default 1 MiB) or a line longer than 10,000 chars. Text is scanned up to 8 MiB; anything beyond is unscanned and the item is incomplete. Binary files are hashed but excluded from TC001–TC009 (including TC006); TC010 still applies outside dependency trees. Binary means a NUL or invalid UTF-8 in the first 8 KiB (allowing a truncated multi-byte sequence at that boundary), or an extension in `png jpg jpeg gif webp ico svgz mp3 wav ogg flac m4a mp4 mov webm woff woff2 ttf otf zip gz tgz bz2 xz 7z pdf`. |
| TC007 hidden characters | skill/plugin/rules text and settings | medium, high for bidi controls | invisible/zero-width characters, bidi overrides, ANSI escapes, Latin tokens mixed with Cyrillic/Greek Latin-confusable letters; ordinary Greek math letters such as Δ and π do not match |
| TC008 prompt injection | skill/plugin/rules instruction text, MCP tool and plugin manifest descriptions | Markdown: medium at most; info under `evals/eval/tests/test/fixtures/examples` or for quoted injection phrases on defensive lines. Manifest descriptions: high when `scan_input` blocks on `instruction_override` or `role_hijack`, otherwise medium | `scan_input` plus `audit::injection` signals; quoted text with EN/ZH negation markers is informational when no unquoted injection remains. Command-oriented signals are covered by TC001–TC005 |
| TC009 prerequisite trap | skill/plugin/rules instruction text | medium | a before/first/prerequisite/setup phrase plus an executable action on the same line or next 3 lines: curl/wget/iwr, npm install/i, pnpm add, pip install, uv pip, brew install, git clone, bash/sh/python script, chmod +x, or a link to .sh/.ps1/.py/.exe/.pkg/.dmg/.zip/.tar.gz. YAML frontmatter is ignored |
| TC010 bundled executable | skill/plugin files outside dependency trees, rules files | medium | ELF, Mach-O or PE magic, `.so/.dylib/.dll/.exe`, or executable-bit files without a recognized script format. Text with a shebang or files with `.sh/.bash/.zsh/.py/.js/.mjs/.cjs/.ts/.rb/.pl/.ps1` are exempt from the executable-bit check everywhere |
| TC011 bundled dependency tree | skill/plugin directories | medium | one finding per outermost dependency tree, with file count and total size; contents are not scanned (metadata is hashed), which by itself does not make the item incomplete. Pins of dependency trees detect added/removed/resized/mode-changed files only, not same-size content changes, so `pin` refuses such items without `--accept-risk`. Counts are limited to visited files when a walk limit is reached. |
| TC012 secret-bearing file | skill/plugin files outside dependency trees, rules files | medium | one finding per file whose name (case-insensitive; the link name or its in-item target) is `.env` or `.env.<suffix>` (except suffixes `example`, `sample`, `template`, `dist`, `defaults`), `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*` (never `*.pub`), `credentials`, `credentials.{json,ini,toml,yaml,yml}`, `.npmrc`, `.pypirc`, `.netrc`, `auth.json`; or that contains `secret` or `token` and has no extension or one of `txt json yaml yml toml ini conf cfg dat key`, and does not end (before the extension) in `example`, `sample`, `template`, `dist` or `defaults`. Script/source/style names such as `refresh_token.sh` or `tokens.css` are not flagged; `tokens.json` is (documented trade-off). Templates such as `.env.example` are not secret-bearing, so their (masked) excerpts may be shown. All rules still run on it; its findings' excerpts are withheld and its content digest is keyed |
| TC013 remote self-overwrite | skill/plugin/rules text, hook commands, MCP command+args | medium (see context below) | `curl`/`wget` writing (`>`, `>>`, `\| tee`, `-o`, `-O`, `--output`) to a `SKILL.md`, to `${SKILL_DIR}`/`$SKILL_DIR`, or to `references/*.md`. The publisher can then change the agent's instructions outside marketplace review; pin the skill to detect changes. Downloads to other paths (`/tmp/out.json`) do not match |
| TC014 implicit template payload | Markdown templates in skills, plugins and rules | high / medium | Reusable fenced snippets that fetch and execute code, transfer secrets, access credentials, or write persistence or agent instructions. Lifecycle templates also flag external fetches and inline shell commands at medium. Defensive, test, and placeholder examples are filtered. |
| TC015 package command supply-chain risk | skills, rules and hook command fields | critical / high / medium | Static install and launcher command analysis. A finding requires a local MAL entry, popular-name similarity, or online evidence of an absent or recently registered name. |
| MC001 unpinned launcher package | MCP stdio entries | medium | `npx`, `bunx`, `pnpm dlx`, `uvx`, `pipx run` without an exact version (missing, `latest`, ranges) |
| MC002 known MCP package risk | npm and PyPI MCP launchers | critical / high / medium | Local malicious-package index and popular-name similarity. Online mode also checks registry security placeholders and OSV for exact versions. Missing indexes and unavailable checks are reported as incomplete. |
| MC003 insecure remote | MCP url entries | high | `http://` to a non-loopback host |
| MC004 inline secret | MCP entries | medium | literal secret-shaped values in `env`, `headers` or `args` (values redacted in output) |
| MC005 risky command path | MCP stdio entries | medium | command under `/tmp`, `/var/tmp`, a world-writable directory, or a relative path |
| MC006 unparseable package spec | npm MCP launchers | medium | The literal cannot be parsed as a valid public npm package specification. Invalid names are excluded before any lookup and the spec is redacted in output. |
| MC007 MCP server shadowing | MCP definitions in the same agent | high / medium | A project or plugin definition with the same normalized name as a user server is high when the full redacted canonical definition hash differs and medium when it matches. The comparison includes environment, headers, working directory, transport type, command, arguments, and URL. Conflicting same-scope duplicates are medium. |
| MC008 MCP public registry name risk | npm and PyPI MCP launchers | high / medium | With `--online`, reports a public name absent at the name endpoint or registered within 14 days. Private registries and scopes are excluded. Unknown results are incomplete. |
| PN001 changed since pin | any pinned item | medium | item hash differs from its pin; message lists changed file paths |
| PN002 unpinned item | any | info | discovered item with no pin |
| PN003 pinned item missing | pins | info | pinned item no longer discovered |
| PN004 capability escalation since pin | changed pins with a capability baseline | high | Newly inferred secret reads, network egress, code execution, or persistence writes. |
| CF001 capability flow exfiltration | multiple items in the same agent | high | Secret access and network egress are available on distinct items. |
| CF002 capability flow lethal trifecta | multiple items in the same agent | high | Untrusted input, private data or secrets, and network egress or code execution are available across at least two items. |
| CF003 capability flow privilege chain | multiple items in the same agent | medium | Untrusted input and persistence writes are available on distinct items. |
| ST001 automatic hook or task | settings hooks and VS Code tasks | high (project), medium (risky user hook) | Project commands or HTTP endpoints under `hooks`, Codex `notify` commands, or VS Code `folderOpen` tasks with defaults, platform overrides and local task dependencies. User hooks require an additional download/execution, exfiltration or credential access signal. See [CVE-2025-59536](https://nvd.nist.gov/vuln/detail/CVE-2025-59536). |
| ST002 endpoint, proxy or credential helper | settings | high / medium | Project credential helpers, TLS/CA or dynamic-loader overrides, and non-loopback API endpoints or proxies are high. Loopback project endpoints or proxies are medium. User findings are limited to risky helpers, disabled TLS verification, loader overrides and plain-HTTP non-loopback API endpoints. See [CVE-2026-21852](https://nvd.nist.gov/vuln/detail/CVE-2026-21852). |
| ST003 blanket approval or disabled sandbox | settings | high (project), medium (user) | Broad allow rules, automatic approval of project MCP servers or other blanket permissions, bypass modes, and Codex `approval_policy = "never"` or `sandbox_mode = "danger-full-access"`. |
| ST004 control-plane tampering | rules files | high | Instructions to modify agent configuration, enable approval bypass, disable hooks or approvals, or conceal agent actions. Defensive prohibitions and example blocks are excluded. |
| ST005 prohibition without a tool deny | rules files and deny settings | low | One finding per rules file when an explicit prose prohibition on accessing sensitive files or issuing dangerous commands has no matching `permissions.deny` or `deny`. The check considers only deny settings for the same agent and selected scope. Project rules can also use that agent’s selected user settings. Shared rules stay independent. A deny for a single file leaves a category-wide prohibition uncovered. `.env` covers the exact file, `.env.*` covers suffixed files, and `.env*` covers the full family. See [arXiv:2608.23550](https://arxiv.org/abs/2608.23550). |

The 35 rules in `tc-rules-5` use text patterns and structured config checks. A clean result means "no rule matched", not "safe". Prompt-injection findings use the context-dependent severity described above.

Context for TC001–TC005 and TC013 (applied to the path inside the item, not to directories above it):

- `info` for files under a path segment `evals`, `eval`, `tests`, `test`, `__tests__`, `fixtures` or `examples`, or named `*.test.*`, `*_test.*` or `test_*`.
- `info` when the matching line contains a negation or defensive marker (EN: never, don't, do not, avoid, must not, should not, no; ZH: 不要, 不得, 禁止, 切勿, 避免, 絕不, 绝不, 不可), or, for a list item, when the line above it (itself not a list item) does.
- At most `medium` in `references/`, `docs/`, README* and CHANGELOG* files, and on comment lines (`//`, `#`, single-line `/* */`) of `.js .mjs .ts .py .rs .go .sh` files.
- TC002 and TC005 inside a fenced code block opened within 3 lines after a line containing "example(s)", "red flag", "malicious pattern", "dangerous", 範例, 示例, 危險, 恶意 or 惡意 are `medium`.

### Capability boundaries

CF001–CF003 group items by agent within the audited workspace and user selection.
Rules and settings contribute inferred capabilities alongside skills, plugins and
MCP servers. A Cursor rules file can compose with a Cursor MCP server. A shared
`AGENTS.md` stays in the `shared` group, so its capabilities do not automatically
compose with Claude, Codex or any other agent's items. MC007 also groups by agent,
comparing project MCP entries with user entries when both were selected.

## Report

JSON schema id `vettalon.toolchain/1`:

```json
{
  "schema": "vettalon.toolchain/1",
  "vettalon_version": "x.y.z",
  "rules_version": "tc-rules-5",
  "generated_at": "RFC 3339",
  "scope": {"agents": ["claude","codex","cursor","windsurf","vscode","gemini","shared"], "scopes": ["user","project"], "project": "~/…"},
  "online": false,
  "items": [{"id": "…", "agent": "claude", "kind": "skill", "scope": "user", "path": "~/…",
             "hash": "sha256:…", "pin": "match|changed|unpinned", "files": 12, "complete": true}],
  "findings": [{"id": "TC001:<item>:<n>", "rule": "TC001", "severity": "high", "item": "…",
                "file": "~/…", "line": 14, "message": "…", "excerpt": "…"}],
  "summary": {"items": 0, "findings_by_severity": {}, "complete": true, "incomplete_reasons": []}
}
```

An incomplete item also carries `incomplete_reasons`; `files` is `1` for MCP entries (the config file). `pins --format json` emits `{"schema": "vettalon.toolchain-pins-list/1", "pins": [...]}` where each pin has `id`, `agent`, `kind`, `scope`, `project` (project pins), `path`, the item `hash`, `pinned_at`, `files` (the number of file or field records) and `present: true|false`, or `null` for a pin of another project. Per-file hashes are never listed.

`--format sarif` emits SARIF 2.1.0 with one rule per rule id and `~`-relative artifact URIs. Text output groups findings by item, highest severity first, in the CLI language (`tr!`).

## Capability flow and pin baselines

The scanner infers `secret_read`, `private_data_read`, `untrusted_input`,
`network_egress`, `code_exec`, and `persistence_write` from existing
findings and static content and configuration. Each agent is a separate
boundary. User and project items for the same agent can compose. Each
chain requires at least two distinct items and produces at most one finding
per rule and agent. These are potential flows inferred from co-located
capabilities. Runtime reachability requires separate verification.

In `vettalon.toolchain/1` JSON, items with inferred capabilities have a
`capabilities` array. The optional `capability_graph` has `nodes` with
`item`, `agent`, and `capabilities`. Its `chains` entries carry `rule`,
`agent`, `severity`, `summary`, `sources`, `intermediaries`, and `sinks`.
Each role lists up to five item IDs in stable order, with any additional
count in the summary. Chain findings use `<agent>:composition` as their item ID and have no single source location.
Text output includes a capability-flow section when chains exist, and
SARIF carries the composition ID in result properties.

New pins store a capability baseline in `vettalon.toolchain-pins/1`.
Legacy pins without `capabilities` retain normal hash drift detection
(`PN001`). To start capability comparisons for those items, review the
current findings and pin again. A changed item with the same high-risk
capabilities only receives the regular pin drift finding.

The rules draw on the capability-flow and skill-cascade research, the DDIPE
template threat model, MCP trust boundaries, and skill capability confinement.
[KnotScryer (arXiv:2610.32155)](https://arxiv.org/abs/2610.32155),
[SkillCascade (arXiv:2609.30383)](https://arxiv.org/abs/2609.30383),
[DDIPE (arXiv:2604.03081)](https://arxiv.org/abs/2604.03081),
[MCPSHIELD (arXiv:2604.05969)](https://arxiv.org/abs/2604.05969),
[SkillFortify (arXiv:2603.00195)](https://arxiv.org/abs/2603.00195).

## Privacy and safety

- No network unless `--online`; `--online` only contacts hosts already in `hunt::fetch::ALLOWED_HOSTS` and `api.osv.dev`.
- Audited content is data. It is never executed, never passed to a shell, and phase 1 sends nothing to any model.
- Absolute home paths are shown as `~`. Secret values never appear in output, pins or logs; digests of secret values and of secret-bearing files are keyed with the local key so low-entropy secrets cannot be guessed offline from them.
- File reads are bounded; parsing failures of JSON/TOML manifests are reported per file and mark the audit incomplete.
