# Static AST evidence in Vettalon 0.20.0

Use `vettalon scan <repository> --ast-slice --report audit.json --sarif audit.sarif`
on authorized source. Static AST Evidence helps review existing findings for
CWE-77/78 command argument flow and CWE-22 filesystem path flow. It is off by
default. Evidence-Backed Filtering runs in shadow mode and attaches evidence without changing findings, severity, or
VerifiedGate counts. Static evidence does not qualify as a verification receipt.

## Candidate discovery

Quick and Deep scans run the built-in `tree-sitter-static` engine over local
JS, TS, and Python source. It recognizes supported execution and path I/O
calls using same-file import and receiver bindings. JavaScript and TypeScript
discovery follows Node's imported `util.promisify` and up to two local
forwarding calls. Dynamic arguments are review candidates. The engine uses bundled grammars and runs without a
subprocess, network access, or a model call. It skips vendor trees, nested
clones, symlinks, Python stubs, and common build caches. The limits are 400,000
directory entries, 50,000 source files, 24 directory levels, 4 MiB per file,
192 MiB of source, 25,000 candidates, and a 45-second cooperative deadline.
When some files fail syntax parsing, the engine keeps findings from parseable
files and records skipped repository-relative paths in
`engines_run[].unparsed_files`. Quick reports partial parsing and continues
with its normal exit policy. By default, Strict fails closed with exit code
`2` when the engine reports any unparsed files.

When every scanned source file fails syntax parsing, or more than 128 files
fail parsing, the engine reports an error and clears its findings. An I/O
failure or exhausted scan limit also causes an engine error and clears its
findings. Engine errors are recorded in `engines_run[].parse_error`.

When Semgrep is available, its local bundled rules provide a second channel.
An exact call-span match with the same path, CWE family, and API family takes
the built-in ID and retains the Semgrep rule and original ID in evidence.
Calls on a line with multiple call nodes retain separate findings. Engine
counts represent each engine's output before consolidation. Saved findings,
triage decisions, and receipts remain tied to their original IDs. A
`--since-last` baseline created before the built-in engine triggers a full
scan on upgrade.

## Slice inventory

The inventory assigns each finding to evaluated, skipped, or incomplete. The
JSON `ast_slice` object records counts and per-finding evidence. SARIF records
counts under `runs[].properties.vettalon.ast_slice` and attaches each unit under
`results[].properties.vettalon_ast_slice`. Evidence shows an original source
path relative to the repository root, a one-based line and a zero-based byte
range with an exclusive end.

The analyzer parses `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`, `.jsx` and
`.tsx`. It checks regular-file containment for explicit relative JSON imports,
leaves their contents unread, and treats their bindings as opaque. It follows
statically resolvable relative code imports, re-exports and
CommonJS references, including directory indexes and TypeScript substitution
for absent `.js` paths. It checks repository containment before reading.
Package metadata imports that name a parent of the scan root remain opaque
and preclude a benign verdict. Configuration lookup stays inside the scan
root, and inheritance from an out-of-scope configuration leaves resolution
incomplete.
For the finding's JS/TS module, dynamic import checks cover module initialization
and functions reachable from the finding. Unresolved dynamic or ambiguous
imports within the slice and resource exhaustion leave explicit evidence gaps. An evaluated slice can still be inconclusive. The supported
sink patterns do not model runtime module loaders or general JavaScript control
flow and do not establish the behavior of symbolic links at filesystem sinks.

The JS/TS slice uses three resolution states for imported constructors. A
resolved local constructor adds its class, base classes, and re-exports to
the slice alongside other references to the module. Static runtime imports,
literal unshadowed CommonJS loads, and immutable aliases can be opaque external when the
supported resolution checks exclude repository-local files, path mappings,
workspace packages, package aliases, and links. Malformed or unsupported
resolution configuration, unproved member or computed targets, mutable or
shadowed bindings, and unproved local exports leave an unresolved constructor.
An external import can be the root of a static non-computed member chain.
`new Function` and `new Proxy` also leave the slice incomplete.

Opaque constructors leave their arguments in the analysis, including any
sinks that run during argument evaluation. When opaque construction can affect
a benign verdict, the verdict becomes inconclusive. Corroborated input-to-sink
flows retain their classification, including flows inside registered handlers.

## Python

Python support covers `.py`. The analyzer skips `.pyi` with
`unsupported_extension`. Python resolves only repository-local Python files
and ordinary packages. The slice checks intermediate package initializers for
ambiguity and syntax under the same budgets as terminal modules. Selected
package symbols expand relevant re-exports. External wildcard imports, dynamic package
attributes, and unresolved initializer effects can leave the slice incomplete.
An unconditional `from . import child` can bind the same local child module,
including an alias with the same name. Competing bindings and conditional
aliases remain unresolved. Top-level relative wildcard imports require a
resolved local source module, checked exports, and an acyclic dependency path.
JS/TS keeps its own resolver. Neither resolver follows
imports into the other language. Namespace packages, unresolved wildcard exports,
dynamic loaders, and runtime search paths provide no binding evidence.

Command patterns cover bound `os`, `subprocess`, and `asyncio` execution APIs. JS/TS discovery includes imported `cross-spawn` and `fs-extra` APIs. Python path evidence includes selected `os`, archive, image, workbook, and database APIs.
The slice tracks supported argument vectors, string interpolation and lexical
bindings under decorators, including linear local list appends and extensions.
JS/TS wrappers forward bounded literal commands, argument shapes and options.
A dynamic Git status operand requires a fixed subcommand and option terminator.
JS/TS process APIs and Python subprocess APIs can establish a benign candidate
when a known executable is named directly, an explicit argument vector is
provided, and supported options rule out shell dispatch or dynamically supplied
execution context. A compile-time command (or a JS/TS parameter constrained to a closed finite
safe-token allowlist) with constant arguments and supported constant options can
also be a benign candidate. Command strings, `shell: true` calls, and explicit
shell execution containing unvalidated runtime input remain unguarded, except
for the narrow `shlex.quote` POSIX shell form below with `shell=False` and
validated static options. The Node launcher also requires a proven HTTP(S) URL with safe
characters, including for literal URLs. File patterns cover built-in `open`, selected `pathlib` and
archive operations, `shutil`, and GitPython receivers with local provenance, including parameters
annotated with an imported repository type. The Git CLI add path model requires
a leading `--` option terminator to establish a guarded candidate. Constructing a Path
has no I/O effect.
A custom or unknown `open` callback leaves the path evidence inconclusive.

The candidate discovery rules above apply to Python. A finding's slice also
remains incomplete if it cannot parse a dependency.

Python method evidence follows up to two statically resolved method calls. It
uses a stable constructor field as a containment root when its initialization
proves the root and the class has no later writes to that field. Supported path
checks include raising validators, `relative_to`, and separator-aware
containment checks on normalized values. Multiple inheritance, unresolved
dispatch, and unproven constructor inputs leave evidence gaps.

Evidence is conservative around local shadowing, rebinding, closures,
interpolation, and argument splats. Supported wrappers bind explicit
arguments and defaults. A benign candidate requires evidence for every relevant
call on the finding line or in a followed wrapper. A corroborated input flow
takes precedence over the other classifications. The shell guard recognizes a narrow form of
`shlex.quote` in a single argument to an explicit POSIX shell.
Path guards require a dominating rejection on the same resolved value against
a stable base. Bounded local and imported helpers can supply a boolean
containment check or return the exact normalized path after rejecting an
out-of-bounds value. Guard summaries bind actual arguments, distinguish awaited
async calls, and accept private root lists when their initialization and read-only use are proven. Equality,
path-component checks, and separator-aware comparisons can establish that guard. Static evidence cannot establish Windows
`.cmd` argument reparsing or runtime symlink state between check and use.

| Limit | Maximum |
| --- | --- |
| Bytes per file | 512 KiB |
| Expanded Python import reference bytes per file | 512 KiB |
| AST depth | 128 |
| Files per slice | 32 |
| Import edges from entry | 4 |
| Time per slice | 150 ms |
| Time across slices | 15 s |
| Cumulative source bytes per scan, charged once per canonical path | 64 MiB |

`--ast-slice-strict` implies `--ast-slice`. The scan emits the requested reports
before applying its exit code. For AST-enabled scans, precedence is:

1. `4` when the deep AI audit was unavailable and
   `--allow-incomplete` was omitted.
2. `2` for an incomplete VerifiedGate or for any incomplete unit in AST
   strict mode. Built-in `tree-sitter-static` engine failures also return `2`
   in strict mode unless `--allow-incomplete` is set.
3. `1` when the policy, gate or severity threshold blocks the scan.
4. `0` when no configured exit condition applies.

`vettalon hunt` accepts the same AST flags. Any enabled child with incomplete
static evidence is accounted for as incomplete by the parent. Hunt strict mode returns `2` for that gap after writing its report. If a child deep AI audit was unavailable, exit `4` takes precedence.

The [JS/TS benchmark](../benchmarks/tsjs-ast-slice/README.md) and the
[Python benchmark](../benchmarks/py-ast-slice/README.md) score
tuning and frozen holdout separately. Its findings are synthetic locators.
Classification recall measures positive evidence against the ground truth.
Existing TP retention compares the positive locator's ID, severity, and status
in JSON and SARIF with slicing disabled and enabled.
Results measure coverage in those fixtures. Treat them as Audit-Supporting
Technical Evidence with the same review and authorization requirements as
the rest of the scan.
