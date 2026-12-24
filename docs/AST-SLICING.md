# Static JS/TS evidence

Use `vettalon scan <repository> --ast-slice --report audit.json --sarif audit.sarif`
on authorized source. Static AST Evidence helps review existing findings for
CWE-77/78 command argument flow and CWE-22 filesystem path flow. It is off by
default. Evidence-Backed Filtering runs in shadow mode and attaches evidence without changing findings, severity, or
VerifiedGate counts. Static evidence does not qualify as a verification receipt.

The inventory assigns each finding to evaluated, skipped, or incomplete. The
JSON `ast_slice` object records counts and per-finding evidence. SARIF records
counts under `runs[].properties.vettalon.ast_slice` and attaches each unit under
`results[].properties.vettalon_ast_slice`. Evidence shows an original source
path relative to the repository root, a one-based line and a zero-based byte
range with an exclusive end.

The analyzer parses `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`, `.jsx` and
`.tsx`. It follows statically resolvable relative imports, re-exports and
CommonJS references, including directory indexes and TypeScript substitution
for absent `.js` paths. It checks repository containment before reading.
Unresolved dynamic or ambiguous imports and resource exhaustion leave explicit
evidence gaps. An evaluated slice can still be inconclusive. The supported
sink patterns do not model runtime module loaders or general JavaScript control
flow and do not establish the behavior of symbolic links at filesystem sinks.

| Limit | Maximum |
| --- | --- |
| Bytes per file | 512 KiB |
| AST depth | 128 |
| Files per slice | 32 |
| Import edges from entry | 4 |
| Time per slice | 150 ms |
| Time across slices | 3 s |
| Cumulative bytes per scan | 16 MiB |

`--ast-slice-strict` implies `--ast-slice`. The scan emits the requested reports
before applying its exit code. For AST-enabled scans, precedence is:

1. `4` when the deep AI audit was unavailable and
   `--allow-incomplete` was omitted.
2. `2` for an incomplete VerifiedGate or for any incomplete unit in AST
   strict mode.
3. `1` when the policy, gate or severity threshold blocks the scan.
4. `0` when no configured exit condition applies.

`vettalon hunt` accepts the same AST flags. Any enabled child with incomplete
static evidence is accounted for as incomplete by the parent. Hunt strict mode returns 2 for that gap after writing its report.

The [clean-room benchmark](../benchmarks/tsjs-ast-slice/README.md) scores
tuning and frozen holdout separately. Its findings are synthetic locators.
Classification recall measures positive evidence against the ground truth.
Existing TP retention compares the positive locator's ID, severity, and status
in JSON and SARIF with slicing disabled and enabled.
Results measure coverage in those fixtures. Treat them as Audit-Supporting
Technical Evidence with the same review and authorization requirements as
the rest of the scan.
