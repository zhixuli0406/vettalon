# Historical MCP static benchmark

The Dev-3 manifest pins 18 historical pre/post revision pairs across 14 repositories. It combines the 12 Dev-2 cases with six cases promoted after the Holdout-2 evaluation. Holdout-3 remains a separate frozen split. A locator records an advisory, CWE, relative path and line. The GitHub Advisory Database supplies advisory metadata under CC BY 4.0. The manifest and runner contain no upstream source or exploit inputs.

## Run offline

Prepare snapshot trees separately under `CACHE/<owner>/<repo>/<40-character SHA>/`. Export exactly the pinned commit, write its full SHA followed by a newline to `.vettalon-revision`, and remove write permissions from the snapshot. Use a private cache outside this repository. Both scopes, the subpackage and complete checkout, must exist.

Build the production CLI and metadata adapter with the locked workspace:

```sh
cargo build --release --locked --jobs 4 -p vettalon --bin vettalon --example ast_slice_oracle
python3 benchmarks/historical-mcp/run.py --cache-dir "$CACHE" \
  --vettalon target/release/vettalon --oracle target/release/examples/ast_slice_oracle
```

On macOS the runner applies a network-denying `sandbox-exec` policy to each child. If the parent already has that policy, pass `--inherited-sandbox`. A trusted platform-specific isolation command can be supplied with `--no-network-wrapper`. The runner starts with a private home and an empty tool path. It sets `VETTALON_SCAN_PATH_ONLY=1` to disable fallback scanner lookup in host tool directories. Supply `--semgrep-bin` and `--semgrep-sha256` together to enable a pinned Semgrep binary in the second lane. The runner validates which scanner engines actually ran.

Each Quick, Shadow, and Strict measurement runs the CLI once and writes a transient private report. The adapter projects metadata from that same report and computes its expected exit under the production policy. Both executables must report the same version. The Oracle takes `{"file":"relative/path.py","line":12,"cwe":"CWE-22"}` on standard input and invokes the production AST analyzer directly. Its JSON omits source text and call-chain symbols.

Each lane reports source coverage separately from the engine status and exit code. Partial syntax coverage includes the number of unparsed files. A failed post Strict lane retains the post Quick and Shadow evidence and reports the failure stage and unknown residual counts.

The four columns cover the built-in channel, the optional Semgrep channel, the Oracle classification transition, and post-patch residuals and completeness. For the Oracle, Pair-Pass requires corroboration at every pre-patch locator and guarded/benign results at every post-patch locator. For a declared deletion, Pair-Pass requires pre corroboration, independently verified deletion, and a complete post Strict run with exit zero and no affected-range findings. A guarded location can still have a static candidate. The table reports known gaps and metadata-only totals by scope and repository. A candidate match uses the reviewed file, line, and CWE family. The measurement concerns these fixed snapshots and has no live execution phase.

## Scoring checks

A locator is an exact file, line, and CWE-family match. Quick's headline requires
one finding per expected locator and a complete engine run. The any-locator count remains
available for comparisons with earlier results. The pinned Semgrep lane credits
Semgrep findings and merged findings with Semgrep provenance, and also shows
the combined finding count.

A declared Python symbol deletion requires a structured predicate in the
manifest. The runner parses the pinned, read-only files and checks the pre
symbol and locator calls, checks for symbol or call survival after the change,
and checks the post Strict report for findings in the mapped affected range.
Unverified deletion predicates leave the case unevaluated.

Run the local harness regressions with
`python3 -B -m unittest discover -s benchmarks/historical-mcp -p 'test_*.py'`.
