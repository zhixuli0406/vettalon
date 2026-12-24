# Clean-room TS/JS static evidence benchmark

These original Apache-2.0 fixtures are parsed as text. The scorer never executes
a JavaScript or TypeScript fixture. Tuning and frozen holdout each contain 24
cases, with three positive and three benign cases in every combination of
CWE family (command or path) and scope (single- or cross-file).

The scorer models an upstream scanner by supplying one synthetic finding per
fixture. Ground truth is read in the scorer only. The production analyzer gets
a repository root, findings and bounds. A positive label requires
`corroborated_sink_flow` and a benign label requires
`guarded_or_benign_candidate`. Missing positive evidence counts as a false
negative. Missing benign evidence counts separately as an abstention, never
as a true negative. Classification recall uses the ground-truth positives.
Existing TP retention separately compares serialized JSON and SARIF before and
after slicing. A positive is preserved only when its ID, severity and status
are present and unchanged in both formats.

Run `CARGO_BUILD_JOBS=1 cargo test --locked -p vettalon --lib clean_room -- --nocapture`.
Boundary tests in the same module generate oversized files, deep syntax and
filesystem links at run time.

Results characterize these fixtures. They provide neither product-wide finding
recall nor a false-positive or false-negative guarantee.

The independent holdout was frozen on 2026-12-24 (Asia/Taipei). Its opaque
case IDs and randomized manifest order do not encode outcome or scope. The
holdout covers CWE-77, CWE-78 and CWE-22.

| Frozen content | SHA-256 |
| --- | --- |
| Holdout ground-truth JSON | 804ebf3c7918f8f9f5e33916fc3026a6579c9f310486f29eefef886ceaad3ce1 |
| Holdout tree | 575da819b8b5ce90a9754729b60ee7532be17691655d7febfefe892be8296545 |

The tree digest hashes the UTF-8 inventory of holdout files, including the
ground truth. Relative paths use `/` on every platform and sort by their UTF-8
bytes. Each SHA-256 checksum line ends with LF. Keep the fixture files in UTF-8
with LF line endings. Before checking out the fixtures, set Git's
`core.autocrlf=false` and `core.eol=lf` to preserve their frozen bytes.
The test rejects a file that is byte-identical across the two sets.
