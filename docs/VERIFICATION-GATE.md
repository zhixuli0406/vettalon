# Evidence-Backed Filtering in CI

The gate reads an existing audit report and local verification evidence. It evaluates the records offline, without model calls, repository scans or sandbox execution.

```sh
vettalon verification gate --report audit.json --receipts receipts --format json
vettalon verification gate --report audit.json --receipts receipt.json \
  --require-signed --pubkey cosign.pub --format sarif --out gate.sarif
vettalon scan . --gate verified-only:high --gate-receipts receipts --sarif audit.sarif
```

| Option | Meaning |
| --- | --- |
| `--report` | Required audit report JSON, including schema versions 1 through 3. |
| `--receipts` | Repeatable local receipt file or directory. Directory collection examines JSON files and excludes Sigstore sidecars. Traversal, file sizes, total bytes and JSON nesting are bounded. Symlinks inside a receipt directory are refused. |
| `--min-severity` | `low`, `medium`, `high` (default), or `critical`. Counts are reported before this blocking threshold. |
| `--min-evidence` | `differential` (default), `target`, or `confirmed`. `target` can count a structurally valid event with a nonce-bound target effect and missing or failed controls. `confirmed` requires `--allow-maintainer-confirmed` and blocks on eligible human confirmations. |
| `--allow-maintainer-confirmed` | Allow eligible human confirmations to block. Human confirmations retain a separate count. |
| `--require-signed --pubkey PATH` | Check the original bytes against the sibling `<receipt>.sigstore.json` sidecar using local cosign v3 and a PEM public key. The evidence criteria also apply to signed receipts. |
| `--allow-incomplete` | Evaluate the thresholds despite declared incompleteness. The output retains the reasons. |
| `--format` | `text` (default), `json`, or `sarif`. |
| `--out` | Atomically publish a new output file. An existing destination is refused. |

Exit codes are **0** for a pass, **1** for a blocking finding, and **2** for invalid usage, input or I/O failure, or disallowed incompleteness. Unverified or rejected evidence appears alongside a pass when no eligible finding reaches the threshold.

## Evidence decisions

Differential credit requires a bound Python v2 or Node v3 target receipt with an embedded verification event, or a standalone verification event. The gate checks the recorded target effect, healthy benign control, fresh challenge, complete transcript capture, confirmed cleanup and tamper signals. For target receipts it also recomputes the manifest binding and checks the recorded phase commitments and transcript digests. The finding must carry a scanned file digest. The finding ID, path, line and file digest must match. If both records carry a repository commit, those commits must also match. Refuted, suppressed, and out-of-scope findings cannot block.

The batch must agree on the source snapshot and on the immutable image identity for each runtime. A challenge, phase nonce, or transcript digest cannot be reused across different findings. Matching receipts with conflicting tamper or effect decisions revoke credit for the finding.

Static findings, refuter reviews, pattern demonstrations, and unsupported claims appear without differential credit. The denominator includes every active finding, including retained findings outside diff scope, minus the number backed by the selected evidence policy. Human confirmation remains visible separately even if no automated receipt supports it.

The default trusts the report and the provenance of the local files the operator supplies. Hashes and phase validation detect inconsistencies in the records. Require a trusted signer when receipt producers and consumers have separate trust boundaries. A signature identifies the signer of the bytes. Trust in the collector and its execution environment remains necessary.

JSON uses `vettalon.gate/1` and `vg-rules-1`. It includes counts, per-finding trust tiers, the rejection ledger, the verdict, and incomplete reasons. SARIF 2.1.0 adds gate metadata under `runs[].properties.vettalon.verification_gate` and evidence metadata under `results[].properties.vettalon`.

## Scan policy

`--gate verified-only` defaults to high severity. `--gate verified-only:low|medium|high|critical` selects a threshold. `--gate-receipts` supplies existing local evidence. As with existing scan policies, supplying a gate disables the implicit severity-only threshold. An explicit `--fail-on` and existing gate expressions can still block. Use the saved-report command for a signature requirement.

## Legal disclosure

Disclosure version 1 applies to Vettalon v0.12.0. Evidence is scoped to the time and conditions recorded in the report.

- Verified-backed findings reflect point-in-time reproduction under bounded sandbox conditions only. No warranty or guarantee covers zero false positives, zero false negatives, or the absence of unknown vulnerabilities.
- The unverified denominator includes items without automatic reproduction under the applicable environment, scope, and sandbox limits. It does not imply safety or low risk. Manual review remains required.
- This report provides Audit-Supporting Technical Evidence only. ISO/IEC 27001, SOC 2, PCI-DSS, and GDPR certification, third-party attestation, and legal advice are outside its scope.
- Dudu Technology Ltd. provides this material AS-IS, subject to the applicable commercial license terms and liability caps.

Maintainer-confirmed is an overlapping statistic. It is reported separately from the split of active findings into verified-backed and unverified items.

## Air-gapped authorization and responsible disclosure

The Apache-2.0 open-source core requires no license and performs no license check. Offline license verification applies to Vettalon Pro commercial builds only. For commercial air-gapped deployments, production issuer public keys are provisioned during enterprise onboarding or a key ceremony; an unprovisioned commercial build refuses offline licenses. Air-gapped commercial licenses have no real-time remote revocation or global seat enforcement across disconnected hosts. Time-limited contracts display their expiry, and perpetual contracts can display a separate maintenance date. If an offline commercial license check fails or is suspended, project files and reports stay intact and the open-source core remains available; contact `info@dudustudio.monster` for commercial re-signing support if needed.

Use an isolated local environment to analyze public source covered by the project's published vulnerability disclosure policy or `SECURITY.md`. Stay within the authorized scope and obtain authorization before probing any live service. Treat `--disclose-dir` drafts as confidential. Add the directory to `.gitignore` where appropriate, require manual review before sharing, honor the embargo, and avoid implying project approval or trademark permission.
