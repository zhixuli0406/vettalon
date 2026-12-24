# Repository audit policy

Vettalon 0.13.0 reads `vettalon.policy.toml` from the resolved project root when present. The policy applies to `scan`, `toolchain audit`, `deps-check`, and `verification gate`. For a saved report, the original project root recorded in the report is used for discovery. `--policy PATH` selects a file inside that root. `--no-policy` opts out of repository policy discovery.

Vettalon starts with the command defaults, applies `[defaults]`, applies the command section, and then applies explicitly specified CLI values. An absent automatic policy preserves the existing command defaults. An invalid policy or an unreadable explicitly selected policy returns exit 2. The policy file must be a regular UTF-8 file at most 256 KiB, with an in-root resolved path.

## Schema version 1

```toml
schema_version = 1

[defaults]
fail_on = "high"

[deps_check]
fail_on = "medium"

[verification_gate]
min_severity = "high"
min_evidence = "differential"
allow_maintainer_confirmed = false
require_signed = true

[toolchain.rules.TC006]
severity = "high"

[registries]
private_npm_scopes = ["@example"]
allowed_registries = ["https://registry.npmjs.org"]

[[waivers]]
id = "review-window"
rule_id = "TC006"
reason = "Owner approved a temporary review window"
expires_at = "2027-01-01T00:00:00Z"
path_prefix = ".agents/skills"
```

- `[scan]`, `[toolchain]`, and `[deps_check]` support `fail_on` from `info` to `critical`, plus `none`. Rules support `disabled = true` or a minimum `severity`. Waivers and rule overrides change blocking decisions. The original evidence and finding counts remain available.
- `[verification_gate]` and the scan's verified-only gate support `min_severity`, `min_evidence` (`target`, `differential`, or `confirmed`), `allow_maintainer_confirmed`, and `require_signed`. Confirmed evidence requires explicit permission for maintainer confirmation. Supply the verification key through `--pubkey` or `scan --gate-pubkey`.
- `[[waivers]]` requires a unique `id`, `rule_id`, visible `reason`, and RFC 3339 `expires_at`. Optional `path_prefix` matches complete repository-relative path components. Optional `package` matches the exact package name. Expiration stops the waiver from affecting a decision and records its ID in `expired_waivers`.
- `[[allowlist.packages]]` uses `ecosystem`, `name`, and an exact `version`. Use an empty allowlist to disallow all package identities. Exact entries in `[[denylist.packages]]` take precedence over allowlist entries. An unresolved version returns exit 2.
- `[[allowlist.mcp]]` identifies a tool by `name`, `executable`, and `executable_sha256`. Bare executables resolve on the operator PATH. Explicit executable and script paths resolve inside the project root. Pin nonempty argument vectors with `args_sha256`, a SHA-256 of the canonical JSON array. A supported local interpreter requires `target` and `target_sha256`. A supported `npx` or `uvx` launcher requires a nested `package` identity with an exact version. Shell, script, and package wrappers with ambiguous execution identity return exit 2. A resolved identity outside the allowlist or matched by `[[denylist.mcp]]` returns exit 1.
- `[registries]` takes HTTPS origins without paths or credentials. `private_npm_scopes` supplies defaults when `--exclude-scope` is absent. `allowed_registries` constrains package lookups and supported MCP registry launchers. Registry queries still require the operator's `--online` flag.
- Unknown fields, executable instructions, network activation, external credentials and model configuration are rejected as policy input. The executable field identifies an audited launcher and is never executed by policy evaluation.

JSON reports include `policy_source`, `policy_digest`, `applied_waivers`, `expired_waivers`, and `decisions`. SARIF 2.1.0 stores them in the run property bag. The SHA-256 digest covers the normalized policy for the command and its effective thresholds. It excludes machine-resolved paths and runtime state.

## Evidence, customer responsibility, and CI overrides

1. Evidence reflects point-in-time testing under bounded conditions. Dudu Technology Ltd. gives no warranty of zero defects, zero false positives, zero false negatives, or absence of unknown vulnerabilities.
2. Unverified findings require manual review. A finding without qualifying evidence does not imply safety or low risk.
3. The report provides Audit-Supporting Technical Evidence. Certification, third-party attestation, and legal advice are outside its scope.
4. Dudu Technology Ltd. provides these materials AS-IS, subject to the applicable terms and liability limits.
5. Customers define and maintain allowlists, waivers, and blocking thresholds. An Allowed or Policy Passed result provides no endorsement or guarantee about third-party MCP security, license compliance, or supply-chain risk.
6. EU AI Act, SOC 2 (TSC), and ISO/IEC 27001 (Annex A) mappings supply Audit-Supporting Control Evidence only. Certification, CE conformity assessment, and professional legal or accounting assurance are outside scope.
7. Multi-repository coverage is limited to completed snapshots listed in the manifest. Unmanaged Shadow AI, dynamically loaded runtime components, and later changes are outside scope.

Customers enabling CI blocking must define their own emergency override (break-glass) process, including authorized approvers, an audit trail, a time limit, and restoration of normal enforcement.
