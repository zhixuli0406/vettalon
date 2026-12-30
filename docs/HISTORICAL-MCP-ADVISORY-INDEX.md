# Historical MCP advisory index

Editorial selection and commentary © 2026 Dudu Technology Ltd.

- This index uses advisory metadata only. The clean-room benchmarks use independently authored synthetic stubs. A separate offline Dev benchmark uses pinned read-only historical snapshots for static scoring.
- Fixed versions are historical records verified on 2026-12-25. The index provides context for defensive review. It assigns no security rating, score, or accusation and excludes advisories without a recorded fix.
- The index uses plain names and includes no logos. Vettalon claims no endorsement or affiliation. Discovery and disclosure credit belongs to the third-party researchers.
- Synthetic results carry no detection-rate or accuracy guarantee. Known boundaries include Windows `.cmd` argument reparsing, runtime symlink TOCTOU, and CWE-88, CWE-59 and CWE-918.
- Advisory metadata is attributed to the [GitHub Advisory Database](https://github.com/advisories) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), verified 2026-12-25.

## Fixed advisories in the static AST slice scope

| CVE | Advisory | Published (UTC) | Package | Affected → fixed | CWE |
| --- | --- | --- | --- | --- | --- |
| `CVE-2025-68143` | [GHSA-5cgr-j3jf-jw3v](https://github.com/advisories/GHSA-5cgr-j3jf-jw3v) | `2025-12-17` | `pip:mcp-server-git` (Python) | `< 2025.9.25` → `2025.9.25` | `CWE-22` |
| `CVE-2025-68145` | [GHSA-j22h-9j4x-23w5](https://github.com/advisories/GHSA-j22h-9j4x-23w5) | `2025-12-17` | `pip:mcp-server-git` (Python) | `< 2025.12.18` → `2025.12.18` | `CWE-22` |
| `CVE-2026-27735` | [GHSA-vjqx-cfc4-9h6v](https://github.com/advisories/GHSA-vjqx-cfc4-9h6v) | `2026-02-26` | `pip:mcp-server-git` (Python) | `< 2026.1.14` → `2026.1.14` | `CWE-22` |
| `CVE-2025-62801` | [GHSA-rj5c-58rq-j5g5](https://github.com/advisories/GHSA-rj5c-58rq-j5g5) | `2025-10-29` | `pip:fastmcp` (Python) | `< 2.13.0` → `2.13.0` | `CWE-78` |
| `CVE-2025-64340` | [GHSA-m8x7-r2rg-vh5g](https://github.com/advisories/GHSA-m8x7-r2rg-vh5g) | `2026-03-31` | `pip:fastmcp` (Python) | `< 3.2.0` → `3.2.0` | `CWE-78` |
| `CVE-2025-53110` | [GHSA-hc55-p739-j48w](https://github.com/advisories/GHSA-hc55-p739-j48w) | `2025-07-01` | `npm:@modelcontextprotocol/server-filesystem` (TS/JS) | `>= 2025.1.14, < 2025.7.1` → `2025.7.1` | `CWE-22` |
| `CVE-2025-6514` | [GHSA-6xpm-ggf7-wc3p](https://github.com/advisories/GHSA-6xpm-ggf7-wc3p) | `2025-07-09` | `npm:mcp-remote` (TS/JS) | `>= 0.0.5, < 0.1.16` → `0.1.16` | `CWE-78` |

The CWE categories correspond to the independent Python and JS/TS benchmark families. The clean-room cases remain independent of upstream code. The historical Dev benchmark records advisory attribution, revision pairs and source locators without redistributing code. See [Historical MCP static benchmark](../benchmarks/historical-mcp/README.md).

## Known boundaries

| CVE | Advisory | Published (UTC) | Package | Fixed | CWE |
| --- | --- | --- | --- | --- | --- |
| `CVE-2025-68144` | [GHSA-9xwc-hfwc-8w59](https://github.com/advisories/GHSA-9xwc-hfwc-8w59) | `2025-12-17` | `pip:mcp-server-git` | `2025.12.18` | `CWE-88` |
| `CVE-2025-53109` | [GHSA-q66q-fx2p-7w4m](https://github.com/advisories/GHSA-q66q-fx2p-7w4m) | `2025-07-01` | `npm:@modelcontextprotocol/server-filesystem` | `2025.7.1` | `CWE-59` |
| `CVE-2026-32871` | [GHSA-vv7q-7jx5-f767](https://github.com/advisories/GHSA-vv7q-7jx5-f767) | `2026-03-31` | `pip:fastmcp` | `3.2.0` | `CWE-918` |


CWE-88 concerns interpretation of program arguments. CWE-59 concerns runtime
link resolution. CWE-918 concerns outbound request destinations. Windows
batch files can reparse arguments, and filesystem paths can change between a
check and an open.

## Defensive fix pattern cards

- **Command construction (CWE-78).** Use a fixed executable and a structured
  argument vector. Keep shell parsing disabled and validate arguments against
  the invoked program's interface.
- **Path containment (CWE-22).** Use a trusted explicit base and reject paths
  outside it. When filesystem state can change concurrently, enforce
  containment at the I/O operation with platform-appropriate primitives.

Dev-3 covers 18 cases across 14 repositories, including the 12 Dev-2 cases
and six former Holdout-2 cases. The Dev-3 manifest records the pinned revision
pairs and source locators. Holdout-3 remains a separate frozen split.
