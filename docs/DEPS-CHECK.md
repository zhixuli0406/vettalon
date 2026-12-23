# Dependency check

Use `vettalon deps-check` to inspect declared dependencies and find external imports missing from a project manifest. The command uses static analysis and local data. It runs without network access by default and never runs project or package code or calls a model.

```sh
vettalon deps-check .
vettalon deps-check . --format sarif --out dependencies.sarif
vettalon deps-check . --online --exclude-scope @internal
```

The scan reads root npm, Python and Cargo manifests and npm manifests matched by root workspace patterns. JavaScript and TypeScript import checks account for Node builtins, TypeScript path aliases and workspace package names. Python import checks account for the standard library, local modules and common differences between import and distribution names. Imports must be static literals that the scanner can identify. The scan skips symlinks and generated or dependency directories.

Python requirement files can include project-local requirements and editable projects. The checker reads contained editable project metadata and recognizes sources at the project root and under its `src/` directory. Constraints restrict resolution without declaring an import dependency, including when a constraints file matches the root requirements naming convention. An explicit requirement include can also declare the same file. The checker reads Poetry groups and recognizes local Python namespace modules with source files. npm workspaces can inherit project-local TypeScript path mappings from one parent or an array of parents. Later parents take precedence when the child has no path mappings. Cargo workspace declarations are checked alongside member declarations. Unreadable manifests, skipped symlinks, and ignored catch-all TypeScript aliases are recorded in `incomplete_reasons`.

| Rule | Finding | Severity |
| --- | --- | --- |
| DC001 | Local malicious-package match or registry security placeholder | Critical for exact or all-version evidence and placeholders. High for an unpinned name with affected versions. |
| DC002 | Package name resembles a popular package | Medium |
| DC003 | External import is undeclared | Medium. High when the name also matches DC002 or DC004. |
| DC004 | Public package name absent | High |
| DC005 | Public package registered within the last 14 days | Medium |

`--online` queries only public npm, PyPI and crates.io name endpoints, with at most 100 distinct names per run. Public registry errors and exhausted limits appear in `incomplete_reasons`. Explicit private scopes, project registry configuration and direct-reference dependencies are excluded from public lookups. When a project configures a custom Python index, Python names are excluded from public lookups because static declarations generally do not identify which index resolves each name.

`--mal-index-dir` selects the local index directory. The default is `~/.vettalon/mal-index` or the corresponding directory under `VETTALON_HOME`. Missing data is recorded in the report. `--max-files` bounds the scan and defaults to 2,000 eligible files.

The default format is text. JSON uses `vettalon.deps-check/1` with rule set `dc-rules-1`. SARIF uses version 2.1.0. `--out` writes to a new file. The default `--fail-on high` exits 1 for High or Critical findings and 0 otherwise. Select `none`, `low`, `medium`, `high` or `critical` to change the threshold. An argument or I/O error exits 2.
