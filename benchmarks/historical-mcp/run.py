#!/usr/bin/env python3
"""Run paired, metadata-only static measurements against read-only snapshots."""

import argparse
import ast
from collections import Counter
from difflib import SequenceMatcher
from hashlib import file_digest
from html import escape
import json
from pathlib import Path
import re
import shlex
import subprocess
import tempfile


MODES = ("quick", "shadow", "strict")
PHASES = ("pre", "post")
SCOPE_NAMES = ("subpackage", "full")
MAC_NETWORK_DENIAL = ["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network*)"]


def relative(value, *, scope=False):
    if not isinstance(value, str) or not value or re.search(r"[\x00-\x1f\\]", value):
        raise ValueError("manifest contains an invalid relative path")
    path = Path(value)
    if path.is_absolute() or ".." in path.parts or value != path.as_posix() or (not scope and not path.parts):
        raise ValueError("manifest contains an unsafe relative path")
    return path


def validate_manifest(manifest):
    if (not isinstance(manifest, dict) or type(manifest.get("schema")) is not int
            or manifest["schema"] != 1 or manifest.get("split") not in ("dev", "holdout")
            or not isinstance(manifest.get("cases"), list) or not manifest["cases"]):
        raise ValueError("manifest requires schema 1, split dev or holdout, and a nonempty cases list")
    if "attribution" in manifest and not isinstance(manifest["attribution"], dict):
        raise ValueError("manifest attribution must be an object")
    seen = set()
    for case in manifest["cases"]:
        if not isinstance(case, dict):
            raise ValueError("each case must be an object")
        cve = case.get("cve")
        repo = case.get("repo")
        scopes = case.get("scopes")
        if (not isinstance(cve, str) or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve)
                or cve in seen or not isinstance(repo, str)
                or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo)
                or len(relative(repo).parts) != 2 or case.get("cwe") not in ("CWE-22", "CWE-77", "CWE-78")
                or not isinstance(scopes, dict) or set(scopes) != set(SCOPE_NAMES)):
            raise ValueError("case requires a unique CVE, valid repo, CWE, and both scopes")
        seen.add(cve)
        prefixes = [relative(s, scope=True) for s in scopes.values()]
        removed = case.get("post_fix_removed", False)
        deletion = case.get("post_fix_removed_symbol")
        if type(removed) is not bool or removed != ("post_fix_removed_symbol" in case):
            raise ValueError(f"{cve}: deleted-sink marker requires a deletion predicate")
        if removed:
            if (not isinstance(deletion, dict) or set(deletion) != {"file", "symbol", "absent_calls"}
                    or not isinstance(deletion["symbol"], str) or not deletion["symbol"].isidentifier()
                    or relative(deletion["file"]).suffix != ".py"
                    or not isinstance(deletion["absent_calls"], list) or not deletion["absent_calls"]
                    or any(not isinstance(call, str) or not all(part.isidentifier() for part in call.split("."))
                           for call in deletion["absent_calls"])
                    or len(set(deletion["absent_calls"])) != len(deletion["absent_calls"])):
                raise ValueError(f"{cve}: invalid Python deletion predicate")
        for phase in PHASES:
            revision = case.get(phase)
            if (not isinstance(revision, dict) or not isinstance(revision.get("sha"), str)
                    or not re.fullmatch(r"[a-f0-9]{40}", revision["sha"])
                    or not isinstance(revision.get("locations"), list)):
                raise ValueError(f"{cve}: {phase} requires a 40-character SHA and a locations list")
            locations = revision["locations"]
            if bool(locations) == (removed and phase == "post"):
                raise ValueError(f"{cve}: only a declared deletion may have an empty post locations list")
            keys = set()
            for locator in locations:
                if not isinstance(locator, dict) or set(locator) != {"file", "line"}:
                    raise ValueError(f"{cve}: locator requires file and line")
                file, line = relative(locator["file"]), locator["line"]
                if type(line) is not int or not 1 <= line <= 2**32 - 1 or (file, line) in keys:
                    raise ValueError(f"{cve}: locator requires a positive integer line and a unique location")
                if not all(file.is_relative_to(prefix) for prefix in prefixes):
                    raise ValueError(f"{cve}: locator is outside a requested scope")
                if removed and file.as_posix() != deletion["file"]:
                    raise ValueError(f"{cve}: deletion predicate and pre locators must name the same file")
                keys.add((file, line))
        if case["pre"]["sha"] == case["post"]["sha"]:
            raise ValueError(f"{cve}: pre and post revisions must differ")


def read_deletion_source(root, name):
    path = root / relative(name)
    if path.resolve() != path or not path.is_file() or path.stat().st_mode & 0o222:
        raise ValueError("deletion source is not a regular read-only snapshot file")
    with path.open("rb") as source:
        contents = source.read(512 * 1024 + 1)
    if len(contents) > 512 * 1024:
        raise ValueError("deletion source exceeds the byte limit")
    text = contents.decode("utf-8")
    lines = text.splitlines()
    if len(lines) > 4096:
        raise ValueError("deletion source exceeds the line limit")
    return ast.parse(text), lines


def call_lines(tree, suffix):
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        segments = []
        function = node.func
        while isinstance(function, ast.Attribute):
            segments.append(function.attr)
            function = function.value
        if isinstance(function, ast.Name):
            segments.append(function.id)
        if tuple(reversed(segments))[-len(suffix):] == suffix:
            yield node.lineno


def verify_deletion(pre_root, post_root, file, predicate, locators):
    try:
        pre, pre_lines = read_deletion_source(pre_root, file)
        post, post_lines = read_deletion_source(post_root, file)
        functions = (ast.FunctionDef, ast.AsyncFunctionDef)
        definitions = [node for node in pre.body if isinstance(node, functions)
                       and node.name == predicate["symbol"]]
        if len(definitions) != 1 or any(
            isinstance(node, (*functions, ast.ClassDef)) and node.name == predicate["symbol"]
            or isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node.id == predicate["symbol"]
            or isinstance(node, ast.alias) and (node.asname or node.name.split(".")[0]) == predicate["symbol"]
            for node in ast.walk(post)
        ):
            return None
        function = definitions[0]
        confirmed = set()
        for call in predicate["absent_calls"]:
            suffix = tuple(call.split("."))
            inside = list(call_lines(function, suffix))
            if not inside or any(call_lines(post, suffix)):
                return None
            confirmed.update(inside)
        if not {item["line"] for item in locators} <= confirmed:
            return None
        start = min([function.lineno, *(node.lineno for node in function.decorator_list)]) - 1
        end = function.end_lineno
        affected = []
        for tag, before_a, before_b, after_a, after_b in SequenceMatcher(
                None, pre_lines, post_lines, autojunk=False).get_opcodes():
            if tag == "equal":
                first, last = max(start, before_a), min(end, before_b)
                if first < last:
                    affected.append((after_a + first - before_a + 1, after_a + last - before_a))
            elif (before_a < end and before_b > start) or (tag == "insert" and start <= before_a < end):
                if after_a < after_b:
                    affected.append((after_a + 1, after_b))
        return file, affected
    except (OSError, ValueError, RecursionError, SyntaxError):
        return None


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def snapshot(cache, repo, revision):
    if not re.fullmatch(r"[0-9a-f]{40}", revision) or len(relative(repo).parts) != 2:
        raise ValueError("invalid snapshot identity")
    root = cache / repo / revision
    marker = root / ".vettalon-revision"
    if (root.resolve() != root or not root.is_dir() or root.stat().st_mode & 0o222
            or marker.is_symlink() or not marker.is_file() or marker.stat().st_mode & 0o222
            or marker.stat().st_size != 41 or marker.read_text().strip() != revision):
        raise ValueError(f"missing or unverified read-only snapshot {repo}@{revision}")
    return root


def subprocess_json(command, env, wrapper, payload=None):
    try:
        process = subprocess.run(
            [*wrapper, *map(str, command)], input=payload, text=True, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60, check=False,
        )
        document = json.loads(process.stdout)
        if not isinstance(document, dict):
            return {"error": "unexpected_output", "exit": process.returncode}
        return document | {"exit": process.returncode}
    except subprocess.TimeoutExpired:
        return {"error": "wall_timeout"}
    except (OSError, ValueError):
        return {"error": "unavailable_or_invalid_output"}


def outcome(item):
    if not item:
        return "not_evaluated"
    if item.get("status") == "evaluated":
        return item["classification"]
    if item.get("error"):
        return item["error"]
    return f'{item["status"]}:{item["reason"]}'


def locator_key(item):
    cwe = "CWE-78" if item.get("cwe") == "CWE-77" else item.get("cwe")
    return item.get("file"), item.get("line"), cwe


def locator_results(findings, locators):
    matched = {locator_key(locator): [] for locator in locators}
    for finding in findings:
        key = locator_key(finding)
        if key in matched:
            matched[key].append(outcome(finding.get("slice")))
    return matched


def require_version(expected, actual):
    if actual != expected:
        raise ValueError("CLI and metadata adapter versions differ or are missing")


def tool_version(tool, env, wrapper):
    output = subprocess.run([*wrapper, str(tool), "--version"], env=env,
                            capture_output=True, text=True, timeout=10, check=True).stdout.strip()
    if not re.fullmatch(r"vettalon [0-9]+\.[0-9]+\.[0-9]+", output):
        raise ValueError("unexpected Vettalon version response")
    return output.removeprefix("vettalon ")


def score_mode(document, locators, with_semgrep, deletion=None):
    runs = document.get("engines", [])
    engines = {engine["engine"]: engine for engine in runs}
    expected = {"tree-sitter-static", "semgrep"} if with_semgrep else {"tree-sitter-static"}
    static = engines.get("tree-sitter-static", {})
    unparsed_files = static.get("unparsed_files", [])
    source_coverage = static.get("source_coverage")
    if source_coverage is None and unparsed_files:
        source_coverage = "partial_syntax"
    evidence = {"unparsed_files": unparsed_files, "source_coverage": source_coverage}
    if (set(engines) != expected or len(runs) != len(expected)
            or (not with_semgrep and "semgrep" not in document.get("missing", []))):
        return {"error": "unexpected_engines", "stage": "engine_inventory",
                "exit": document["exit"], **evidence}
    if document.get("run_status") != "complete" or any(run.get("complete") is not True for run in runs):
        error = static.get("parse_error")
        failure = {"error": "incomplete_engine_run", "stage": "engine",
                   "exit": document["exit"], **evidence}
        if isinstance(error, str):
            detail = escape(" ".join(error[:384].split())).replace("|", "&#124;")
            if detail:
                failure["error"] = f"incomplete_engine_run ({detail})"
        return failure
    findings = document["findings"]
    attributed = [finding for finding in findings if not with_semgrep
                  or finding["engine"] == "semgrep" or finding.get("semgrep_provenance") is True]
    matched = locator_results(attributed, locators)
    residual = 0
    if deletion is not None:
        file, ranges = deletion
        residual = sum(finding.get("file") == file
                       and type(finding.get("line")) is int
                       and any(start <= finding["line"] <= end for start, end in ranges)
                       for finding in findings)
    return {
        "exit": document["exit"], "status": document["run_status"], "count": len(attributed),
        "combined": len(findings), "expected": len(matched), "matched": matched,
        **evidence,
        "target": sum(len(states) == 1 for states in matched.values()),
        "target_matches": sum(len(states) for states in matched.values()), "residual": residual,
        "merged": sum(finding["engine"] == "tree-sitter-static" and finding.get("semgrep_provenance") is True
                      for finding in attributed),
        "raw": "+".join(f"{name}={engine['count']}" for name, engine in sorted(engines.items())),
        "slice": Counter(outcome(finding.get("slice")) for finding in attributed
                         if locator_key(finding) in matched),
        "all_slice": Counter(outcome(finding.get("slice")) for finding in attributed),
    }


def lane(cli, oracle, root, locators, env, wrapper, with_semgrep, version, deletion=None):
    results = {}
    for mode in MODES:
        flags = {"quick": [], "shadow": ["--ast-slice"], "strict": ["--ast-slice-strict"]}[mode]
        with tempfile.TemporaryDirectory(dir=env.get("TMPDIR"), prefix="scan-") as run_dir:
            report = Path(run_dir) / "summary.json"
            try:
                execution = subprocess.run(
                    [*wrapper, str(cli), "scan", str(root), "--profile", "quick",
                     "--report", str(report), *flags],
                    env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60, check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                results[mode] = {"error": "cli_timeout_or_unavailable", "stage": "cli", "exit": "-"}
                continue
            document = subprocess_json([oracle, root, f"--report-{mode}", report], env, wrapper)
        if document.get("error"):
            results[mode] = {"error": document["error"], "stage": "metadata",
                             "exit": execution.returncode}
            continue
        require_version(version, document.get("version"))
        if document.get("exit") != execution.returncode:
            results[mode] = {"error": "metadata_adapter_exit_mismatch", "stage": "exit_parity",
                             "exit": execution.returncode}
            continue
        results[mode] = score_mode(document, locators, with_semgrep, deletion)
    return results


def lane_text(lanes):
    lines = []
    for mode in MODES:
        result = lanes.get(mode)
        if result is None:
            lines.append(f"{mode} rc=- unavailable coverage=unknown")
            continue
        if "error" in result:
            stage = result.get("stage", "unknown")
            detail = f"{result['error']} stage={stage}"
        else:
            detail = (f"{result['status']} targets={result['target']}/{result['expected']}"
                      f" attributed={result['count']} combined={result['combined']}"
                      f" raw={result['raw']} merged={result['merged']}")
            if result["exit"] != 0:
                detail += " stage=verdict"
        coverage = result.get("source_coverage") or "unknown"
        unparsed = result.get("unparsed_files", [])
        suffix = f" unparsed={len(unparsed)}" if unparsed else ""
        lines.append(f"{mode} rc={result['exit']} {detail} coverage={coverage}{suffix}")
    return "<br>".join(lines)


def counts_text(counts):
    return ", ".join(f"{key}={value}" for key, value in sorted(counts.items())) or "none"


def post_target_residual(strict):
    if "slice" not in strict:
        return None
    return sum(count for classification, count in strict.get("slice", {}).items()
               if classification != "guarded_or_benign_candidate")


def post_text(lanes):
    strict = lanes["strict"]
    if "error" in strict:
        return f"strict {strict['error']} rc={strict['exit']} residual=unknown affected-range=unknown<br>post {lane_text(lanes)}"
    residual, affected_range = ("unknown", "unknown") if strict["exit"] == 2 else (
        post_target_residual(strict), strict["residual"])
    return (f"strict rc={strict['exit']} {strict['status']} residual={residual}"
            f" affected-range={affected_range} ({counts_text(strict['slice'])}) all={counts_text(strict['all_slice'])}"
            f"<br>post {lane_text(lanes)}")


def corroborated(counts):
    return counts.get("corroborated_sink_flow", 0)


def strict_ok(result):
    return result.get("status") == "complete" and result.get("exit") == 0


def locator_hit(result):
    return bool(result.get("expected")) and result.get("target") == result["expected"]


def all_classified(matches, classification):
    return bool(matches) and all(states == [classification] for states in matches.values())


def pair_pass(pre, post, removed=False, post_strict=None):
    if not all_classified(pre, "corroborated_sink_flow"):
        return False
    if removed:
        return (not post and post_strict is not None and strict_ok(post_strict)
                and post_strict.get("residual") == 0)
    return all_classified(post, "guarded_or_benign_candidate")


def lane_pair(pre, post, removed=False):
    if pre is None or post is None:
        return False
    a, b = pre["strict"], post["strict"]
    return (locator_hit(pre["quick"]) and (removed or locator_hit(post["quick"]))
            and strict_ok(a) and strict_ok(b)
            and pair_pass(a["matched"], b["matched"], removed, b))


def evaluate(args, manifest):
    validate_manifest(manifest)
    cache = args.cache_dir.resolve(strict=True)
    oracle = args.oracle.resolve(strict=True)
    cli = args.vettalon.resolve(strict=True)
    if args.semgrep_bin:
        semgrep = args.semgrep_bin.resolve(strict=True)
        if digest(semgrep) != args.semgrep_sha256:
            raise ValueError("pinned Semgrep digest mismatch")
    else:
        semgrep = None
    jobs = []
    for case in manifest["cases"]:
        for scope in SCOPE_NAMES:
            prefix = relative(case["scopes"][scope], scope=True)
            phases = {}
            for phase in PHASES:
                revision = case[phase]
                tree = snapshot(cache, case["repo"], revision["sha"])
                root = tree / prefix
                if root.resolve() != root or not root.is_dir() or root.stat().st_mode & 0o222:
                    raise ValueError(f"invalid {scope} scope for {case['cve']} {phase}")
                locators = [
                    {"file": str(relative(loc["file"]).relative_to(prefix)),
                     "line": loc["line"], "cwe": case["cwe"]} for loc in revision["locations"]
                ]
                phases[phase] = (root, locators)
            deletion = None
            if case.get("post_fix_removed", False):
                predicate = case["post_fix_removed_symbol"]
                file = str(relative(predicate["file"]).relative_to(prefix))
                deletion = verify_deletion(phases["pre"][0], phases["post"][0], file, predicate, phases["pre"][1])
            jobs.append((case, scope, phases, deletion))

    wrapper = [] if args.inherited_sandbox else (
        shlex.split(args.no_network_wrapper) if args.no_network_wrapper else MAC_NETWORK_DENIAL)
    if not args.inherited_sandbox and not wrapper:
        raise ValueError("the no-network wrapper is empty")
    with tempfile.TemporaryDirectory(prefix="vettalon-history-") as temp:
        home = Path(temp)
        (home / "base").mkdir()
        (home / "with-semgrep").mkdir()
        if semgrep:
            (home / "with-semgrep/semgrep").symlink_to(semgrep)
        env = {"HOME": temp, "VETTALON_HOME": temp, "TMPDIR": temp,
               "PATH": str(home / "base"), "LC_ALL": "C", "VETTALON_SCAN_PATH_ONLY": "1"}
        version = tool_version(cli, env, wrapper)
        require_version(version, tool_version(oracle, env, wrapper))
        experiment = manifest.get("experiment")
        if experiment is not None and (not isinstance(experiment, str)
                                       or not re.fullmatch(r"EXP-[A-Za-z0-9-]+", experiment)):
            raise ValueError("invalid experiment identifier")
        print("# " + (experiment or ("EXP-v018-DEV-03" if manifest["split"] == "dev"
                                     else "Historical MCP holdout")))
        print(f"\nvettalon {version} · split={manifest['split']} · CLI SHA-256 `{digest(cli)}` · adapter SHA-256 `{digest(oracle)}`")
        print(f"\nManifest SHA-256 `{digest(args.manifest)}` · "
              + (f"Semgrep SHA-256 `{digest(semgrep)}`" if semgrep else "Semgrep unavailable"))
        print("\nEach CLI scan writes a private transient report. The metadata adapter calculates the expected exit and projects metadata from that same report.")
        print("\n| No external scanner | Pinned Semgrep | Oracle AST | Paired post-patch residual and completeness |")
        print("| --- | --- | --- | --- |")
        summary = Counter()
        for case, scope, phases, deletion in jobs:
            removed = case.get("post_fix_removed", False)
            groups = (scope, f"{scope} · {case['repo']}")
            for grouping in groups:
                summary[grouping, "cases"] += 1
            if removed and deletion is None:
                for grouping in groups:
                    summary[grouping, "deletion_unevaluated"] += 1
                print(f"| {case['cve']} ({scope}) unevaluated | unevaluated | deletion unverified | "
                      "Known gaps: deletion predicate failed; excluded from Pair-Pass |")
                continue
            results = {}
            for phase, (root, locators) in phases.items():
                affected = deletion if phase == "post" else None
                baseline = lane(cli, oracle, root, locators, env, wrapper, False, version, affected)
                extra_env = env | {"PATH": str(home / "with-semgrep")}
                second = lane(cli, oracle, root, locators, extra_env, wrapper, True, version, affected) if semgrep else None
                oracle_results = {}
                for locator in locators:
                    document = subprocess_json([oracle, root], env, wrapper, json.dumps(locator))
                    if not document.get("error"):
                        require_version(version, document.get("version"))
                    oracle_results[locator_key(locator)] = [outcome(document)]
                results[phase] = (baseline, second, oracle_results)
            pre, pre_semgrep, pre_oracle = results["pre"]
            post, post_semgrep, post_oracle = results["post"]
            paired = pair_pass(pre_oracle, post_oracle, removed, post["strict"])
            builtin_pair = lane_pair(pre, post, removed)
            semgrep_pair = lane_pair(pre_semgrep, post_semgrep, removed)
            pre_strict = pre["strict"]
            pre_counts = Counter(next(iter(states)) for states in pre_oracle.values())
            post_counts = Counter(next(iter(states)) for states in post_oracle.values())
            miss = []
            for label, channel in (("built-in", (pre, post)), ("Semgrep", (pre_semgrep, post_semgrep))):
                if channel[0] is None:
                    continue
                for phase, modes in zip(PHASES, channel):
                    for mode, result in modes.items():
                        if "error" in result:
                            if mode in ("quick", "strict"):
                                miss.append(f"{label} {phase} {mode} unevaluated")
                            continue
                        missing = [f"{escape(file).replace('|', '&#124;')}:{line}"
                                   for (file, line, _), states in result["matched"].items() if not states]
                        if missing and mode in ("quick", "strict"):
                            miss.append(f"{label} {phase} {mode} missing locators {', '.join(missing)}")
                        ambiguous = [f"{escape(file).replace('|', '&#124;')}:{line}"
                                     for (file, line, _), states in result["matched"].items() if len(states) > 1]
                        if ambiguous and mode in ("quick", "strict"):
                            miss.append(f"{label} {phase} {mode} ambiguous locators {', '.join(ambiguous)}")
            if not corroborated(pre_counts):
                miss.append("no pre Oracle corroboration")
            if pre_strict["exit"] != 0 or pre_strict.get("status") != "complete":
                miss.append("pre strict incomplete or unavailable")
            if not paired:
                miss.append("Oracle pair unresolved")
            if post_target_residual(post["strict"]) or post["strict"].get("residual"):
                miss.append("post target or affected-range residual")
            print(f"| {case['cve']} ({scope})<br>{lane_text(pre)} | "
                  f"{lane_text(pre_semgrep) if pre_semgrep else 'not_run (semgrep unavailable)'} | "
                  f"{counts_text(pre_counts)} → {'AST-verified deletion' if removed else counts_text(post_counts)} | "
                  f"Built-in {post_text(post)}<br>"
                  + (f"Semgrep {post_text(post_semgrep)}<br>" if post_semgrep else "")
                  + f"Pair-Pass built-in={str(builtin_pair).lower()} "
                  + (f"Semgrep={str(semgrep_pair).lower()} " if semgrep else "")
                  + f"Oracle={str(paired).lower()}<br>Known gaps: {', '.join(miss) or 'none'} |")
            for grouping in groups:
                summary[grouping, "quick_scored"] += "error" not in pre["quick"]
                summary[grouping, "quick_hits"] += locator_hit(pre["quick"])
                summary[grouping, "quick_any_hit"] += any(pre["quick"].get("matched", {}).values())
                summary[grouping, "semgrep_scored"] += bool(pre_semgrep and "error" not in pre_semgrep["quick"])
                summary[grouping, "semgrep_hits"] += bool(pre_semgrep and locator_hit(pre_semgrep["quick"]))
                summary[grouping, "oracle_pre_corroborated"] += all_classified(pre_oracle, "corroborated_sink_flow")
                summary[grouping, "oracle_pairs"] += paired
                summary[grouping, "builtin_pairs"] += builtin_pair
                summary[grouping, "semgrep_pairs"] += semgrep_pair
                summary[grouping, "strict_complete"] += (
                    pre_strict.get("status") == "complete" and pre_strict["exit"] == 0)
        print("\n## Totals\n")
        for grouping in sorted({key[0] for key in summary}):
            totals = {key: count for (scope, key), count in summary.items() if scope == grouping}
            if not semgrep:
                for key in ("semgrep_scored", "semgrep_hits", "semgrep_pairs"):
                    totals.pop(key, None)
            print(f"- {grouping} · {counts_text(totals)}")
        print("\nPair-Pass requires every pre locator corroborated and every post locator guarded. A declared deletion requires AST evidence, no post findings in affected ranges, and a complete strict run with exit 0.")
        print("A guarded post locator can still have a candidate. Quick hits require every locator; quick_any_hit preserves the earlier any-locator metric. Column 2 targets include only Semgrep-attributed findings, with combined totals shown separately.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache-dir", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, default=Path(__file__).with_name("dev-manifest.json"))
    parser.add_argument("--oracle", type=Path, required=True)
    parser.add_argument("--vettalon", type=Path, required=True)
    parser.add_argument("--semgrep-bin", type=Path)
    parser.add_argument("--semgrep-sha256")
    isolation = parser.add_mutually_exclusive_group()
    isolation.add_argument("--inherited-sandbox", action="store_true")
    isolation.add_argument("--no-network-wrapper")
    args = parser.parse_args()
    if bool(args.semgrep_bin) != bool(args.semgrep_sha256):
        parser.error("provide both a Semgrep binary and its pinned SHA-256")
    try:
        manifest = json.loads(args.manifest.read_text())
        evaluate(args, manifest)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
