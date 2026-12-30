import copy
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

import run


CORROBORATED = "corroborated_sink_flow"
GUARDED = "guarded_or_benign_candidate"
PRE = [{"file": "entry.py", "line": 2, "cwe": "CWE-22"},
       {"file": "entry.py", "line": 3, "cwe": "CWE-22"}]


def finding(locator, classification=CORROBORATED, engine="tree-sitter-static", merged=False):
    return locator | {
        "engine": engine, "semgrep_provenance": merged,
        "slice": {"status": "evaluated", "classification": classification},
    }


def document(findings, semgrep=False, status="complete", complete=True):
    engines = [{"engine": "tree-sitter-static", "count": len(findings), "complete": complete}]
    if semgrep:
        engines.append({"engine": "semgrep", "count": 0, "complete": True})
    return {"engines": engines, "missing": [] if semgrep else ["semgrep"],
            "findings": findings, "run_status": status, "exit": 0, "version": "0.18.0"}


def write_readonly(root, text):
    path = root / "entry.py"
    if path.exists():
        path.chmod(0o600)
    path.write_text(text)
    path.chmod(0o400)


class DeletionTests(unittest.TestCase):
    def test_requires_pre_evidence_and_absence_in_post(self):
        predicate = {"file": "entry.py", "symbol": "old", "absent_calls": ["Reader.open"]}
        with tempfile.TemporaryDirectory() as work:
            pre, post = [Path(work).resolve() / name for name in ("pre", "post")]
            for root in (pre, post):
                root.mkdir()

            write_readonly(pre, "def old(path):\n    Reader.open(path)\n\ndef retained():\n    return 0\n")
            write_readonly(post, "def retained():\n    return 0\n")
            self.assertEqual(run.verify_deletion(pre, post, "entry.py", predicate, PRE[:1]),
                             ("entry.py", []))
            self.assertIsNone(run.verify_deletion(pre, post, "entry.py", predicate, PRE[1:]))
            write_readonly(post, "def renamed(path):\n    Reader.open(path)\n")
            self.assertIsNone(run.verify_deletion(pre, post, "entry.py", predicate, PRE[:1]))
            write_readonly(post, "def old(path):\n    return None\n")
            self.assertIsNone(run.verify_deletion(pre, post, "entry.py", predicate, PRE[:1]))
            write_readonly(post, "old = replacement\n")
            self.assertIsNone(run.verify_deletion(pre, post, "entry.py", predicate, PRE[:1]))
            write_readonly(post, "def replacement(path):\n    Reader.read(path)\n")
            deleted_file, affected = run.verify_deletion(pre, post, "entry.py", predicate, PRE[:1])
            self.assertEqual((deleted_file, affected), ("entry.py", [(1, 2)]))
            residual = run.score_mode(document([finding(PRE[0])]), [], False, (deleted_file, affected))
            self.assertEqual(residual["residual"], 1)
            before = run.locator_results([finding(PRE[0])], PRE[:1])
            self.assertFalse(run.pair_pass(before, {}, True, residual))
            self.assertTrue(run.pair_pass(before, {}, True, residual | {"residual": 0}))
            self.assertFalse(run.pair_pass(before, {}, True, residual | {"residual": 0, "exit": 2}))
            self.assertFalse(run.pair_pass(before, {}, True, residual | {"residual": 0, "status": "incomplete"}))
            self.assertFalse(run.pair_pass(before, {}, True))

    def test_rejects_moved_call_when_another_call_was_deleted(self):
        predicate = {"file": "entry.py", "symbol": "old", "absent_calls": ["Reader.open"]}
        with tempfile.TemporaryDirectory() as work:
            pre, post = [Path(work).resolve() / name for name in ("pre", "post")]
            for root in (pre, post):
                root.mkdir()
            write_readonly(pre, "def old(path):\n    Reader.open(path)\n\ndef other(value):\n    Reader.open(value)\n")
            write_readonly(post, "def other(value):\n    return None\n\ndef moved(path):\n    Reader.open(path)\n")
            self.assertIsNone(run.verify_deletion(pre, post, "entry.py", predicate, PRE[:1]))


class ScoringTests(unittest.TestCase):
    def test_requires_all_pre_and_post_locators(self):
        after = run.score_mode(document([finding(item, GUARDED) for item in PRE]), PRE, False)
        before = run.score_mode(document([finding(item) for item in PRE]), PRE, False)
        incomplete = run.score_mode(document([finding(PRE[0])]), PRE, False)
        self.assertTrue(run.locator_hit(before))
        self.assertFalse(run.locator_hit(incomplete))
        self.assertTrue(run.lane_pair({"quick": before, "strict": before}, {"quick": after, "strict": after}))
        self.assertFalse(run.lane_pair({"quick": incomplete, "strict": incomplete}, {"quick": after, "strict": after}))
        self.assertFalse(run.lane_pair({"quick": incomplete, "strict": before}, {"quick": after, "strict": after}))
        missing_post = run.score_mode(document([finding(PRE[0], GUARDED)]), PRE, False)
        self.assertFalse(run.lane_pair({"quick": before, "strict": before}, {"quick": missing_post, "strict": missing_post}))
        ambiguous_post = run.score_mode(
            document([finding(PRE[0], GUARDED), finding(PRE[1], GUARDED), finding(PRE[1])]), PRE, False
        )
        self.assertFalse(run.lane_pair({"quick": before, "strict": before}, {"quick": ambiguous_post, "strict": ambiguous_post}))
        identical = run.score_mode(document([finding(PRE[0]), finding(PRE[1]), finding(PRE[1])]), PRE, False)
        self.assertFalse(run.locator_hit(identical))

    def test_pair_requires_post_quick_coverage_even_when_strict_is_guarded(self):
        before = run.score_mode(document([finding(item) for item in PRE]), PRE, False)
        guarded = [finding(item, GUARDED) for item in PRE]
        complete = run.score_mode(document(guarded), PRE, False)
        missing = run.score_mode(document(guarded[:1]), PRE, False)
        pre = {"quick": before, "strict": before}
        self.assertFalse(run.lane_pair(pre, {"quick": missing, "strict": complete}))
        self.assertTrue(run.lane_pair(pre, {"quick": complete, "strict": complete}))
        deleted = run.score_mode(document([]), [], False, ("entry.py", []))
        self.assertTrue(run.lane_pair(pre, {"quick": deleted, "strict": deleted}, removed=True))

    def test_guarded_post_locators_are_not_residuals(self):
        before = run.score_mode(document([finding(item) for item in PRE]), PRE, False)
        guarded = run.score_mode(document([finding(item, GUARDED) for item in PRE]), PRE, False)
        pre, post = ({"quick": result, "strict": result} for result in (before, guarded))
        self.assertTrue(run.lane_pair(pre, post))
        self.assertEqual(run.post_target_residual(guarded), 0)
        self.assertIn("residual=0 affected-range=0", run.post_text(post))
        mixed = run.score_mode(document([finding(PRE[0], GUARDED), finding(PRE[1])]), PRE, False)
        self.assertEqual(run.post_target_residual(mixed), 1)
        self.assertIsNone(run.post_target_residual({"error": "incomplete_engine_run"}))

    def test_semgrep_credits_only_direct_and_merged_findings(self):
        baseline = run.score_mode(document([finding(item) for item in PRE], semgrep=True), PRE, True)
        self.assertEqual((baseline["target"], baseline["count"], baseline["combined"]), (0, 0, 2))
        direct = finding(PRE[0], engine="semgrep")
        merged = finding(PRE[1], merged=True)
        attributed = run.score_mode(document([direct, merged, finding(PRE[1])], semgrep=True), PRE, True)
        self.assertTrue(run.locator_hit(attributed))
        self.assertEqual((attributed["count"], attributed["combined"]), (2, 3))
        self.assertFalse(run.lane_pair({"quick": baseline, "strict": baseline}, {"quick": attributed, "strict": attributed}))
        self.assertFalse(run.lane_pair({"quick": attributed, "strict": attributed}, {"quick": baseline, "strict": baseline}))

    def test_incomplete_engine_or_scan_is_not_scored(self):
        for report in (document([finding(PRE[0])], status="incomplete"),
                       document([finding(PRE[0])], complete=False)):
            result = run.score_mode(report, PRE[:1], False)
            self.assertEqual(result["error"], "incomplete_engine_run")
            self.assertFalse(run.locator_hit(result))
        with_semgrep = document([finding(PRE[0], engine="semgrep")], semgrep=True)
        with_semgrep["engines"][1]["complete"] = False
        self.assertEqual(run.score_mode(with_semgrep, PRE[:1], True)["error"], "incomplete_engine_run")

    def test_static_engine_diagnostic_is_bounded_and_markdown_safe(self):
        report = document([], status="incomplete", complete=False)
        report["engines"][0]["parse_error"] = "limit | <files>\n" + "x" * 1000
        result = run.score_mode(report, PRE, False)
        self.assertIn("limit &#124; &lt;files&gt;", result["error"])
        self.assertLess(len(result["error"]), 450)

    def test_strict_static_engine_exit_is_incomplete_and_unscored(self):
        failed = document([], status="incomplete", complete=False) | {"exit": 2}
        strict = run.score_mode(failed, PRE, False)
        self.assertEqual(strict["error"], "incomplete_engine_run")
        self.assertEqual(strict["stage"], "engine")
        self.assertFalse(run.locator_hit(strict))
        self.assertIn("strict incomplete_engine_run rc=2", run.post_text({"strict": strict}))
        complete = run.score_mode(document([finding(item) for item in PRE]), PRE, False)
        self.assertFalse(run.lane_pair({"quick": complete, "strict": strict},
                                       {"quick": complete, "strict": strict}))

    def test_post_failure_retains_other_lanes_and_partial_source_coverage(self):
        report = document([finding(item) for item in PRE])
        report["engines"][0].update(source_coverage="partial_syntax",
                                    unparsed_files=["syntax_error.py"])
        quick = run.score_mode(report, PRE, False)
        shadow = {"error": "unavailable_or_invalid_output", "stage": "metadata", "exit": 0}
        report["engines"][0]["complete"] = False
        report["exit"] = 2
        strict = run.score_mode(report, PRE, False)
        result = run.post_text({"quick": quick, "shadow": shadow, "strict": strict})
        self.assertIn("residual=unknown affected-range=unknown", result)
        self.assertIn("post quick rc=0 complete targets=2/2", result)
        self.assertIn("coverage=partial_syntax unparsed=1", result)
        self.assertIn("shadow rc=0 unavailable_or_invalid_output stage=metadata coverage=unknown", result)
        self.assertIn("strict rc=2 incomplete_engine_run stage=engine coverage=partial_syntax unparsed=1", result)
        self.assertNotIn("syntax_error.py", result)

    def test_post_strict_incomplete_with_partial_syntax_keeps_residuals_unknown(self):
        report = document([])
        report["engines"][0].update(source_coverage="partial_syntax",
                                    unparsed_files=["syntax_error.py"])
        quick = run.score_mode(report, PRE, False)
        shadow = run.score_mode(report, PRE, False)
        strict = run.score_mode(report | {"exit": 2}, PRE, False)
        result = run.post_text({"quick": quick, "shadow": shadow, "strict": strict})
        self.assertIn("strict rc=2 complete residual=unknown affected-range=unknown", result)
        self.assertIn("post quick rc=0 complete targets=0/2", result)
        self.assertIn("shadow rc=0 complete targets=0/2", result)
        self.assertIn("strict rc=2 complete targets=0/2", result)
        self.assertIn("stage=verdict coverage=partial_syntax unparsed=1", result)

    def test_post_strict_finding_exit_keeps_exact_residuals(self):
        report = document([finding(PRE[0])]) | {"exit": 1}
        strict = run.score_mode(report, PRE, False, ("entry.py", [(2, 2)]))
        self.assertIn("strict rc=1 complete residual=1 affected-range=1",
                      run.post_text({"strict": strict}))

    def test_metadata_adapter_projects_the_cli_report_and_checks_exit(self):
        def scan(command, **kwargs):
            path = Path(command[command.index("--report") + 1])
            path.write_text("cli receipt")
            return SimpleNamespace(returncode=2)

        def adapter(command, *_):
            self.assertIn(command[-2], ("--report-quick", "--report-shadow", "--report-strict"))
            self.assertEqual(Path(command[-1]).read_text(), "cli receipt")
            return document([]) | {"version": "0.20.0", "exit": 0}

        with patch.object(run.subprocess, "run", side_effect=scan), patch.object(run, "subprocess_json", side_effect=adapter):
            result = run.lane("cli", "oracle", ".", [], {}, [], False, "0.20.0")
        self.assertEqual(result["strict"], {"error": "metadata_adapter_exit_mismatch",
                                            "stage": "exit_parity", "exit": 2})

    def test_version_mismatch_is_fatal_even_with_matching_exit(self):
        manifest = Path(__file__).with_name("dev-manifest.json")
        self.assertTrue(manifest.is_file())
        report = document([])
        with (
            patch.object(run.subprocess, "run", return_value=SimpleNamespace(returncode=0)),
            patch.object(run, "subprocess_json", return_value=report | {"version": "0.17.1"}),
        ):
            with self.assertRaisesRegex(ValueError, "versions differ"):
                run.lane("cli", "oracle", ".", [], {}, [], False, "0.18.0")
        with self.assertRaisesRegex(ValueError, "versions differ"):
            run.require_version("0.18.0", None)

        # Both scopes must be scheduled before probing either executable.
        cases = json.loads(manifest.read_text())
        cases["cases"] = [next(case for case in cases["cases"] if not case.get("post_fix_removed"))]
        cases["cases"][0]["scopes"] = {"full": ".", "subpackage": "."}
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            root.chmod(0o500)
            args = SimpleNamespace(cache_dir=root, oracle=manifest, vettalon=manifest,
                                   semgrep_bin=None, inherited_sandbox=True)
            try:
                with (
                    patch.object(run, "snapshot", return_value=root),
                    patch.object(run, "tool_version", side_effect=["0.18.0", "0.17.1"]),
                    patch.object(run, "lane") as scan,
                ):
                    with self.assertRaisesRegex(ValueError, "versions differ"):
                        run.evaluate(args, cases)
                    scan.assert_not_called()
            finally:
                root.chmod(0o700)


class ManifestTests(unittest.TestCase):
    def test_dev3_pins_18_cases_across_14_repositories(self):
        manifest = json.loads(Path(__file__).with_name("dev-manifest.json").read_text())
        run.validate_manifest(manifest)
        self.assertEqual(manifest["split"], "dev")
        self.assertEqual(manifest["experiment"], "EXP-v020-DEV3-03")
        self.assertEqual(len(manifest["cases"]), 18)
        self.assertEqual(len({case["repo"] for case in manifest["cases"]}), 14)
        kubernetes = next(case for case in manifest["cases"] if case["cve"] == "CVE-2025-53355")
        self.assertEqual(kubernetes["pre"]["sha"], "e4a68628c53a408dc8b94de415cf935855979662")
        self.assertEqual([len(kubernetes[phase]["locations"]) for phase in run.PHASES], [18, 18])

    def test_schema_types_keys_positive_lines_and_deletion_shape(self):
        original = json.loads(Path(__file__).with_name("dev-manifest.json").read_text())
        run.validate_manifest(original)
        mutations = [
            lambda m: m.update(schema=True),
            lambda m: m.update(split="surprise"),
            lambda m: m.update(split=[]),
            lambda m: m.update(cases={}),
            lambda m: m["cases"].__setitem__(0, None),
            lambda m: m["cases"][0].update(scopes=[]),
            lambda m: m["cases"][0].pop("pre"),
            lambda m: m["cases"][0]["pre"].update(sha=123),
            lambda m: m["cases"][0]["pre"].update(sha="a" * 39),
            lambda m: m["cases"][0]["pre"].update(locations={}),
            lambda m: m["cases"][0]["pre"]["locations"][0].update(line=True),
            lambda m: m["cases"][0]["pre"]["locations"][0].update(line=0),
            lambda m: m["cases"][0]["pre"]["locations"][0].update(line=1.5),
            lambda m: m["cases"][0]["pre"]["locations"][0].update(file="../entry.py"),
            lambda m: m["cases"][0].pop("post_fix_removed_symbol"),
            lambda m: m["cases"][0].update(post_fix_removed_symbol=None),
            lambda m: m["cases"][0]["post_fix_removed_symbol"].update(absent_calls="Reader.open"),
        ]
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                manifest = copy.deepcopy(original)
                mutate(manifest)
                with self.assertRaises(ValueError):
                    run.validate_manifest(manifest)
