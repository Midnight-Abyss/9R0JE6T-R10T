import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from reverse_forge.local_learning import LocalLearningStore
from reverse_forge.analysis_orchestrator import AnalysisCommand, AnalysisState
from reverse_forge.investigation_intelligence import AdaptiveAnalysisPlanner


def sha(label):
    return hashlib.sha256(label.encode()).hexdigest()


class TestPhaseYLocalLearning(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = LocalLearningStore(
            Path(self.temp.name) / "learning.sqlite3",
            min_strategy_samples=3,
            min_pattern_binaries=3,
        )

    def tearDown(self):
        self.temp.cleanup()

    def _trial(self, binary, command, status="success", produced=None, report=None):
        return self.store.record_command_trials(
            target_sha256=sha(binary),
            objective="general",
            format="ELF",
            architecture="x86_64",
            command_results=[{
                "command_id": command,
                "status": status,
                "produced": produced or [],
            }],
            report_sha256=sha(report or f"report-{binary}-{command}"),
            target_integrity_verified=True,
        )

    def test_strategy_prior_is_neutral_until_three_distinct_binaries(self):
        for binary in ("a", "b"):
            self._trial(binary, "deep_analyze_functions", status="failed")
        prior = self.store.strategy_adjustment(
            objective="general", format="ELF", architecture="x86_64",
            command_id="deep_analyze_functions",
        )
        self.assertFalse(prior["eligible"])
        self.assertEqual(prior["bonus"], 0)

    def test_strategy_prior_learns_reliability_with_bounded_penalty(self):
        for binary in ("a", "b", "c"):
            self._trial(binary, "deep_analyze_functions", status="failed")
        prior = self.store.strategy_adjustment(
            objective="general", format="ELF", architecture="x86_64",
            command_id="deep_analyze_functions",
        )
        self.assertTrue(prior["eligible"])
        self.assertEqual(prior["bonus"], -1)
        self.assertEqual(prior["metric"], "execution_reliability_only")

    def test_corrupt_pattern_json_fails_closed_in_integrity_check(self):
        self._record_pattern("corrupt")
        with self.store._connect() as conn:
            conn.execute("UPDATE validated_patterns SET payload_json='{'")
        result = self.store.verify_integrity()
        self.assertFalse(result["valid"])
        self.assertTrue(any(item["table"] == "validated_patterns" for item in result["errors"]))

    def test_trials_are_idempotent_and_integrity_gated(self):
        first = self._trial("a", "index_functions")
        second = self._trial("a", "index_functions")
        self.assertEqual(first["recorded"], 1)
        self.assertEqual(second["recorded"], 0)
        rejected = self.store.record_command_trials(
            target_sha256=sha("b"), objective="general", format="ELF",
            architecture="x86_64",
            command_results=[{"command_id": "x", "status": "success"}],
            report_sha256=sha("bad"), target_integrity_verified=False,
        )
        self.assertEqual(rejected["recorded"], 0)
        self.assertTrue(self.store.verify_integrity()["valid"])

    def _phase_f(self, disposition="supported_candidate", target_sha=None, claim=None):
        return {
            "validation": {"status": "completed", "issue_count": 0},
            "evidence_registry": {
                "ids": ["ev-1", "ev-2"],
                "records": [
                    {"id": "ev-1", "description": "memcpy copy length buffer capacity bounds validation",
                     "provenance": {
                        "artifact": "target", "function": "validate", "source": "static-analysis"
                    }},
                    {"id": "ev-2", "description": "destination buffer capacity and copy length",
                     "provenance": {
                        "artifact": "target", "function": "copy", "source": "static-analysis"
                    }},
                ],
            },
            "findings": [{
                "claim": claim or "function validates input length before copy using memcpy buffer capacity",
                "disposition": disposition,
                "evidence_ids": ["ev-1", "ev-2"],
                "independent_support_sources": 2,
                "independent_refutation_sources": 2,
            }],
        }

    def _record_pattern(self, binary, disposition="supported_candidate", *, clean=True, claim=None,
                        source_family=None):
        phase_f = self._phase_f(disposition, claim=claim)
        if not clean:
            phase_f["validation"] = {"status": "completed_with_issues", "issue_count": 1}
        return self.store.record_validated_patterns(
            target_sha256=sha(binary),
            phase_f=phase_f,
            target_integrity_verified=True,
            source_report_sha256=sha(f"phase-f-{binary}"),
            source_family_sha256=sha(source_family) if source_family else None,
        )

    def test_unvalidated_or_unresolved_claims_never_enter_pattern_ledger(self):
        rejected = self._record_pattern("a", clean=False)
        self.assertEqual(rejected["recorded"], 0)
        phase_f = self._phase_f()
        phase_f["findings"][0]["evidence_ids"] = ["not-in-registry"]
        result = self.store.record_validated_patterns(
            target_sha256=sha("a"), phase_f=phase_f,
            target_integrity_verified=True, source_report_sha256=sha("r-a"),
        )
        self.assertEqual(result["recorded"], 0)

    def test_pattern_requires_three_distinct_binaries_to_promote(self):
        self._record_pattern("a")
        self._record_pattern("b")
        self.assertEqual(self.store.promoted_patterns(), [])
        self._record_pattern("c")
        promoted = self.store.promoted_patterns()
        self.assertEqual(len(promoted), 1)
        self.assertEqual(promoted[0]["distinct_binaries"], 3)

    def test_similar_findings_with_different_prose_form_one_cross_binary_pattern(self):
        claims = (
            "memcpy destination buffer size checked before copying input length",
            "copy routine validates buffer capacity before writing source bytes",
            "destination capacity bounds check guards memcpy operation",
        )
        for index, claim in enumerate(claims):
            self._record_pattern(f"varied-{index}", claim=claim)
        promoted = self.store.promoted_patterns()
        self.assertEqual(len(promoted), 1)
        self.assertEqual(promoted[0]["distinct_binaries"], 3)

    def test_conflicting_dispositions_block_promotion(self):
        for binary in ("a", "b"):
            self._record_pattern(binary, "supported_candidate")
        self._record_pattern("c", "refuted_candidate")
        self.assertEqual(self.store.promoted_patterns(), [])

    def test_independent_source_requirement_is_enforced(self):
        phase_f = self._phase_f()
        phase_f["findings"][0]["independent_support_sources"] = 1
        result = self.store.record_validated_patterns(
            target_sha256=sha("a"), phase_f=phase_f,
            target_integrity_verified=True, source_report_sha256=sha("r"),
        )
        self.assertEqual(result["recorded"], 0)

    def test_compiler_variants_of_one_source_family_do_not_promote(self):
        for binary in ("debug", "o0", "o2", "stripped"):
            self._record_pattern(binary, source_family="same-source-tree")
        self.assertEqual(self.store.promoted_patterns(), [])

    def test_three_independent_source_families_promote_even_with_multiple_variants(self):
        for family in ("source-a", "source-b", "source-c"):
            self._record_pattern(f"{family}-debug", source_family=family)
            self._record_pattern(f"{family}-optimized", source_family=family)
        promoted = self.store.promoted_patterns()
        self.assertEqual(len(promoted), 1)
        self.assertEqual(promoted[0]["distinct_source_families"], 3)
        self.assertEqual(promoted[0]["distinct_binaries"], 6)

    def test_holdout_source_family_is_excluded_from_pattern_reuse(self):
        for family in ("family-a", "family-b", "family-c"):
            self._record_pattern(f"{family}-binary", source_family=family)
        result = self.store.match_promoted_patterns(
            {"memory": {"api": "memcpy", "checks": ["buffer capacity", "copy length bounds"]}},
            target_sha256=sha("holdout-build"),
            target_source_family_sha256=sha("family-a"),
        )
        self.assertEqual(len(result["matches"]), 1)
        self.assertEqual(result["matches"][0]["distinct_training_source_families"], 2)
        self.assertTrue(result["excluded_current_source_family"])

    def test_oracle_evaluation_metrics_exclude_unknowns_and_require_complete_negative_coverage(self):
        pattern = sha("evaluation-pattern")
        common = {"pattern_key": pattern, "oracle_attested": True}
        self.assertEqual(self.store.record_pattern_evaluation(
            **common, target_sha256=sha("tp"), oracle_report_sha256=sha("oracle-tp"),
            outcome="true_positive", coverage_complete=False)["recorded"], 1)
        self.store.record_pattern_evaluation(
            **common, target_sha256=sha("fp"), oracle_report_sha256=sha("oracle-fp"),
            outcome="false_positive", coverage_complete=False)
        self.store.record_pattern_evaluation(
            **common, target_sha256=sha("fn"), oracle_report_sha256=sha("oracle-fn"),
            outcome="false_negative", coverage_complete=True)
        rejected_tn = self.store.record_pattern_evaluation(
            **common, target_sha256=sha("tn-incomplete"), oracle_report_sha256=sha("oracle-tn-bad"),
            outcome="true_negative", coverage_complete=False)
        self.assertEqual(rejected_tn["reason"], "complete_coverage_required_for_negative_outcome")
        rejected_fn = self.store.record_pattern_evaluation(
            **common, target_sha256=sha("fn-incomplete"), oracle_report_sha256=sha("oracle-fn-bad"),
            outcome="false_negative", coverage_complete=False)
        self.assertEqual(rejected_fn["reason"], "complete_coverage_required_for_negative_outcome")
        self.store.record_pattern_evaluation(
            **common, target_sha256=sha("tn"), oracle_report_sha256=sha("oracle-tn"),
            outcome="true_negative", coverage_complete=True)
        self.store.record_pattern_evaluation(
            **common, target_sha256=sha("unknown"), oracle_report_sha256=sha("oracle-unknown"),
            outcome="unknown", coverage_complete=False)
        metrics = self.store.pattern_evaluation_metrics(pattern)
        self.assertEqual(metrics["counts"]["unknown"], 1)
        self.assertEqual(metrics["precision"], 0.5)
        self.assertEqual(metrics["recall"], 0.5)
        self.assertEqual(metrics["false_positive_rate"], 0.5)
        self.assertTrue(metrics["unknown_excluded_from_denominators"])

    def test_low_oracle_precision_removes_only_the_pattern_priority_bonus(self):
        for family in ("quality-a", "quality-b", "quality-c"):
            self._record_pattern(f"{family}-binary", source_family=family)
        pattern_key = self.store.promoted_patterns()[0]["pattern_key"]
        for index in range(5):
            self.store.record_pattern_evaluation(
                pattern_key=pattern_key, target_sha256=sha(f"bad-holdout-{index}"),
                source_family_sha256=sha(f"quality-holdout-family-{index}"),
                oracle_report_sha256=sha(f"bad-oracle-{index}"),
                outcome="false_positive", coverage_complete=False, oracle_attested=True,
            )
        class Registry:
            def runnable(self, state):
                return [AnalysisCommand(
                    command_id="deep_analyze_functions", description="static analysis",
                    runner=lambda state: {},
                )]

        state = AnalysisState(
            target_path="holdout", sha256=sha("new-holdout"), size=10,
            format="ELF", architecture="x86_64", objective="general",
        )
        state.facts["memory"] = {
            "api": "memcpy", "buffer": "capacity", "check": "copy length bounds"
        }
        planner = AdaptiveAnalysisPlanner(Registry(), learning_store=self.store)
        planner.next_command(state)
        matches = planner.decisions[0]["validated_pattern_matches"]
        self.assertEqual(matches[0]["quality_status"], "low_precision")
        self.assertFalse(matches[0]["planner_eligible"])
        self.assertFalse(any("validated-pattern-prior" in reason
                             for reason in planner.decisions[0]["reasons"]))

    def test_oracle_evaluations_are_idempotent_and_attestation_gated(self):
        args = {
            "pattern_key": sha("pattern"), "target_sha256": sha("holdout"),
            "oracle_report_sha256": sha("oracle-report"), "outcome": "true_positive",
            "coverage_complete": False,
        }
        denied = self.store.record_pattern_evaluation(**args, oracle_attested=False)
        self.assertEqual(denied["reason"], "oracle_attestation_required")
        first = self.store.record_pattern_evaluation(**args, oracle_attested=True)
        second = self.store.record_pattern_evaluation(**args, oracle_attested=True)
        self.assertEqual(first["recorded"], 1)
        self.assertTrue(second["duplicate"])
        self.assertEqual(self.store.pattern_evaluation_metrics(args["pattern_key"])["total"], 1)

    def test_repeated_evaluations_from_one_source_family_count_once(self):
        pattern = sha("family-aggregated-pattern")
        for index in range(7):
            self.store.record_pattern_evaluation(
                pattern_key=pattern, target_sha256=sha(f"variant-{index}"),
                source_family_sha256=sha("same-source-family"),
                oracle_report_sha256=sha(f"oracle-variant-{index}"),
                outcome="false_positive", coverage_complete=False, oracle_attested=True,
            )
        metrics = self.store.pattern_evaluation_metrics(pattern)
        self.assertEqual(metrics["raw_observations"], 7)
        self.assertEqual(metrics["distinct_source_families"], 1)
        self.assertEqual(metrics["counts"]["false_positive"], 1)

    def test_conflicting_oracle_labels_within_a_family_become_unknown(self):
        pattern = sha("conflicted-family-pattern")
        for outcome in ("true_positive", "false_positive"):
            self.store.record_pattern_evaluation(
                pattern_key=pattern, target_sha256=sha(f"target-{outcome}"),
                source_family_sha256=sha("same-family"),
                oracle_report_sha256=sha(f"report-{outcome}"),
                outcome=outcome, coverage_complete=False, oracle_attested=True,
            )
        metrics = self.store.pattern_evaluation_metrics(pattern)
        self.assertEqual(metrics["counts"]["unknown"], 1)
        self.assertIsNone(metrics["precision"])

    def test_evaluation_column_tampering_fails_integrity(self):
        self.store.record_pattern_evaluation(
            pattern_key=sha("tamper-pattern"), target_sha256=sha("tamper-target"),
            oracle_report_sha256=sha("tamper-report"), outcome="true_positive",
            coverage_complete=False, oracle_attested=True,
        )
        with self.store._connect() as conn:
            conn.execute("UPDATE pattern_evaluations SET outcome='false_positive'")
        self.assertFalse(self.store.verify_integrity()["valid"])

    def test_lineage_and_evaluation_tampering_fail_closed(self):
        self._record_pattern("lineage-a")
        self._record_pattern("lineage-b")
        self._record_pattern("lineage-c")
        self.store.record_pattern_evaluation(
            pattern_key=sha("pattern"), target_sha256=sha("eval-target"),
            oracle_report_sha256=sha("eval-report"), outcome="unknown",
            coverage_complete=False, oracle_attested=True,
        )
        with self.store._connect() as conn:
            conn.execute("UPDATE pattern_lineage SET source_family_sha256=?",
                         (sha("tampered-family"),))
        self.assertFalse(self.store.verify_integrity()["valid"])

    def test_summary_reports_offline_and_integrity_state(self):
        self._trial("a", "index_functions")
        summary = self.store.summary()
        self.assertFalse(summary["network_access"])
        self.assertFalse(summary["target_execution"])
        self.assertTrue(summary["integrity"]["valid"])



    def test_repeated_runs_of_one_binary_do_not_meet_cross_binary_threshold(self):
        for index in range(8):
            self._trial("same-binary", "index_functions", report=f"rerun-{index}")
        prior = self.store.strategy_adjustment(
            objective="general", format="ELF", architecture="x86_64",
            command_id="index_functions",
        )
        self.assertFalse(prior["eligible"])
        self.assertEqual(prior["sample_binaries"], 1)

    def test_planner_consumes_bounded_local_prior(self):
        class Store:
            def strategy_adjustment(self, **kwargs):
                return {"bonus": 2, "eligible": True, "sample_binaries": 3}

        class Registry:
            def runnable(self, state):
                return [AnalysisCommand(
                    command_id="deep_analyze_functions",
                    description="static analysis",
                    runner=lambda state: {},
                )]

        state = AnalysisState(
            target_path="fixture", sha256=sha("planner-target"), size=10,
            format="ELF", architecture="x86_64", objective="general",
        )
        planner = AdaptiveAnalysisPlanner(Registry(), learning_store=Store())
        selected = planner.next_command(state)
        self.assertEqual(selected.command_id, "deep_analyze_functions")
        self.assertIn("local-execution-history:+2", planner.decisions[0]["reasons"])

    def test_promoted_pattern_matches_similar_holdout_evidence(self):
        for binary in ("train-a", "train-b", "train-c"):
            self._record_pattern(binary)
        result = self.store.match_promoted_patterns(
            {"memory": {"api": "memcpy", "checks": ["buffer capacity", "copy length bounds"]}},
            target_sha256=sha("holdout"),
        )
        self.assertEqual(len(result["matches"]), 1)
        self.assertTrue(result["matches"][0]["advisory_only"])
        self.assertIn("memcpy", result["matches"][0]["matched_terms"])

    def test_current_target_is_excluded_from_pattern_retrieval(self):
        for binary in ("train-a", "train-b", "train-c"):
            self._record_pattern(binary)
        result = self.store.match_promoted_patterns(
            {"api": "memcpy buffer capacity copy length"},
            target_sha256=sha("train-a"),
        )
        self.assertEqual(result["matches"][0]["distinct_training_binaries"], 2)

    def test_single_shared_term_is_not_enough_for_a_pattern_match(self):
        for binary in ("train-a", "train-b", "train-c"):
            self._record_pattern(binary)
        result = self.store.match_promoted_patterns(
            {"api": "memcpy"},
            target_sha256=sha("holdout"),
        )
        self.assertEqual(result["matches"], [])

    def test_unpromoted_pattern_is_not_retrieved(self):
        self._record_pattern("train-a")
        result = self.store.match_promoted_patterns(
            {"api": "memcpy buffer capacity copy length"},
            target_sha256=sha("holdout"),
        )
        self.assertEqual(result["matches"], [])

    def test_feature_integrity_tampering_fails_closed(self):
        for binary in ("train-a", "train-b", "train-c"):
            self._record_pattern(binary)
        with sqlite3.connect(self.store.path) as conn:
            conn.execute("UPDATE pattern_features SET feature_sha256=?", ("0" * 64,))
        result = self.store.match_promoted_patterns(
            {"api": "memcpy buffer capacity copy length"},
            target_sha256=sha("holdout"),
        )
        self.assertEqual(result["reason"], "store_integrity_failed")

    def test_refuted_pattern_is_traced_but_never_changes_command_priority(self):
        class Store:
            def match_promoted_patterns(self, facts, **kwargs):
                return {"matches": [{
                    "pattern_key": "b" * 64,
                    "disposition": "refuted_candidate",
                    "similarity": 0.9,
                    "distinct_training_binaries": 3,
                    "matched_terms": ["memcpy", "buffer"],
                    "advisory_only": True,
                }]}
            def strategy_adjustment(self, **kwargs):
                return {"bonus": 0, "eligible": False}

        class Registry:
            def runnable(self, state):
                return [
                    AnalysisCommand(command_id="extract_xrefs", description="xref", runner=lambda state: {}),
                    AnalysisCommand(command_id="deep_analyze_functions", description="deep", runner=lambda state: {}),
                ]

        state = AnalysisState(
            target_path="fixture", sha256=sha("refuted-holdout"), size=10,
            format="ELF", architecture="x86_64", objective="general",
        )
        state.facts["memory"] = {"api": "memcpy", "buffer": "capacity"}
        planner = AdaptiveAnalysisPlanner(Registry(), learning_store=Store())
        planner.next_command(state)
        decision = planner.decisions[0]
        self.assertEqual(decision["validated_pattern_matches"][0]["disposition"], "refuted_candidate")
        self.assertFalse(any("validated-pattern-prior:" in reason for reason in decision["reasons"]))

    def test_adaptive_planner_uses_promoted_pattern_only_as_advisory_prior(self):
        class Store:
            def match_promoted_patterns(self, facts, **kwargs):
                return {"matches": [{
                    "pattern_key": "a" * 64,
                    "disposition": "supported_candidate",
                    "similarity": 0.61,
                    "distinct_training_binaries": 3,
                    "matched_terms": ["memcpy", "buffer", "capacity"],
                    "advisory_only": True,
                }]}
            def strategy_adjustment(self, **kwargs):
                return {"bonus": 0, "eligible": False}

        class Registry:
            def runnable(self, state):
                return [
                    AnalysisCommand(
                        command_id="extract_xrefs", description="xref",
                        runner=lambda state: {},
                    ),
                    AnalysisCommand(
                        command_id="deep_analyze_functions", description="deep",
                        runner=lambda state: {},
                    ),
                ]

        state = AnalysisState(
            target_path="fixture", sha256=sha("holdout"), size=10,
            format="ELF", architecture="x86_64", objective="general",
        )
        state.facts["memory"] = {"api": "memcpy", "buffer": "capacity"}
        planner = AdaptiveAnalysisPlanner(Registry(), learning_store=Store())
        selected = planner.next_command(state)
        self.assertEqual(selected.command_id, "deep_analyze_functions")
        decision = planner.decisions[0]
        self.assertTrue(decision["validated_pattern_matches"][0]["advisory_only"])
        self.assertIn("validated-pattern-prior:", " ".join(decision["reasons"]))

    def test_real_store_pattern_flows_into_adaptive_planner_trace(self):
        for binary in ("real-a", "real-b", "real-c"):
            self._record_pattern(binary)

        class Registry:
            def runnable(self, state):
                return [
                    AnalysisCommand(
                        command_id="deep_analyze_functions", description="deep",
                        runner=lambda state: {},
                    ),
                ]

        state = AnalysisState(
            target_path="holdout", sha256=sha("real-holdout"), size=10,
            format="ELF", architecture="x86_64", objective="general",
        )
        state.facts["memory"] = {
            "api": "memcpy", "buffer": "capacity", "check": "copy length bounds"
        }
        planner = AdaptiveAnalysisPlanner(Registry(), learning_store=self.store)
        self.assertEqual(planner.next_command(state).command_id, "deep_analyze_functions")
        matches = planner.decisions[0]["validated_pattern_matches"]
        self.assertEqual(len(matches), 1)
        self.assertTrue(matches[0]["advisory_only"])
        self.assertEqual(matches[0]["distinct_training_binaries"], 3)

    def test_schema_v1_database_upgrades_without_losing_ledger(self):
        db = Path(self.temp.name) / "legacy-v1.sqlite3"
        with sqlite3.connect(db) as conn:
            conn.execute("CREATE TABLE learning_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            conn.execute("INSERT INTO learning_meta(key,value) VALUES('schema_version','1')")
        upgraded = LocalLearningStore(db)
        self.assertEqual(upgraded.summary()["schema_version"], 3)
        with sqlite3.connect(db) as conn:
            tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn("pattern_features", tables)

    def test_schema_v2_database_migrates_lineage_without_losing_observations(self):
        db = Path(self.temp.name) / "legacy-v2.sqlite3"
        legacy = LocalLearningStore(db)
        for binary in ("legacy-a", "legacy-b", "legacy-c"):
            phase_f = self._phase_f()
            legacy.record_validated_patterns(
                target_sha256=sha(binary), phase_f=phase_f,
                target_integrity_verified=True,
                source_report_sha256=sha(f"legacy-report-{binary}"),
            )
        with sqlite3.connect(db) as conn:
            conn.execute("DROP TABLE pattern_lineage")
            conn.execute("DROP TABLE pattern_evaluations")
            conn.execute("UPDATE learning_meta SET value='2' WHERE key='schema_version'")
        upgraded = LocalLearningStore(db)
        self.assertEqual(upgraded.summary()["schema_version"], 3)
        self.assertTrue(upgraded.verify_integrity()["valid"])
        promoted = upgraded.promoted_patterns()
        self.assertEqual(len(promoted), 1)
        self.assertEqual(promoted[0]["distinct_source_families"], 3)

    def test_store_integrity_detects_tampered_trial(self):
        self._trial("a", "index_functions")
        with sqlite3.connect(self.store.path) as conn:
            conn.execute("UPDATE command_trials SET payload_sha256=?", ("0" * 64,))
        result = self.store.verify_integrity()
        self.assertFalse(result["valid"])
        self.assertEqual(result["error_count"], 1)


if __name__ == "__main__":
    unittest.main()
