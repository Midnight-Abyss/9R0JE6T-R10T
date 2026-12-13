import hashlib
import os
import struct
import tempfile
import time
import unittest
from unittest.mock import patch

from reverse_forge.analysis_orchestrator import (
    AnalysisCancelled,
    AnalysisCommand,
    AnalysisCommandRegistry,
    AnalysisOrchestrator,
    AnalysisPlanner,
    AnalysisResourceBudget,
    AnalysisState,
    ResourceBudgetExceeded,
    _read_file_chunks,
)


class TestAnalysisOrchestrator(unittest.TestCase):
    def test_registry_is_dependency_driven(self):
        registry = AnalysisCommandRegistry()
        state = AnalysisState(target_path="sample", sha256="abc", size=1)
        self.assertEqual(registry.runnable(state)[0].command_id, "identify_binary")
        state.add_facts({"metadata": {}})
        ids = [x.command_id for x in registry.runnable(state)]
        self.assertIn("extract_strings", ids)
        self.assertIn("index_functions", ids)
        extract_command = next(
            command for command in registry.list()
            if command.command_id == "extract_strings"
        )
        self.assertEqual(extract_command.produces, {"strings", "string_scan"})
        xref_command = next(
            command for command in registry.list()
            if command.command_id == "extract_xrefs"
        )
        self.assertEqual(xref_command.produces, {"xrefs", "xref_scan"})
        index_command = next(
            command for command in registry.list()
            if command.command_id == "index_functions"
        )
        self.assertEqual(index_command.produces, {"functions", "function_scan"})

    def test_planner_orders_reconnaissance_before_correlation(self):
        registry = AnalysisCommandRegistry()
        planner = AnalysisPlanner(registry)
        state = AnalysisState(target_path="sample", sha256="abc", size=1)
        self.assertEqual(planner.plan(state, max_steps=1), ["identify_binary"])

        state.add_facts({"metadata": {}})
        state.completed_commands.append("identify_binary")
        plan = planner.plan(state, max_steps=18)
        self.assertEqual(
            plan,
            ["extract_strings", "index_functions", "detect_capabilities",
             "extract_xrefs", "prioritize_functions", "deep_analyze_functions",
             "analyze_value_sets", "validate_value_set_targets", "analyze_taint_flows",
             "correlate_function_flows", "build_dossier", "summarize_memory_effects",
             "build_evidence_graph", "query_evidence_graph", "prioritize_investigations",
             "expand_investigation", "plan_investigation_strategy",
             "execute_investigation_strategy"],
        )


    def test_capability_detection_uses_bounded_evidence_without_reading_target(self):
        state = AnalysisState(
            target_path="not-materialized", sha256="abc", size=999999,
            facts={
                "metadata": {"imported_symbols": ["socket", "connect"]},
                "strings": {"urls": ["https://bounded.example/path"], "general": []},
                "string_scan": {"status": "complete_for_selected_ranges"},
            },
        )
        with patch.object(state, "read_target_buffer", side_effect=AssertionError("whole target read")):
            result = AnalysisCommandRegistry._detect_capabilities(state)
        ids = {item["capability_id"] for item in result["capabilities"]}
        self.assertIn("CAP-NET-001", ids)
        self.assertEqual(result["capability_scan"]["status"], "complete_for_selected_ranges")
        self.assertEqual(result["capability_scan"]["scope"], "parsed_imports_and_bounded_string_facts")
        self.assertEqual(result["capability_scan"]["matches"], len(result["capabilities"]))

    def test_capability_detection_marks_truncated_string_evidence_partial(self):
        state = AnalysisState(
            target_path="not-materialized", sha256="abc", size=999999,
            facts={
                "metadata": {"imported_symbols": []},
                "strings": {"urls": [], "general": []},
                "string_scan": {"status": "bounded_partial"},
            },
        )
        with patch.object(state, "read_target_buffer", side_effect=AssertionError("whole target read")):
            result = AnalysisCommandRegistry._detect_capabilities(state)
        self.assertEqual(result["capabilities"], [])
        self.assertEqual(result["capability_scan"]["status"], "bounded_partial")
        self.assertEqual(result["capability_scan"]["string_scan_status"], "bounded_partial")

    def test_capability_detection_unknown_string_scan_is_not_complete(self):
        state = AnalysisState(
            target_path="not-materialized", sha256="abc", size=10,
            facts={"metadata": {"imported_symbols": ["socket"]}, "strings": {}},
        )
        result = AnalysisCommandRegistry._detect_capabilities(state)
        self.assertEqual(result["capability_scan"]["status"], "bounded_partial")
        self.assertEqual(result["capability_scan"]["string_scan_status"], "unknown")

    def test_xref_extraction_uses_bounded_code_and_preview_ranges(self):
        payload = bytearray(512)
        payload[0x20:0x25] = bytes([0xE8, 0x10, 0, 0, 0])
        payload[0x25:0x2c] = bytes([0x48, 0x8D, 0x05]) + struct.pack("<i", 0x80 - (0x25 + 7))
        preview = b"https://range.example/path"
        payload[0x80:0x80 + len(preview) + 1] = preview + bytes([0])
        original = bytes(payload)
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(original)
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))
        state = AnalysisState(
            target_path=target_path, sha256=hashlib.sha256(original).hexdigest(),
            size=len(original),
            facts={"metadata": {
                "entry_point": "0x401000", "entry_file_offset": "0x20",
                "sections": [{"name": ".text", "raw_offset": "0x20",
                              "raw_size": 256, "virtual_address": "0x401000",
                              "executable": True}],
            }},
        )
        with patch.object(state, "read_target_buffer", side_effect=AssertionError("whole target read")):
            result = AnalysisCommandRegistry._extract_xrefs(state)
        self.assertEqual([item["xref_type"] for item in result["xrefs"]],
                         ["CALL_REL32", "RIP_RELATIVE_LEA"])
        self.assertEqual(result["xrefs"][1]["resolved_target_preview"], '"https://range.example/path"')
        self.assertEqual(result["xref_scan"]["status"], "complete_for_entrypoint_window")
        self.assertEqual(result["xref_scan"]["window_offset"], 0x20)
        self.assertLessEqual(result["xref_scan"]["bytes_scanned"], 512)

    def test_xref_header_fallback_is_explicitly_partial(self):
        original = b"\\x00" * 128
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(original)
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))
        state = AnalysisState(
            target_path=target_path, sha256=hashlib.sha256(original).hexdigest(),
            size=len(original), facts={"metadata": {"sections": []}},
        )
        result = AnalysisCommandRegistry._extract_xrefs(state)
        self.assertEqual(result["xref_scan"]["scope"], "header_prefix_fallback")
        self.assertEqual(result["xref_scan"]["status"], "bounded_partial")

    def test_section_reads_and_chunk_iteration_are_range_bounded(self):
        original = b"HEADER" + b"A" * 32 + b"SECTION-DATA" + b"Z" * 32
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(original)
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))
        state = AnalysisState(target_path=target_path, sha256=hashlib.sha256(original).hexdigest(), size=len(original))
        section = {"name": ".data", "raw_offset": "0x26", "raw_size": 12}
        with patch("reverse_forge.analysis_orchestrator.MAX_TARGET_CACHE_BYTES", 1):
            self.assertEqual(state.read_target_section(section), b"SECTION-DATA")
            self.assertEqual(b"".join(state.iter_target_section_chunks(section, chunk_size=5)), b"SECTION-DATA")
        self.assertIsNone(state._target_mmap)
        self.assertIsNotNone(state._target_snapshot_file)

    def test_section_range_rejects_invalid_offsets_and_lengths(self):
        original = b"0123456789"
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(original)
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))
        state = AnalysisState(target_path=target_path, sha256=hashlib.sha256(original).hexdigest(), size=len(original))
        with self.assertRaisesRegex(ValueError, "target_section_range_out_of_bounds"):
            state.read_target_section({"raw_offset": 8, "raw_size": 4})
        with self.assertRaisesRegex(ValueError, "target_section_range_out_of_bounds"):
            state.read_target_section({"raw_offset": 2, "raw_size": 4}, relative_offset=3, length=2)
        with self.assertRaisesRegex(ValueError, "target_section_range_out_of_bounds"):
            state.read_target_section({"raw_offset": 2, "raw_size": 4}, length=5)
        with self.assertRaisesRegex(ValueError, "target_section_missing_raw_range"):
            state.read_target_section({"virtual_address": "0x1000", "virtual_size": 4})

    def test_string_extraction_scans_sections_and_preserves_chunk_boundary_strings(self):
        size = 3 * 1024 * 1024
        payload = bytearray(b"\x00" * size)
        boundary_text = b"https://boundary.example/resource"
        boundary_offset = 1024 * 1024 - 9
        payload[boundary_offset:boundary_offset + len(boundary_text)] = boundary_text
        late_text = b"/usr/local/morrow/agent"
        late_offset = 2 * 1024 * 1024 + 128
        payload[late_offset:late_offset + len(late_text)] = late_text
        original = bytes(payload)
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(original)
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))
        state = AnalysisState(target_path=target_path, sha256=hashlib.sha256(original).hexdigest(), size=len(original), facts={"metadata": {"sections": [{"name": ".rdata", "raw_offset": "0x0", "raw_size": size}]}})
        result = AnalysisCommandRegistry._extract_strings(state)
        self.assertIn(boundary_text.decode(), result["strings"]["urls"])
        self.assertIn(late_text.decode(), result["strings"]["paths"])
        self.assertEqual(result["string_scan"]["bytes_scanned"], size)
        self.assertEqual(result["string_scan"]["scope"], "file_backed_sections")
        self.assertIsNone(state._target_mmap)

    def test_string_extraction_reports_header_fallback_as_partial_for_large_targets(self):
        original = b"\x00" * (3 * 1024 * 1024)
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(original)
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))
        state = AnalysisState(target_path=target_path, sha256=hashlib.sha256(original).hexdigest(), size=len(original), facts={"metadata": {"sections": []}})
        result = AnalysisCommandRegistry._extract_strings(state)
        self.assertEqual(result["string_scan"]["status"], "bounded_partial")
        self.assertEqual(result["string_scan"]["scope"], "header_prefix_fallback")
        self.assertEqual(result["string_scan"]["bytes_scanned"], 2 * 1024 * 1024)

    def test_chunked_target_read_honors_cancellation_without_returning_partial_data(self):
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"A" * 20000)
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))

        checks = {"count": 0}

        def cancel_after_two_chunks():
            checks["count"] += 1
            if checks["count"] >= 3:
                raise AnalysisCancelled("test_cancelled_during_read")

        with self.assertRaisesRegex(AnalysisCancelled, "test_cancelled_during_read"):
            _read_file_chunks(
                target_path,
                cancel_check=cancel_after_two_chunks,
                chunk_size=4096,
            )
        self.assertGreaterEqual(checks["count"], 3)

    def test_chunked_target_read_enforces_budget_and_target_size(self):
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"0123456789")
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))

        original = b"0123456789"
        state = AnalysisState(
            target_path=target_path,
            sha256=hashlib.sha256(original).hexdigest(),
            size=len(original),
        )
        with self.assertRaisesRegex(ValueError, "target_exceeds_read_budget"):
            state.read_target_bytes(max_bytes=9, chunk_size=4096)
        state.size = 9
        with self.assertRaisesRegex(RuntimeError, "target_size_changed_during_analysis"):
            state.read_target_bytes(chunk_size=4096)

    def test_chunked_target_read_rejects_same_size_target_mutation(self):
        original = b"original-target"
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(original)
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))

        state = AnalysisState(
            target_path=target_path,
            sha256=hashlib.sha256(original).hexdigest(),
            size=len(original),
        )
        with open(target_path, "wb") as target:
            target.write(b"mutated-target!")
        with self.assertRaisesRegex(RuntimeError, "target_hash_changed_during_analysis"):
            state.read_target_bytes(chunk_size=4096)

    def test_standalone_constructor_hashing_honors_cancellation(self):
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"C" * (2 * 1024 * 1024))
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))

        checks = {"count": 0}

        def cancel_during_constructor_read():
            checks["count"] += 1
            return checks["count"] >= 2

        with self.assertRaisesRegex(
            AnalysisCancelled, "cancelled_during_orchestrator_preflight_read"
        ):
            AnalysisOrchestrator(
                target_path,
                cancel_check=cancel_during_constructor_read,
            )
        self.assertEqual(checks["count"], 2)

    def test_orchestrator_reuses_a_verified_immutable_target_snapshot(self):
        original = b"immutable-target-snapshot"
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(original)
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))

        orchestrator = AnalysisOrchestrator(target_path)
        state = orchestrator.state
        self.assertEqual(state.read_target_bytes(), original)
        self.assertIsNotNone(state._target_data)
        self.assertNotIn("_target_data", state.to_dict())
        with self.assertRaisesRegex(ValueError, "target_exceeds_read_budget"):
            state.read_target_bytes(max_bytes=1)

        with open(target_path, "wb") as target:
            target.write(b"mutated-target-snapshot")
        self.assertEqual(state.read_target_bytes(), original)

    def test_runtime_identity_allows_lazy_snapshot_load_and_verifies_content(self):
        original = b"lazy-target-snapshot"
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(original)
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))

        digest = hashlib.sha256(original).hexdigest()
        orchestrator = AnalysisOrchestrator(
            target_path,
            expected_sha256=digest,
            expected_size=len(original),
        )
        state = orchestrator.state
        self.assertIsNone(state._target_data)
        self.assertEqual(state.read_target_bytes(chunk_size=4096), original)
        self.assertIsNotNone(state._target_data)

        with open(target_path, "wb") as target:
            target.write(b"changed-target-snapshot")
        self.assertEqual(state.read_target_bytes(), original)

    def test_snapshot_cache_respects_memory_ceiling(self):
        original = b"cache-ceiling-fixture"
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(original)
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))

        with patch(
            "reverse_forge.analysis_orchestrator.MAX_TARGET_CACHE_BYTES",
            len(original) - 1,
        ):
            orchestrator = AnalysisOrchestrator(
                target_path,
                expected_sha256=hashlib.sha256(original).hexdigest(),
                expected_size=len(original),
            )
            state = orchestrator.state
            self.assertEqual(state.read_target_bytes(), original)
            self.assertIsNone(state._target_data)

            with open(target_path, "wb") as target:
                target.write(b"cache-ceiling-mutated")
            with self.assertRaisesRegex(RuntimeError, "target_hash_changed_during_analysis"):
                state.read_target_bytes()

    def test_lazy_snapshot_rejects_modified_target_before_first_read(self):
        original = b"before-first-read"
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(original)
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))

        orchestrator = AnalysisOrchestrator(
            target_path,
            expected_sha256=hashlib.sha256(original).hexdigest(),
            expected_size=len(original),
        )
        with open(target_path, "wb") as target:
            target.write(b"after-first-read!")
        with self.assertRaisesRegex(RuntimeError, "target_hash_changed_during_analysis"):
            orchestrator.state.read_target_bytes(chunk_size=4096)


    def test_per_command_resource_budget_exhaustion_discards_partial_facts(self):
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"resource-budget-fixture")
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))

        def runner(state):
            state.check_cancelled()
            state.check_cancelled()
            return {"must_not_publish": True}

        registry = AnalysisCommandRegistry()
        registry._commands = {}
        registry.register(AnalysisCommand(
            command_id="budget_fixture",
            description="Resource budget exhaustion fixture",
            produces={"must_not_publish"},
            runner=runner,
        ))
        state = AnalysisOrchestrator(target_path, registry=registry).run(
            resource_budget_limits={"budget_fixture": {
                "work_units": 1,
                "target_read_bytes": 64,
                "allocation_bytes": 64,
                "recursion_depth": 2,
            }}
        )

        self.assertEqual(state.results[-1].status, "BUDGET_EXHAUSTED")
        self.assertIn("resource_budget_exhausted:work_units", state.results[-1].error)
        self.assertNotIn("must_not_publish", state.facts)
        self.assertEqual(state.completed_commands, [])
        self.assertIn("budget_fixture", state.failed_commands)
        self.assertEqual(
            state.results[-1].resource_metrics["resource_budget"]["consumed"]["work_units"],
            1,
        )


    def test_resource_budgets_are_isolated_per_capability(self):
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"isolated-budget-fixture")
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))

        def one_checkpoint(state, fact):
            state.check_cancelled()
            return {fact: True}

        registry = AnalysisCommandRegistry()
        registry._commands = {
            "first": AnalysisCommand(
                "first", "first budget", produces={"first_fact"},
                runner=lambda state: one_checkpoint(state, "first_fact"),
            ),
            "second": AnalysisCommand(
                "second", "second budget", produces={"second_fact"},
                runner=lambda state: one_checkpoint(state, "second_fact"),
            ),
        }
        limits = {
            command_id: {
                "work_units": 1,
                "target_read_bytes": 64,
                "allocation_bytes": 64,
                "recursion_depth": 2,
            }
            for command_id in ("first", "second")
        }
        state = AnalysisOrchestrator(target_path, registry=registry).run(
            max_steps=2, resource_budget_limits=limits
        )
        self.assertEqual(state.completed_commands, ["first", "second"])
        self.assertEqual(
            [result.resource_metrics["resource_budget"]["consumed"]["work_units"]
             for result in state.results],
            [1, 1],
        )

    def test_resource_budget_accounts_reads_and_scopes_recursion(self):
        budget = AnalysisResourceBudget(limits={
            "work_units": 8,
            "target_read_bytes": 16,
            "allocation_bytes": 32,
            "recursion_depth": 2,
        })
        budget.consume("target_read_bytes", 12)
        with self.assertRaisesRegex(ResourceBudgetExceeded, "target_read_bytes"):
            budget.consume("target_read_bytes", 5)
        with budget.recursion() as depth:
            self.assertEqual(depth, 1)
            with budget.recursion() as nested_depth:
                self.assertEqual(nested_depth, 2)
                with self.assertRaisesRegex(ResourceBudgetExceeded, "recursion_depth"):
                    with budget.recursion():
                        self.fail("over-depth recursion scope must not enter")
        self.assertEqual(budget.snapshot()["recursion_depth_current"], 0)
        self.assertEqual(budget.snapshot()["consumed"]["target_read_bytes"], 12)

    def test_cooperative_cancellation_is_checkpointed_and_safe_to_resume(self):
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"static-analysis-cancellation-fixture")
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))

        calls = []

        def runner(state):
            calls.append("started")
            state.check_cancelled()
            return {"cancel_fixture": "complete"}

        registry = AnalysisCommandRegistry()
        registry._commands = {}
        registry.register(AnalysisCommand(
            command_id="cancel_fixture",
            description="Cancellation regression fixture",
            produces={"cancel_fixture"},
            runner=runner,
        ))
        orchestrator = AnalysisOrchestrator(target_path, registry=registry)
        checks = {"count": 0}

        def cancel_during_command():
            checks["count"] += 1
            return checks["count"] >= 2

        state = orchestrator.run(cancel_check=cancel_during_command)
        self.assertEqual(calls, ["started"])
        self.assertEqual(state.stop_reason, "cancelled_by_caller")
        self.assertEqual(state.completed_commands, [])
        self.assertEqual(state.failed_commands, [])
        self.assertEqual(state.results[-1].status, "CANCELLED")
        self.assertNotIn("cancel_fixture", state.facts)

        checkpoint = state.to_dict()
        restored = AnalysisState.from_dict(
            checkpoint,
            target_path=target_path,
            target_sha256=state.sha256,
            target_size=state.size,
            allowed_command_ids={"cancel_fixture"},
        )
        resumed = AnalysisOrchestrator(
            target_path, registry=registry, resume_state=restored.to_dict()
        ).run(cancel_check=lambda: False)
        self.assertEqual(resumed.completed_commands, ["cancel_fixture"])
        self.assertEqual(resumed.facts["cancel_fixture"], "complete")
        self.assertEqual(len(calls), 2)

    def test_command_output_budget_fails_closed_and_records_resource_metrics(self):
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"command-output-budget-fixture")
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))
        registry = AnalysisCommandRegistry()
        registry._commands = {
            "large_output": AnalysisCommand(
                "large_output",
                "Oversized command output",
                produces={"large_fact"},
                runner=lambda state: {"large_fact": "x" * 2048},
            )
        }
        state = AnalysisOrchestrator(target_path, registry=registry).run(
            max_command_output_bytes=128
        )
        self.assertEqual(state.failed_commands, ["large_output"])
        self.assertNotIn("large_fact", state.facts)
        result = state.results[-1]
        self.assertEqual(result.status, "FAILED")
        self.assertGreater(result.resource_metrics["output_bytes"], 128)
        self.assertEqual(result.resource_metrics["output_budget_bytes"], 128)
        self.assertIsNotNone(result.resource_metrics["wall_time_ms"])

    def test_command_resource_metrics_survive_checkpoint_roundtrip(self):
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"command-resource-metrics-fixture")
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))
        registry = AnalysisCommandRegistry()
        registry._commands = {
            "small_output": AnalysisCommand(
                "small_output",
                "Small command output",
                produces={"small_fact"},
                runner=lambda state: {"small_fact": {"instruction_count": 17}},
            )
        }
        state = AnalysisOrchestrator(target_path, registry=registry).run()
        metrics = state.results[-1].resource_metrics
        self.assertEqual(metrics["produced_fact_count"], 1)
        self.assertGreater(metrics["output_bytes"], 0)
        self.assertEqual(metrics["output_budget_bytes"], 16 * 1024 * 1024)
        restored = AnalysisState.from_dict(
            state.to_dict(),
            target_path=target_path,
            target_sha256=state.sha256,
            target_size=state.size,
            allowed_command_ids={"small_output"},
        )
        self.assertEqual(restored.results[-1].resource_metrics, metrics)

    def test_command_cpu_budget_cancels_at_cooperative_checkpoint(self):
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"command-cpu-budget-fixture")
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))

        registry = AnalysisCommandRegistry()
        registry._commands = {
            "cpu_bound": AnalysisCommand(
                "cpu_bound",
                "Cooperatively bounded CPU work",
                produces={"cpu_fact"},
                runner=lambda state: self._consume_cpu_until_cancelled(state),
            )
        }
        state = AnalysisOrchestrator(target_path, registry=registry).run(
            max_command_cpu_seconds=0.1
        )
        self.assertEqual(state.stop_reason, "command_cpu_budget_exhausted")
        self.assertEqual(state.completed_commands, [])
        self.assertEqual(state.failed_commands, [])
        self.assertNotIn("cpu_fact", state.facts)
        result = state.results[-1]
        self.assertEqual(result.status, "CANCELLED")
        self.assertGreaterEqual(result.resource_metrics["cpu_time_ms"], 90.0)
        self.assertEqual(result.resource_metrics["cpu_budget_seconds"], 0.1)

    @staticmethod
    def _consume_cpu_until_cancelled(state):
        started = time.process_time()
        while time.process_time() - started < 0.5:
            state.check_cancelled()
        return {"cpu_fact": True}

    def test_command_cpu_budget_rejects_invalid_limits(self):
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"invalid-command-cpu-budget")
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))
        for invalid in (True, 0, -1, 601, float("inf"), 0.01):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(ValueError, "max_command_cpu_seconds"):
                    AnalysisOrchestrator(target_path).run(
                        max_command_cpu_seconds=invalid
                    )

    def test_command_output_budget_rejects_invalid_limits(self):
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"invalid-command-budget")
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))
        for invalid in (True, 0, -1, 33 * 1024 * 1024, 1.5):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(ValueError, "max_command_output_bytes"):
                    AnalysisOrchestrator(target_path).run(
                        max_command_output_bytes=invalid
                    )

    def test_cancel_check_must_be_callable(self):
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"cancel-check-validation")
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))
        with self.assertRaisesRegex(ValueError, "cancel_check must be callable"):
            AnalysisOrchestrator(target_path).run(cancel_check=True)

    def test_end_to_end_fixture(self):
        fixture = os.path.join(
            os.path.dirname(__file__), "fixtures", "known_control_flow_unstripped.elf"
        )
        if not os.path.exists(fixture):
            self.skipTest("deterministic ELF fixture unavailable")
        state = AnalysisOrchestrator(fixture).run()
        self.assertEqual(state.completed_commands, [
            "identify_binary", "extract_strings", "index_functions",
            "detect_capabilities", "extract_xrefs", "prioritize_functions",
            "deep_analyze_functions", "analyze_value_sets", "validate_value_set_targets",
            "analyze_taint_flows", "correlate_function_flows", "build_dossier",
            "summarize_memory_effects", "build_evidence_graph", "query_evidence_graph",
            "prioritize_investigations", "expand_investigation",
            "plan_investigation_strategy", "execute_investigation_strategy",
            "iterate_investigation", "build_context",
        ])
        self.assertEqual(state.failed_commands, [])
        self.assertIn("analyze_value_sets", state.completed_commands)
        self.assertIn("validate_value_set_targets", state.completed_commands)
        self.assertIn("analyze_taint_flows", state.completed_commands)
        self.assertEqual(state.facts["value_set_analysis"]["status"], "analyzed")
        self.assertEqual(
            state.facts["validated_value_set_analysis"]["validation_mode"],
            "static_recovered_structure_cross_check",
        )
        self.assertIn("STATIC VALUE-SET ANALYSIS", state.facts["context"])
        self.assertEqual(state.facts["value_set_analysis"]["engine"], "DatalogVSAEngine")
        self.assertTrue(all(candidate["authoritative_cfg_edge"] is False
                            for candidate in state.facts["value_set_analysis"]["candidates"]))
        self.assertEqual(state.facts["taint_analysis"]["status"], "analyzed")
        self.assertGreater(state.facts["taint_analysis"]["cfg_function_count"], 0)
        self.assertTrue(all(item["converged"]
                            for item in state.facts["taint_analysis"]["cfg_telemetry"]
                            if item["cfg_available"]))
        self.assertTrue(any("taint candidates" in item.lower()
                            for item in state.facts["evidence_graph"]["limitations"]))
        self.assertGreater(len(state.facts["functions"]), 0)
        self.assertIn("TARGET", state.facts["context"])


if __name__ == "__main__":
    unittest.main()


    @unittest.skipUnless(
        AnalysisResourceBudget.rss_sampling_supported(),
        "Linux /proc RSS sampling is unavailable",
    )
    def test_command_records_sampled_peak_rss_without_claiming_hard_limit(self):
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"rss-observation-fixture")
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))

        registry = AnalysisCommandRegistry()
        registry._commands = {}
        registry.register(AnalysisCommand(
            command_id="rss_fixture",
            description="RSS sampling fixture",
            produces={"rss_fact"},
            runner=lambda state: (
                state.check_cancelled(),
                {"rss_fact": True},
            )[1],
        ))
        state = AnalysisOrchestrator(target_path, registry=registry).run()
        observation = state.results[-1].resource_metrics["memory_observation"]
        self.assertEqual(state.results[-1].status, "COMPLETED")
        self.assertEqual(
            observation["sampling_method"], "linux_proc_statm_current_rss"
        )
        self.assertGreaterEqual(observation["sample_count"], 2)
        self.assertGreater(observation["peak_rss_bytes_observed"], 0)
        self.assertFalse(observation["continuous_peak_guaranteed"])
        self.assertFalse(observation["os_hard_limit"])

    @unittest.skipUnless(
        AnalysisResourceBudget.rss_sampling_supported(),
        "Linux /proc RSS sampling is unavailable",
    )
    def test_observed_rss_ceiling_discards_facts_before_publication(self):
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"rss-budget-fixture")
            target_path = target.name
        self.addCleanup(lambda: os.path.exists(target_path) and os.unlink(target_path))

        registry = AnalysisCommandRegistry()
        registry._commands = {}
        registry.register(AnalysisCommand(
            command_id="rss_budget_fixture",
            description="Observed RSS budget fixture",
            produces={"must_not_publish_rss"},
            runner=lambda state: {"must_not_publish_rss": True},
        ))
        state = AnalysisOrchestrator(target_path, registry=registry).run(
            max_command_rss_bytes=16 * 1024 * 1024
        )
        self.assertEqual(state.results[-1].status, "BUDGET_EXHAUSTED")
        self.assertIn("observed_rss_bytes", state.results[-1].error)
        self.assertNotIn("must_not_publish_rss", state.facts)


    def test_metadata_identification_can_skip_duplicate_string_materialization(self):
        from reverse_forge.binary_intel_engine import BinaryIntelEngine

        with unittest.mock.patch.object(
            BinaryIntelEngine, "extract_strings_from_bytes",
            side_effect=AssertionError("duplicate string extraction must be skipped"),
        ):
            engine = BinaryIntelEngine(b"not-a-binary", extract_strings=False)
        self.assertEqual(
            engine.extracted_strings,
            {"urls": [], "ips": [], "paths": [], "registry": [], "general": []},
        )

    def test_dossier_uses_published_facts_without_materializing_target(self):
        state = AnalysisState(
            target_path="not-materialized",
            sha256="a" * 64,
            size=4096,
            format="ELF",
            architecture="x64",
            entry_point="0x401000",
            facts={
                "metadata": {
                    "detected_format": "ELF",
                    "architecture": "x64",
                    "entry_point": "0x401000",
                    "sections": [{"name": ".text"}],
                    "imported_symbols": ["open", "read"],
                    "exported_symbols": ["main"],
                    "mitigations": {"nx": True},
                },
                "strings": {"urls": ["https://example.invalid"], "general": ["marker"]},
                "string_scan": {"status": "complete_for_selected_ranges", "bytes_scanned": 128},
                "function_scan": {"status": "bounded_partial", "bytes_scanned": 64},
                "capability_scan": {"status": "complete_for_selected_ranges"},
                "capabilities": [{"capability_id": "CAP-FS-001"}],
                "functions": [{"name": "main", "va": "0x401000"}],
                "xrefs": [{"source": "0x401000", "target": "0x401010"}],
                "function_analyses": [],
                "evidence_graph": {"nodes": [{"id": "function:main"}], "edges": []},
            },
        )
        with patch.object(state, "read_target_buffer", side_effect=AssertionError("whole target read")):
            first = AnalysisCommandRegistry._build_dossier(state)["dossier"]
            second = AnalysisCommandRegistry._build_dossier(state)["dossier"]
        self.assertEqual(first, second)
        self.assertEqual(first["schema_version"], "2.0")
        self.assertEqual(first["sha256"], "a" * 64)
        self.assertEqual(first["capabilities_count"], 1)
        self.assertEqual(first["top_xrefs"][0]["target"], "0x401010")
        self.assertEqual(first["analysis_coverage"]["status"], "partial")
        self.assertIn("function_scan", first["analysis_coverage"]["incomplete_scans"])
        self.assertEqual(first["provenance"]["functions"]["source_command"], "initial_or_external_state")
        self.assertTrue(any("incomplete" in item for item in first["limitations"]))

    def test_dossier_reports_failed_commands_and_caps_large_collections(self):
        state = AnalysisState(
            target_path="not-materialized", sha256="b" * 64, size=1,
            facts={
                "metadata": {"sections": [], "imported_symbols": [], "exported_symbols": []},
                "strings": {},
                "functions": [{"name": f"fn_{i}"} for i in range(10005)],
                "capabilities": [],
                "xrefs": [],
            },
        )
        state.failed_commands.append("deep_analyze_functions")
        dossier = AnalysisCommandRegistry._build_dossier(state)["dossier"]
        self.assertEqual(len(dossier["functions"]), 10000)
        self.assertEqual(dossier["analysis_coverage"]["status"], "partial")
        self.assertIn("deep_analyze_functions", dossier["analysis_coverage"]["failed_commands"])
        self.assertTrue(any("failed" in item for item in dossier["limitations"]))
