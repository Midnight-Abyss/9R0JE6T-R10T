import hashlib
import mmap
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from reverse_forge.analysis_orchestrator import (
    AnalysisCancelled,
    AnalysisCommandRegistry,
    AnalysisOrchestrator,
    AnalysisState,
)
from reverse_forge.binary_intel_engine import BinaryIntelEngine
from reverse_forge.whole_binary_function_indexer import WholeBinaryFunctionIndexer


class LargeTargetMmapTests(unittest.TestCase):
    def _state(self, path: Path, payload: bytes, cancel_check=None) -> AnalysisState:
        path.write_bytes(payload)
        return AnalysisState(
            target_path=str(path),
            sha256=hashlib.sha256(payload).hexdigest(),
            size=len(payload),
            _cancellation_check=cancel_check,
        )

    def test_large_target_uses_read_only_immutable_mmap_snapshot(self):
        payload = bytes(range(256)) * 64
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "large-target.bin"
            state = self._state(path, payload)
            with patch("reverse_forge.analysis_orchestrator.MAX_TARGET_CACHE_BYTES", 16):
                mapped = state.read_target_buffer(chunk_size=4096)

            self.assertIsInstance(mapped, mmap.mmap)
            self.assertEqual(mapped[:], payload)
            # The state may have a pre-existing small-target cache; the assertion
        # above that no mmap was created is the invariant for this range test.
            serialized = state.to_dict()
            self.assertNotIn("_target_mmap", serialized)
            self.assertNotIn("_target_snapshot_file", serialized)
            self.assertIs(state.read_target_buffer(), mapped)
            with self.assertRaises((TypeError, ValueError)):
                mapped[0] = 0

            backing_file = state._target_snapshot_file
            path.write_bytes(b"X" * len(payload))
            self.assertEqual(state.read_target_bytes(), payload)
            state.close_target_snapshot()
            self.assertTrue(mapped.closed)
            self.assertTrue(backing_file.closed)
            self.assertIsNone(state._target_mmap)
            self.assertIsNone(state._target_snapshot_file)

    def test_range_reader_returns_only_requested_bytes_and_enforces_bounds(self):
        payload = bytes(range(256)) * 128
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "range-target.bin"
            state = self._state(path, payload)
            with patch("reverse_forge.analysis_orchestrator.MAX_TARGET_CACHE_BYTES", 16):
                self.assertEqual(state.read_target_range(257, 31, max_bytes=31), payload[257:288])
                self.assertEqual(
                    b"".join(state.iter_target_chunks(offset=250, length=700, chunk_size=97)),
                    payload[250:950],
                )
                self.assertEqual(list(state.iter_target_chunks(offset=len(payload), length=0)), [])
                with self.assertRaisesRegex(ValueError, "target_range_exceeds_read_budget"):
                    state.read_target_range(0, 32, max_bytes=31)
                with self.assertRaisesRegex(TypeError, "target_range_budget_must_be_integer"):
                    state.read_target_range(0, 1, max_bytes=True)
                with self.assertRaisesRegex(ValueError, "target_range_out_of_bounds"):
                    state.read_target_range(len(payload) - 1, 2)
                with self.assertRaisesRegex(ValueError, "target_range_out_of_bounds"):
                    list(state.iter_target_chunks(offset=-1, length=1))
            self.assertIsNone(state._target_data)
            self.assertIsNone(state._target_mmap)
            self.assertIsNotNone(state._target_snapshot_file)
            state.close_target_snapshot()

    def test_first_small_range_read_accounts_for_full_cache_materialization(self):
        payload = b"S" * 8192
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "small-range-budget-target.bin"
            state = self._state(path, payload)
            from reverse_forge.analysis_orchestrator import AnalysisResourceBudget
            state._resource_budget = AnalysisResourceBudget(limits={
                "work_units": 100,
                "target_read_bytes": 9000,
                "allocation_bytes": 9000,
                "recursion_depth": 8,
            })
            with patch("reverse_forge.analysis_orchestrator.MAX_TARGET_CACHE_BYTES", 16384):
                self.assertEqual(state.read_target_range(100, 16), payload[100:116])
                consumed = state._resource_budget.snapshot()["consumed"]
                self.assertEqual(consumed["target_read_bytes"], len(payload) + 16)
                self.assertEqual(consumed["allocation_bytes"], len(payload) + 16)
                # The bytes cache is now populated: a later range charges only
                # its returned copy, not another complete source read/allocation.
                self.assertEqual(state.read_target_range(200, 8), payload[200:208])
                consumed = state._resource_budget.snapshot()["consumed"]
                self.assertEqual(consumed["target_read_bytes"], len(payload) + 24)
                self.assertEqual(consumed["allocation_bytes"], len(payload) + 24)
                self.assertIsNotNone(state._target_data)

    def test_small_range_rejects_budget_that_cannot_cover_cache_materialization(self):
        payload = b"T" * 8192
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "small-range-budget-exhaustion.bin"
            state = self._state(path, payload)
            from reverse_forge.analysis_orchestrator import AnalysisResourceBudget
            state._resource_budget = AnalysisResourceBudget(limits={
                "work_units": 100,
                "target_read_bytes": len(payload),
                "allocation_bytes": len(payload),
                "recursion_depth": 8,
            })
            with patch("reverse_forge.analysis_orchestrator.MAX_TARGET_CACHE_BYTES", 16384):
                with self.assertRaisesRegex(
                    RuntimeError, "resource_budget_exhausted:target_read_bytes"
                ):
                    state.read_target_range(0, 16)
            # The command fails before publishing a partial cache.
            self.assertIsNone(state._target_data)
            self.assertIsNone(state._target_snapshot_file)

    def test_large_range_reads_use_aligned_short_lived_windows(self):
        payload = bytes(range(251)) * 8192
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "window-target.bin"
            state = self._state(path, payload)
            with patch("reverse_forge.analysis_orchestrator.MAX_TARGET_CACHE_BYTES", 16):
                expected = payload[4093:8193]
                self.assertEqual(state.read_target_range(4093, len(expected)), expected)
                self.assertIsNotNone(state._target_snapshot_file)
                self.assertIsNone(state._target_mmap)
                # The source can change after snapshot publication; subsequent
                # windows remain bound to the verified immutable snapshot.
                path.write_bytes(b"Q" * len(payload))
                self.assertEqual(state.read_target_range(8190, 64), payload[8190:8254])
                self.assertIsNone(state._target_mmap)
                # Explicit legacy whole-byte access promotes the already
                # verified snapshot rather than reading the mutated source.
                self.assertEqual(state.read_target_bytes(), payload)
                self.assertIsNotNone(state._target_mmap)
                self.assertEqual(
                    b"".join(state.iter_target_chunks(offset=8190, length=4097, chunk_size=333)),
                    payload[8190:12287],
                )
                state.close_target_snapshot()
                self.assertTrue(state._target_snapshot_file is None)

    def test_chunk_iterator_checks_cancellation_between_chunks(self):
        payload = b"Z" * 8192
        checks = 0

        def cancel_after_first_chunk():
            nonlocal checks
            checks += 1
            return checks >= 6

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "cancel-chunks.bin"
            state = self._state(path, payload)
            with patch("reverse_forge.analysis_orchestrator.MAX_TARGET_CACHE_BYTES", 16):
                state.read_target_range(0, 1)
                state._cancellation_check = cancel_after_first_chunk
                chunks = state.iter_target_chunks(chunk_size=1024)
                self.assertEqual(len(next(chunks)), 1024)
                with self.assertRaises(AnalysisCancelled):
                    next(chunks)
            state.close_target_snapshot()

    def test_cached_full_buffer_reads_charge_each_command_budget(self):
        payload = b"R" * 8192
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "cached-budget-target.bin"
            state = self._state(path, payload)
            with patch("reverse_forge.analysis_orchestrator.MAX_TARGET_CACHE_BYTES", 16):
                state.read_target_buffer()
                from reverse_forge.analysis_orchestrator import AnalysisResourceBudget
                state._resource_budget = AnalysisResourceBudget(limits={
                    "work_units": 100, "target_read_bytes": len(payload) - 1,
                    "allocation_bytes": len(payload), "recursion_depth": 8,
                })
                with self.assertRaisesRegex(RuntimeError, "resource_budget_exhausted:target_read_bytes"):
                    state.read_target_buffer()
            state.close_target_snapshot()

    def test_large_target_snapshot_enforces_read_budget_before_copy(self):
        payload = b"A" * 8192
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "budget-target.bin"
            state = self._state(path, payload)
            with patch("reverse_forge.analysis_orchestrator.MAX_TARGET_CACHE_BYTES", 16):
                with self.assertRaisesRegex(ValueError, "target_exceeds_read_budget"):
                    state.read_target_buffer(max_bytes=len(payload) - 1, chunk_size=4096)
            self.assertIsNone(state._target_mmap)
            self.assertIsNone(state._target_snapshot_file)

    def test_cancelled_large_target_copy_does_not_publish_partial_snapshot(self):
        payload = b"B" * 32768
        calls = 0

        def cancel_after_checkpoints():
            nonlocal calls
            calls += 1
            return calls >= 4

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "cancel-target.bin"
            state = self._state(path, payload, cancel_after_checkpoints)
            with patch("reverse_forge.analysis_orchestrator.MAX_TARGET_CACHE_BYTES", 16):
                with self.assertRaises(AnalysisCancelled):
                    state.read_target_buffer(chunk_size=4096)
            self.assertIsNone(state._target_mmap)
            self.assertIsNone(state._target_snapshot_file)

    def test_large_target_snapshot_rejects_content_changed_after_preflight(self):
        payload = b"C" * 16384
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "changed-target.bin"
            state = self._state(path, payload)
            path.write_bytes(b"D" * len(payload))
            with patch("reverse_forge.analysis_orchestrator.MAX_TARGET_CACHE_BYTES", 16):
                with self.assertRaisesRegex(RuntimeError, "target_hash_changed_during_analysis"):
                    state.read_target_buffer(chunk_size=4096)
            self.assertIsNone(state._target_mmap)
            self.assertIsNone(state._target_snapshot_file)

    def test_orchestrator_streams_large_preflight_hash_and_exposes_close(self):
        payload = b"E" * 32768
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "orchestrated-large-target.bin"
            path.write_bytes(payload)
            with patch("reverse_forge.analysis_orchestrator.MAX_TARGET_CACHE_BYTES", 16):
                orchestrator = AnalysisOrchestrator(str(path))
                self.assertIsNone(orchestrator.state._target_data)
                mapped = orchestrator.state.read_target_buffer(chunk_size=4096)
                self.assertIsInstance(mapped, mmap.mmap)
                orchestrator.close()
                self.assertTrue(mapped.closed)
                self.assertIsNone(orchestrator.state._target_mmap)

    def test_mmap_buffer_is_accepted_by_elf_intel_and_function_indexer(self):
        repo_root = Path(__file__).resolve().parents[1]
        fixture = repo_root / "tests" / "fixtures" / "known_control_flow_unstripped.elf"
        payload = fixture.read_bytes()
        state = AnalysisState(
            target_path=str(fixture),
            sha256=hashlib.sha256(payload).hexdigest(),
            size=len(payload),
        )
        with patch("reverse_forge.analysis_orchestrator.MAX_TARGET_CACHE_BYTES", 16):
            mapped = state.read_target_buffer()
        try:
            intel = BinaryIntelEngine(mapped, filepath=str(fixture))
            self.assertIn("ELF", intel.format_name.upper())
            strings = BinaryIntelEngine.extract_strings_from_bytes(mapped)
            self.assertIsInstance(strings, dict)
            range_reads = []
            def read_range(offset, length):
                range_reads.append((offset, length))
                return state.read_target_range(offset, length)

            indexer = WholeBinaryFunctionIndexer(
                mapped, intel.metadata, cancel_check=state.check_cancelled,
                read_range=read_range,
            )
            entries = indexer.discover_all_functions(cancel_check=state.check_cancelled)
            self.assertGreater(len(entries), 0)
            self.assertTrue(range_reads)
            self.assertTrue(all(length > 0 for _, length in range_reads))
            self.assertLessEqual(
                sum(length for _, length in range_reads),
                indexer.MAX_FUNCTION_DISCOVERY_BYTES + 64 * len(entries) + 4096,
            )
        finally:
            state.close_target_snapshot()

    def test_function_indexer_operates_from_range_reader_without_full_mapping(self):
        repo_root = Path(__file__).resolve().parents[1]
        fixture = repo_root / "tests" / "fixtures" / "known_control_flow_unstripped.elf"
        payload = fixture.read_bytes()
        state = AnalysisState(
            target_path=str(fixture),
            sha256=hashlib.sha256(payload).hexdigest(),
            size=len(payload),
        )
        reads = []
        def read_range(offset, length):
            reads.append((offset, length))
            return state.read_target_range(offset, length)

        indexer = WholeBinaryFunctionIndexer(
            b"", {}, cancel_check=state.check_cancelled,
            read_range=read_range, target_size=state.size,
        )
        with patch("reverse_forge.analysis_orchestrator.MAX_TARGET_CACHE_BYTES", 0):
            entries = indexer.discover_all_functions(cancel_check=state.check_cancelled)
        self.assertEqual(indexer.elf_metadata["parse_status"], "supported_elf64_little_x86_64")
        self.assertGreater(len(entries), 0)
        self.assertTrue(reads)
        self.assertIsNone(state._target_mmap)
        self.assertIsNone(state._target_data)
        self.assertIsNotNone(state._target_snapshot_file)
        self.assertTrue(all(length > 0 for _, length in reads))
        self.assertLessEqual(
            sum(length for _, length in reads),
            indexer.MAX_FUNCTION_DISCOVERY_BYTES + 64 * len(entries) + 8192,
        )
        state.close_target_snapshot()

    def test_identify_binary_uses_bounded_range_reads_without_full_buffer(self):
        repo_root = Path(__file__).resolve().parents[1]
        fixture = repo_root / "tests" / "fixtures" / "known_control_flow_unstripped.elf"
        payload = fixture.read_bytes()
        state = AnalysisState(
            target_path=str(fixture),
            sha256=hashlib.sha256(payload).hexdigest(),
            size=len(payload),
        )
        try:
            with patch("reverse_forge.analysis_orchestrator.MAX_TARGET_CACHE_BYTES", 0), patch.object(
                state, "read_target_buffer", side_effect=AssertionError("whole target buffer requested")
            ):
                result = AnalysisCommandRegistry._identify_binary(state)
            self.assertEqual(result["metadata"]["detected_format"], "ELF")
            self.assertEqual(state.format, "ELF")
            self.assertTrue(result["metadata"].get("sections"))
            self.assertIsNone(state._target_data)
            self.assertIsNone(state._target_mmap)
            self.assertIsNotNone(state._target_snapshot_file)
        finally:
            state.close_target_snapshot()

    def test_function_indexer_rejects_size_mismatch_without_range_reader(self):
        with self.assertRaisesRegex(ValueError, "target_size_requires_range_reader"):
            WholeBinaryFunctionIndexer(b"small", {}, target_size=100)


    def test_unified_index_deep_and_vsa_paths_do_not_request_whole_buffer(self):
        repo_root = Path(__file__).resolve().parents[1]
        fixture = repo_root / "tests" / "fixtures" / "known_control_flow_unstripped.elf"
        payload = fixture.read_bytes()
        state = AnalysisState(
            target_path=str(fixture),
            sha256=hashlib.sha256(payload).hexdigest(),
            size=len(payload),
            facts={"metadata": {}, "analysis_targets": [], "function_analyses": []},
        )
        with patch("reverse_forge.analysis_orchestrator.MAX_TARGET_CACHE_BYTES", 0), patch.object(state, "read_target_buffer", side_effect=AssertionError("whole target buffer requested")):
            indexed = AnalysisCommandRegistry._index_functions(state)
            self.assertGreater(len(indexed["functions"]), 0)
            self.assertEqual(indexed["function_scan"]["status"], "complete")
            deep = AnalysisCommandRegistry._deep_analyze_functions(state)
            self.assertEqual(deep["function_analyses"], [])
            vsa = AnalysisCommandRegistry._analyze_value_sets(state)
            self.assertIn("value_set_analysis", vsa)
        self.assertIsNone(state._target_mmap)
        self.assertIsNone(state._target_data)
        self.assertIsNotNone(state._target_snapshot_file)
        state.close_target_snapshot()



if __name__ == "__main__":
    unittest.main()
