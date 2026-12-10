"""
Tests for Phase 23 & Phase 24: Fine-Grained Assembly Taint Tracker & CFG Patch Diffing Engine.
"""

import unittest
from reverse_forge.fine_grain_taint_engine import FineGrainedTaintTracker, TaintTag
from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry, AnalysisState
from reverse_forge.bindiff_engine import BinaryDiffEngine, FunctionCFG


class TestPhase23FineGrainedTaint(unittest.TestCase):
    def setUp(self):
        self.tracker = FineGrainedTaintTracker(calling_convention="amd64")

    def test_xor_zeroing_clears_taint(self):
        self.tracker.mark_tainted("rax", TaintTag.TAINTED_INPUT, "untrusted_socket")
        self.assertEqual(self.tracker.get_taint("rax")[0], TaintTag.TAINTED_INPUT)

        # xor eax, eax
        self.tracker.step_instruction("xor", ["eax", "eax"])
        self.assertEqual(self.tracker.get_taint("rax")[0], TaintTag.CLEAN)

    def test_taint_propagation_mov_and_arith(self):
        self.tracker.mark_tainted("rax", TaintTag.TAINTED_LENGTH, "packet_header")
        # mov rdx, rax
        self.tracker.step_instruction("mov", ["rdx", "rax"])
        self.assertEqual(self.tracker.get_taint("rdx")[0], TaintTag.TAINTED_LENGTH)

        # add rdx, 8
        self.tracker.step_instruction("add", ["rdx", "8"])
        self.assertEqual(self.tracker.get_taint("rdx")[0], TaintTag.TAINTED_LENGTH)

    def test_memcpy_length_taint_violation(self):
        # Setup: rdx holds tainted length from network input
        self.tracker.mark_tainted("rdx", TaintTag.TAINTED_LENGTH, "recv_buffer")
        # Call memcpy(rdi=dst, rsi=src, rdx=size)
        v = self.tracker.step_instruction("call", ["memcpy"])
        self.assertIsNotNone(v)
        self.assertEqual(v.sink_name, "memcpy")
        self.assertEqual(v.cwe_id, "CWE-119")
        self.assertEqual(v.violation_type, "TAINTED_LENGTH_ARGUMENT")
        self.assertEqual(v.tainted_operand, "rdx")

    def test_system_command_taint_violation(self):
        # Setup: rdi holds tainted command string
        self.tracker.mark_tainted("rdi", TaintTag.TAINTED_INPUT, "web_request")
        v = self.tracker.step_instruction("call", ["system"])
        self.assertIsNotNone(v)
        self.assertEqual(v.sink_name, "system")
        self.assertEqual(v.cwe_id, "CWE-78")
        self.assertEqual(v.violation_type, "TAINTED_COMMAND_EXECUTION")

    def test_plt_and_import_decorated_sink_names_are_normalized(self):
        self.tracker.mark_tainted("rdx", TaintTag.TAINTED_LENGTH, "recv_buffer")
        violation = self.tracker.step_instruction("call", ["memcpy@plt"])
        self.assertIsNotNone(violation)
        self.assertEqual(violation.cwe_id, "CWE-119")
        self.tracker.clear_taint("rdx")
        self.tracker.mark_tainted("rdi", TaintTag.TAINTED_INPUT, "web_request")
        violation = self.tracker.step_instruction("call", ["__imp_system"])
        self.assertIsNotNone(violation)
        self.assertEqual(violation.cwe_id, "CWE-78")

    def test_arm64_uil_sink_uses_arm64_argument_registers(self):
        tracker = FineGrainedTaintTracker(calling_convention="arm64")
        tracker.mark_tainted("x0", TaintTag.TAINTED_INPUT, "network_input")
        from reverse_forge.unified_il_lifter import UnifiedILLifter
        lifter = UnifiedILLifter(target_arch="arm64")
        instruction = lifter.lift_instruction("bl", ["system"])
        violation = tracker.step_uil_instruction(instruction)
        self.assertIsNotNone(violation)
        self.assertEqual(violation.cwe_id, "CWE-78")

    def test_win64_sink_uses_third_argument_register_r8(self):
        tracker = FineGrainedTaintTracker(calling_convention="win64")
        tracker.mark_tainted("r8", TaintTag.TAINTED_LENGTH, "untrusted_length")
        violation = tracker.step_instruction("call", ["memcpy@plt"])
        self.assertIsNotNone(violation)
        self.assertEqual(violation.cwe_id, "CWE-119")
        self.assertEqual(violation.tainted_operand, "r8")

    def test_assembly_operand_split_preserves_arm64_memory_commas(self):
        split = AnalysisCommandRegistry._split_assembly_operands("x0, [x1, #16], x2")
        self.assertEqual(split, ["x0", "[x1, #16]", "x2"])

    def test_arm64_runtime_taint_command_emits_candidate(self):
        state = AnalysisState(target_path="fixture", sha256="abc", size=1)
        state.facts["function_analyses"] = [{
            "name": "arm_handler",
            "va": "0x1000",
            "arch": "arm64",
            "instructions": [
                {"va": "0x1000", "mnem": "bl", "ops": "recv"},
                {"va": "0x1004", "mnem": "mov", "ops": "x2, x0"},
                {"va": "0x1008", "mnem": "bl", "ops": "memcpy"},
            ],
            "call_instructions": [
                {"va": "0x1000", "operand": "recv"},
                {"va": "0x1008", "operand": "memcpy"},
            ],
        }]
        result = AnalysisCommandRegistry._analyze_taint_flows(state)["taint_analysis"]
        self.assertEqual(result["status"], "analyzed")
        self.assertEqual(result["candidate_count"], 1)
        self.assertEqual(result["candidates"][0]["architecture"], "arm64")
        self.assertEqual(result["candidates"][0]["cwe_id"], "CWE-119")

    def test_cfg_may_join_preserves_taint_from_any_predecessor(self):
        from reverse_forge.unified_il_lifter import UnifiedILLifter
        lifter = UnifiedILLifter(target_arch="x64")
        def ins(mnemonic, operands, va):
            return lifter.lift_instruction(mnemonic, operands, raw_text=f"{va}: {mnemonic}")
        blocks = [
            {"addr": "0x1", "successors": ["0x2", "0x3"], "instructions": [
                ins("call", ["recv"], "0x1"),
                ins("mov", ["rdx", "rax"], "0x2"),
            ]},
            {"addr": "0x2", "successors": ["0x4"], "instructions": [
                ins("xor", ["rdx", "rdx"], "0x3"),
            ]},
            {"addr": "0x3", "successors": ["0x4"], "instructions": [
                ins("nop", [], "0x4"),
            ]},
            {"addr": "0x4", "successors": [], "instructions": [
                ins("call", ["memcpy"], "0x5"),
            ]},
        ]
        tracker = FineGrainedTaintTracker("amd64")
        result = tracker.analyze_uil_cfg(blocks)
        self.assertTrue(result["converged"])
        self.assertEqual(result["block_count"], 4)
        self.assertEqual(len(result["violations"]), 1)
        self.assertEqual(result["violations"][0].cwe_id, "CWE-119")

    def test_cfg_join_reports_clean_when_all_predecessors_kill_taint(self):
        from reverse_forge.unified_il_lifter import UnifiedILLifter
        lifter = UnifiedILLifter(target_arch="x64")
        def ins(mnemonic, operands, va):
            return lifter.lift_instruction(mnemonic, operands, raw_text=f"{va}: {mnemonic}")
        blocks = [
            {"addr": "0x1", "successors": ["0x2", "0x3"], "instructions": [
                ins("call", ["recv"], "0x1"),
                ins("mov", ["rdx", "rax"], "0x2"),
            ]},
            {"addr": "0x2", "successors": ["0x4"], "instructions": [
                ins("xor", ["rdx", "rdx"], "0x3"),
                ins("xor", ["rsi", "rsi"], "0x3a"),
            ]},
            {"addr": "0x3", "successors": ["0x4"], "instructions": [
                ins("xor", ["rdx", "rdx"], "0x4"),
                ins("xor", ["rsi", "rsi"], "0x4a"),
            ]},
            {"addr": "0x4", "successors": [], "instructions": [
                ins("call", ["memcpy"], "0x5"),
            ]},
        ]
        result = FineGrainedTaintTracker("amd64").analyze_uil_cfg(blocks)
        self.assertTrue(result["converged"])
        self.assertEqual(result["violations"], [])

    def test_cfg_taint_tracks_memory_through_equivalent_pointer_alias(self):
        from reverse_forge.unified_il_lifter import UnifiedILLifter
        lifter = UnifiedILLifter(target_arch="x64")
        def ins(mnemonic, operands, va):
            return lifter.lift_instruction(mnemonic, operands, raw_text=f"{va}: {mnemonic}")
        blocks = [{"addr": "0x1", "successors": [], "instructions": [
            ins("call", ["recv"], "0x1"),
            ins("lea", ["rdi", "[rbp-0x8]"], "0x2"),
            ins("mov", ["rbx", "rdi"], "0x2a"),
            ins("mov", ["[rbx]", "rax"], "0x3"),
            ins("mov", ["rsi", "[rbp-0x8]"], "0x4"),
            ins("mov", ["rdi", "rsi"], "0x5"),
            ins("call", ["system"], "0x6"),
        ]}]
        result = FineGrainedTaintTracker("amd64").analyze_uil_cfg(blocks)
        self.assertTrue(result["converged"])
        self.assertGreater(result["pointer_alias_fact_peak"], 0)
        self.assertEqual(len(result["violations"]), 1)
        self.assertEqual(result["violations"][0].cwe_id, "CWE-78")
        self.assertTrue(any("rbp+-8" in row for row in result["violations"][0].trace_log))

    def test_cfg_taint_preserves_identical_pointer_alias_at_join(self):
        from reverse_forge.unified_il_lifter import UnifiedILLifter
        lifter = UnifiedILLifter(target_arch="x64")
        def ins(mnemonic, operands, va):
            return lifter.lift_instruction(mnemonic, operands, raw_text=f"{va}: {mnemonic}")
        blocks = [
            {"addr": "0x1", "successors": ["0x2", "0x3"], "instructions": [ins("call", ["recv"], "0x1")]},
            {"addr": "0x2", "successors": ["0x4"], "instructions": [ins("lea", ["rdi", "[rbp-0x8]"], "0x2")]},
            {"addr": "0x3", "successors": ["0x4"], "instructions": [ins("lea", ["rdi", "[rbp-0x8]"], "0x3")]},
            {"addr": "0x4", "successors": [], "instructions": [
                ins("mov", ["[rdi]", "rax"], "0x4"),
                ins("mov", ["rsi", "[rbp-0x8]"], "0x5"),
                ins("mov", ["rdi", "rsi"], "0x6"),
                ins("call", ["system"], "0x7"),
            ]},
        ]
        result = FineGrainedTaintTracker("amd64").analyze_uil_cfg(blocks)
        self.assertTrue(result["converged"])
        self.assertEqual(len(result["violations"]), 1)
        self.assertEqual(result["violations"][0].cwe_id, "CWE-78")

    def test_cfg_taint_invalidates_caller_saved_pointer_aliases_at_calls(self):
        from reverse_forge.unified_il_lifter import UnifiedILLifter
        lifter = UnifiedILLifter(target_arch="x64")
        def ins(mnemonic, operands, va):
            return lifter.lift_instruction(mnemonic, operands, raw_text=f"{va}: {mnemonic}")
        blocks = [{"addr": "0x1", "successors": [], "instructions": [
            ins("call", ["recv"], "0x1"),
            ins("lea", ["rdi", "[rbp-0x8]"], "0x2"),
            ins("call", ["unknown_helper"], "0x3"),
            ins("mov", ["[rdi]", "rax"], "0x4"),
            ins("mov", ["rsi", "[rbp-0x8]"], "0x5"),
            ins("mov", ["rdi", "rsi"], "0x6"),
            ins("call", ["system"], "0x7"),
        ]}]
        result = FineGrainedTaintTracker("amd64").analyze_uil_cfg(blocks)
        self.assertTrue(result["converged"])
        self.assertEqual(result["violations"], [])

    def test_cfg_taint_drops_disagreeing_pointer_alias_at_join(self):
        from reverse_forge.unified_il_lifter import UnifiedILLifter
        lifter = UnifiedILLifter(target_arch="x64")
        def ins(mnemonic, operands, va):
            return lifter.lift_instruction(mnemonic, operands, raw_text=f"{va}: {mnemonic}")
        blocks = [
            {"addr": "0x1", "successors": ["0x2", "0x3"], "instructions": [ins("call", ["recv"], "0x1")]},
            {"addr": "0x2", "successors": ["0x4"], "instructions": [ins("lea", ["rdi", "[rbp-0x8]"], "0x2")]},
            {"addr": "0x3", "successors": ["0x4"], "instructions": [ins("lea", ["rdi", "[rbp-0x10]"], "0x3")]},
            {"addr": "0x4", "successors": [], "instructions": [
                ins("mov", ["[rdi]", "rax"], "0x4"),
                ins("mov", ["rsi", "[rbp-0x8]"], "0x5"),
                ins("mov", ["rdi", "rsi"], "0x6"),
                ins("call", ["system"], "0x7"),
            ]},
        ]
        result = FineGrainedTaintTracker("amd64").analyze_uil_cfg(blocks)
        self.assertTrue(result["converged"])
        self.assertEqual(result["violations"], [])

    def test_cfg_block_visit_budget_is_reported(self):
        from reverse_forge.unified_il_lifter import UnifiedILLifter
        lifter = UnifiedILLifter(target_arch="x64")
        instruction = lifter.lift_instruction("call", ["recv"])
        blocks = [
            {"addr": "0x1", "successors": ["0x2"], "instructions": [instruction]},
            {"addr": "0x2", "successors": ["0x1"], "instructions": []},
        ]
        result = FineGrainedTaintTracker("amd64").analyze_uil_cfg(
            blocks, max_block_visits=1)
        self.assertFalse(result["converged"])
        self.assertEqual(result["reason"], "block_visit_budget_exhausted")

    def test_runtime_taint_command_emits_candidate_not_confirmed_finding(self):
        state = AnalysisState(target_path="fixture", sha256="abc", size=1)
        state.facts["function_analyses"] = [{
            "name": "handle_packet",
            "va": "0x401000",
            "arch": "x64",
            "instructions": [
                {"va": "0x401000", "mnem": "call", "ops": "recv"},
                {"va": "0x401005", "mnem": "mov", "ops": "rdx, rax"},
                {"va": "0x401008", "mnem": "call", "ops": "memcpy"},
            ],
            "call_instructions": [
                {"va": "0x401000", "operand": "recv@plt"},
                {"va": "0x401008", "operand": "memcpy@plt"},
            ],
        }]
        result = AnalysisCommandRegistry._analyze_taint_flows(state)["taint_analysis"]
        self.assertEqual(result["status"], "analyzed")
        self.assertEqual(result["candidate_count"], 1)
        candidate = result["candidates"][0]
        self.assertEqual(candidate["cwe_id"], "CWE-119")
        self.assertEqual(candidate["sink"], "memcpy")
        self.assertEqual(candidate["validation_status"],
                         "candidate_requires_path_feasibility_manual_validation")

    def test_indirect_call_taint_violation(self):
        self.tracker.mark_tainted("rax", TaintTag.TAINTED_POINTER, "heap_metadata")
        v = self.tracker.step_instruction("call", ["rax"])
        self.assertIsNotNone(v)
        self.assertEqual(v.cwe_id, "CWE-822")
        self.assertEqual(v.violation_type, "TAINTED_FUNCTION_POINTER_CALL")


class TestPhase24CFGBinDiff(unittest.TestCase):
    def setUp(self):
        self.differ = BinaryDiffEngine()

    def test_build_cfg_basic_blocks_and_complexity(self):
        instructions = [
            "push rbp",
            "mov rbp, rsp",
            "cmp rdi, 0",
            "je .L_error",
            "mov eax, 1",
            "jmp .L_exit",
            ".L_error:",
            "xor eax, eax",
            ".L_exit:",
            "pop rbp",
            "ret",
        ]
        cfg = self.differ.build_cfg_from_instructions(instructions, "sample_fn")
        self.assertGreaterEqual(len(cfg.basic_blocks), 3)
        self.assertGreaterEqual(cfg.cyclomatic_complexity, 2)
        self.assertIn("cmp", cfg.normalized_mnemonics)
        self.assertIn("je", cfg.normalized_mnemonics)

    def test_cfg_identical_function_similarity(self):
        instructions = [
            "mov eax, [rdi]",
            "add eax, 10",
            "ret",
        ]
        cfg1 = self.differ.build_cfg_from_instructions(instructions, "calc")
        cfg2 = self.differ.build_cfg_from_instructions(instructions, "calc")
        sim = self.differ.compute_cfg_similarity(cfg1, cfg2)
        self.assertEqual(sim, 1.0)

    def test_detect_security_hardening_guard(self):
        # Old vulnerable function without boundary validation
        old_fn = [
            "push rbp",
            "mov rbp, rsp",
            "call memcpy",
            "pop rbp",
            "ret",
        ]
        # New hardened function with cmp boundary guard
        new_fn = [
            "push rbp",
            "mov rbp, rsp",
            "cmp rdx, 256",
            "ja .L_err",
            "call memcpy",
            "jmp .L_done",
            ".L_err:",
            "mov eax, -1",
            ".L_done:",
            "pop rbp",
            "ret",
        ]
        diff_res = self.differ.diff_functions_cfg(
            old_functions={"process_packet": old_fn},
            new_functions={"process_packet": new_fn},
        )
        self.assertTrue(diff_res["security_hardening_detected"])
        self.assertEqual(len(diff_res["matches"]), 1)
        match = diff_res["matches"][0]
        self.assertEqual(match["name"], "process_packet")
        self.assertEqual(match["added_guards"], 1)
        self.assertIn("Hardened", match["description"])


if __name__ == "__main__":
    unittest.main()
