import unittest

from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry


class TestPhase15MemoryAPITriage(unittest.TestCase):
    def test_memcpy_call_recovers_sysv_register_arguments_and_constant_length(self):
        instructions = [
            {"va": "0x1000", "mnem": "lea", "ops": "rdi, [rbp - 0x40]"},
            {"va": "0x1004", "mnem": "mov", "ops": "rsi, rax"},
            {"va": "0x1008", "mnem": "mov", "ops": "edx, 0x80"},
            {"va": "0x100c", "mnem": "call", "ops": "memcpy"},
        ]
        result = AnalysisCommandRegistry._analyze_memory_api_call_sites(instructions)
        self.assertEqual(result["call_site_count"], 1)
        site = result["call_sites"][0]
        self.assertEqual(site["api"], "memcpy")
        self.assertEqual(site["constant_length"], 0x80)
        self.assertEqual(site["recovered_arguments"]["rdi"]["value"], "[rbp - 0x40]")
        self.assertEqual(site["triage"], "constant length recovered; destination capacity is unknown")

    def test_unbounded_copy_api_is_flagged_for_manual_review(self):
        instructions = [
            {"va": "0x2000", "mnem": "lea", "ops": "rdi, [rbp - 0x20]"},
            {"va": "0x2004", "mnem": "mov", "ops": "rsi, rbx"},
            {"va": "0x2008", "mnem": "call", "ops": "strcpy@plt"},
        ]
        result = AnalysisCommandRegistry._analyze_memory_api_call_sites(instructions)
        self.assertEqual(result["unbounded_api_count"], 1)
        self.assertIn("unbounded API", result["call_sites"][0]["triage"])

    def test_win64_abi_argument_registers_are_explicit(self):
        instructions = [
            {"va": "0x3000", "mnem": "mov", "ops": "r8d, 32"},
            {"va": "0x3004", "mnem": "call", "ops": "memcpy"},
        ]
        result = AnalysisCommandRegistry._analyze_memory_api_call_sites(
            instructions, arch="x64", abi="win64"
        )
        site = result["call_sites"][0]
        self.assertEqual(site["argument_registers"][:3], ["rcx", "rdx", "r8"])
        self.assertEqual(site["constant_length"], 32)
        self.assertEqual(site["abi_assumption"], "win64")

    def test_unsupported_architecture_returns_limitation(self):
        result = AnalysisCommandRegistry._analyze_memory_api_call_sites(
            [{"va": "0x4000", "mnem": "call", "ops": "memcpy"}], arch="arm64"
        )
        self.assertEqual(result["call_site_count"], 0)
        self.assertIn("x86/x64", result["limitations"][0])


if __name__ == "__main__":
    unittest.main()
