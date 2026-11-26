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


    def test_malloc_alias_and_memcpy_length_within_capacity(self):
        instructions = [
            {"va": "0x5000", "mnem": "mov", "ops": "edi, 64"},
            {"va": "0x5004", "mnem": "call", "ops": "malloc"},
            {"va": "0x5008", "mnem": "mov", "ops": "rbx, rax"},
            {"va": "0x500c", "mnem": "mov", "ops": "rdi, rbx"},
            {"va": "0x5010", "mnem": "mov", "ops": "rsi, r12"},
            {"va": "0x5014", "mnem": "mov", "ops": "edx, 32"},
            {"va": "0x5018", "mnem": "call", "ops": "memcpy"},
        ]
        memory = AnalysisCommandRegistry._analyze_memory_api_call_sites(instructions)
        result = AnalysisCommandRegistry._correlate_object_capacity(instructions, memory_api=memory)
        self.assertEqual(result["correlation_count"], 1)
        item = result["correlations"][0]
        self.assertEqual(item["status"], "WITHIN_RECOVERED_CAPACITY")
        self.assertEqual(item["capacity"], 64)
        self.assertEqual(item["copy_length"], 32)

    def test_malloc_alias_and_memcpy_length_over_capacity_is_review_lead(self):
        instructions = [
            {"va": "0x6000", "mnem": "mov", "ops": "edi, 32"},
            {"va": "0x6004", "mnem": "call", "ops": "malloc@plt"},
            {"va": "0x6008", "mnem": "mov", "ops": "rbx, rax"},
            {"va": "0x600c", "mnem": "mov", "ops": "rdi, rbx"},
            {"va": "0x6010", "mnem": "mov", "ops": "edx, 64"},
            {"va": "0x6014", "mnem": "call", "ops": "memcpy"},
        ]
        memory = AnalysisCommandRegistry._analyze_memory_api_call_sites(instructions)
        result = AnalysisCommandRegistry._correlate_object_capacity(instructions, memory_api=memory)
        item = result["correlations"][0]
        self.assertEqual(item["status"], "POTENTIAL_CAPACITY_MISMATCH")
        self.assertEqual(item["capacity"], 32)
        self.assertEqual(item["copy_length"], 64)
        self.assertIn("manual validation", item["triage"])

    def test_unknown_destination_capacity_is_not_promoted_to_overflow(self):
        instructions = [
            {"va": "0x7000", "mnem": "mov", "ops": "rdi, rbx"},
            {"va": "0x7004", "mnem": "mov", "ops": "edx, 128"},
            {"va": "0x7008", "mnem": "call", "ops": "memcpy"},
        ]
        memory = AnalysisCommandRegistry._analyze_memory_api_call_sites(instructions)
        result = AnalysisCommandRegistry._correlate_object_capacity(instructions, memory_api=memory)
        item = result["correlations"][0]
        self.assertEqual(item["status"], "UNKNOWN_CAPACITY")
        self.assertEqual(item["capacity"], None)


if __name__ == "__main__":
    unittest.main()
