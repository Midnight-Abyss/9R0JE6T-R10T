import unittest

from reverse_forge.type_recovery import recover_type_evidence


def fn(name, instructions=None, abi="sysv", memory=None):
    return {
        "name": name, "arch": "x64", "abi": abi,
        "instructions": instructions or [],
        "memory_dataflow": memory or {"accesses": []},
    }


class PhaseXTypeRecoveryTests(unittest.TestCase):
    def test_sysv_argument_used_as_memory_base_is_pointer_candidate(self):
        result = recover_type_evidence([fn("read", [
            {"va": "0x1000", "mnem": "mov", "ops": "eax, dword ptr [rdi + 0x8]"},
        ])])
        param = result["function_types"][0]["parameters"][0]
        self.assertEqual(param["register"], "rdi")
        self.assertEqual(param["type_candidate"], "pointer_candidate")
        self.assertEqual(param["pointer_accesses"][0]["offset"], 8)
        self.assertEqual(param["pointer_accesses"][0]["width_bytes"], 4)

    def test_argument_overwritten_before_dereference_is_not_pointer_parameter(self):
        result = recover_type_evidence([fn("overwrite", [
            {"va": "0x1000", "mnem": "mov", "ops": "rdi, rax"},
            {"va": "0x1004", "mnem": "mov", "ops": "eax, dword ptr [rdi]"},
        ])])
        self.assertEqual(result["function_types"][0]["parameters"], [])

    def test_scalar_register_read_does_not_become_pointer(self):
        result = recover_type_evidence([fn("scalar", [
            {"va": "0x1000", "mnem": "add", "ops": "eax, edi"},
        ])])
        param = result["function_types"][0]["parameters"][0]
        self.assertEqual(param["type_candidate"], "scalar_or_pointer_unresolved")

    def test_unknown_abi_produces_no_parameter_guesses(self):
        result = recover_type_evidence([fn("unknown", [
            {"va": "0x1000", "mnem": "mov", "ops": "eax, dword ptr [rdi]"},
        ], abi=None)])
        self.assertEqual(result["function_types"][0]["abi_status"], "unsupported_or_unknown")
        self.assertEqual(result["function_types"][0]["parameters"], [])

    def test_windows_x64_argument_order_is_used_only_with_explicit_abi(self):
        result = recover_type_evidence([fn("win", [
            {"va": "0x1000", "mnem": "mov", "ops": "eax, dword ptr [rcx + 4]"},
        ], abi="win64")])
        param = result["function_types"][0]["parameters"][0]
        self.assertEqual(param["register"], "rcx")
        self.assertEqual(param["parameter_index"], 0)

    def test_lea_address_calculation_does_not_prove_pointer_parameter(self):
        result = recover_type_evidence([fn("address_math", [
            {"va": "0x1000", "mnem": "lea", "ops": "rax, [rdi + rsi*1]"},
        ])])
        params = result["function_types"][0]["parameters"]
        self.assertEqual([item["register"] for item in params], ["rdi", "rsi"])
        self.assertTrue(all(item["type_candidate"] == "scalar_or_pointer_unresolved" for item in params))
        self.assertEqual(result["function_types"][0]["object_layout_candidates"], [])

    def test_indexed_memory_expression_is_not_given_a_fake_field_offset(self):
        result = recover_type_evidence([fn("indexed", [
            {"va": "0x1000", "mnem": "mov", "ops": "eax, dword ptr [rdi + rax*4]"},
        ])])
        param = result["function_types"][0]["parameters"][0]
        self.assertEqual(param["type_candidate"], "pointer_candidate")
        self.assertEqual(param["pointer_accesses"][0]["offset"], None)
        layout = result["function_types"][0]["object_layout_candidates"][0]
        self.assertEqual(layout["fields"], [])
        self.assertEqual(layout["array_stride_candidates"][0]["index_register"], "rax")
        self.assertEqual(layout["array_stride_candidates"][0]["element_size_candidate_bytes"], 4)
        self.assertEqual(layout["array_stride_candidates"][0]["confidence"], "scale_matches_access_width")

    def test_invalid_x86_index_scale_does_not_produce_array_stride_candidate(self):
        result = recover_type_evidence([fn("invalid_scale", [
            {"va": "0x1000", "mnem": "mov", "ops": "eax, dword ptr [rdi + rax*16]"},
        ])])
        parameter = result["function_types"][0]["parameters"][0]
        self.assertIsNone(parameter["pointer_accesses"][0]["offset"])
        self.assertNotIn("index_scale", parameter["pointer_accesses"][0])
        layout = result["function_types"][0]["object_layout_candidates"][0]
        self.assertEqual(layout["array_stride_candidates"], [])

    def test_object_layout_aggregates_offsets_without_inventing_field_types(self):
        result = recover_type_evidence([fn("object", [
            {"va": "0x1000", "mnem": "mov", "ops": "eax, dword ptr [rdi + 0x4]"},
            {"va": "0x1004", "mnem": "mov", "ops": "qword ptr [rdi + 0x10], rax"},
        ])])
        fields = result["function_types"][0]["object_layout_candidates"][0]["fields"]
        self.assertEqual([item["offset"] for item in fields], [4, 16])
        self.assertEqual(fields[0]["observed_widths"], [4])
        self.assertEqual(fields[1]["type_candidate"], "width_only_no_source_type_asserted")

    def test_indexed_address_preserves_constant_displacement_and_negative_index_sign(self):
        result = recover_type_evidence([fn("indexed_negative", [
            {"va": "0x1000", "mnem": "mov", "ops": "eax, dword ptr [rdi - rax*4 + 0x10]"},
        ])])
        access = result["function_types"][0]["parameters"][0]["pointer_accesses"][0]
        self.assertIsNone(access["offset"])
        self.assertEqual(access["index_sign"], -1)
        self.assertEqual(access["constant_displacement"], 16)
        self.assertEqual(access["index_scale"], 4)

    def test_stack_slots_use_memory_evidence_only(self):
        memory = {"accesses": [
            {"location_kind": "stack_frame", "resolution": "resolved", "offset": -8,
             "width_bytes": 4, "access": "write", "site_va": "0x10"},
            {"location_kind": "stack_frame", "resolution": "resolved", "offset": -8,
             "width_bytes": 4, "access": "read", "site_va": "0x14"},
        ]}
        result = recover_type_evidence([fn("stack", memory=memory)])
        slot = result["function_types"][0]["stack_slot_candidates"][0]
        self.assertEqual(slot["offset"], -8)
        self.assertEqual(slot["observed_widths"], [4])
        self.assertEqual(slot["type_candidate"], "width_only_no_signedness_or_source_type")

    def test_returned_pointer_parameter_produces_pointer_return_candidate(self):
        function = fn("identity", [{"va": "0x1000", "mnem": "mov", "ops": "rax, rdi"}])
        summary = {"function_summaries": [{
            "function": "identity",
            "return_summary": {"status": "resolved", "kind": "parameter",
                               "parameter_index": 0, "evidence_level": "static_cfg_reaching_definition"},
        }]}
        result = recover_type_evidence([function], interprocedural_summaries=summary)
        self.assertEqual(result["function_types"][0]["return_type"]["type_candidate"], "same_as_parameter_candidate")

    def test_returned_explicit_pointer_parameter_is_pointer_candidate(self):
        function = fn("identity", [
            {"va": "0x1000", "mnem": "mov", "ops": "eax, dword ptr [rdi]"},
            {"va": "0x1004", "mnem": "mov", "ops": "rax, rdi"},
        ])
        summary = {"function_summaries": [{
            "function": "identity",
            "return_summary": {"status": "resolved", "kind": "parameter",
                               "parameter_index": 0, "evidence_level": "static_cfg_reaching_definition"},
        }]}
        result = recover_type_evidence([function], interprocedural_summaries=summary)
        self.assertEqual(result["function_types"][0]["return_type"]["type_candidate"], "pointer_candidate")

    def test_constant_return_remains_integer_or_null_ambiguous(self):
        summary = {"function_summaries": [{
            "function": "constant",
            "return_summary": {"status": "resolved", "kind": "constant", "constant": 0},
        }]}
        result = recover_type_evidence([fn("constant")], interprocedural_summaries=summary)
        self.assertEqual(result["function_types"][0]["return_type"]["type_candidate"],
                         "integer_or_null_pointer_ambiguous")

    def test_unresolved_return_does_not_get_a_default_type(self):
        summary = {"function_summaries": [{
            "function": "unknown",
            "return_summary": {"status": "unresolved", "reason": "multiple paths"},
        }]}
        result = recover_type_evidence([fn("unknown")], interprocedural_summaries=summary)
        self.assertEqual(result["function_types"][0]["return_type"]["type_candidate"], "unresolved")

    def test_must_propagated_register_copy_transfers_pointer_constraint(self):
        caller = fn("caller", [{"va": "0x1000", "mnem": "mov", "ops": "rsi, rdi"}])
        callee = fn("callee", [{"va": "0x2000", "mnem": "mov", "ops": "eax, dword ptr [rdi]"}])
        flows = {"argument_flows": [{
            "caller": "caller", "callee": "callee", "call_site_va": "0x1004",
            "status": "analyzed", "argument_flows": [{
                "status": "must_propagate", "callee_parameter_index": 0,
                "value_kind": "register", "source_operand": "rdi",
                "provenance": {"reaching_definition": True},
            }],
        }]}
        result = recover_type_evidence([caller, callee], interprocedural_dataflow=flows)
        caller = next(item for item in result["function_types"] if item["function"] == "caller")
        caller_param = caller["parameters"][0]
        self.assertEqual(caller_param["type_candidate"], "pointer_candidate")
        self.assertEqual(caller_param["status"], "interprocedurally_constrained_candidate")
        self.assertEqual(len(result["callsite_constraints"]), 1)

    def test_conflicting_local_scalar_and_callee_pointer_evidence_is_retained(self):
        caller = fn("caller", [
            {"va": "0x1000", "mnem": "add", "ops": "eax, edi"},
            {"va": "0x1004", "mnem": "mov", "ops": "rsi, rdi"},
        ])
        callee = fn("callee", [{"va": "0x2000", "mnem": "mov", "ops": "eax, dword ptr [rdi]"}])
        flows = {"argument_flows": [{
            "caller": "caller", "callee": "callee", "call_site_va": "0x1008",
            "status": "analyzed", "argument_flows": [{
                "status": "must_propagate", "callee_parameter_index": 0,
                "value_kind": "register", "source_operand": "rdi",
            }],
        }]}
        result = recover_type_evidence([caller, callee], interprocedural_dataflow=flows)
        caller_result = next(item for item in result["function_types"] if item["function"] == "caller")
        caller_param = caller_result["parameters"][0]
        self.assertEqual(caller_param["type_candidate"], "conflicting_pointer_and_scalar_evidence")
        self.assertEqual(caller_param["status"], "conflicting_evidence_requires_review")
        self.assertTrue(caller_param["interprocedural_constraints"])

    def test_deterministic_output_order(self):
        a = fn("zeta", [{"va": "0x1", "mnem": "mov", "ops": "eax, dword ptr [rdi]"}])
        b = fn("alpha", [{"va": "0x2", "mnem": "mov", "ops": "eax, dword ptr [rsi]"}])
        first = recover_type_evidence([a, b])
        second = recover_type_evidence([b, a])
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
