

def test_x64_address_size_override_prefix_is_decoded_as_eip_relative():
    from reverse_forge.recursive_disassembler import RecursiveDescentDisassembler

    raw = bytes.fromhex("678b05f92f0000")
    instruction = RecursiveDescentDisassembler("x64").decode_one(raw, 0, 0x401000)
    assert instruction is not None
    assert instruction.size == 7
    assert instruction.mnemonic == "mov"
    assert "[eip +" in instruction.op_str
    assert instruction.raw_hex == raw.hex()


def test_recursive_disassembly_honors_cooperative_cancellation():
    from reverse_forge.recursive_disassembler import RecursiveDescentDisassembler

    class CancelledFixture(Exception):
        pass

    checks = {"count": 0}

    def cancel_check():
        checks["count"] += 1
        if checks["count"] >= 6:
            raise CancelledFixture("decode cancelled")

    with __import__("pytest").raises(CancelledFixture, match="decode cancelled"):
        RecursiveDescentDisassembler("x64").disassemble_recursive(
            b"\x90" * 64,
            base_va=0x401000,
            cancel_check=cancel_check,
        )
    assert checks["count"] == 6
