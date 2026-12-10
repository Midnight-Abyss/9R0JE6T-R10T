

def test_x64_address_size_override_prefix_is_decoded_as_eip_relative():
    from reverse_forge.recursive_disassembler import RecursiveDescentDisassembler

    raw = bytes.fromhex("678b05f92f0000")
    instruction = RecursiveDescentDisassembler("x64").decode_one(raw, 0, 0x401000)
    assert instruction is not None
    assert instruction.size == 7
    assert instruction.mnemonic == "mov"
    assert "[eip +" in instruction.op_str
    assert instruction.raw_hex == raw.hex()
