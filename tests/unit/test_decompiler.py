"""
Unit Tests for ReverseX Pseudocode Decompiler
"""

import pytest
from reversex.disassembly.engine import DisassemblyEngine
from reversex.decompilation.decompiler import DecompilerEngine


def test_decompile_function():
    disasm = DisassemblyEngine("x86_64")
    # mov rax, rcx; cmp rax, 0; je 0x10; add rax, 1; ret
    code = b"\x48\x89\xc8\x48\x83\xf8\x00\x74\x04\x48\x83\xc0\x01\xc3\xc3"
    insns = disasm.disassemble_bytes(code, base_address=0x00401000)
    blocks = disasm.partition_basic_blocks(insns)

    decompiler = DecompilerEngine()
    pseudocode = decompiler.decompile_function(
        "sub_00401000",
        0x00401000,
        insns,
        blocks,
    )

    assert "int64_t __fastcall sub_00401000" in pseudocode
    assert "rax = rcx;" in pseudocode
    assert "return rax;" in pseudocode
    assert "{" in pseudocode and "}" in pseudocode
