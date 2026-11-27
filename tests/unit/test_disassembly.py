"""
Unit Tests for Capstone Disassembly Engine
"""

import pytest
from reversex.disassembly.engine import DisassemblyEngine


def test_x86_disassembly():
    engine = DisassemblyEngine("x86")
    # Standard x86 function prologue: push ebp; mov ebp, esp; sub esp, 0x10; ret
    code = b"\x55\x89\xe5\x83\xec\x10\xc3"
    insns = engine.disassemble_bytes(code, base_address=0x00401000)

    assert len(insns) == 4
    assert insns[0]["mnemonic"] == "push"
    assert insns[1]["mnemonic"] == "mov"
    assert insns[2]["mnemonic"] == "sub"
    assert insns[3]["mnemonic"] == "ret"
    assert insns[3]["is_ret"] is True


def test_x64_disassembly_and_branches():
    engine = DisassemblyEngine("x86_64")
    # x64: mov rax, 1; cmp rax, 2; je 0x10; ret
    code = b"\x48\xc7\xc0\x01\x00\x00\x00\x48\x83\xf8\x02\x74\x0a\xc3"
    insns = engine.disassemble_bytes(code, base_address=0x140001000)

    assert len(insns) >= 4
    branch_insn = [i for i in insns if i["mnemonic"] == "je"]
    assert len(branch_insn) == 1
    assert branch_insn[0]["is_branch"] is True

    # Test Basic Block Partitioning
    blocks = engine.partition_basic_blocks(insns)
    assert len(blocks) >= 2
