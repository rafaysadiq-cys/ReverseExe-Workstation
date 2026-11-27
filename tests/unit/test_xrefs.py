"""
Unit Tests for ReverseX Cross-References (Xrefs) Engine
"""

import pytest
from reversex.disassembly.engine import DisassemblyEngine
from reversex.disassembly.xrefs import XrefEngine


def test_xref_indexing():
    disasm = DisassemblyEngine("x86_64")
    # mov rax, 1; call 0x402000; jmp 0x403000
    code = b"\x48\xc7\xc0\x01\x00\x00\x00\xe8\xf4\x0f\x00\x00\xe9\xee\x1f\x00\x00"
    insns = disasm.disassemble_bytes(code, base_address=0x00401000)

    xref = XrefEngine()
    xref.index_instructions(insns)

    # Check xrefs to target call address
    xrefs_from_entry = xref.get_xrefs_from(0x00401007)
    assert len(xrefs_from_entry) > 0
    assert xrefs_from_entry[0]["type"] == "CALL"
