"""
ReverseX Cross-References (Xrefs) Engine
Calculates code-to-code and code-to-data cross-references across disassembled instructions.
"""

import re
from typing import List, Dict, Any, Set


class XrefEngine:
    def __init__(self):
        # Maps target_address -> List[Dict(source_address, type, mnemonic, instruction)]
        self.xrefs_to: Dict[int, List[Dict[str, Any]]] = {}
        # Maps source_address -> List[Dict(target_address, type, mnemonic)]
        self.xrefs_from: Dict[int, List[Dict[str, Any]]] = {}

    def clear(self) -> None:
        self.xrefs_to.clear()
        self.xrefs_from.clear()

    def index_instructions(self, instructions: List[Dict[str, Any]]) -> None:
        """Indexes jump targets, call targets, and memory references from instruction stream."""
        self.clear()

        for insn in instructions:
            src_addr = insn["address"]
            mnemonic = insn["mnemonic"].lower()
            op_str = insn["op_str"]

            # 1. Direct Calls
            if mnemonic in ("call", "bl", "blr"):
                target = self._extract_address(op_str)
                if target:
                    self._add_xref(src_addr, target, "CALL", mnemonic, insn)

            # 2. Branches / Jumps
            elif mnemonic in ("jmp", "je", "jne", "jz", "jnz", "jg", "jl", "ja", "jb"):
                target = self._extract_address(op_str)
                if target:
                    self._add_xref(src_addr, target, "JUMP", mnemonic, insn)

            # 3. Data References (e.g. lea rax, [0x403000] or mov rcx, 0x403000)
            elif mnemonic in ("lea", "mov", "push"):
                target = self._extract_address(op_str)
                if target and target > 0x1000:
                    self._add_xref(src_addr, target, "DATA_REF", mnemonic, insn)

    def get_xrefs_to(self, target_address: int) -> List[Dict[str, Any]]:
        """Returns all instructions referencing the specified target address."""
        return self.xrefs_to.get(target_address, [])

    def get_xrefs_from(self, source_address: int) -> List[Dict[str, Any]]:
        """Returns all references originating from the specified source address."""
        return self.xrefs_from.get(source_address, [])

    def _add_xref(self, src: int, dst: int, xref_type: str, mnemonic: str, insn: Dict[str, Any]) -> None:
        # Record To
        self.xrefs_to.setdefault(dst, []).append({
            "source_address": src,
            "source_hex": f"0x{src:08X}",
            "type": xref_type,
            "mnemonic": mnemonic,
            "instruction": f"{insn['mnemonic']} {insn['op_str']}",
        })

        # Record From
        self.xrefs_from.setdefault(src, []).append({
            "target_address": dst,
            "target_hex": f"0x{dst:08X}",
            "type": xref_type,
            "mnemonic": mnemonic,
        })

    def _extract_address(self, op_str: str) -> int:
        match = re.search(r"0x[0-9a-fA-F]+", op_str)
        if match:
            try:
                return int(match.group(0), 16)
            except ValueError:
                pass
        # Also check decimal values if small hex format without 0x
        return 0
