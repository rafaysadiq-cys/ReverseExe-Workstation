"""
ReverseX Multi-Architecture Disassembly Engine
Powered by Capstone for high-throughput instruction decoding and basic block recovery.
"""

from typing import List, Dict, Any, Optional
import capstone


class DisassemblyEngine:
    def __init__(self, arch_str: str = "x86_64"):
        self.arch_str = arch_str.lower()
        self.cs = self._init_capstone(self.arch_str)

    def _init_capstone(self, arch_str: str) -> capstone.Cs:
        if "64" in arch_str or "amd64" in arch_str:
            cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        elif "arm64" in arch_str or "aarch64" in arch_str:
            cs = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        elif "arm" in arch_str:
            cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        else:
            # Default to x86 32-bit
            cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)

        cs.detail = True
        return cs

    def disassemble_bytes(self, code_bytes: bytes, base_address: int = 0x00401000, max_instructions: int = 500) -> List[Dict[str, Any]]:
        """
        Disassembles raw machine code buffer into structured instruction objects.
        """
        instructions = []
        count = 0

        for insn in self.cs.disasm(code_bytes, base_address):
            hex_bytes = " ".join(f"{b:02X}" for b in insn.bytes)
            is_branch = self._is_branch_instruction(insn)
            is_call = insn.mnemonic.lower() in ("call", "bl", "blr")
            is_ret = insn.mnemonic.lower() in ("ret", "retn")

            instructions.append({
                "address": insn.address,
                "address_hex": f"0x{insn.address:08X}",
                "size": insn.size,
                "bytes": hex_bytes,
                "mnemonic": insn.mnemonic,
                "op_str": insn.op_str,
                "is_branch": is_branch,
                "is_call": is_call,
                "is_ret": is_ret,
            })

            count += 1
            if count >= max_instructions:
                break

        return instructions

    def partition_basic_blocks(self, instructions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Partitions linear instructions into Basic Blocks for Control Flow Graph (CFG) generation.
        A basic block ends at any branch, call, or return instruction.
        """
        if not instructions:
            return []

        blocks = []
        current_block_insns = []
        block_id = 0

        for insn in instructions:
            current_block_insns.append(insn)

            if insn["is_branch"] or insn["is_ret"]:
                # End current block
                blocks.append({
                    "block_id": block_id,
                    "start_address": current_block_insns[0]["address"],
                    "end_address": current_block_insns[-1]["address"],
                    "instructions": current_block_insns,
                    "terminator": insn["mnemonic"],
                })
                block_id += 1
                current_block_insns = []

        if current_block_insns:
            blocks.append({
                "block_id": block_id,
                "start_address": current_block_insns[0]["address"],
                "end_address": current_block_insns[-1]["address"],
                "instructions": current_block_insns,
                "terminator": "sequential",
            })

        return blocks

    def discover_functions(self, code_bytes: bytes, base_address: int, max_functions: int = 100) -> List[Dict[str, Any]]:
        """
        Discovers function boundaries across executable sections by scanning for prologues and epilogues.
        """
        instructions = self.disassemble_bytes(code_bytes, base_address, max_instructions=15000)
        functions = []
        current_func_start = None
        current_func_insns = []

        for insn in instructions:
            addr = insn["address"]
            m = insn["mnemonic"].lower()
            op = insn["op_str"].lower()

            # Skip inter-function alignment padding when not inside a function
            if current_func_start is None and m in ("nop", "int3"):
                continue

            # Detect standard function prologues (x86/x64 System V & Windows)
            is_prologue = (
                m in ("endbr64", "endbr32") or
                (m == "push" and op in ("ebp", "rbp", "r15", "r14", "r13", "r12", "rbx")) or
                (m == "mov" and ("r10, rcx" in op or "r11, rdx" in op)) or
                (m == "sub" and ("rsp" in op or "esp" in op) and current_func_start is None)
            )

            if is_prologue and current_func_start is None:
                current_func_start = addr

            if current_func_start is not None:
                current_func_insns.append(insn)

            # Detect function epilogue (ret/retn)
            if insn.get("is_ret") and current_func_start is not None:
                func_name = f"sub_{current_func_start:08X}"
                blocks = self.partition_basic_blocks(current_func_insns)
                functions.append({
                    "name": func_name,
                    "start_address": current_func_start,
                    "start_hex": f"0x{current_func_start:08X}",
                    "end_address": addr,
                    "instructions": current_func_insns,
                    "basic_block_count": len(blocks),
                    "is_exported": False,
                    "is_entry_point": False,
                })
                current_func_start = None
                current_func_insns = []
                if len(functions) >= max_functions:
                    break

        return functions

    def _is_branch_instruction(self, insn: capstone.CsInsn) -> bool:
        """Determines if instruction modifies instruction pointer / control flow."""
        m = insn.mnemonic.lower()
        branch_mnemonics = {
            "jmp", "je", "jne", "jz", "jnz", "jg", "jge", "jl", "jle",
            "ja", "jae", "jb", "jbe", "js", "jns", "jo", "jno",
            "b", "beq", "bne", "bgt", "blt", "cbz", "cbnz",
        }
        return m in branch_mnemonics
