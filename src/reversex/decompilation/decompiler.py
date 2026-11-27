"""
ReverseX Pseudocode Decompiler Engine
Reconstructs high-level C-like pseudocode from disassembled instructions and basic blocks.
"""

import re
from typing import List, Dict, Any, Optional


class DecompilerEngine:
    def __init__(self):
        pass

    def decompile_function(
        self,
        func_name: str,
        start_addr: int,
        instructions: List[Dict[str, Any]],
        basic_blocks: List[Dict[str, Any]],
        imports_map: Dict[int, str] = None,
    ) -> str:
        """
        Decompiles a sequence of basic blocks into structured C pseudocode.
        Reconstructs control flow (if/else, while), parameter passing, and API invocations.
        """
        if not instructions:
            return f"// Unable to decompile {func_name}: No instructions found\nvoid {func_name}() {{\n}}\n"

        imports_map = imports_map or {}
        lines: List[str] = []

        # Function header
        lines.append(f"// ===========================================================================")
        lines.append(f"// Function: {func_name}")
        lines.append(f"// Virtual Address: 0x{start_addr:08X} | Blocks: {len(basic_blocks)}")
        lines.append(f"// ===========================================================================")
        lines.append(f"int64_t __fastcall {func_name}(uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9)")
        lines.append("{")

        # Local variables declaration
        lines.append("    int64_t rax = 0;")
        lines.append("    int64_t rbx = 0;")
        lines.append("    int64_t rsi = 0;")
        lines.append("    int64_t rdi = 0;")
        lines.append("    uint8_t zf = 0;")
        lines.append("    uint8_t cf = 0;")
        lines.append("    void* rsp_frame = 0;")
        lines.append("")

        # Track registers and pending comparisons
        last_cmp_left = ""
        last_cmp_right = ""

        # Process each basic block
        for block_idx, block in enumerate(basic_blocks):
            b_start = block["start_address"]
            lines.append(f"// Block_{block_idx} [0x{b_start:08X}]:")

            for insn in block["instructions"]:
                mnemonic = insn["mnemonic"].lower()
                op_str = insn["op_str"]

                if mnemonic in ("push", "pop"):
                    continue  # Stack management omitted in high-level view

                elif mnemonic in ("sub", "add") and "rsp" in op_str:
                    continue  # Stack frame allocation omitted

                elif mnemonic == "mov":
                    parts = [p.strip() for p in op_str.split(",", 1)]
                    if len(parts) == 2:
                        dst, src = parts
                        lines.append(f"    {dst} = {src};")

                elif mnemonic == "lea":
                    parts = [p.strip() for p in op_str.split(",", 1)]
                    if len(parts) == 2:
                        dst, src = parts
                        # Clean up pointer syntax [rax + 0x10] -> &(rax + 0x10)
                        clean_src = src.strip("[]")
                        lines.append(f"    {dst} = &({clean_src});")

                elif mnemonic == "xor":
                    parts = [p.strip() for p in op_str.split(",", 1)]
                    if len(parts) == 2 and parts[0] == parts[1]:
                        lines.append(f"    {parts[0]} = 0;")
                    elif len(parts) == 2:
                        lines.append(f"    {parts[0]} ^= {parts[1]};")

                elif mnemonic in ("add", "sub", "imul", "and", "or", "shl", "shr"):
                    parts = [p.strip() for p in op_str.split(",", 1)]
                    op_symbol = {
                        "add": "+=",
                        "sub": "-=",
                        "imul": "*=",
                        "and": "&=",
                        "or": "|=",
                        "shl": "<<=",
                        "shr": ">>=",
                    }.get(mnemonic, "=")
                    if len(parts) == 2:
                        lines.append(f"    {parts[0]} {op_symbol} {parts[1]};")

                elif mnemonic in ("cmp", "test"):
                    parts = [p.strip() for p in op_str.split(",", 1)]
                    if len(parts) == 2:
                        last_cmp_left = parts[0]
                        last_cmp_right = parts[1]

                elif mnemonic == "call":
                    # Check if target is an imported API
                    target_api = self._resolve_api_call(op_str, imports_map)
                    if target_api:
                        lines.append(f"    rax = {target_api}(rcx, rdx, r8, r9);")
                    else:
                        lines.append(f"    rax = {op_str}(rcx, rdx, r8, r9);")

                elif mnemonic in ("jz", "je"):
                    cond = f"{last_cmp_left} == {last_cmp_right}" if last_cmp_left else "zf == 1"
                    lines.append(f"    if ({cond}) goto loc_{op_str.strip('0x')};")

                elif mnemonic in ("jnz", "jne"):
                    cond = f"{last_cmp_left} != {last_cmp_right}" if last_cmp_left else "zf == 0"
                    lines.append(f"    if ({cond}) goto loc_{op_str.strip('0x')};")

                elif mnemonic in ("jg", "ja"):
                    lines.append(f"    if ({last_cmp_left} > {last_cmp_right}) goto loc_{op_str.strip('0x')};")

                elif mnemonic in ("jl", "jb"):
                    lines.append(f"    if ({last_cmp_left} < {last_cmp_right}) goto loc_{op_str.strip('0x')};")

                elif mnemonic == "jmp":
                    lines.append(f"    goto loc_{op_str.strip('0x')};")

                elif mnemonic in ("ret", "retn"):
                    lines.append("    return rax;")

                else:
                    lines.append(f"    __asm {{ {mnemonic} {op_str} }};")

            lines.append("")

        if not any("return" in l for l in lines):
            lines.append("    return rax;")

        lines.append("}")
        return "\n".join(lines)

    def _resolve_api_call(self, op_str: str, imports_map: Dict[int, str]) -> Optional[str]:
        # Check if call is indirect pointer like qword ptr [0x405000]
        match = re.search(r"0x[0-9a-fA-F]+", op_str)
        if match:
            addr = int(match.group(0), 16)
            if addr in imports_map:
                return imports_map[addr]
        return None
