"""
ReverseX Binary Patcher Engine
Provides in-place patching, NOP-fills, branch inversion, and modified binary exporting.
"""

import os
import shutil
from typing import List, Dict, Any


class BinaryPatcher:
    def __init__(self, target_file_path: str):
        self.original_path = target_file_path
        self.patches: List[Dict[str, Any]] = []

    def clear(self) -> None:
        self.patches.clear()

    def add_patch(self, file_offset: int, new_bytes: bytes, original_bytes: bytes, description: str = "") -> None:
        """Records a patch operation at specified file offset."""
        self.patches.append({
            "offset": file_offset,
            "offset_hex": f"0x{file_offset:08X}",
            "original_hex": " ".join(f"{b:02X}" for b in original_bytes),
            "patched_hex": " ".join(f"{b:02X}" for b in new_bytes),
            "size": len(new_bytes),
            "description": description or f"Patched {len(new_bytes)} bytes",
            "new_bytes": new_bytes,
        })

    def patch_nop(self, file_offset: int, size: int) -> None:
        """NOPs out a range of bytes (fills with 0x90)."""
        new_bytes = b"\x90" * size
        with open(self.original_path, "rb") as f:
            f.seek(file_offset)
            orig_bytes = f.read(size)
        self.add_patch(file_offset, new_bytes, orig_bytes, f"NOP Fill ({size} bytes)")

    def invert_jump(self, file_offset: int) -> bool:
        """Inverts 1-byte conditional jumps (e.g. JZ 0x74 <-> JNZ 0x75)."""
        with open(self.original_path, "rb") as f:
            f.seek(file_offset)
            orig_byte = f.read(1)

        if not orig_byte:
            return False

        b = orig_byte[0]
        # Invert short jumps: 0x74 (JE/JZ) <-> 0x75 (JNE/JNZ)
        if b == 0x74:
            new_b = 0x75
        elif b == 0x75:
            new_b = 0x74
        # 0x7C (JL) <-> 0x7D (JGE)
        elif b == 0x7C:
            new_b = 0x7D
        elif b == 0x7D:
            new_b = 0x7C
        # 0x7E (JLE) <-> 0x7F (JG)
        elif b == 0x7E:
            new_b = 0x7F
        elif b == 0x7F:
            new_b = 0x7E
        else:
            return False

        self.add_patch(file_offset, bytes([new_b]), orig_byte, "Inverted Conditional Jump")
        return True

    def export_patched_binary(self, output_path: str) -> None:
        """Applies all registered patches and writes the output binary."""
        shutil.copy2(self.original_path, output_path)

        with open(output_path, "r+b") as f:
            for p in self.patches:
                f.seek(p["offset"])
                f.write(p["new_bytes"])

    def get_patches(self) -> List[Dict[str, Any]]:
        return self.patches
