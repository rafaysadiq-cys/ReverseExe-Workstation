"""
Unit Tests for ReverseX Binary Patcher Engine
"""

import os
import tempfile
import pytest
from reversex.binary.patcher import BinaryPatcher


def test_binary_patcher_nop_and_export():
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(b"\x55\x89\xe5\x74\x0a\x90\x90\xc3")
        target_path = tf.name

    patcher = BinaryPatcher(target_path)

    # Invert jump at offset 3 (0x74 JZ -> 0x75 JNZ)
    success = patcher.invert_jump(3)
    assert success is True

    # NOP fill offset 0 (2 bytes)
    patcher.patch_nop(0, 2)

    patches = patcher.get_patches()
    assert len(patches) == 2

    # Export patched binary
    out_path = target_path + "_patched.bin"
    patcher.export_patched_binary(out_path)
    assert os.path.exists(out_path)

    with open(out_path, "rb") as f:
        patched_bytes = f.read()

    # Offset 0 & 1 should be NOP (0x90 0x90)
    assert patched_bytes[0] == 0x90
    assert patched_bytes[1] == 0x90
    # Offset 3 should be inverted jump (0x75)
    assert patched_bytes[3] == 0x75

    # Cleanup
    os.remove(target_path)
    os.remove(out_path)
