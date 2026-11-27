import os
import struct
import tempfile
import pytest
from reversex.formats.elf.parser import ELFParser


def create_minimal_elf64_bytes() -> bytes:
    """Builds a minimal valid 64-bit x86_64 ELF binary for testing."""
    # ELF Header (64 bytes)
    # e_ident: 16 bytes
    # \x7fELF, class=2 (64-bit), data=1 (little-endian), version=1, osabi=0, pad 8
    e_ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    e_type = 2          # ET_EXEC
    e_machine = 62      # EM_X86_64
    e_version = 1
    e_entry = 0x401000  # Entry point
    e_phoff = 64        # Right after ELF header
    e_shoff = 64 + 56   # Right after 1 Program header (56 bytes)
    e_flags = 0
    e_ehsize = 64
    e_phentsize = 56
    e_phnum = 1
    e_shentsize = 64
    e_shnum = 2         # Section 0 (null) and Section 1 (.text)
    e_shstrndx = 0

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, e_type, e_machine, e_version,
        e_entry, e_phoff, e_shoff, e_flags,
        e_ehsize, e_phentsize, e_phnum,
        e_shentsize, e_shnum, e_shstrndx
    )

    # 1 Program Header (56 bytes): PT_LOAD
    # p_type=1 (LOAD), p_flags=5 (RX), p_offset=0, p_vaddr=0x400000, p_paddr=0x400000, p_filesz=512, p_memsz=512, p_align=0x1000
    phdr = struct.pack(
        "<IIQQQQQQ",
        1, 5, 0, 0x400000, 0x400000, 512, 512, 0x1000
    )

    # 2 Section Headers (64 bytes each)
    # Sec 0: NULL
    shdr0 = b"\x00" * 64
    # Sec 1: .text (sh_name=0, type=1 (PROGBITS), flags=6 (AX), addr=0x401000, offset=256, size=16, link=0, info=0, align=16, entsize=0)
    shdr1 = struct.pack(
        "<IIQQQQIIQQ",
        0, 1, 6, 0x401000, 256, 16, 0, 0, 16, 0
    )

    # Build entire buffer
    buf = bytearray(512)
    buf[0:64] = ehdr
    buf[64:120] = phdr
    buf[120:184] = shdr0
    buf[184:248] = shdr1
    # Machine code at offset 256 (e.g. nop, ret)
    buf[256:258] = b"\x90\xc3"

    return bytes(buf)


def test_elf_parser_minimal():
    raw_elf = create_minimal_elf64_bytes()
    with tempfile.NamedTemporaryFile(suffix=".elf", delete=False) as tmp:
        tmp.write(raw_elf)
        tmp_path = tmp.name

    try:
        parser = ELFParser(tmp_path)
        summary = parser.get_summary()

        assert summary["format"] == "ELF64"
        assert summary["is_64bit"] is True
        assert "x86_64" in summary["architecture"]
        assert summary["entry_point_va"] == 0x401000
        assert len(parser.get_sections()) == 2

        ep_bytes = parser.get_raw_entrypoint_bytes(2)
        assert ep_bytes == b"\x90\xc3"
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
