"""
ReverseX Binary Format Identification Gate
Detects whether an input binary is Windows PE or Linux ELF or Raw Binary,
explaining architectural differences and routing to the proper analysis pipeline.
"""

import os
import struct
from typing import Dict, Any, Optional
from dataclasses import dataclass


@dataclass
class FormatIdentificationResult:
    format_family: str          # "PE" | "ELF" | "MACHO" | "RAW"
    display_name: str           # e.g. "Windows Portable Executable (PE32+)"
    architecture: str           # e.g. "x86_64 (64-bit)"
    endianness: str             # "Little-Endian" | "Big-Endian"
    os_target: str              # "Windows" | "Linux" | "macOS" | "Baremetal"
    magic_hex: str              # e.g. "4D 5A" or "7F 45 4C 46"
    entry_point_hint: Optional[int]
    reason: str
    recommended_pipeline: str   # "pe" | "elf" | "raw"


def identify_binary_format(file_path: str) -> FormatIdentificationResult:
    """Inspects file headers to reliably determine PE vs. ELF vs. Raw binary format."""
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Binary file not found: {file_path}")

    with open(file_path, "rb") as f:
        header_bytes = f.read(512)

    if len(header_bytes) < 4:
        return FormatIdentificationResult(
            format_family="RAW",
            display_name="Raw Data Binary (< 4 bytes)",
            architecture="Unknown",
            endianness="Unknown",
            os_target="Unknown",
            magic_hex="",
            entry_point_hint=None,
            reason="File is too small to contain valid executable headers.",
            recommended_pipeline="raw"
        )

    # 1. Check for Linux / Unix ELF: \x7fELF (0x7F 0x45 0x4C 0x46)
    if header_bytes.startswith(b"\x7fELF"):
        magic_hex = "7F 45 4C 46"
        ei_class = header_bytes[4] if len(header_bytes) > 4 else 2
        ei_data = header_bytes[5] if len(header_bytes) > 5 else 1
        endian_char = "<" if ei_data == 1 else ">"
        endian_str = "Little-Endian (x86/ARM)" if ei_data == 1 else "Big-Endian (Network/MIPS)"

        is_64bit = (ei_class == 2)
        arch_name = "x86_64 (64-bit)" if is_64bit else "x86 (32-bit)"
        entry_point = None

        if len(header_bytes) >= 32:
            e_machine = struct.unpack_from(endian_char + "H", header_bytes, 18)[0]
            if e_machine == 3:
                arch_name = "i386 (x86 32-bit)"
            elif e_machine == 62:
                arch_name = "x86_64 (AMD64 64-bit)"
            elif e_machine == 40:
                arch_name = "ARM (32-bit)"
            elif e_machine == 183:
                arch_name = "AArch64 (ARM 64-bit)"

            if is_64bit and len(header_bytes) >= 32:
                entry_point = struct.unpack_from(endian_char + "Q", header_bytes, 24)[0]
            elif not is_64bit and len(header_bytes) >= 28:
                entry_point = struct.unpack_from(endian_char + "I", header_bytes, 24)[0]

        fmt_name = "ELF64 (Linux 64-bit)" if is_64bit else "ELF32 (Linux 32-bit)"
        return FormatIdentificationResult(
            format_family="ELF",
            display_name=fmt_name,
            architecture=arch_name,
            endianness=endian_str,
            os_target="Linux / Unix",
            magic_hex=magic_hex,
            entry_point_hint=entry_point,
            reason="Detected standard Unix ELF magic (\\x7fELF). Internal layout uses Program Headers (Segments) and Section Headers with Dynamic Symbols (.dynsym).",
            recommended_pipeline="elf"
        )

    # 2. Check for Windows PE: 'MZ' (0x4D 0x5A)
    if header_bytes.startswith(b"MZ"):
        magic_hex = "4D 5A (MZ)"
        # Check e_lfanew offset to PE signature at offset 0x3C
        if len(header_bytes) >= 0x40:
            pe_offset = struct.unpack_from("<I", header_bytes, 0x3C)[0]
            if len(header_bytes) >= pe_offset + 24:
                pe_sig = header_bytes[pe_offset:pe_offset + 4]
                if pe_sig == b"PE\x00\x00":
                    machine = struct.unpack_from("<H", header_bytes, pe_offset + 4)[0]
                    magic_num = struct.unpack_from("<H", header_bytes, pe_offset + 24)[0]
                    is_pe_plus = (magic_num == 0x20B)  # 0x10B = PE32, 0x20B = PE32+
                    
                    arch = "x86_64 (64-bit)" if is_pe_plus or machine == 0x8664 else "x86 (32-bit)"
                    fmt_name = "PE32+ (Windows 64-bit)" if is_pe_plus else "PE32 (Windows 32-bit)"
                    
                    # Entry point RVA
                    entry_rva = struct.unpack_from("<I", header_bytes, pe_offset + 40)[0]

                    return FormatIdentificationResult(
                        format_family="PE",
                        display_name=fmt_name,
                        architecture=arch,
                        endianness="Little-Endian",
                        os_target="Windows",
                        magic_hex=magic_hex,
                        entry_point_hint=entry_rva,
                        reason="Detected Windows Portable Executable (MZ + PE\\0\\0). Internal layout uses DOS Header, COFF Header, Optional Header, Sections (.text, .rdata), and Import Address Table (IAT).",
                        recommended_pipeline="pe"
                    )

        # Fallback DOS MZ
        return FormatIdentificationResult(
            format_family="PE",
            display_name="MS-DOS Executable (MZ)",
            architecture="16-bit Real Mode",
            endianness="Little-Endian",
            os_target="MS-DOS",
            magic_hex=magic_hex,
            entry_point_hint=None,
            reason="Detected legacy MS-DOS 16-bit executable without NT headers.",
            recommended_pipeline="pe"
        )

    # 3. Check for macOS Mach-O (Feed-face)
    if header_bytes.startswith((b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")):
        return FormatIdentificationResult(
            format_family="MACHO",
            display_name="macOS Mach-O Binary",
            architecture="x86_64 / ARM64",
            endianness="Little/Big Endian",
            os_target="macOS",
            magic_hex="FE ED FA CF",
            entry_point_hint=None,
            reason="Detected Apple Mach-O binary format.",
            recommended_pipeline="raw"
        )

    # 4. Default: Raw / Shellcode
    first_bytes_hex = " ".join(f"{b:02X}" for b in header_bytes[:4])
    return FormatIdentificationResult(
        format_family="RAW",
        display_name="Raw Binary / Shellcode",
        architecture="Unknown",
        endianness="Unknown",
        os_target="Generic / Embedded",
        magic_hex=first_bytes_hex,
        entry_point_hint=0,
        reason="No standard OS container header detected (Raw byte stream / firmware dump).",
        recommended_pipeline="raw"
    )
