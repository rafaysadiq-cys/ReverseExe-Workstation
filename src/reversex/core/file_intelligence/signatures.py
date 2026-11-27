"""
ReverseX File Signature Identification
Matches file headers against known magic numbers with offset sensitivity.
"""

from typing import Dict, Any, Optional

MAGIC_SIGNATURES = [
    # Windows Executables
    {"magic": b"MZ", "offset": 0, "format": "PE32/PE32+", "category": "Executable", "mime": "application/x-dosexec"},
    # Linux Executables
    {"magic": b"\x7fELF", "offset": 0, "format": "ELF", "category": "Executable", "mime": "application/x-executable"},
    # Apple Mach-O
    {"magic": b"\xfe\xed\xfa\xce", "offset": 0, "format": "Mach-O (32-bit)", "category": "Executable", "mime": "application/x-mach-binary"},
    {"magic": b"\xfe\xed\xfa\xcf", "offset": 0, "format": "Mach-O (64-bit)", "category": "Executable", "mime": "application/x-mach-binary"},
    {"magic": b"\xce\xfa\xed\xfe", "offset": 0, "format": "Mach-O (32-bit LE)", "category": "Executable", "mime": "application/x-mach-binary"},
    {"magic": b"\xcf\xfa\xed\xfe", "offset": 0, "format": "Mach-O (64-bit LE)", "category": "Executable", "mime": "application/x-mach-binary"},
    {"magic": b"\xca\xfe\xba\xbe", "offset": 0, "format": "Mach-O Fat / Java Class", "category": "Executable", "mime": "application/x-mach-binary"},
    # Android
    {"magic": b"dex\n035\x00", "offset": 0, "format": "Android DEX (v35)", "category": "Mobile", "mime": "application/x-dex"},
    {"magic": b"dex\n037\x00", "offset": 0, "format": "Android DEX (v37)", "category": "Mobile", "mime": "application/x-dex"},
    {"magic": b"dex\n038\x00", "offset": 0, "format": "Android DEX (v38)", "category": "Mobile", "mime": "application/x-dex"},
    {"magic": b"dex\n039\x00", "offset": 0, "format": "Android DEX (v39)", "category": "Mobile", "mime": "application/x-dex"},
    # Archives / Containers
    {"magic": b"PK\x03\x04", "offset": 0, "format": "ZIP / APK / DOCX / JAR", "category": "Archive", "mime": "application/zip"},
    {"magic": b"7z\xbc\xaf\x27\x1c", "offset": 0, "format": "7-Zip Archive", "category": "Archive", "mime": "application/x-7z-compressed"},
    {"magic": b"\x1f\x8b\x08", "offset": 0, "format": "GZIP Archive", "category": "Archive", "mime": "application/gzip"},
    {"magic": b"Rar!\x1a\x07\x00", "offset": 0, "format": "RAR Archive", "category": "Archive", "mime": "application/x-rar-compressed"},
    # Network Captures
    {"magic": b"\xd4\xc3\xb2\xa1", "offset": 0, "format": "PCAP (Little Endian)", "category": "Network", "mime": "application/vnd.tcpdump.pcap"},
    {"magic": b"\xa1\xb2\xc3\xd4", "offset": 0, "format": "PCAP (Big Endian)", "category": "Network", "mime": "application/vnd.tcpdump.pcap"},
    {"magic": b"\x0a\x0d\x0d\x0a", "offset": 0, "format": "PCAPNG Capture", "category": "Network", "mime": "application/x-pcapng"},
    # Memory Dumps
    {"magic": b"MDMP", "offset": 0, "format": "Windows Minidump (MDMP)", "category": "Memory", "mime": "application/x-dmp"},
    {"magic": b"PAGE", "offset": 0, "format": "Windows Crash Dump (PAGE)", "category": "Memory", "mime": "application/x-dmp"},
    # Documents
    {"magic": b"%PDF-", "offset": 0, "format": "PDF Document", "category": "Document", "mime": "application/pdf"},
]


def identify_format(header_bytes: bytes) -> Dict[str, str]:
    """
    Identifies file type from raw header bytes (at least 64 bytes recommended).
    Returns dict with detected format, category, and MIME type.
    """
    for sig in MAGIC_SIGNATURES:
        offset = sig["offset"]
        magic = sig["magic"]
        if len(header_bytes) >= offset + len(magic):
            if header_bytes[offset:offset + len(magic)] == magic:
                return {
                    "format": sig["format"],
                    "category": sig["category"],
                    "mime": sig["mime"],
                }

    return {
        "format": "RAW / Unknown Binary",
        "category": "Binary Data",
        "mime": "application/octet-stream",
    }
