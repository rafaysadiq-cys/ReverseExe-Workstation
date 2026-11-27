"""
Unit Tests for File Intelligence, Hashes, and Entropy
"""

import tempfile
import pytest
from reversex.core.file_intelligence.signatures import identify_format
from reversex.core.file_intelligence.hashing import compute_hashes
from reversex.core.file_intelligence.entropy import calculate_entropy, calculate_file_entropy
from reversex.core.file_intelligence.strings import extract_strings, classify_string


def test_signature_detection():
    # PE Header MZ
    pe_header = b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 56
    sig_pe = identify_format(pe_header)
    assert "PE" in sig_pe["format"]

    # ELF Header
    elf_header = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56
    sig_elf = identify_format(elf_header)
    assert sig_elf["format"] == "ELF"

    # Raw
    raw_header = b"\x01\x02\x03\x04" * 16
    sig_raw = identify_format(raw_header)
    assert "RAW" in sig_raw["format"]


def test_entropy_computation():
    # Zero entropy (all identical bytes)
    zero_bytes = b"\x00" * 1024
    assert calculate_entropy(zero_bytes) == 0.0

    # High entropy (uniform distribution)
    import os
    random_bytes = os.urandom(4096)
    entropy_val = calculate_entropy(random_bytes)
    assert entropy_val > 7.5


def test_streaming_hashes():
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(b"ReverseX Forensic Test Content")
        tf_path = tf.name

    hashes = compute_hashes(tf_path)
    assert len(hashes["sha256"]) == 64
    assert len(hashes["sha512"]) == 128
    assert len(hashes["md5"]) == 32


def test_string_extraction():
    sample_data = b"Some filler code\x00http://evil-c2.com/payload\x00kernel32.dll\x00192.168.1.100\x00"
    strings = extract_strings(sample_data, min_length=4)
    extracted_vals = [s["value"] for s in strings]
    
    assert "http://evil-c2.com/payload" in extracted_vals
    assert "kernel32.dll" in extracted_vals
    assert "192.168.1.100" in extracted_vals
