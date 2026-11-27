"""
Performance Benchmarking Tests for ReverseX Core Engine
Verifies that critical path operations execute within sub-millisecond to low-millisecond thresholds.
"""

import sys
import os
import time
import pytest
from reversex.core.file_intelligence.signatures import identify_format
from reversex.core.file_intelligence.entropy import calculate_entropy
from reversex.disassembly.engine import DisassemblyEngine
from reversex.formats.pe.parser import PEParser


def test_signature_detection_performance():
    header = b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 56
    start_ns = time.perf_counter_ns()
    for _ in range(1000):
        _ = identify_format(header)
    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000

    # 1000 iterations must finish in under 100ms (<0.1ms per identification)
    assert elapsed_ms < 100.0


def test_entropy_performance():
    data = b"ReverseX Performance Testing Payload Buffer 0123456789" * 20
    start_ns = time.perf_counter_ns()
    for _ in range(100):
        _ = calculate_entropy(data)
    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000

    assert elapsed_ms < 150.0


def test_disassembly_performance():
    engine = DisassemblyEngine("x86_64")
    code = b"\x55\x48\x89\xe5\x48\x83\xec\x20\x48\x8b\x05\x00\x00\x00\x00\xc3"
    start_ns = time.perf_counter_ns()
    insns = engine.disassemble_bytes(code)
    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000

    assert len(insns) > 0
    # Disassembly of standard function must be under 15ms
    assert elapsed_ms < 15.0


def test_pe_parsing_performance():
    target = sys.executable
    start_ns = time.perf_counter_ns()
    parser = PEParser(target)
    _ = parser.get_summary()
    _ = parser.get_sections()
    _ = parser.get_imports()
    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000

    # Comprehensive PE parsing must complete in under 150ms
    assert elapsed_ms < 150.0
