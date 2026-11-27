"""
Unit Tests for Cross-Format Digital DNA Engine
"""

import pytest
from reversex.intelligence.digital_dna.dna import generate_digital_dna, compute_dna_similarity


def test_digital_dna_generation_and_similarity():
    # Sample A
    entropy_blocks_a = [6.2, 6.3, 6.1, 7.5, 7.8, 7.9] * 8
    hashes_a = {"sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
    dna_a = generate_digital_dna(hashes_a, entropy_blocks_a, "PE32+", 10240, ["kernel32.dll", "user32.dll"])

    # Sample B (similar entropy profile)
    entropy_blocks_b = [6.2, 6.3, 6.0, 7.4, 7.8, 7.9] * 8
    hashes_b = {"sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
    dna_b = generate_digital_dna(hashes_b, entropy_blocks_b, "ELF64", 10240, ["libc.so", "libm.so"])

    # Similarity should be very high (> 0.95)
    sim = compute_dna_similarity(dna_a, dna_b)
    assert sim > 0.95

    # Sample C (completely flat zero entropy)
    dna_c = generate_digital_dna(hashes_a, [0.0] * 32, "RAW", 512, [])
    sim_ac = compute_dna_similarity(dna_a, dna_c)
    assert sim_ac < 0.1
