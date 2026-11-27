"""
Unit Tests for Static vs Runtime Truth Engine
"""

import pytest
from reversex.intelligence.truth_engine.verifier import TruthEngineVerifier


def test_truth_engine_quadrants():
    verifier = TruthEngineVerifier()

    # Binary has Process Injection and Network statically, but runtime only observed Process Injection
    static_capabilities = {
        "Process Injection": ["VirtualAllocEx", "WriteProcessMemory"],
        "Network Sockets": ["connect", "send"],
    }

    # Runtime observation: Process Injection occurred, and an un-declared Registry Modification occurred
    runtime_events = [
        {"category": "Process Injection", "details": "Injected into svchost.exe"},
        {"category": "Registry Modification", "details": "Wrote to Run key"},
    ]

    result = verifier.evaluate_truth_matrix(static_capabilities, runtime_events)
    matrix = result["matrix"]

    # Q1: Process Injection should be Active Confirmed
    q1_cats = [item["category"] for item in matrix["q1_active_confirmed"]]
    assert "Process Injection" in q1_cats

    # Q2: Registry Modification should be Evasive/Dynamic (not statically declared)
    q2_cats = [item["category"] for item in matrix["q2_evasive_dynamic"]]
    assert "Registry Modification" in q2_cats

    # Q3: Network Sockets should be Dormant/Guarded (declared in code, but did not connect)
    q3_cats = [item["category"] for item in matrix["q3_dormant_guarded"]]
    assert "Network Sockets" in q3_cats
