"""
Unit Tests for Digital Behavior Twin Engine
"""

import pytest
from reversex.intelligence.behavior_twin.twin import DigitalBehaviorTwin


def test_behavior_twin_synthesis():
    twin = DigitalBehaviorTwin("target_sample.exe")

    pe_summary = {
        "architecture": "x86_64",
        "entry_point_va": 0x140001000,
    }

    sections = [
        {
            "name": ".text",
            "virtual_address": 0x1000,
            "entropy": 6.2,
            "is_executable": True,
            "is_writable": False,
            "wx_violation": False,
        },
        {
            "name": ".evil",
            "virtual_address": 0x5000,
            "entropy": 7.8,
            "is_executable": True,
            "is_writable": True,  # W^X Violation
            "wx_violation": True,
        },
    ]

    imports = [
        {"library": "KERNEL32.dll", "function": "VirtualAllocEx", "category": "Process Injection", "severity": "High"},
        {"library": "KERNEL32.dll", "function": "WriteProcessMemory", "category": "Process Injection", "severity": "High"},
        {"library": "KERNEL32.dll", "function": "CreateRemoteThread", "category": "Process Injection", "severity": "Critical"},
        {"library": "USER32.dll", "function": "MessageBoxW", "category": "GUI", "severity": "Informational"},
    ]

    model = twin.build_from_pe(pe_summary, sections, imports)

    assert model["node_count"] > 5
    assert model["edge_count"] > 5

    # Check for synthesized findings
    findings = model["findings"]
    titles = [f["title"] for f in findings]
    assert any("Process Injection" in t for t in titles)
    assert any("W^X Violation" in t for t in titles)
