import sys
import pytest
from reversex.dynamic.monitor import DynamicAnalysisEngine


def test_dynamic_analysis_python():
    engine = DynamicAnalysisEngine()
    # Test monitoring python executing a simple command
    report = engine.execute_and_monitor(
        binary_path=sys.executable,
        args=["-c", "print('ReverseX Dynamic Analysis Active'); exit(0)"],
        timeout_seconds=5,
    )

    assert report.exit_code == 0
    assert "ReverseX Dynamic Analysis Active" in report.stdout_output
    assert report.verdict == "BENIGN"
    assert len(report.events) >= 2


def test_dynamic_instruction_simulation():
    engine = DynamicAnalysisEngine()
    dummy_insns = [
        {"address": 0x401000, "mnemonic": "push", "op_str": "rbp"},
        {"address": 0x401001, "mnemonic": "sub", "op_str": "rsp, 0x20"},
        {"address": 0x401005, "mnemonic": "xor", "op_str": "eax, eax"},
    ]
    trace = engine.simulate_instruction_trace(dummy_insns)
    assert len(trace) == 3
    assert trace[2]["registers"]["RAX"] == 0
