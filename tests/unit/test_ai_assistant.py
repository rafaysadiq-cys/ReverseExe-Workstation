import pytest
from reversex.ai.assistant import AIAssistantEngine


def test_ai_assistant_detection():
    engine = AIAssistantEngine()

    dummy_insns = [
        {"address": 0x401000, "mnemonic": "sub", "op_str": "rsp, 0x40", "is_branch": False},
        {"address": 0x401004, "mnemonic": "mov", "op_str": "rcx, rdx", "is_branch": False},
        {"address": 0x401007, "mnemonic": "call", "op_str": "strcpy", "is_branch": False},
        {"address": 0x40100C, "mnemonic": "xor", "op_str": "eax, 0x5A", "is_branch": False},
        {"address": 0x40100F, "mnemonic": "ret", "op_str": "", "is_ret": True},
    ]

    analysis = engine.analyze_function(
        func_name="sub_401000",
        instructions=dummy_insns,
        decompiled_c="void sub_401000() { char buf[32]; strcpy(buf, input); }",
        imported_apis={0x402000: "msvcrt.dll!strcpy"},
    )

    assert analysis.routine_name == "sub_401000"
    assert len(analysis.vulnerabilities) > 0
    assert analysis.vulnerabilities[0].title == "Potential Stack-Based Buffer Overflow"
    assert "format_string" in analysis.suggested_symbol_name or "copy_buffer" in analysis.suggested_symbol_name
    assert len(analysis.detailed_logic_flow) > 0
