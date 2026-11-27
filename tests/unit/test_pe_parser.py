"""
Unit Tests for PE Deep Parser
"""

import sys
import os
import pytest
from reversex.formats.pe.parser import PEParser


def test_parse_windows_executable():
    target_path = sys.executable  # Current Python interpreter is a valid PE executable
    assert os.path.exists(target_path)

    parser = PEParser(target_path)
    summary = parser.get_summary()

    assert "x86" in summary["architecture"] or "x64" in summary["architecture"]
    assert summary["number_of_sections"] > 0
    assert summary["entry_point_rva"] > 0

    # Sections
    sections = parser.get_sections()
    assert len(sections) == summary["number_of_sections"]
    section_names = [s["name"] for s in sections]
    assert ".text" in section_names or "text" in [n.lower() for n in section_names]

    # Imports
    imports = parser.get_imports()
    assert len(imports) > 0
    dlls = set(i["library"].lower() for i in imports)
    assert any("kernel32" in d or "api-ms-win" in d for d in dlls)

    # Raw Entrypoint Bytes
    ep_bytes = parser.get_raw_entrypoint_bytes(32)
    assert len(ep_bytes) > 0
