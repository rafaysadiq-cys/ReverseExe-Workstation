"""
GUI Integration Tests for ReverseX Desktop Workstation (Left-Rail Edition)
Executes in Qt offscreen mode to verify layout, navigation rail, and pipeline integration.
"""

import sys
import os
import tempfile
import pytest
from PySide6.QtWidgets import QApplication
from reversex.ui.main_window import ReverseXMainWindow
from tests.unit.test_elf_parser import create_minimal_elf64_bytes


@pytest.fixture(scope="session")
def qapp():
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    app = QApplication.instance()
    if app is None:
        app = QApplication(sys.argv)
    yield app


def test_main_window_initialization(qapp):
    window = ReverseXMainWindow()
    assert window.windowTitle().startswith("ReverseExe")
    assert window.nav_list.count() == 16
    assert window.stack.count() == 16
    assert window.dock_bottom is not None


def test_main_window_pe_binary_loading(qapp):
    window = ReverseXMainWindow()
    target_binary = sys.executable  # Use python executable as target
    success = window.load_target_binary(target_binary, prompt_gate=False, record_history=False)

    assert success is True
    assert window.current_file_path == target_binary
    assert window.view_sections.table.rowCount() > 0
    assert window.view_imports.table.rowCount() > 0
    assert window.view_disasm.table.rowCount() > 0
    assert len(window.view_decompiler.editor.toPlainText()) > 0
    assert window.view_functions.table.rowCount() > 0
    assert window.view_strings.table.rowCount() > 0
    assert len(window.view_node_graph.all_nodes) > 0
    assert len(window.view_report.cached_report_text) > 0
    assert window.nav_list.currentRow() == 1  # Switched to Overview / Triage view automatically


def test_main_window_elf_binary_loading(qapp):
    window = ReverseXMainWindow()
    raw_elf = create_minimal_elf64_bytes()
    with tempfile.NamedTemporaryFile(suffix=".elf", delete=False) as tmp:
        tmp.write(raw_elf)
        tmp_path = tmp.name

    try:
        success = window.load_target_binary(tmp_path, prompt_gate=False, record_history=False)
        assert success is True
        assert window.elf_parser is not None
        assert window.format_result.format_family == "ELF"
        assert window.view_sections.table.rowCount() > 0
        assert window.nav_list.currentRow() == 1
    finally:
        window._close_target()
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def test_format_gate_dialog_with_integer_entry_point(qapp):
    from reversex.formats.gate import identify_binary_format
    from reversex.ui.widgets.format_gate_dialog import FormatGateDialog
    from PySide6.QtWidgets import QDialog

    res = identify_binary_format(sys.executable)
    # Ensure entry_point_hint is integer or test integer specifically
    res.entry_point_hint = 0x3653
    dlg = FormatGateDialog(res, "AnyDesk.exe")
    assert dlg.windowTitle() == "ReverseExe — Static Analysis & Format Identification"
    dlg.accept()
    assert dlg.result() == QDialog.Accepted


def test_free_navigation_without_binary_loaded(qapp):
    window = ReverseXMainWindow()
    assert window.current_file_path is None

    # Navigate to every single tab, ensure stack switches cleanly and no modal blocks
    for idx in range(window.stack.count()):
        window._switch_view(idx)
        assert window.stack.currentIndex() == idx
