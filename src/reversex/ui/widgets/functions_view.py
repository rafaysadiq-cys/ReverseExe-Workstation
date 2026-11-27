"""
ReverseExe Functions & Symbols Explorer Widget (Tab 5)
Lists subroutines, exported symbols, and entry points with KPI summary cards,
clean underline filters, unified 4-column grid alignment, EmptyStateWidget fallback,
and a right-side Selected Function Inspector.
"""

import csv
from typing import List, Dict, Any
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QLabel,
    QFrame,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QGridLayout,
    QFileDialog,
    QMessageBox,
    QApplication,
)
from PySide6.QtGui import QColor, QFont
from PySide6.QtCore import Qt, Signal

from reversex.ui.components.pill_search import PillSearchInput
from reversex.ui.components.pill_button import PillButton
from reversex.ui.components.empty_state import EmptyStateWidget


class FunctionsViewWidget(QWidget):
    function_selected = Signal(dict)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.all_functions: List[Dict[str, Any]] = []
        self._active_mode: str = "All"
        self._selected_func: Dict[str, Any] = {}

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(12)

        # 1. Top Header Bar (Title + Clean Underline Filters + Search + Export)
        top_bar = QHBoxLayout()
        top_bar.setContentsMargins(0, 0, 0, 0)
        top_bar.setSpacing(10)

        lbl_title = QLabel("Functions & Symbols")
        lbl_title.setStyleSheet("font-size: 16px; font-weight: 700; color: #FFFFFF;")
        top_bar.addWidget(lbl_title)
        top_bar.addStretch()

        seg_bar = QFrame()
        seg_bar.setObjectName("FuncFilterBar")
        seg_bar.setStyleSheet("#FuncFilterBar { background: transparent; border: none; }")
        seg_lay = QHBoxLayout(seg_bar)
        seg_lay.setContentsMargins(0, 0, 4, 0)
        seg_lay.setSpacing(0)

        self.filter_buttons: Dict[str, QPushButton] = {}
        modes = ["All", "Entry && Exports", "Subroutines", "Complex (5+ Blocks)"]
        for idx, label in enumerate(modes):
            mode_key = label.replace("&&", "&")
            btn = QPushButton(label)
            btn.setCheckable(True)
            btn.setChecked(mode_key == "All")
            btn.setCursor(Qt.PointingHandCursor)
            btn.setFixedHeight(28)
            btn.setStyleSheet("""
                QPushButton {
                    background: transparent;
                    color: #9FA8A7;
                    border: none;
                    border-bottom: 2px solid transparent;
                    border-radius: 0px;
                    padding: 4px 12px;
                    font-size: 12px;
                    font-weight: 600;
                }
                QPushButton:checked {
                    color: #FFFFFF;
                    background: transparent;
                    border-bottom: 2px solid #D3DAD9;
                }
                QPushButton:hover:!checked {
                    color: #D3DAD9;
                    background: transparent;
                    border-bottom: 2px solid #565664;
                }
            """)
            btn.clicked.connect(lambda checked=False, m=mode_key: self._set_filter_mode(m))
            self.filter_buttons[mode_key] = btn
            seg_lay.addWidget(btn)

            if idx < len(modes) - 1:
                sep = QFrame()
                sep.setFixedSize(1, 14)
                sep.setStyleSheet("background-color: #565664; border: none;")
                seg_lay.addWidget(sep, 0, Qt.AlignVCenter)

        top_bar.addWidget(seg_bar)

        self.txt_filter = PillSearchInput("Filter by name or address...", self)
        self.txt_filter.setFixedWidth(220)
        self.txt_filter.textChanged.connect(lambda _: self._apply_filter())
        top_bar.addWidget(self.txt_filter)

        btn_export = PillButton("Export CSV", self, is_primary=False)
        btn_export.setFixedHeight(28)
        btn_export.clicked.connect(self._export_csv)
        top_bar.addWidget(btn_export)

        layout.addLayout(top_bar)

        # 2. Unified 4-Column Grid: 4 KPI Cards (Row 0) + Content [3 cols] & Inspector [1 col] (Row 1)
        grid = QGridLayout()
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(12)
        for col in range(4):
            grid.setColumnStretch(col, 1)
        grid.setRowStretch(1, 1)

        self.kpi_total = self._make_kpi("DISCOVERED ROUTINES", "0", "Entry, exports & subroutines")
        self.kpi_named = self._make_kpi("ENTRY & EXPORTS", "0", "Named symbols")
        self.kpi_insns = self._make_kpi("TOTAL INSTRUCTIONS", "0", "Decoded across routines")
        self.kpi_largest = self._make_kpi("LARGEST ROUTINE", "0 insns", "—")
        for col, card in enumerate((self.kpi_total[0], self.kpi_named[0], self.kpi_insns[0], self.kpi_largest[0])):
            card.setMinimumWidth(0)
            card.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
            grid.addWidget(card, 0, col)

        # 3. Left Content Stack (Spans Columns 0..2)
        self.table = QTableWidget()
        self.table.setColumnCount(5)
        self.table.setHorizontalHeaderLabels([
            "Function Name",
            "Start Address",
            "Type",
            "Instructions",
            "Basic Blocks",
        ])
        self.table.horizontalHeader().setDefaultAlignment(Qt.AlignCenter)
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Interactive)
        self.table.setColumnWidth(1, 130)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Interactive)
        self.table.setColumnWidth(2, 130)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Interactive)
        self.table.setColumnWidth(3, 105)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Interactive)
        self.table.setColumnWidth(4, 105)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        self.table.itemDoubleClicked.connect(self._on_row_double_clicked)

        self.empty_state = EmptyStateWidget(
            title="No Functions Found",
            subtitle="No routines matched your current filter or search query.",
            action_text="Show All Functions",
            parent=self,
        )
        self.empty_state.action_clicked.connect(self._reset_filters)

        self.left_stack = QStackedWidget()
        self.left_stack.setContentsMargins(0, 0, 0, 0)
        self.left_stack.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.left_stack.addWidget(self.table)
        self.left_stack.addWidget(self.empty_state)
        grid.addWidget(self.left_stack, 1, 0, 1, 3)

        # 4. Right Selected Function Inspector (Column 3 — aligned under 4th KPI card)
        self.inspector = QFrame()
        self.inspector.setObjectName("FuncInspector")
        self.inspector.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.inspector.setMinimumWidth(220)
        self.inspector.setStyleSheet("""
            #FuncInspector {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #FuncInspector QLabel { border: none; background: transparent; }
        """)
        insp_lay = QVBoxLayout(self.inspector)
        insp_lay.setContentsMargins(16, 14, 16, 14)
        insp_lay.setSpacing(10)

        lbl_insp = QLabel("SELECTED FUNCTION")
        lbl_insp.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        insp_lay.addWidget(lbl_insp)

        self.lbl_insp_name = QLabel("Select a function")
        self.lbl_insp_name.setWordWrap(True)
        self.lbl_insp_name.setStyleSheet("color: #FFFFFF; font-size: 15px; font-weight: 700; font-family: Consolas;")
        insp_lay.addWidget(self.lbl_insp_name)

        self.insp_grid = QGridLayout()
        self.insp_grid.setHorizontalSpacing(12)
        self.insp_grid.setVerticalSpacing(8)
        self.insp_fields: Dict[str, QLabel] = {}
        for r, (key, title) in enumerate([
            ("start_va", "Start VA"),
            ("end_va", "End VA"),
            ("type", "Type"),
            ("insns", "Instructions"),
            ("blocks", "Basic Blocks"),
            ("calls", "Calls Made"),
        ]):
            lk = QLabel(title)
            lk.setFixedWidth(82)
            lk.setStyleSheet("color: #9FA8A7; font-size: 11px;")
            lv = QLabel("—")
            lv.setWordWrap(True)
            lv.setStyleSheet("color: #D3DAD9; font-size: 11px; font-family: Consolas;")
            self.insp_grid.addWidget(lk, r, 0, Qt.AlignTop)
            self.insp_grid.addWidget(lv, r, 1)
            self.insp_fields[key] = lv
        self.insp_grid.setColumnStretch(1, 1)
        insp_lay.addLayout(self.insp_grid)

        insp_lay.addStretch()

        self.btn_inspect = PillButton("Inspect in Disassembly", self, is_primary=True)
        self.btn_inspect.setFixedHeight(32)
        self.btn_inspect.setEnabled(False)
        self.btn_inspect.clicked.connect(self._inspect_selected)
        insp_lay.addWidget(self.btn_inspect)

        self.btn_copy_name = PillButton("Copy Function Name", self, is_primary=False)
        self.btn_copy_name.setFixedHeight(32)
        self.btn_copy_name.setEnabled(False)
        self.btn_copy_name.clicked.connect(self._copy_selected_name)
        insp_lay.addWidget(self.btn_copy_name)

        grid.addWidget(self.inspector, 1, 3, 1, 1)
        layout.addLayout(grid, 1)

    def _make_kpi(self, title: str, val: str, sub: str):
        card = QFrame()
        card.setObjectName("FuncKPI")
        card.setFixedHeight(76)
        card.setStyleSheet("""
            #FuncKPI {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #FuncKPI QLabel { border: none; background: transparent; }
        """)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(14, 10, 14, 10)
        lay.setSpacing(3)
        lt = QLabel(title)
        lt.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.7px;")
        lv = QLabel(val)
        lv.setStyleSheet("color: #FFFFFF; font-size: 15px; font-weight: 700;")
        ls = QLabel(sub)
        ls.setStyleSheet("color: #D3DAD9; font-size: 11px;")
        lay.addWidget(lt)
        lay.addWidget(lv)
        lay.addWidget(ls)
        return card, lv, ls

    def _set_filter_mode(self, mode: str) -> None:
        self._active_mode = mode
        for key, btn in self.filter_buttons.items():
            btn.setChecked(key == mode)
        self._apply_filter()

    def _reset_filters(self) -> None:
        self.txt_filter.clear()
        self._set_filter_mode("All")

    def populate_functions(self, functions: List[Dict[str, Any]]) -> None:
        self.all_functions = functions or []
        self.txt_filter.clear()
        self._set_filter_mode("All")

        total = len(self.all_functions)
        named_cnt = sum(1 for f in self.all_functions if f.get("is_entry_point") or f.get("is_exported"))
        total_insns = sum(len(f.get("instructions", [])) for f in self.all_functions)
        largest = max(self.all_functions, key=lambda f: len(f.get("instructions", [])), default=None)

        self.kpi_total[1].setText(f"{total:,}")
        self.kpi_total[2].setText("Discovered in executable code")

        self.kpi_named[1].setText(f"{named_cnt:,}")
        self.kpi_named[2].setText("Entry point & exported symbols")

        self.kpi_insns[1].setText(f"{total_insns:,}")
        self.kpi_insns[2].setText("Decoded machine instructions")

        if largest:
            l_insns = len(largest.get("instructions", []))
            l_blocks = largest.get("basic_block_count", 1)
            self.kpi_largest[1].setText(f"{l_insns:,} insns")
            self.kpi_largest[2].setText(f"{largest.get('name', '—')} ({l_blocks} blocks)")
        else:
            self.kpi_largest[1].setText("0 insns")
            self.kpi_largest[2].setText("—")

        self._apply_filter()

    def _apply_filter(self) -> None:
        query = self.txt_filter.text().strip().lower()
        mode = self._active_mode

        filtered: List[Dict[str, Any]] = []
        for f in self.all_functions:
            is_named = bool(f.get("is_entry_point") or f.get("is_exported"))
            bcount = int(f.get("basic_block_count", 1))

            if mode == "Entry & Exports" and not is_named:
                continue
            elif mode == "Subroutines" and is_named:
                continue
            elif mode == "Complex (5+ Blocks)" and bcount < 5:
                continue

            name = f.get("name", "")
            start_hex = f.get("start_hex", f"0x{f.get('start_address', 0):08X}")
            if query and query not in name.lower() and query not in start_hex.lower():
                continue
            filtered.append(f)

        if not filtered:
            self.table.setRowCount(0)
            self._clear_inspector()
            if not self.all_functions:
                self.empty_state.set_message(
                    "No Functions Discovered",
                    "No executable routines were detected in this binary.",
                    "",
                )
            else:
                self.empty_state.set_message(
                    "No Matching Functions",
                    f"No routines matched '{self._active_mode}' or your current search text.",
                    "Show All Functions",
                )
            self.left_stack.setCurrentWidget(self.empty_state)
            return

        self.left_stack.setCurrentWidget(self.table)
        self.table.setUpdatesEnabled(False)
        self.table.setRowCount(len(filtered))

        for row, f in enumerate(filtered):
            is_ep = bool(f.get("is_entry_point"))
            is_exp = bool(f.get("is_exported"))
            type_str = "Entry Point" if is_ep else ("Exported Symbol" if is_exp else "Subroutine")

            item_name = QTableWidgetItem(f.get("name", ""))
            item_name.setFont(QFont("Consolas", 10, QFont.Bold if (is_ep or is_exp) else QFont.Normal))
            item_name.setTextAlignment(Qt.AlignCenter)
            item_name.setForeground(QColor("#D08770" if is_ep else ("#8FBC8F" if is_exp else "#FFFFFF")))
            item_name.setData(Qt.UserRole, f)
            self.table.setItem(row, 0, item_name)

            start_hex = f.get("start_hex", f"0x{f.get('start_address', 0):08X}")
            item_addr = QTableWidgetItem(start_hex)
            item_addr.setFont(QFont("Consolas", 10))
            item_addr.setTextAlignment(Qt.AlignCenter)
            item_addr.setForeground(QColor("#9FA8A7"))
            self.table.setItem(row, 1, item_addr)

            item_type = QTableWidgetItem(type_str)
            item_type.setFont(QFont("Segoe UI", 10, QFont.Bold if is_ep else QFont.Normal))
            item_type.setTextAlignment(Qt.AlignCenter)
            item_type.setForeground(QColor("#D08770" if is_ep else ("#8FBC8F" if is_exp else "#D3DAD9")))
            self.table.setItem(row, 2, item_type)

            insn_count = len(f.get("instructions", []))
            item_ic = QTableWidgetItem(str(insn_count))
            item_ic.setFont(QFont("Consolas", 10))
            item_ic.setTextAlignment(Qt.AlignCenter)
            item_ic.setForeground(QColor("#D3DAD9"))
            self.table.setItem(row, 3, item_ic)

            bcount = int(f.get("basic_block_count", 1))
            item_bc = QTableWidgetItem(str(bcount))
            item_bc.setFont(QFont("Consolas", 10))
            item_bc.setTextAlignment(Qt.AlignCenter)
            item_bc.setForeground(QColor("#D08770" if bcount >= 5 else "#9FA8A7"))
            self.table.setItem(row, 4, item_bc)

        self.table.setUpdatesEnabled(True)
        self.table.selectRow(0)

    def _clear_inspector(self) -> None:
        self._selected_func = {}
        self.lbl_insp_name.setText("Select a function")
        for lv in self.insp_fields.values():
            lv.setText("—")
        self.btn_inspect.setEnabled(False)
        self.btn_copy_name.setEnabled(False)

    def _on_selection_changed(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            self._clear_inspector()
            return
        item = self.table.item(rows[0].row(), 0)
        f = item.data(Qt.UserRole) if item else None
        if not isinstance(f, dict):
            self._clear_inspector()
            return

        self._selected_func = f
        insns = f.get("instructions", [])
        start_hex = f.get("start_hex", f"0x{f.get('start_address', 0):08X}")
        end_va = f.get("end_address") or (insns[-1]["address"] if insns else f.get("start_address", 0))
        type_str = "Entry Point" if f.get("is_entry_point") else ("Exported Symbol" if f.get("is_exported") else "Subroutine")
        calls_made = sum(1 for i in insns if i.get("is_call") or i.get("mnemonic", "").lower() == "call")

        self.lbl_insp_name.setText(f.get("name", "—"))
        self.insp_fields["start_va"].setText(start_hex)
        self.insp_fields["end_va"].setText(f"0x{end_va:08X}")
        self.insp_fields["type"].setText(type_str)
        self.insp_fields["insns"].setText(str(len(insns)))
        self.insp_fields["blocks"].setText(str(f.get("basic_block_count", 1)))
        self.insp_fields["calls"].setText(str(calls_made))
        self.btn_inspect.setEnabled(True)
        self.btn_copy_name.setEnabled(True)

    def _on_row_double_clicked(self, item: QTableWidgetItem) -> None:
        row_item = self.table.item(item.row(), 0)
        f = row_item.data(Qt.UserRole) if row_item else None
        if isinstance(f, dict):
            self.function_selected.emit(f)

    def _inspect_selected(self) -> None:
        if self._selected_func:
            self.function_selected.emit(self._selected_func)

    def _copy_selected_name(self) -> None:
        name = self._selected_func.get("name", "")
        if name:
            QApplication.clipboard().setText(name)

    def _export_csv(self) -> None:
        if not self.all_functions:
            QMessageBox.information(self, "No Functions", "Open a target binary first before exporting functions.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export Functions", "functions_report.csv", "CSV Files (*.csv)")
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Name", "StartAddress", "Type", "Instructions", "BasicBlocks"])
            for fn in self.all_functions:
                type_str = "Entry Point" if fn.get("is_entry_point") else ("Exported Symbol" if fn.get("is_exported") else "Subroutine")
                writer.writerow([
                    fn.get("name", ""),
                    fn.get("start_hex", f"0x{fn.get('start_address', 0):08X}"),
                    type_str,
                    len(fn.get("instructions", [])),
                    fn.get("basic_block_count", 1),
                ])
        QMessageBox.information(self, "Export Complete", f"Functions exported to:\n{path}")
