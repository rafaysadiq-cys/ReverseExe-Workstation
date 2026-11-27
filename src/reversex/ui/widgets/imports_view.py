"""
ReverseExe Imports & System APIs Widget (Tab 3)
Displays dynamic imports (PE IAT / ELF .dynsym) as well as static libc routines
and decoded Linux kernel syscalls for statically-linked binaries.
Features:
  - 4 Top KPI Summary Cards
  - Clean Segmented Filter Bar (All | High-Risk | Medium | Low) + Search + Export CSV
  - Uniform Table Selection + Right-Side Selected API Inspector
"""

import csv
from collections import Counter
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
from PySide6.QtCore import Qt

from reversex.ui.components.pill_search import PillSearchInput
from reversex.ui.components.pill_button import PillButton
from reversex.ui.components.empty_state import EmptyStateWidget


class ImportsViewWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.all_imports: List[Dict[str, Any]] = []
        self.displayed_imports: List[Dict[str, Any]] = []
        self._active_risk = "ALL"

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 14)
        layout.setSpacing(12)

        # 1. Top Header & Segmented Filter Bar
        top_bar = QHBoxLayout()
        top_bar.setContentsMargins(0, 0, 0, 0)
        top_bar.setSpacing(10)

        lbl_title = QLabel("Imports & System APIs")
        lbl_title.setStyleSheet("font-size: 15px; font-weight: 700; color: #FFFFFF; border: none; background: transparent;")
        top_bar.addWidget(lbl_title)
        top_bar.addStretch()

        seg_bar = QFrame()
        seg_bar.setObjectName("ImpFilterBar")
        seg_bar.setFixedHeight(32)
        seg_bar.setStyleSheet("#ImpFilterBar { background-color: #37353E; border: none; }")
        seg_lay = QHBoxLayout(seg_bar)
        seg_lay.setContentsMargins(0, 0, 0, 0)
        seg_lay.setSpacing(2)

        self.filter_buttons: Dict[str, QPushButton] = {}
        modes = [("ALL", "All"), ("HIGH", "High-Risk"), ("MEDIUM", "Medium"), ("LOW", "Low / Info")]
        for idx, (mode, text) in enumerate(modes):
            btn = QPushButton(text)
            btn.setCheckable(True)
            btn.setChecked(mode == "ALL")
            btn.setCursor(Qt.PointingHandCursor)
            btn.setFixedHeight(30)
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
            btn.clicked.connect(lambda checked=False, m=mode: self._set_risk_mode(m))
            self.filter_buttons[mode] = btn
            seg_lay.addWidget(btn)

            if idx < len(modes) - 1:
                sep = QFrame()
                sep.setFixedSize(1, 14)
                sep.setStyleSheet("background-color: #565664; border: none;")
                seg_lay.addWidget(sep, 0, Qt.AlignVCenter)

        top_bar.addWidget(seg_bar)

        self.txt_filter = PillSearchInput("Filter APIs or libraries...", self)
        self.txt_filter.setFixedWidth(210)
        self.txt_filter.textChanged.connect(lambda _: self._apply_filter())
        top_bar.addWidget(self.txt_filter)

        btn_export = PillButton("Export CSV", self, is_primary=False)
        btn_export.setFixedHeight(28)
        btn_export.clicked.connect(self._export_csv)
        top_bar.addWidget(btn_export)

        layout.addLayout(top_bar)

        # 2. Unified 4-Column Grid: 4 KPI Cards (Row 0) + Main Content [3 cols] & Inspector [1 col] (Row 1)
        grid = QGridLayout()
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(12)
        for col in range(4):
            grid.setColumnStretch(col, 1)
        grid.setRowStretch(1, 1)

        self.kpi_total = self._make_kpi("DETECTED APIS", "0", "—")
        self.kpi_risk = self._make_kpi("HIGH-RISK APIS", "0", "None flagged")
        self.kpi_cat = self._make_kpi("PRIMARY CATEGORY", "—", "—")
        self.kpi_link = self._make_kpi("LINKAGE TYPE", "—", "—")
        for col, card in enumerate((self.kpi_total[0], self.kpi_risk[0], self.kpi_cat[0], self.kpi_link[0])):
            card.setMinimumWidth(0)
            card.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
            grid.addWidget(card, 0, col)

        # 3. Left Content Stack (Spans Columns 0..2) + Selected API Inspector (Column 3)
        self.table = QTableWidget()
        self.table.setColumnCount(5)
        self.table.setHorizontalHeaderLabels([
            "Library / Source",
            "Routine / Syscall",
            "Category",
            "Risk",
            "MITRE",
        ])
        self.table.horizontalHeader().setDefaultAlignment(Qt.AlignCenter)
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
        self.table.setColumnWidth(0, 195)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Interactive)
        self.table.setColumnWidth(3, 115)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Interactive)
        self.table.setColumnWidth(4, 105)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        self.table.cellDoubleClicked.connect(self._copy_api_name)

        self.empty_state = EmptyStateWidget(
            title="No Dynamic Imports Detected",
            subtitle="This binary appears statically linked or stripped — no external import table entries were found.",
            action_text="",
            parent=self,
        )
        self.empty_state.action_clicked.connect(self._reset_filters)

        self.left_stack = QStackedWidget()
        self.left_stack.setContentsMargins(0, 0, 0, 0)
        self.left_stack.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.left_stack.addWidget(self.table)
        self.left_stack.addWidget(self.empty_state)
        grid.addWidget(self.left_stack, 1, 0, 1, 3)

        # Right Inspector Card (Aligned directly under 4th KPI card)
        self.inspector = QFrame()
        self.inspector.setObjectName("ImpInspector")
        self.inspector.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.inspector.setMinimumWidth(220)
        self.inspector.setStyleSheet("""
            #ImpInspector {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #ImpInspector QLabel { border: none; background: transparent; }
        """)
        insp_lay = QVBoxLayout(self.inspector)
        insp_lay.setContentsMargins(16, 14, 16, 14)
        insp_lay.setSpacing(10)

        lbl_insp = QLabel("SELECTED API")
        lbl_insp.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        insp_lay.addWidget(lbl_insp)

        self.lbl_insp_name = QLabel("Select an API")
        self.lbl_insp_name.setWordWrap(True)
        self.lbl_insp_name.setStyleSheet("color: #FFFFFF; font-size: 15px; font-weight: 700; font-family: Consolas;")
        insp_lay.addWidget(self.lbl_insp_name)

        self.insp_grid = QGridLayout()
        self.insp_grid.setHorizontalSpacing(12)
        self.insp_grid.setVerticalSpacing(8)
        self.insp_fields: Dict[str, QLabel] = {}
        fields = [
            ("library", "Source"),
            ("address", "Address / VA"),
            ("category", "Category"),
            ("severity", "Risk Level"),
            ("mitre", "MITRE ID"),
        ]
        for r, (key, title) in enumerate(fields):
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

        self.btn_copy_sym = PillButton("Copy Symbol Name", self, is_primary=True)
        self.btn_copy_sym.setFixedHeight(34)
        self.btn_copy_sym.setEnabled(False)
        self.btn_copy_sym.clicked.connect(self._copy_selected_symbol)
        insp_lay.addWidget(self.btn_copy_sym)

        grid.addWidget(self.inspector, 1, 3, 1, 1)
        layout.addLayout(grid, 1)

    def _make_kpi(self, title: str, val: str, sub: str):
        card = QFrame()
        card.setObjectName("ImpKPI")
        card.setFixedHeight(76)
        card.setStyleSheet("""
            #ImpKPI {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #ImpKPI QLabel { border: none; background: transparent; }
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

    def populate_imports(self, imports: List[Dict[str, Any]]) -> None:
        self.all_imports = imports
        self.txt_filter.clear()
        self._set_risk_mode("ALL")

        total = len(imports)
        libs = set(imp.get("library", "") for imp in imports if imp.get("library"))
        high_cnt = sum(1 for imp in imports if imp.get("severity") in ("Critical", "High"))
        cats = Counter(imp.get("category", "System") for imp in imports if imp.get("category"))
        top_cat, top_cat_cnt = cats.most_common(1)[0] if cats else ("None", 0)

        is_static = any("static" in imp.get("library", "").lower() or "syscall" in imp.get("library", "").lower() for imp in imports)
        link_type = "Static / Syscalls" if is_static else ("Dynamic IAT" if total > 0 else "None")
        link_sub = "Decoded from binary code" if is_static else ("Resolved at runtime load" if total > 0 else "No external calls")

        self.kpi_total[1].setText(f"{total} APIs")
        self.kpi_total[2].setText(f"Across {len(libs)} source(s)")

        self.kpi_risk[1].setText(f"{high_cnt} Flagged")
        if high_cnt > 0:
            self.kpi_risk[1].setStyleSheet("color: #D08770; font-size: 15px; font-weight: 700;")
            self.kpi_risk[2].setText("Critical / High risk calls")
        else:
            self.kpi_risk[1].setStyleSheet("color: #8FBC8F; font-size: 15px; font-weight: 700;")
            self.kpi_risk[2].setText("No high-risk APIs flagged")

        self.kpi_cat[1].setText(top_cat if len(top_cat) <= 22 else f"{top_cat[:19]}...")
        self.kpi_cat[2].setText(f"{top_cat_cnt} matching routines" if top_cat_cnt else "—")

        self.kpi_link[1].setText(link_type)
        self.kpi_link[2].setText(link_sub)

        self._apply_filter()
        if self.table.rowCount() > 0:
            self.table.selectRow(0)

    def _set_risk_mode(self, mode: str) -> None:
        self._active_risk = mode
        for m, btn in self.filter_buttons.items():
            btn.setChecked(m == mode)
        self._apply_filter()

    def _apply_filter(self) -> None:
        query = self.txt_filter.text().strip().lower()
        filtered = []
        for imp in self.all_imports:
            sev = imp.get("severity", "Informational")
            if self._active_risk == "HIGH" and sev not in ("Critical", "High"):
                continue
            if self._active_risk == "MEDIUM" and sev != "Medium":
                continue
            if self._active_risk == "LOW" and sev in ("Critical", "High", "Medium"):
                continue
            if query:
                lib = imp.get("library", "").lower()
                fn = imp.get("function", "").lower()
                cat = imp.get("category", "").lower()
                mitre = (imp.get("mitre") or "").lower()
                if query not in lib and query not in fn and query not in cat and query not in mitre:
                    continue
            filtered.append(imp)

        self.displayed_imports = filtered
        self.table.setRowCount(len(filtered))

        if len(filtered) == 0:
            self.left_stack.setCurrentIndex(1)
            self.btn_copy_sym.setEnabled(False)
            if not self.all_imports:
                self.empty_state.set_message(
                    "No Dynamic Imports Found",
                    "This binary is statically linked or stripped and contains no external import table entries.",
                    "",
                )
            else:
                self.empty_state.set_message(
                    "No Matching APIs Found",
                    "No imported routines match the current filter or search query.",
                    "Reset Filters",
                )
            return

        self.left_stack.setCurrentIndex(0)
        for row, imp in enumerate(filtered):
            item_lib = QTableWidgetItem(imp.get("library", ""))
            item_lib.setFont(QFont("Consolas", 10, QFont.Bold))
            item_lib.setForeground(QColor("#D3DAD9"))
            item_lib.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 0, item_lib)

            item_fn = QTableWidgetItem(imp.get("function", ""))
            item_fn.setFont(QFont("Consolas", 10))
            item_fn.setForeground(QColor("#FFFFFF"))
            item_fn.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 1, item_fn)

            item_cat = QTableWidgetItem(imp.get("category", ""))
            item_cat.setFont(QFont("Segoe UI", 10))
            item_cat.setForeground(QColor("#9FA8A7"))
            item_cat.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 2, item_cat)

            sev = imp.get("severity", "Informational")
            item_sev = QTableWidgetItem(sev)
            item_sev.setFont(QFont("Segoe UI", 10, QFont.Bold))
            item_sev.setTextAlignment(Qt.AlignCenter)
            if sev in ("Critical", "High"):
                item_sev.setForeground(QColor("#D08770"))
            elif sev == "Medium":
                item_sev.setForeground(QColor("#EBCB8B"))
            else:
                item_sev.setForeground(QColor("#9FA8A7"))
            self.table.setItem(row, 3, item_sev)

            mitre = imp.get("mitre") or "—"
            item_mitre = QTableWidgetItem(mitre)
            item_mitre.setFont(QFont("Consolas", 10))
            item_mitre.setForeground(QColor("#9FA8A7"))
            item_mitre.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 4, item_mitre)

    def _reset_filters(self) -> None:
        self.txt_filter.clear()
        self._set_risk_mode("ALL")

    def _on_selection_changed(self) -> None:
        row = self.table.currentRow()
        if row < 0 or row >= len(self.displayed_imports):
            self.btn_copy_sym.setEnabled(False)
            return

        imp = self.displayed_imports[row]
        self.btn_copy_sym.setEnabled(True)
        self.lbl_insp_name.setText(imp.get("function", "—"))
        self.insp_fields["library"].setText(imp.get("library", "—"))
        rva = imp.get("rva", 0)
        self.insp_fields["address"].setText(f"0x{rva:08X}" if rva else "—")
        self.insp_fields["category"].setText(imp.get("category", "—"))
        sev = imp.get("severity", "Informational")
        self.insp_fields["severity"].setText(sev)
        if sev in ("Critical", "High"):
            self.insp_fields["severity"].setStyleSheet("color: #D08770; font-size: 11px; font-weight: 700;")
        elif sev == "Medium":
            self.insp_fields["severity"].setStyleSheet("color: #EBCB8B; font-size: 11px; font-weight: 700;")
        else:
            self.insp_fields["severity"].setStyleSheet("color: #9FA8A7; font-size: 11px;")
        self.insp_fields["mitre"].setText(imp.get("mitre") or "—")

    def _copy_selected_symbol(self) -> None:
        row = self.table.currentRow()
        if 0 <= row < len(self.displayed_imports):
            imp = self.displayed_imports[row]
            full = f"{imp.get('library', '')}!{imp.get('function', '')}"
            QApplication.clipboard().setText(full)
            QMessageBox.information(self, "Symbol Copied", f"Copied to clipboard:\n{full}")

    def _copy_api_name(self, row: int, col: int) -> None:
        self._copy_selected_symbol()

    def _export_csv(self) -> None:
        if not self.all_imports:
            QMessageBox.information(self, "No APIs", "No APIs or syscalls available to export.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export APIs", "imports_report.csv", "CSV Files (*.csv)")
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Library", "Function", "Address", "Category", "Severity", "MITRE_ATTCK"])
            for imp in self.all_imports:
                writer.writerow([
                    imp.get("library", ""),
                    imp.get("function", ""),
                    f"0x{imp.get('rva', 0):08X}" if imp.get("rva") else "",
                    imp.get("category", ""),
                    imp.get("severity", ""),
                    imp.get("mitre") or "",
                ])
        QMessageBox.information(self, "Export Complete", f"APIs exported to:\n{path}")
