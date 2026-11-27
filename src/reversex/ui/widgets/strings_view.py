"""
ReverseExe Strings Listing Widget (Tab 4)
Presents extracted ASCII and UTF-16 strings with clean underline filters,
KPI summary strip, unified 4-column alignment, EmptyStateWidget fallback,
and a right-side Selected String Inspector with Hex Viewer jump.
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
    QTextEdit,
    QFileDialog,
    QMessageBox,
    QApplication,
)
from PySide6.QtGui import QColor, QFont
from PySide6.QtCore import Qt, Signal

from reversex.ui.components.pill_search import PillSearchInput
from reversex.ui.components.pill_button import PillButton
from reversex.ui.components.empty_state import EmptyStateWidget


_GENERIC_TAGS = (None, "", "Generic", "Generic String", "Text")
_HIGH_TAGS = ("URL / C2", "IPv4 Address", "Registry Key", "Command Shell")
_PATH_TAGS = ("URL / C2", "IPv4 Address", "File Path", "Executable / Library")


class StringsViewWidget(QWidget):
    string_selected = Signal(int)  # Emits raw file offset

    def __init__(self, parent=None):
        super().__init__(parent)
        self.all_strings: List[Dict[str, Any]] = []
        self._active_mode: str = "All"
        self._selected_entry: Dict[str, Any] = {}

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(12)

        # 1. Top Header Bar (Title + Clean Underline Filters + Search + Export)
        top_bar = QHBoxLayout()
        top_bar.setContentsMargins(0, 0, 0, 0)
        top_bar.setSpacing(10)

        lbl_title = QLabel("Strings Listing")
        lbl_title.setStyleSheet("font-size: 16px; font-weight: 700; color: #FFFFFF;")
        top_bar.addWidget(lbl_title)
        top_bar.addStretch()

        seg_bar = QFrame()
        seg_bar.setObjectName("StringsFilterBar")
        seg_bar.setStyleSheet("#StringsFilterBar { background: transparent; border: none; }")
        seg_lay = QHBoxLayout(seg_bar)
        seg_lay.setContentsMargins(0, 0, 4, 0)
        seg_lay.setSpacing(0)

        self.filter_buttons: Dict[str, QPushButton] = {}
        modes = ["All", "Indicators", "Paths && URLs", "Readable (6+)"]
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

        self.txt_filter = PillSearchInput("Filter strings, paths, or tags...", self)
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

        self.kpi_total = self._make_kpi("TOTAL STRINGS", "0", "0 ASCII · 0 UTF-16")
        self.kpi_ind = self._make_kpi("INDICATORS", "0", "URLs, IPs, Paths, Commands")
        self.kpi_read = self._make_kpi("READABLE (6+)", "0", "Filtered from short noise")
        self.kpi_max = self._make_kpi("LONGEST STRING", "0 chars", "Max decoded length")
        for col, card in enumerate((self.kpi_total[0], self.kpi_ind[0], self.kpi_read[0], self.kpi_max[0])):
            card.setMinimumWidth(0)
            card.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
            grid.addWidget(card, 0, col)

        # 3. Left Content Stack (Spans Columns 0..2)
        self.table = QTableWidget()
        self.table.setColumnCount(5)
        self.table.setHorizontalHeaderLabels([
            "Offset",
            "Encoding",
            "Length",
            "Type",
            "Decoded String",
        ])
        self.table.horizontalHeader().setDefaultAlignment(Qt.AlignCenter)
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
        self.table.setColumnWidth(0, 110)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Interactive)
        self.table.setColumnWidth(1, 88)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Interactive)
        self.table.setColumnWidth(2, 72)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Interactive)
        self.table.setColumnWidth(3, 145)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        self.table.itemDoubleClicked.connect(self._on_row_double_clicked)

        self.empty_state = EmptyStateWidget(
            title="No Strings Found",
            subtitle="No extracted strings matched your current filter or search query.",
            action_text="Show All Strings",
            parent=self,
        )
        self.empty_state.action_clicked.connect(self._reset_filters)

        self.left_stack = QStackedWidget()
        self.left_stack.setContentsMargins(0, 0, 0, 0)
        self.left_stack.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.left_stack.addWidget(self.table)
        self.left_stack.addWidget(self.empty_state)
        grid.addWidget(self.left_stack, 1, 0, 1, 3)

        # 4. Right Selected String Inspector (Column 3 — aligned under 4th KPI card)
        self.inspector = QFrame()
        self.inspector.setObjectName("StrInspector")
        self.inspector.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.inspector.setMinimumWidth(220)
        self.inspector.setStyleSheet("""
            #StrInspector {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #StrInspector QLabel { border: none; background: transparent; }
        """)
        insp_lay = QVBoxLayout(self.inspector)
        insp_lay.setContentsMargins(16, 14, 16, 14)
        insp_lay.setSpacing(10)

        lbl_insp = QLabel("SELECTED STRING")
        lbl_insp.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        insp_lay.addWidget(lbl_insp)

        self.lbl_insp_type = QLabel("Select a string")
        self.lbl_insp_type.setWordWrap(True)
        self.lbl_insp_type.setStyleSheet("color: #FFFFFF; font-size: 15px; font-weight: 700;")
        insp_lay.addWidget(self.lbl_insp_type)

        self.insp_grid = QGridLayout()
        self.insp_grid.setHorizontalSpacing(12)
        self.insp_grid.setVerticalSpacing(8)
        self.insp_fields: Dict[str, QLabel] = {}
        for r, (key, title) in enumerate([
            ("offset", "File Offset"),
            ("encoding", "Encoding"),
            ("length", "Length"),
            ("tag", "Category"),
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

        lbl_preview = QLabel("FULL CONTENT")
        lbl_preview.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px; margin-top: 4px;")
        insp_lay.addWidget(lbl_preview)

        self.txt_preview = QTextEdit()
        self.txt_preview.setReadOnly(True)
        self.txt_preview.setPlaceholderText("Click any row to view full string content...")
        self.txt_preview.setStyleSheet("""
            QTextEdit {
                background-color: #37353E;
                color: #D3DAD9;
                border: 1px solid #565664;
                border-radius: 6px;
                padding: 8px;
                font-family: Consolas;
                font-size: 11px;
            }
        """)
        insp_lay.addWidget(self.txt_preview, 1)

        self.btn_jump_hex = PillButton("Inspect in Hex Viewer", self, is_primary=True)
        self.btn_jump_hex.setFixedHeight(32)
        self.btn_jump_hex.setEnabled(False)
        self.btn_jump_hex.clicked.connect(self._jump_to_hex)
        insp_lay.addWidget(self.btn_jump_hex)

        self.btn_copy_str = PillButton("Copy String", self, is_primary=False)
        self.btn_copy_str.setFixedHeight(32)
        self.btn_copy_str.setEnabled(False)
        self.btn_copy_str.clicked.connect(self._copy_selected_string)
        insp_lay.addWidget(self.btn_copy_str)

        grid.addWidget(self.inspector, 1, 3, 1, 1)
        layout.addLayout(grid, 1)

    def _make_kpi(self, title: str, val: str, sub: str):
        card = QFrame()
        card.setObjectName("StrKPI")
        card.setFixedHeight(76)
        card.setStyleSheet("""
            #StrKPI {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #StrKPI QLabel { border: none; background: transparent; }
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

    def populate_strings(self, strings: List[Dict[str, Any]]) -> None:
        self.all_strings = strings or []
        self.txt_filter.clear()
        self._set_filter_mode("All")

        total = len(self.all_strings)
        ascii_cnt = sum(1 for s in self.all_strings if s.get("encoding") == "ASCII")
        utf16_cnt = total - ascii_cnt
        ind_cnt = sum(1 for s in self.all_strings if s.get("indicator_tag") not in _GENERIC_TAGS)
        read_cnt = sum(1 for s in self.all_strings if s.get("length", 0) >= 6)
        max_len = max((s.get("length", 0) for s in self.all_strings), default=0)

        self.kpi_total[1].setText(f"{total:,}")
        self.kpi_total[2].setText(f"{ascii_cnt:,} ASCII · {utf16_cnt:,} UTF-16")

        self.kpi_ind[1].setText(f"{ind_cnt:,}")
        self.kpi_ind[1].setStyleSheet(
            f"color: {'#D08770' if ind_cnt > 0 else '#8FBC8F'}; font-size: 15px; font-weight: 700;"
        )
        self.kpi_ind[2].setText("URLs, IPs, Paths, Commands" if ind_cnt > 0 else "No tagged indicators")

        self.kpi_read[1].setText(f"{read_cnt:,}")
        self.kpi_read[2].setText("Length ≥ 6 characters")

        self.kpi_max[1].setText(f"{max_len:,} chars")
        self.kpi_max[2].setText("Max decoded length")

        self._apply_filter()

    def _apply_filter(self) -> None:
        query = self.txt_filter.text().strip().lower()
        mode = self._active_mode

        filtered: List[Dict[str, Any]] = []
        for s in self.all_strings:
            tag = s.get("indicator_tag") or "Text"
            if tag == "Generic String":
                tag = "Text"
            length = s.get("length", len(s.get("value", "")))

            if mode == "Indicators" and tag in _GENERIC_TAGS:
                continue
            elif mode == "Paths & URLs" and tag not in _PATH_TAGS:
                continue
            elif mode == "Readable (6+)" and length < 6:
                continue

            if query and query not in s.get("value", "").lower() and query not in tag.lower():
                continue
            filtered.append(s)

        if not filtered:
            self.table.setRowCount(0)
            self._clear_inspector()
            if not self.all_strings:
                self.empty_state.set_message(
                    "No Strings Extracted",
                    "This binary contains no printable ASCII or UTF-16 strings matching the minimum length.",
                    "",
                )
            else:
                self.empty_state.set_message(
                    "No Matching Strings",
                    f"No extracted strings matched '{self._active_mode}' or your current search text.",
                    "Show All Strings",
                )
            self.left_stack.setCurrentWidget(self.empty_state)
            return

        self.left_stack.setCurrentWidget(self.table)
        self.table.setUpdatesEnabled(False)
        self.table.setRowCount(len(filtered))

        for row, s in enumerate(filtered):
            tag = s.get("indicator_tag") or "Text"
            if tag == "Generic String":
                tag = "Text"

            item_off = QTableWidgetItem(f"0x{s.get('offset', 0):08X}")
            item_off.setFont(QFont("Consolas", 10))
            item_off.setForeground(QColor("#9FA8A7"))
            item_off.setTextAlignment(Qt.AlignCenter)
            item_off.setData(Qt.UserRole, s)
            self.table.setItem(row, 0, item_off)

            item_enc = QTableWidgetItem(s.get("encoding", "ASCII"))
            item_enc.setFont(QFont("Consolas", 10))
            item_enc.setForeground(QColor("#D3DAD9"))
            item_enc.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 1, item_enc)

            item_len = QTableWidgetItem(str(s.get("length", 0)))
            item_len.setFont(QFont("Consolas", 10))
            item_len.setForeground(QColor("#D3DAD9"))
            item_len.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 2, item_len)

            item_tag = QTableWidgetItem(tag)
            item_tag.setFont(QFont("Segoe UI", 10, QFont.Bold if tag not in _GENERIC_TAGS else QFont.Normal))
            item_tag.setTextAlignment(Qt.AlignCenter)
            if tag in _HIGH_TAGS:
                item_tag.setForeground(QColor("#D08770"))
            elif tag in ("File Path", "Executable / Library"):
                item_tag.setForeground(QColor("#D3DAD9"))
            else:
                item_tag.setForeground(QColor("#9FA8A7"))
            self.table.setItem(row, 3, item_tag)

            item_val = QTableWidgetItem(s.get("value", ""))
            item_val.setFont(QFont("Consolas", 10))
            item_val.setTextAlignment(Qt.AlignCenter)
            item_val.setForeground(QColor("#FFFFFF" if tag in _HIGH_TAGS else "#D3DAD9"))
            self.table.setItem(row, 4, item_val)

        self.table.setUpdatesEnabled(True)
        self.table.selectRow(0)

    def _clear_inspector(self) -> None:
        self._selected_entry = {}
        self.lbl_insp_type.setText("Select a string")
        for lv in self.insp_fields.values():
            lv.setText("—")
        self.txt_preview.clear()
        self.btn_jump_hex.setEnabled(False)
        self.btn_copy_str.setEnabled(False)

    def _on_selection_changed(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            self._clear_inspector()
            return
        item = self.table.item(rows[0].row(), 0)
        s = item.data(Qt.UserRole) if item else None
        if not isinstance(s, dict):
            self._clear_inspector()
            return

        self._selected_entry = s
        tag = s.get("indicator_tag") or "Text"
        if tag == "Generic String":
            tag = "Text"

        self.lbl_insp_type.setText(tag)
        self.insp_fields["offset"].setText(f"0x{s.get('offset', 0):08X}")
        self.insp_fields["encoding"].setText(s.get("encoding", "ASCII"))
        self.insp_fields["length"].setText(f"{s.get('length', 0)} chars")
        self.insp_fields["tag"].setText(tag)
        self.txt_preview.setPlainText(s.get("value", ""))
        self.btn_jump_hex.setEnabled(True)
        self.btn_copy_str.setEnabled(True)

    def _on_row_double_clicked(self, item: QTableWidgetItem) -> None:
        row_item = self.table.item(item.row(), 0)
        s = row_item.data(Qt.UserRole) if row_item else None
        if isinstance(s, dict) and "offset" in s:
            self.string_selected.emit(int(s["offset"]))

    def _jump_to_hex(self) -> None:
        if "offset" in self._selected_entry:
            self.string_selected.emit(int(self._selected_entry["offset"]))

    def _copy_selected_string(self) -> None:
        val = self._selected_entry.get("value", "")
        if val:
            QApplication.clipboard().setText(val)

    def _export_csv(self) -> None:
        if not self.all_strings:
            QMessageBox.information(self, "No Strings", "Open a target binary first before exporting strings.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export Strings", "strings_report.csv", "CSV Files (*.csv)")
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Offset", "Encoding", "Length", "Classification", "Value"])
            for s in self.all_strings:
                writer.writerow([
                    f"0x{s.get('offset', 0):08X}",
                    s.get("encoding", ""),
                    s.get("length", 0),
                    s.get("indicator_tag", "Text"),
                    s.get("value", ""),
                ])
        QMessageBox.information(self, "Export Complete", f"Extracted strings exported to:\n{path}")
