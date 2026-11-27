"""
ReverseExe Section Headers & Memory Map Analyzer (Section Headers Tab)
Advanced PE/ELF section inspector featuring:
  - 4 Top KPI Summary Cards (Total Sections, Peak Entropy, W^X Safety, Code vs Data)
  - Proportional Visual Memory Map Bar (clickable segments)
  - Quick Permission Filters (All, Executable, Writable, Anomalies) + Live Search + CSV Export
  - Interactive Section Inspector Panel with Hex Viewer jump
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
    QSplitter,
    QFileDialog,
    QMessageBox,
    QGridLayout,
)
from PySide6.QtGui import QColor, QFont, QPainter
from PySide6.QtCore import Qt, Signal

from reversex.ui.components.pill_search import PillSearchInput
from reversex.ui.components.pill_button import PillButton


class SectionMemoryBar(QWidget):
    """Proportional horizontal bar visualizing section layout and permissions."""
    segment_clicked = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedHeight(26)
        self.sections: List[Dict[str, Any]] = []
        self._rects: List[tuple] = []
        self.setMouseTracking(True)
        self.setCursor(Qt.PointingHandCursor)

    def set_sections(self, sections: List[Dict[str, Any]]) -> None:
        self.sections = sections
        self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        w = self.width()
        h = self.height()

        painter.fillRect(0, 0, w, h, QColor("#37353E"))
        self._rects = []

        if not self.sections:
            painter.setPen(QColor("#565664"))
            painter.drawRect(0, 0, w - 1, h - 1)
            return

        total_size = sum(max(1, s.get("raw_size", 0) or s.get("virtual_size", 0)) for s in self.sections)
        x = 0.0
        for idx, s in enumerate(self.sections):
            sz = max(1, s.get("raw_size", 0) or s.get("virtual_size", 0))
            seg_w = max(4.0, (sz / total_size) * w)
            if idx == len(self.sections) - 1:
                seg_w = max(4.0, w - x)

            if s.get("wx_violation"):
                color = QColor("#D08770")
            elif s.get("is_executable"):
                color = QColor("#715A5A")
            elif s.get("is_writable"):
                color = QColor("#565664")
            else:
                color = QColor("#44444E")

            painter.fillRect(int(x), 2, max(1, int(seg_w) - 1), h - 4, color)
            self._rects.append((x, x + seg_w, idx, s))
            x += seg_w

    def mouseMoveEvent(self, event) -> None:
        px = event.position().x()
        for x1, x2, idx, s in self._rects:
            if x1 <= px <= x2:
                perms = "".join([
                    "R" if s.get("is_readable") else "",
                    "W" if s.get("is_writable") else "",
                    "X" if s.get("is_executable") else "",
                ]) or "None"
                self.setToolTip(f"{s.get('name', '')}  |  {s.get('raw_size', 0):,} B  |  Entropy: {s.get('entropy', 0.0):.2f}  |  {perms}")
                break
        super().mouseMoveEvent(event)

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.LeftButton:
            px = event.position().x()
            for x1, x2, idx, _ in self._rects:
                if x1 <= px <= x2:
                    self.segment_clicked.emit(idx)
                    break
        super().mousePressEvent(event)


class SectionsViewWidget(QWidget):
    section_selected = Signal(int)  # Emits raw_offset to jump in Hex Viewer

    def __init__(self, parent=None):
        super().__init__(parent)
        self.all_sections: List[Dict[str, Any]] = []
        self.displayed_sections: List[Dict[str, Any]] = []
        self._active_mode = "ALL"

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 14)
        layout.setSpacing(12)

        # 1. Top Header & Actions Bar (No round pill status badges)
        top_bar = QHBoxLayout()
        top_bar.setContentsMargins(0, 0, 0, 0)
        top_bar.setSpacing(10)

        lbl_title = QLabel("Section Headers")
        lbl_title.setStyleSheet("font-size: 15px; font-weight: 700; color: #FFFFFF; border: none; background: transparent;")
        top_bar.addWidget(lbl_title)

        top_bar.addStretch()

        # Sleek segmented filter bar: All | Code (Run) | Data (Write) | Warnings
        seg_bar = QFrame()
        seg_bar.setObjectName("SecFilterBar")
        seg_bar.setFixedHeight(32)
        seg_bar.setStyleSheet("""
            #SecFilterBar {
                background-color: #37353E;
                border: none;
            }
        """)
        seg_lay = QHBoxLayout(seg_bar)
        seg_lay.setContentsMargins(0, 0, 0, 0)
        seg_lay.setSpacing(2)

        self.filter_buttons: Dict[str, QPushButton] = {}
        modes = [("ALL", "All"), ("EXEC", "Code (Run)"), ("WRITE", "Data (Write)"), ("ANOMALY", "Warnings")]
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
            btn.clicked.connect(lambda checked=False, m=mode: self._set_filter_mode(m))
            self.filter_buttons[mode] = btn
            seg_lay.addWidget(btn)

            if idx < len(modes) - 1:
                sep = QFrame()
                sep.setFixedSize(1, 14)
                sep.setStyleSheet("background-color: #565664; border: none;")
                seg_lay.addWidget(sep, 0, Qt.AlignVCenter)

        top_bar.addWidget(seg_bar)

        self.txt_filter = PillSearchInput("Filter sections...", self)
        self.txt_filter.setFixedWidth(210)
        self.txt_filter.textChanged.connect(lambda _: self._apply_filter())
        top_bar.addWidget(self.txt_filter)

        btn_export = PillButton("Export CSV", self, is_primary=False)
        btn_export.setFixedHeight(28)
        btn_export.clicked.connect(self._export_csv)
        top_bar.addWidget(btn_export)

        layout.addLayout(top_bar)

        # 2. 4 KPI Summary Cards
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(12)
        self.kpi_total = self._make_kpi("SECTIONS", "0", "—")
        self.kpi_entropy = self._make_kpi("RANDOMNESS (ENTROPY)", "0.0000", "Normal")
        self.kpi_wx = self._make_kpi("MEMORY SAFETY", "SAFE", "No unsafe sections")
        self.kpi_size = self._make_kpi("CODE & DATA SIZE", "0 B", "Code / Data")
        for c in (self.kpi_total[0], self.kpi_entropy[0], self.kpi_wx[0], self.kpi_size[0]):
            kpi_row.addWidget(c, 1)
        layout.addLayout(kpi_row)

        # 3. Proportional Visual Memory Map Bar
        map_frame = QFrame()
        map_frame.setObjectName("SecMapFrame")
        map_frame.setStyleSheet("""
            #SecMapFrame {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 8px;
            }
            #SecMapFrame QLabel { border: none; background: transparent; }
        """)
        map_lay = QVBoxLayout(map_frame)
        map_lay.setContentsMargins(12, 8, 12, 8)
        map_lay.setSpacing(4)

        map_hdr = QHBoxLayout()
        lbl_map = QLabel("MEMORY LAYOUT")
        lbl_map.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.6px;")
        map_hdr.addWidget(lbl_map)
        map_hdr.addStretch()
        lbl_legend = QLabel("Code (Run)  •  Data (Write)  •  Read-Only  •  Unsafe (Write + Run)")
        lbl_legend.setStyleSheet("color: #9FA8A7; font-size: 10px;")
        map_hdr.addWidget(lbl_legend)
        map_lay.addLayout(map_hdr)

        self.memory_bar = SectionMemoryBar(self)
        self.memory_bar.segment_clicked.connect(self._on_segment_clicked)
        map_lay.addWidget(self.memory_bar)
        layout.addWidget(map_frame)

        # 4. Main Content Row: Sections Table (Left) + Section Inspector (Right) with clean 12px gap
        splitter = QSplitter(Qt.Horizontal)
        splitter.setHandleWidth(12)
        splitter.setStyleSheet("QSplitter::handle { background: transparent; }")

        self.table = QTableWidget()
        self.table.setColumnCount(7)
        self.table.setHorizontalHeaderLabels([
            "Section",
            "Memory Addr",
            "Memory Size",
            "File Pos",
            "File Size",
            "Entropy",
            "Access",
        ])
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
        self.table.setColumnWidth(0, 175)
        for col in range(1, 5):
            self.table.horizontalHeader().setSectionResizeMode(col, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeToContents)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        self.table.cellDoubleClicked.connect(self._on_row_double_clicked)
        splitter.addWidget(self.table)

        # Right Inspector Card
        self.inspector = QFrame()
        self.inspector.setObjectName("SecInspector")
        self.inspector.setMinimumWidth(270)
        self.inspector.setMaximumWidth(340)
        self.inspector.setStyleSheet("""
            #SecInspector {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #SecInspector QLabel { border: none; background: transparent; }
        """)
        insp_lay = QVBoxLayout(self.inspector)
        insp_lay.setContentsMargins(16, 14, 16, 14)
        insp_lay.setSpacing(10)

        lbl_insp = QLabel("SELECTED SECTION")
        lbl_insp.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        insp_lay.addWidget(lbl_insp)

        self.lbl_insp_name = QLabel("Select a section")
        self.lbl_insp_name.setStyleSheet("color: #FFFFFF; font-size: 15px; font-weight: 700; font-family: Consolas;")
        insp_lay.addWidget(self.lbl_insp_name)

        self.insp_grid = QGridLayout()
        self.insp_grid.setHorizontalSpacing(12)
        self.insp_grid.setVerticalSpacing(8)
        self.insp_fields: Dict[str, QLabel] = {}
        fields = [
            ("va_range", "Memory Range"),
            ("raw_range", "File Position"),
            ("vsize", "Memory Size"),
            ("rsize", "File Size"),
            ("entropy", "Entropy"),
            ("perms", "Access"),
            ("status", "Status"),
        ]
        for r, (key, title) in enumerate(fields):
            lk = QLabel(title)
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

        self.btn_jump_hex = PillButton("View in Hex Editor", self, is_primary=True)
        self.btn_jump_hex.setFixedHeight(34)
        self.btn_jump_hex.setEnabled(False)
        self.btn_jump_hex.clicked.connect(self._jump_selected_to_hex)
        insp_lay.addWidget(self.btn_jump_hex)

        splitter.addWidget(self.inspector)
        splitter.setSizes([860, 300])
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 1)

        layout.addWidget(splitter, 1)

    def _make_kpi(self, title: str, val: str, sub: str):
        card = QFrame()
        card.setObjectName("SecKPI")
        card.setStyleSheet("""
            #SecKPI {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #SecKPI QLabel { border: none; background: transparent; }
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

    def populate_sections(self, sections: List[Dict[str, Any]]) -> None:
        self.all_sections = sections
        self.txt_filter.clear()
        self._set_filter_mode("ALL")
        self.memory_bar.set_sections(sections)

        # Update KPI Cards
        total = len(sections)
        exec_cnt = sum(1 for s in sections if s.get("is_executable"))
        write_cnt = sum(1 for s in sections if s.get("is_writable"))
        max_ent = max((s.get("entropy", 0.0) for s in sections), default=0.0)
        wx_bad = sum(1 for s in sections if s.get("wx_violation"))
        code_bytes = sum(s.get("raw_size", 0) for s in sections if s.get("is_executable"))
        data_bytes = sum(s.get("raw_size", 0) for s in sections if not s.get("is_executable"))

        self.kpi_total[1].setText(f"{total} Sections")
        self.kpi_total[2].setText(f"{exec_cnt} Code  •  {write_cnt} Data")

        self.kpi_entropy[1].setText(f"{max_ent:.4f} / 8.0")
        if max_ent > 7.2:
            self.kpi_entropy[1].setStyleSheet("color: #D08770; font-size: 15px; font-weight: 700;")
            self.kpi_entropy[2].setText("High (Likely Packed / Encrypted)")
        else:
            self.kpi_entropy[1].setStyleSheet("color: #FFFFFF; font-size: 15px; font-weight: 700;")
            self.kpi_entropy[2].setText("Normal (Unpacked)")

        if wx_bad > 0:
            self.kpi_wx[1].setText(f"{wx_bad} RISK(S)")
            self.kpi_wx[1].setStyleSheet("color: #D08770; font-size: 15px; font-weight: 700;")
            self.kpi_wx[2].setText("Writable & runnable section found")
        else:
            self.kpi_wx[1].setText("SAFE")
            self.kpi_wx[1].setStyleSheet("color: #8FBC8F; font-size: 15px; font-weight: 700;")
            self.kpi_wx[2].setText("No writable + runnable sections")

        self.kpi_size[1].setText(f"{code_bytes / 1024:.1f} KB Code")
        self.kpi_size[2].setText(f"{data_bytes / 1024:.1f} KB Data")

        self._apply_filter()
        if self.table.rowCount() > 0:
            self.table.selectRow(0)

    def _set_filter_mode(self, mode: str) -> None:
        self._active_mode = mode
        for m, btn in self.filter_buttons.items():
            btn.setChecked(m == mode)
        self._apply_filter()

    def _apply_filter(self) -> None:
        q = self.txt_filter.text().strip().lower()
        filtered = []
        for s in self.all_sections:
            if self._active_mode == "EXEC" and not s.get("is_executable"):
                continue
            if self._active_mode == "WRITE" and not s.get("is_writable"):
                continue
            if self._active_mode == "ANOMALY" and not (s.get("wx_violation") or s.get("is_packed_suspicion") or s.get("entropy", 0.0) > 7.2):
                continue
            if q and q not in s.get("name", "").lower():
                continue
            filtered.append(s)

        self.displayed_sections = filtered
        self._render_sections(filtered)

    def _render_sections(self, sections: List[Dict[str, Any]]) -> None:
        self.table.setRowCount(len(sections))

        for row, sec in enumerate(sections):
            item_name = QTableWidgetItem(sec["name"])
            item_name.setFont(QFont("Consolas", 10, QFont.Bold))
            item_name.setForeground(QColor("#FFFFFF") if sec.get("is_executable") else QColor("#D3DAD9"))
            item_name.setTextAlignment(Qt.AlignLeft | Qt.AlignVCenter)
            item_name.setData(Qt.UserRole, sec)
            self.table.setItem(row, 0, item_name)

            item_va = QTableWidgetItem(f"0x{sec['virtual_address']:08X}")
            item_va.setForeground(QColor("#9FA8A7"))
            item_va.setFont(QFont("Consolas", 10))
            item_va.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 1, item_va)

            item_vsize = QTableWidgetItem(f"{sec['virtual_size']:,} B")
            item_vsize.setForeground(QColor("#D3DAD9"))
            item_vsize.setFont(QFont("Consolas", 10))
            item_vsize.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 2, item_vsize)

            item_offset = QTableWidgetItem(f"0x{sec['raw_offset']:08X}")
            item_offset.setForeground(QColor("#9FA8A7"))
            item_offset.setFont(QFont("Consolas", 10))
            item_offset.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 3, item_offset)

            item_rsize = QTableWidgetItem(f"{sec['raw_size']:,} B")
            item_rsize.setForeground(QColor("#D3DAD9"))
            item_rsize.setFont(QFont("Consolas", 10))
            item_rsize.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 4, item_rsize)

            entropy_val = sec.get("entropy", 0.0)
            item_entropy = QTableWidgetItem(f"{entropy_val:.4f}")
            item_entropy.setFont(QFont("Consolas", 10, QFont.Bold))
            item_entropy.setTextAlignment(Qt.AlignCenter)
            if entropy_val > 7.2:
                item_entropy.setForeground(QColor("#D08770"))
            elif entropy_val < 1.0:
                item_entropy.setForeground(QColor("#9FA8A7"))
            else:
                item_entropy.setForeground(QColor("#D3DAD9"))
            self.table.setItem(row, 5, item_entropy)

            perms = []
            if sec.get("is_readable"): perms.append("R")
            if sec.get("is_writable"): perms.append("W")
            if sec.get("is_executable"): perms.append("X")
            perm_str = "".join(perms) if perms else "—"
            item_perms = QTableWidgetItem(perm_str)
            item_perms.setFont(QFont("Consolas", 10, QFont.Bold))
            item_perms.setTextAlignment(Qt.AlignCenter)
            if sec.get("wx_violation"):
                item_perms.setForeground(QColor("#D08770"))
            elif sec.get("is_executable"):
                item_perms.setForeground(QColor("#8FBC8F"))
            else:
                item_perms.setForeground(QColor("#D3DAD9"))
            self.table.setItem(row, 6, item_perms)

    def _on_segment_clicked(self, index: int) -> None:
        self._set_filter_mode("ALL")
        self.txt_filter.clear()
        if 0 <= index < self.table.rowCount():
            self.table.selectRow(index)
            self.table.scrollToItem(self.table.item(index, 0))

    def _on_selection_changed(self) -> None:
        row = self.table.currentRow()
        if row < 0 or row >= len(self.displayed_sections):
            self.btn_jump_hex.setEnabled(False)
            return

        sec = self.displayed_sections[row]
        self.btn_jump_hex.setEnabled(True)
        self.lbl_insp_name.setText(sec.get("name", "—"))

        va = sec.get("virtual_address", 0)
        vsz = sec.get("virtual_size", 0)
        ro = sec.get("raw_offset", 0)
        rsz = sec.get("raw_size", 0)
        ent = sec.get("entropy", 0.0)

        self.insp_fields["va_range"].setText(f"0x{va:08X} – 0x{va + vsz:08X}")
        self.insp_fields["raw_range"].setText(f"0x{ro:08X} – 0x{ro + rsz:08X}")
        self.insp_fields["vsize"].setText(f"0x{vsz:X} ({vsz:,} bytes)")
        self.insp_fields["rsize"].setText(f"0x{rsz:X} ({rsz:,} bytes)")
        self.insp_fields["entropy"].setText(f"{ent:.4f} / 8.0000")

        perms = []
        if sec.get("is_readable"): perms.append("Read")
        if sec.get("is_writable"): perms.append("Write")
        if sec.get("is_executable"): perms.append("Execute")
        self.insp_fields["perms"].setText(", ".join(perms) if perms else "None")

        if sec.get("wx_violation"):
            self.insp_fields["status"].setText("CRITICAL: W^X Violation (Writable & Executable)")
            self.insp_fields["status"].setStyleSheet("color: #D08770; font-size: 11px; font-weight: 700;")
        elif ent > 7.2:
            self.insp_fields["status"].setText("SUSPICIOUS: High Entropy (Packed/Encrypted)")
            self.insp_fields["status"].setStyleSheet("color: #D08770; font-size: 11px; font-weight: 700;")
        elif ent < 0.5 and rsz > 0:
            self.insp_fields["status"].setText("Sparse / Zero-Padded Data")
            self.insp_fields["status"].setStyleSheet("color: #9FA8A7; font-size: 11px;")
        else:
            self.insp_fields["status"].setText("Normal Section")
            self.insp_fields["status"].setStyleSheet("color: #8FBC8F; font-size: 11px; font-weight: 600;")

    def _jump_selected_to_hex(self) -> None:
        row = self.table.currentRow()
        if 0 <= row < len(self.displayed_sections):
            offset = self.displayed_sections[row].get("raw_offset", 0)
            self.section_selected.emit(offset)

    def _on_row_double_clicked(self, row: int, col: int) -> None:
        if 0 <= row < len(self.displayed_sections):
            offset = self.displayed_sections[row].get("raw_offset", 0)
            self.section_selected.emit(offset)

    def _export_csv(self) -> None:
        if not self.all_sections:
            QMessageBox.information(self, "No Sections Loaded", "Open a target binary first before exporting sections.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export Section Headers", "sections_report.csv", "CSV Files (*.csv)")
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Name", "VirtualAddress", "VirtualSize", "RawOffset", "RawSize", "Entropy", "Readable", "Writable", "Executable", "WX_Violation"])
            for s in self.all_sections:
                writer.writerow([
                    s.get("name", ""),
                    f"0x{s.get('virtual_address', 0):08X}",
                    s.get("virtual_size", 0),
                    f"0x{s.get('raw_offset', 0):08X}",
                    s.get("raw_size", 0),
                    f"{s.get('entropy', 0.0):.4f}",
                    s.get("is_readable", False),
                    s.get("is_writable", False),
                    s.get("is_executable", False),
                    s.get("wx_violation", False),
                ])
        QMessageBox.information(self, "Export Complete", f"Section headers exported to:\n{path}")
