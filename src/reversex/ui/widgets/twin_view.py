"""
ReverseExe Digital Behavior Twin & Truth Intelligence Widget (Tab 11)
Presents synthesized behavioral findings, semantic entity metrics,
clean underline filters, unified 4-column layout, EmptyStateWidget fallback,
and a right-side Selected Finding & Truth Inspector.
"""

import json
from typing import Dict, Any, List
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QLabel,
    QTextEdit,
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


class BehaviorTwinViewWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.current_findings: List[Dict[str, Any]] = []
        self._twin_data: Dict[str, Any] = {}
        self._truth_data: Dict[str, Any] = {}
        self._active_mode: str = "All"
        self._selected_finding: Dict[str, Any] = {}

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(12)

        # 1. Top Header Bar
        top_bar = QHBoxLayout()
        top_bar.setContentsMargins(0, 0, 0, 0)
        top_bar.setSpacing(10)

        lbl_title = QLabel("Behavior Analysis")
        lbl_title.setStyleSheet("font-size: 16px; font-weight: 700; color: #FFFFFF;")
        top_bar.addWidget(lbl_title)
        top_bar.addStretch()

        seg_bar = QFrame()
        seg_bar.setObjectName("TwinFilterBar")
        seg_bar.setStyleSheet("#TwinFilterBar { background: transparent; border: none; }")
        seg_lay = QHBoxLayout(seg_bar)
        seg_lay.setContentsMargins(0, 0, 4, 0)
        seg_lay.setSpacing(0)

        self.filter_buttons: Dict[str, QPushButton] = {}
        modes = ["All", "High && Critical", "Medium", "Low / Info"]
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

        self.txt_filter = PillSearchInput("Filter findings or MITRE...", self)
        self.txt_filter.setFixedWidth(210)
        self.txt_filter.textChanged.connect(lambda _: self._apply_filter())
        top_bar.addWidget(self.txt_filter)

        btn_export = PillButton("Export JSON", self, is_primary=False)
        btn_export.setFixedHeight(28)
        btn_export.clicked.connect(self._export_json)
        top_bar.addWidget(btn_export)

        layout.addLayout(top_bar)

        # 2. Unified 4-Column Grid
        grid = QGridLayout()
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(12)
        for col in range(4):
            grid.setColumnStretch(col, 1)
        grid.setRowStretch(1, 1)

        self.kpi_total = self._make_kpi("BEHAVIOR FINDINGS", "0", "Synthesized capabilities")
        self.kpi_high = self._make_kpi("HIGH / CRITICAL", "0", "Elevated risk behaviors")
        self.kpi_graph = self._make_kpi("GRAPH ENTITIES", "0", "0 evidence edges")
        self.kpi_truth = self._make_kpi("TRUTH ENGINE", "Static Only", "Run Dynamic Sandbox to verify")
        for col, card in enumerate((self.kpi_total[0], self.kpi_high[0], self.kpi_graph[0], self.kpi_truth[0])):
            card.setMinimumWidth(0)
            card.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
            grid.addWidget(card, 0, col)

        # 3. Left Findings Table / Empty State (Columns 0..2)
        self.table_findings = QTableWidget()
        self.table_findings.setColumnCount(5)
        self.table_findings.setHorizontalHeaderLabels([
            "Severity",
            "Category",
            "Finding Title",
            "Confidence",
            "MITRE",
        ])
        self.table_findings.horizontalHeader().setDefaultAlignment(Qt.AlignCenter)
        self.table_findings.verticalHeader().setVisible(False)
        self.table_findings.setAlternatingRowColors(True)
        self.table_findings.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
        self.table_findings.setColumnWidth(0, 105)
        self.table_findings.horizontalHeader().setSectionResizeMode(1, QHeaderView.Interactive)
        self.table_findings.setColumnWidth(1, 155)
        self.table_findings.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.table_findings.horizontalHeader().setSectionResizeMode(3, QHeaderView.Interactive)
        self.table_findings.setColumnWidth(3, 110)
        self.table_findings.horizontalHeader().setSectionResizeMode(4, QHeaderView.Interactive)
        self.table_findings.setColumnWidth(4, 105)
        self.table_findings.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_findings.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_findings.itemSelectionChanged.connect(self._on_finding_selected)

        self.empty_state = EmptyStateWidget(
            title="No Behavioral Findings",
            subtitle="No synthesized behavioral capabilities matched your current filter.",
            action_text="Show All Findings",
            parent=self,
        )
        self.empty_state.action_clicked.connect(self._reset_filters)

        self.left_stack = QStackedWidget()
        self.left_stack.setContentsMargins(0, 0, 0, 0)
        self.left_stack.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.left_stack.addWidget(self.table_findings)
        self.left_stack.addWidget(self.empty_state)
        grid.addWidget(self.left_stack, 1, 0, 1, 3)

        # 4. Right Selected Finding & Truth Inspector (Column 3)
        self.inspector = QFrame()
        self.inspector.setObjectName("TwinInspector")
        self.inspector.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.inspector.setMinimumWidth(220)
        self.inspector.setStyleSheet("""
            #TwinInspector {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #TwinInspector QLabel { border: none; background: transparent; }
        """)
        insp_lay = QVBoxLayout(self.inspector)
        insp_lay.setContentsMargins(16, 14, 16, 14)
        insp_lay.setSpacing(10)

        lbl_insp = QLabel("SELECTED FINDING")
        lbl_insp.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        insp_lay.addWidget(lbl_insp)

        self.lbl_insp_title = QLabel("Select a finding")
        self.lbl_insp_title.setWordWrap(True)
        self.lbl_insp_title.setStyleSheet("color: #FFFFFF; font-size: 14px; font-weight: 700;")
        insp_lay.addWidget(self.lbl_insp_title)

        self.insp_grid = QGridLayout()
        self.insp_grid.setHorizontalSpacing(12)
        self.insp_grid.setVerticalSpacing(8)
        self.insp_fields: Dict[str, QLabel] = {}
        for r, (key, title) in enumerate([
            ("severity", "Severity"),
            ("category", "Category"),
            ("confidence", "Confidence"),
            ("mitre", "MITRE ID"),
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

        lbl_ev = QLabel("EVIDENCE & TRUTH ASSESSMENT")
        lbl_ev.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px; margin-top: 4px;")
        insp_lay.addWidget(lbl_ev)

        self.txt_details = QTextEdit()
        self.txt_details.setReadOnly(True)
        self.txt_details.setPlaceholderText("Select a finding row to view evidence and truth matrix details...")
        self.txt_details.setStyleSheet("""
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
        insp_lay.addWidget(self.txt_details, 1)

        self.btn_copy = PillButton("Copy Finding Summary", self, is_primary=True)
        self.btn_copy.setFixedHeight(32)
        self.btn_copy.setEnabled(False)
        self.btn_copy.clicked.connect(self._copy_selected)
        insp_lay.addWidget(self.btn_copy)

        grid.addWidget(self.inspector, 1, 3, 1, 1)
        layout.addLayout(grid, 1)

    def _make_kpi(self, title: str, val: str, sub: str):
        card = QFrame()
        card.setObjectName("TwinKPI")
        card.setFixedHeight(76)
        card.setStyleSheet("""
            #TwinKPI {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #TwinKPI QLabel { border: none; background: transparent; }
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

    def populate_twin(self, twin_data: Dict[str, Any], truth_data: Dict[str, Any] = None) -> None:
        self._twin_data = twin_data or {}
        self._truth_data = truth_data or {}
        self.current_findings = self._twin_data.get("findings", [])
        self.txt_filter.clear()
        self._set_filter_mode("All")

        nodes = self._twin_data.get("nodes", [])
        edges = self._twin_data.get("edges", [])
        high_cnt = sum(1 for f in self.current_findings if f.get("severity") in ("Critical", "High"))

        self.kpi_total[1].setText(f"{len(self.current_findings):,}")
        self.kpi_high[1].setText(f"{high_cnt:,}")
        self.kpi_high[1].setStyleSheet(
            f"color: {'#D08770' if high_cnt > 0 else '#8FBC8F'}; font-size: 15px; font-weight: 700;"
        )
        self.kpi_graph[1].setText(f"{len(nodes):,}")
        self.kpi_graph[2].setText(f"{len(edges):,} evidence edges")

        if self._truth_data and "matrix" in self._truth_data:
            self.kpi_truth[1].setText("Verified")
            self.kpi_truth[1].setStyleSheet("color: #8FBC8F; font-size: 15px; font-weight: 700;")
            self.kpi_truth[2].setText("Static vs Runtime synced")
        else:
            self.kpi_truth[1].setText("Static Only")
            self.kpi_truth[1].setStyleSheet("color: #FFFFFF; font-size: 15px; font-weight: 700;")
            self.kpi_truth[2].setText("Run Dynamic Sandbox to verify")

        self._apply_filter()

    def _apply_filter(self) -> None:
        q = self.txt_filter.text().strip().lower()
        mode = self._active_mode

        filtered: List[Dict[str, Any]] = []
        for f in self.current_findings:
            sev = f.get("severity", "Low")
            if mode == "High & Critical" and sev not in ("Critical", "High"):
                continue
            elif mode == "Medium" and sev != "Medium":
                continue
            elif mode == "Low / Info" and sev not in ("Low", "Informational"):
                continue

            if q:
                blob = f"{f.get('title', '')} {f.get('category', '')} {f.get('mitre', '')}".lower()
                if q not in blob:
                    continue
            filtered.append(f)

        if not filtered:
            self.table_findings.setRowCount(0)
            self._clear_inspector()
            if not self.current_findings:
                self.empty_state.set_message(
                    "No Behavioral Findings",
                    "No suspicious or notable behavioral capabilities were synthesized for this binary.",
                    "",
                )
            else:
                self.empty_state.set_message(
                    "No Matching Findings",
                    f"No behavioral findings matched '{self._active_mode}' or your current search text.",
                    "Show All Findings",
                )
            self.left_stack.setCurrentWidget(self.empty_state)
            return

        self.left_stack.setCurrentWidget(self.table_findings)
        self.table_findings.setRowCount(len(filtered))

        for row, f in enumerate(filtered):
            sev = f.get("severity", "Low")
            item_sev = QTableWidgetItem(sev)
            item_sev.setFont(QFont("Segoe UI", 10, QFont.Bold))
            item_sev.setTextAlignment(Qt.AlignCenter)
            if sev in ("Critical", "High"):
                item_sev.setForeground(QColor("#D08770"))
            elif sev == "Medium":
                item_sev.setForeground(QColor("#EBCB8B"))
            else:
                item_sev.setForeground(QColor("#8FBC8F"))
            item_sev.setData(Qt.UserRole, f)
            self.table_findings.setItem(row, 0, item_sev)

            item_cat = QTableWidgetItem(f.get("category", ""))
            item_cat.setTextAlignment(Qt.AlignCenter)
            item_cat.setForeground(QColor("#D3DAD9"))
            self.table_findings.setItem(row, 1, item_cat)

            item_title = QTableWidgetItem(f.get("title", ""))
            item_title.setTextAlignment(Qt.AlignCenter)
            item_title.setForeground(QColor("#FFFFFF"))
            self.table_findings.setItem(row, 2, item_title)

            item_conf = QTableWidgetItem(f.get("confidence", ""))
            item_conf.setTextAlignment(Qt.AlignCenter)
            item_conf.setForeground(QColor("#D3DAD9"))
            self.table_findings.setItem(row, 3, item_conf)

            item_mitre = QTableWidgetItem(f.get("mitre") or "—")
            item_mitre.setFont(QFont("Consolas", 10))
            item_mitre.setTextAlignment(Qt.AlignCenter)
            item_mitre.setForeground(QColor("#9FA8A7"))
            self.table_findings.setItem(row, 4, item_mitre)

        self.table_findings.selectRow(0)

    def _clear_inspector(self) -> None:
        self._selected_finding = {}
        self.lbl_insp_title.setText("Select a finding")
        for lv in self.insp_fields.values():
            lv.setText("—")
        self.txt_details.clear()
        self.btn_copy.setEnabled(False)

    def _on_finding_selected(self) -> None:
        rows = self.table_findings.selectionModel().selectedRows()
        if not rows:
            self._clear_inspector()
            return
        item = self.table_findings.item(rows[0].row(), 0)
        f = item.data(Qt.UserRole) if item else None
        if not isinstance(f, dict):
            self._clear_inspector()
            return

        self._selected_finding = f
        self.lbl_insp_title.setText(f.get("title", "—"))
        self.insp_fields["severity"].setText(f.get("severity", "—"))
        self.insp_fields["category"].setText(f.get("category", "—"))
        self.insp_fields["confidence"].setText(f.get("confidence", "—"))
        self.insp_fields["mitre"].setText(f.get("mitre") or "—")

        lines = [
            f.get("description", "No description provided."),
            "",
            "--- TRUTH MATRIX ---",
        ]
        if self._truth_data and "matrix" in self._truth_data:
            matrix = self._truth_data["matrix"]
            lines.append(f"Active Confirmed: {len(matrix.get('q1_active_confirmed', []))}")
            lines.append(f"Evasive / Dynamic: {len(matrix.get('q2_evasive_dynamic', []))}")
            lines.append(f"Dormant / Guarded: {len(matrix.get('q3_dormant_guarded', []))}")
        else:
            lines.append("Static capability synthesized in Digital Behavior Twin.")
            lines.append("Run Dynamic Sandbox (F7) to compare runtime execution.")

        self.txt_details.setPlainText("\n".join(lines))
        self.btn_copy.setEnabled(True)

    def _copy_selected(self) -> None:
        if not self._selected_finding:
            return
        f = self._selected_finding
        txt = f"[{f.get('severity', '')}] {f.get('title', '')} ({f.get('mitre', '')})\n{f.get('description', '')}"
        QApplication.clipboard().setText(txt)

    def _export_json(self) -> None:
        if not self._twin_data:
            QMessageBox.information(self, "No Data", "Open a target binary first before exporting behavior data.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export Behavior Twin", "behavior_twin.json", "JSON Files (*.json)")
        if not path:
            return
        with open(path, "w", encoding="utf-8") as fp:
            json.dump(self._twin_data, fp, indent=2)
        QMessageBox.information(self, "Export Complete", f"Behavior Twin exported to:\n{path}")
