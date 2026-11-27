"""
ReverseExe Executive Audit Report & Forensic Artifacts View (Tab 14)
Native Qt Executive Dashboard + Multi-Format Export (HTML, Markdown, JSON).
Presents Provenance, Risk Breakdown, Security Mitigations, Risky APIs,
Behavioral & CWE Findings, and Section Integrity in crisp native cards & tables.
"""

import html
import json
import os
from typing import Dict, Any, List, Optional
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QFrame,
    QLabel,
    QPushButton,
    QTextEdit,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QFileDialog,
    QMessageBox,
    QApplication,
    QGridLayout,
    QSizePolicy,
    QStackedWidget,
    QProgressBar,
)
from PySide6.QtGui import QFont, QColor
from PySide6.QtCore import Qt

from reversex.ui.components.pill_button import PillButton
from reversex.ui.components.empty_state import EmptyStateWidget


class ExecutiveReportWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.cached_report_text = ""
        self.cached_report_html = ""
        self.report_data: Dict[str, Any] = {}
        self._active_tab: int = 0

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(12)

        # 1. Top Header Bar (Title + Native Sub-Tabs + Export Actions)
        top_bar = QHBoxLayout()
        top_bar.setContentsMargins(0, 0, 0, 0)
        top_bar.setSpacing(10)

        lbl_title = QLabel("Executive Audit Report")
        lbl_title.setStyleSheet("font-size: 16px; font-weight: 700; color: #FFFFFF;")
        top_bar.addWidget(lbl_title)
        top_bar.addStretch()

        seg_bar = QFrame()
        seg_bar.setObjectName("RepModeBar")
        seg_bar.setStyleSheet("#RepModeBar { background: transparent; border: none; }")
        seg_lay = QHBoxLayout(seg_bar)
        seg_lay.setContentsMargins(0, 0, 4, 0)
        seg_lay.setSpacing(0)

        self.tab_buttons: List[QPushButton] = []
        tabs = ["Overview", "APIs && Sections", "Findings", "Markdown"]
        for idx, t_label in enumerate(tabs):
            btn = QPushButton(t_label)
            btn.setCheckable(True)
            btn.setChecked(idx == 0)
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
            btn.clicked.connect(lambda checked=False, i=idx: self._switch_tab(i))
            self.tab_buttons.append(btn)
            seg_lay.addWidget(btn)
            if idx < len(tabs) - 1:
                sep = QFrame()
                sep.setFixedSize(1, 14)
                sep.setStyleSheet("background-color: #565664; border: none;")
                seg_lay.addWidget(sep, 0, Qt.AlignVCenter)

        top_bar.addWidget(seg_bar)

        btn_export_html = PillButton("Export HTML", self, is_primary=True)
        btn_export_html.setFixedHeight(28)
        btn_export_html.clicked.connect(self._export_html)
        top_bar.addWidget(btn_export_html)

        btn_export_md = PillButton("Export .md", self, is_primary=False)
        btn_export_md.setFixedHeight(28)
        btn_export_md.clicked.connect(self._export_markdown)
        top_bar.addWidget(btn_export_md)

        btn_export_json = PillButton("Export JSON", self, is_primary=False)
        btn_export_json.setFixedHeight(28)
        btn_export_json.clicked.connect(self._export_json)
        top_bar.addWidget(btn_export_json)

        layout.addLayout(top_bar)

        # 2. Unified 4-Column Grid
        grid = QGridLayout()
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(12)
        for col in range(4):
            grid.setColumnStretch(col, 1)
        grid.setRowStretch(1, 1)

        self.kpi_verdict = self._make_kpi("THREAT VERDICT", "—", "Risk Score: 0 / 100")
        self.kpi_format = self._make_kpi("TARGET FORMAT", "—", "Entry: —")
        self.kpi_entropy = self._make_kpi("ENTROPY & SECTIONS", "0.0000", "0 sections")
        self.kpi_findings = self._make_kpi("AUDIT TELEMETRY", "0 APIs", "0 findings · 0 W^X")
        for col, card in enumerate((self.kpi_verdict[0], self.kpi_format[0], self.kpi_entropy[0], self.kpi_findings[0])):
            card.setMinimumWidth(0)
            card.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
            grid.addWidget(card, 0, col)

        # 3. Left Native Content Stack (Columns 0..2)
        self.left_stack = QStackedWidget()
        self.left_stack.setContentsMargins(0, 0, 0, 0)
        self.left_stack.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)

        # Page 0: Native Executive Overview (2 Clean Side-by-Side Cards)
        overview_page = QWidget()
        ov_lay = QHBoxLayout(overview_page)
        ov_lay.setContentsMargins(0, 0, 0, 0)
        ov_lay.setSpacing(12)

        # Card A: Provenance & Risk Breakdown
        prov_card = QFrame()
        prov_card.setObjectName("RepCard")
        prov_card.setStyleSheet("#RepCard { background-color: #44444E; border: 1px solid #565664; border-radius: 10px; } #RepCard QLabel { border: none; background: transparent; }")
        pc_lay = QVBoxLayout(prov_card)
        pc_lay.setContentsMargins(16, 14, 16, 14)
        pc_lay.setSpacing(10)

        lbl_prov = QLabel("CRYPTOGRAPHIC PROVENANCE & IDENTITY")
        lbl_prov.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        pc_lay.addWidget(lbl_prov)

        self.prov_grid = QGridLayout()
        self.prov_grid.setHorizontalSpacing(12)
        self.prov_grid.setVerticalSpacing(8)
        self.prov_fields: Dict[str, QLabel] = {}
        for r, (key, title) in enumerate([
            ("file", "Target File"),
            ("format", "Format & Arch"),
            ("entry", "Entry Point"),
            ("size", "File Size"),
            ("sha256", "SHA-256"),
            ("sha1", "SHA-1"),
            ("md5", "MD5"),
        ]):
            lk = QLabel(title)
            lk.setFixedWidth(96)
            lk.setStyleSheet("color: #9FA8A7; font-size: 11px;")
            lv = QLabel("—")
            lv.setWordWrap(True)
            lv.setTextInteractionFlags(Qt.TextSelectableByMouse)
            lv.setStyleSheet("color: #FFFFFF; font-size: 11px; font-family: Consolas;")
            self.prov_grid.addWidget(lk, r, 0, Qt.AlignTop)
            self.prov_grid.addWidget(lv, r, 1)
            self.prov_fields[key] = lv
        self.prov_grid.setColumnStretch(1, 1)
        pc_lay.addLayout(self.prov_grid)

        lbl_rb = QLabel("RISK SCORE BREAKDOWN")
        lbl_rb.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px; margin-top: 8px;")
        pc_lay.addWidget(lbl_rb)

        self.risk_rows: Dict[str, tuple] = {}
        for key, label in [
            ("entropy", "Packing / Entropy"),
            ("wx", "W^X Memory Safety"),
            ("apis", "Elevated-Risk APIs"),
            ("vulns", "CWE Vulnerabilities"),
        ]:
            row_w = QHBoxLayout()
            row_w.setSpacing(10)
            rl = QLabel(label)
            rl.setFixedWidth(130)
            rl.setStyleSheet("color: #D3DAD9; font-size: 11px;")
            bar = QProgressBar()
            bar.setFixedHeight(6)
            bar.setRange(0, 30)
            bar.setValue(0)
            bar.setTextVisible(False)
            bar.setStyleSheet("QProgressBar { background-color: #37353E; border-radius: 3px; border: none; } QProgressBar::chunk { background-color: #D08770; border-radius: 3px; }")
            rv = QLabel("+0")
            rv.setFixedWidth(32)
            rv.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
            rv.setStyleSheet("color: #9FA8A7; font-size: 11px; font-family: Consolas;")
            row_w.addWidget(rl)
            row_w.addWidget(bar, 1)
            row_w.addWidget(rv)
            pc_lay.addLayout(row_w)
            self.risk_rows[key] = (bar, rv)

        pc_lay.addStretch()
        ov_lay.addWidget(prov_card, 1)

        # Card B: Security Mitigations & Key Highlights
        mit_card = QFrame()
        mit_card.setObjectName("RepMitCard")
        mit_card.setStyleSheet("#RepMitCard { background-color: #44444E; border: 1px solid #565664; border-radius: 10px; } #RepMitCard QLabel { border: none; background: transparent; }")
        mc_lay = QVBoxLayout(mit_card)
        mc_lay.setContentsMargins(16, 14, 16, 14)
        mc_lay.setSpacing(10)

        lbl_mit = QLabel("OS SECURITY MITIGATIONS & HARDENING")
        lbl_mit.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        mc_lay.addWidget(lbl_mit)

        self.mit_container = QVBoxLayout()
        self.mit_container.setSpacing(6)
        mc_lay.addLayout(self.mit_container)

        lbl_hi = QLabel("EXECUTIVE HIGHLIGHTS")
        lbl_hi.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px; margin-top: 8px;")
        mc_lay.addWidget(lbl_hi)

        self.txt_highlights = QTextEdit()
        self.txt_highlights.setReadOnly(True)
        self.txt_highlights.setStyleSheet("background-color: #37353E; color: #D3DAD9; border: 1px solid #565664; border-radius: 6px; padding: 8px; font-family: Consolas; font-size: 11px;")
        mc_lay.addWidget(self.txt_highlights, 1)

        ov_lay.addWidget(mit_card, 1)
        self.left_stack.addWidget(overview_page)

        # Page 1: Risky APIs & Section Integrity
        sec_api_page = QWidget()
        sa_lay = QVBoxLayout(sec_api_page)
        sa_lay.setContentsMargins(0, 0, 0, 0)
        sa_lay.setSpacing(12)

        self.tbl_apis = QTableWidget()
        self.tbl_apis.setColumnCount(4)
        self.tbl_apis.setHorizontalHeaderLabels(["Severity", "Source", "Routine / Syscall", "Category"])
        self.tbl_apis.horizontalHeader().setDefaultAlignment(Qt.AlignCenter)
        self.tbl_apis.verticalHeader().setVisible(False)
        self.tbl_apis.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
        self.tbl_apis.setColumnWidth(0, 105)
        self.tbl_apis.horizontalHeader().setSectionResizeMode(1, QHeaderView.Interactive)
        self.tbl_apis.setColumnWidth(1, 185)
        self.tbl_apis.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.tbl_apis.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.tbl_apis.setEditTriggers(QTableWidget.NoEditTriggers)
        self.tbl_apis.setAlternatingRowColors(True)
        sa_lay.addWidget(self.tbl_apis, 1)

        self.tbl_secs = QTableWidget()
        self.tbl_secs.setColumnCount(5)
        self.tbl_secs.setHorizontalHeaderLabels(["Section", "Virtual Addr", "Virtual Size", "Entropy", "W^X Status"])
        self.tbl_secs.horizontalHeader().setDefaultAlignment(Qt.AlignCenter)
        self.tbl_secs.verticalHeader().setVisible(False)
        self.tbl_secs.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.tbl_secs.setEditTriggers(QTableWidget.NoEditTriggers)
        self.tbl_secs.setAlternatingRowColors(True)
        sa_lay.addWidget(self.tbl_secs, 1)

        self.left_stack.addWidget(sec_api_page)

        # Page 2: Behavioral & CWE Findings Table
        self.tbl_findings = QTableWidget()
        self.tbl_findings.setColumnCount(4)
        self.tbl_findings.setHorizontalHeaderLabels(["Severity", "Source", "Finding / Capability", "MITRE / CWE"])
        self.tbl_findings.horizontalHeader().setDefaultAlignment(Qt.AlignCenter)
        self.tbl_findings.verticalHeader().setVisible(False)
        self.tbl_findings.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
        self.tbl_findings.setColumnWidth(0, 105)
        self.tbl_findings.horizontalHeader().setSectionResizeMode(1, QHeaderView.Interactive)
        self.tbl_findings.setColumnWidth(1, 145)
        self.tbl_findings.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.tbl_findings.horizontalHeader().setSectionResizeMode(3, QHeaderView.Interactive)
        self.tbl_findings.setColumnWidth(3, 250)
        self.tbl_findings.setEditTriggers(QTableWidget.NoEditTriggers)
        self.tbl_findings.setAlternatingRowColors(True)
        self.left_stack.addWidget(self.tbl_findings)

        # Page 3: Clean Markdown Preview
        md_card = QFrame()
        md_card.setObjectName("RepMdCard")
        md_card.setStyleSheet("#RepMdCard { background-color: #37353E; border: 1px solid #565664; border-radius: 10px; }")
        md_lay = QVBoxLayout(md_card)
        md_lay.setContentsMargins(4, 4, 4, 4)
        self.report_display = QTextEdit()
        self.report_display.setReadOnly(True)
        self.report_display.setFont(QFont("Consolas", 10))
        self.report_display.setFrameShape(QFrame.NoFrame)
        self.report_display.setStyleSheet("background-color: #37353E; color: #D3DAD9; padding: 12px;")
        md_lay.addWidget(self.report_display)
        self.left_stack.addWidget(md_card)

        # Page 4: Empty State
        self.empty_state = EmptyStateWidget(
            title="No Audit Report Generated",
            subtitle="Open a target binary to generate an executive forensic security report.",
            action_text="",
            parent=self,
        )
        self.left_stack.addWidget(self.empty_state)
        self.left_stack.setCurrentWidget(self.empty_state)

        grid.addWidget(self.left_stack, 1, 0, 1, 3)

        # 4. Right Report Summary & Export Panel (Column 3)
        self.inspector = QFrame()
        self.inspector.setObjectName("RepInspector")
        self.inspector.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.inspector.setMinimumWidth(220)
        self.inspector.setStyleSheet("""
            #RepInspector {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #RepInspector QLabel { border: none; background: transparent; }
        """)
        insp_lay = QVBoxLayout(self.inspector)
        insp_lay.setContentsMargins(16, 14, 16, 14)
        insp_lay.setSpacing(10)

        lbl_insp = QLabel("REPORT SUMMARY")
        lbl_insp.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        insp_lay.addWidget(lbl_insp)

        self.lbl_insp_file = QLabel("No binary loaded")
        self.lbl_insp_file.setWordWrap(True)
        self.lbl_insp_file.setStyleSheet("color: #FFFFFF; font-size: 14px; font-weight: 700; font-family: Consolas;")
        insp_lay.addWidget(self.lbl_insp_file)

        self.insp_grid = QGridLayout()
        self.insp_grid.setHorizontalSpacing(12)
        self.insp_grid.setVerticalSpacing(8)
        self.insp_fields: Dict[str, QLabel] = {}
        for r, (key, title) in enumerate([
            ("sha256", "SHA-256"),
            ("size", "File Size"),
            ("score", "Risk Score"),
            ("hardening", "Mitigations"),
            ("apis", "Risky APIs"),
            ("wx", "W^X Alerts"),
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

        self.prog_risk = QProgressBar()
        self.prog_risk.setFixedHeight(6)
        self.prog_risk.setRange(0, 100)
        self.prog_risk.setValue(0)
        self.prog_risk.setTextVisible(False)
        self.prog_risk.setStyleSheet("QProgressBar { background-color: #37353E; border-radius: 3px; border: none; } QProgressBar::chunk { background-color: #715A5A; border-radius: 3px; }")
        insp_lay.addWidget(self.prog_risk)

        insp_lay.addStretch()

        self.btn_html_insp = PillButton("Export HTML Report", self, is_primary=True)
        self.btn_html_insp.setFixedHeight(32)
        self.btn_html_insp.setEnabled(False)
        self.btn_html_insp.clicked.connect(self._export_html)
        insp_lay.addWidget(self.btn_html_insp)

        self.btn_copy_insp = PillButton("Copy Report Text", self, is_primary=False)
        self.btn_copy_insp.setFixedHeight(32)
        self.btn_copy_insp.setEnabled(False)
        self.btn_copy_insp.clicked.connect(self._copy_text)
        insp_lay.addWidget(self.btn_copy_insp)

        grid.addWidget(self.inspector, 1, 3, 1, 1)
        layout.addLayout(grid, 1)

    def _make_kpi(self, title: str, val: str, sub: str):
        card = QFrame()
        card.setObjectName("RepKPI")
        card.setFixedHeight(76)
        card.setStyleSheet("""
            #RepKPI {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #RepKPI QLabel { border: none; background: transparent; }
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

    def _switch_tab(self, idx: int) -> None:
        self._active_tab = idx
        for i, btn in enumerate(self.tab_buttons):
            btn.setChecked(i == idx)
        if self.cached_report_text:
            self.left_stack.setCurrentIndex(idx)

    def generate_report(
        self,
        file_path: str,
        profile: Dict[str, Any],
        summary: Dict[str, Any],
        sections: List[Dict[str, Any]],
        imports: List[Dict[str, Any]],
        vulns: List[Any],
        behavior_twin_data: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Aggregates authentic binary analysis artifacts into native cards, tables, and exportable reports."""
        filename = os.path.basename(file_path) if file_path else "Unknown"
        hashes = profile.get("hashes", {})
        entropy = profile.get("entropy", 0.0)
        arch = summary.get("architecture", "Unknown")
        fmt = summary.get("format") or profile.get("format_info", {}).get("format") or "Binary"
        ep_va = summary.get("entry_point_va", 0)
        file_size = profile.get("file_size", 0)

        high_vulns = [v for v in vulns if getattr(v, "severity", "").upper() in ("CRITICAL", "HIGH")]
        wx_sections = [s for s in sections if s.get("wx_violation")]
        risky_imports = [imp for imp in imports if imp.get("severity") in ("Critical", "High", "Medium")]
        twin_findings = behavior_twin_data.get("findings", []) if behavior_twin_data else []

        pts_entropy = 25 if entropy > 7.2 else 0
        pts_wx = 30 if wx_sections else 0
        pts_apis = min(15, len(risky_imports) * 3) if risky_imports else 0
        pts_vulns = min(30, len(high_vulns) * 10) if high_vulns else 0
        risk_score = min(100, 10 + pts_entropy + pts_wx + pts_apis + pts_vulns)

        if risk_score >= 60:
            verdict, v_color = "HIGH RISK", "#D08770"
        elif risk_score >= 35:
            verdict, v_color = "ELEVATED", "#EBCB8B"
        else:
            verdict, v_color = "LOW RISK", "#8FBC8F"

        is_elf = "ELF" in str(fmt).upper()
        if is_elf:
            mitigations = [
                ("ASLR / PIE", bool(summary.get("is_pie")), "Position-independent address randomization"),
                ("DEP / NX Stack", bool(summary.get("has_nx", True)), "Non-executable stack & heap pages"),
                ("Stack Canary", bool(summary.get("has_canary")), "Stack buffer overflow guard"),
                ("GNU RELRO", bool(summary.get("has_relro")), "GOT/PLT read-only relocation protection"),
            ]
        else:
            mitigations = [
                ("ASLR", bool(summary.get("aslr_enabled")), "Address Space Layout Randomization"),
                ("DEP / NX", bool(summary.get("dep_enabled")), "Data Execution Prevention"),
                ("Authenticode", bool(summary.get("is_signed")), "Digital signature verification"),
                ("W^X Clean", len(wx_sections) == 0, "Strict R/W vs Execute separation"),
            ]
        passed_m = sum(1 for _, ok, _ in mitigations if ok)

        # Populate Page 0: Native Provenance Card
        short_fn = filename if len(filename) <= 34 else f"{filename[:16]}...{filename[-12:]}"
        self.prov_fields["file"].setText(short_fn)
        self.prov_fields["format"].setText(f"{fmt} ({arch})")
        self.prov_fields["entry"].setText(f"0x{ep_va:08X}" if ep_va else "N/A")
        self.prov_fields["size"].setText(f"{file_size:,} bytes")
        sha_full = hashes.get("sha256", "N/A")
        self.prov_fields["sha256"].setText(f"{sha_full[:28]}...{sha_full[-12:]}" if len(sha_full) > 42 else sha_full)
        self.prov_fields["sha256"].setToolTip(sha_full)
        sha1_full = hashes.get("sha1", "N/A")
        self.prov_fields["sha1"].setText(f"{sha1_full[:28]}...{sha1_full[-8:]}" if len(sha1_full) > 40 else sha1_full)
        self.prov_fields["sha1"].setToolTip(sha1_full)
        self.prov_fields["md5"].setText(hashes.get("md5", "N/A"))

        for key, pts in (("entropy", pts_entropy), ("wx", pts_wx), ("apis", pts_apis), ("vulns", pts_vulns)):
            bar, rv = self.risk_rows[key]
            bar.setValue(pts)
            rv.setText(f"+{pts}")
            rv.setStyleSheet(f"color: {'#D08770' if pts > 0 else '#8FBC8F'}; font-size: 11px; font-family: Consolas;")

        # Populate Page 0: Native Mitigations & Highlights
        while self.mit_container.count():
            child = self.mit_container.takeAt(0)
            if child.widget():
                child.widget().deleteLater()

        for m_name, ok, desc in mitigations:
            row_f = QFrame()
            row_f.setStyleSheet("background: transparent; border: none; border-bottom: 1px solid #3D3B45;")
            rf_lay = QHBoxLayout(row_f)
            rf_lay.setContentsMargins(2, 6, 2, 6)
            lbl_n = QLabel(m_name)
            lbl_n.setFixedWidth(115)
            lbl_n.setStyleSheet("color: #FFFFFF; font-size: 11px; font-weight: 600;")
            lbl_d = QLabel(desc)
            lbl_d.setStyleSheet("color: #9FA8A7; font-size: 11px;")
            lbl_s = QLabel("ENABLED" if ok else "DISABLED")
            lbl_s.setStyleSheet(f"color: {'#8FBC8F' if ok else '#D08770'}; font-size: 11px; font-weight: 700;")
            rf_lay.addWidget(lbl_n)
            rf_lay.addWidget(lbl_d, 1)
            rf_lay.addWidget(lbl_s)
            self.mit_container.addWidget(row_f)

        highlights = [
            f"Verdict: {verdict} ({risk_score}/100)",
            f"Hardening: {passed_m}/{len(mitigations)} mitigations enforced",
            f"Entropy: {entropy:.4f} / 8.0 ({'High/Packed' if entropy > 7.2 else 'Normal'})",
            f"Elevated APIs: {len(risky_imports)} flagged out of {len(imports)} total",
            f"Behavioral Findings: {len(twin_findings)} | CWE Findings: {len(vulns)}",
        ]
        if risky_imports:
            highlights.append("")
            highlights.append("Top Flagged APIs:")
            for imp in risky_imports[:5]:
                highlights.append(f"  - [{imp.get('severity')}] {imp.get('function')} ({imp.get('category')})")
        self.txt_highlights.setPlainText("\n".join(highlights))

        # Populate Page 1: Risky APIs & Sections Tables
        self.tbl_apis.setRowCount(len(risky_imports))
        self.tbl_apis.setMaximumHeight(max(120, min(220, 40 + len(risky_imports) * 32)))
        for r, imp in enumerate(risky_imports):
            sev = imp.get("severity", "Medium")
            c0 = QTableWidgetItem(sev)
            c0.setTextAlignment(Qt.AlignCenter)
            c0.setFont(QFont("Segoe UI", 10, QFont.Bold))
            c0.setForeground(QColor("#D08770" if sev in ("Critical", "High") else "#EBCB8B"))
            c1 = QTableWidgetItem(imp.get("library", ""))
            c1.setTextAlignment(Qt.AlignCenter)
            c2 = QTableWidgetItem(imp.get("function", ""))
            c2.setTextAlignment(Qt.AlignCenter)
            c2.setForeground(QColor("#FFFFFF"))
            c3 = QTableWidgetItem(imp.get("category", ""))
            c3.setTextAlignment(Qt.AlignCenter)
            self.tbl_apis.setItem(r, 0, c0)
            self.tbl_apis.setItem(r, 1, c1)
            self.tbl_apis.setItem(r, 2, c2)
            self.tbl_apis.setItem(r, 3, c3)

        self.tbl_secs.setRowCount(len(sections))
        for r, s in enumerate(sections):
            wx = bool(s.get("wx_violation"))
            vals = [
                s.get("name", ""),
                f"0x{s.get('virtual_address', 0):08X}",
                f"{s.get('virtual_size', 0):,} B",
                f"{s.get('entropy', 0.0):.2f}",
                "W^X ALERT" if wx else "OK",
            ]
            for c, val in enumerate(vals):
                it = QTableWidgetItem(val)
                it.setTextAlignment(Qt.AlignCenter)
                if c == 4:
                    it.setForeground(QColor("#D08770" if wx else "#8FBC8F"))
                    it.setFont(QFont("Segoe UI", 10, QFont.Bold))
                self.tbl_secs.setItem(r, c, it)

        # Populate Page 2: Behavioral & CWE Findings Table
        combined_rows = []
        for f in twin_findings:
            combined_rows.append((f.get("severity", "Low"), "Behavior Twin", f.get("title", ""), f.get("mitre", "—")))
        for v in vulns:
            combined_rows.append((getattr(v, "severity", "INFO"), "CWE Audit", getattr(v, "title", ""), getattr(v, "cwe_id", "—")))
        self.tbl_findings.setRowCount(len(combined_rows))
        for r, (sev, src, ttl, ref) in enumerate(combined_rows):
            su = sev.upper()
            disp_sev = "Critical" if su == "CRITICAL" else ("High" if su == "HIGH" else ("Medium" if su == "MEDIUM" else "Low"))
            for c, val in enumerate((disp_sev, src, ttl, ref)):
                it = QTableWidgetItem(val)
                it.setTextAlignment(Qt.AlignCenter)
                if c == 0:
                    it.setFont(QFont("Segoe UI", 10, QFont.Bold))
                    it.setForeground(QColor("#D08770" if su in ("CRITICAL", "HIGH") else ("#EBCB8B" if su == "MEDIUM" else "#8FBC8F")))
                self.tbl_findings.setItem(r, c, it)

        # Build Markdown & Standalone Export HTML
        lines_md = [
            "# ReverseExe — Executive Security & Forensic Audit Report",
            f"- **Target Binary:** `{filename}`",
            f"- **Format & Arch:** `{fmt} ({arch})`",
            f"- **Entry Point VA:** `{f'0x{ep_va:08X}' if ep_va else 'N/A'}`",
            f"- **Overall Entropy:** `{entropy:.4f} / 8.0000`",
            f"- **Risk Score:** `{risk_score}/100 ({verdict})`",
            "",
            "## 1. Cryptographic Provenance",
            f"- **SHA-256:** `{hashes.get('sha256', 'N/A')}`",
            f"- **SHA-1:** `{hashes.get('sha1', 'N/A')}`",
            f"- **MD5:** `{hashes.get('md5', 'N/A')}`",
            f"- **Size:** `{file_size:,} bytes`",
            "",
            "## 2. Security Mitigations",
        ]
        for m_name, ok, _ in mitigations:
            lines_md.append(f"- **{m_name}:** {'ENABLED' if ok else 'DISABLED'}")
        lines_md.extend(["", f"## 3. Elevated-Risk APIs ({len(risky_imports)})"])
        for imp in risky_imports[:25]:
            lines_md.append(f"- **[{imp.get('severity')}]** `{imp.get('library')}!{imp.get('function')}` ({imp.get('category')})")
        lines_md.extend(["", f"## 4. Behavioral & CWE Findings ({len(combined_rows)})"])
        for sev, src, ttl, ref in combined_rows:
            lines_md.append(f"- **[{sev}]** ({src}) {ttl} — `{ref}`")

        self.cached_report_text = "\n".join(lines_md)
        self.report_display.setPlainText(self.cached_report_text)

        esc = html.escape
        self.cached_report_html = (
            f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>ReverseExe Audit — {esc(filename)}</title>"
            f"<style>body{{background:#1e1d24;color:#d3dad9;font-family:Segoe UI,sans-serif;max-width:960px;margin:40px auto;padding:0 24px}}"
            f"h1{{color:#fff}}h2{{color:#fff;border-bottom:1px solid #44444e;padding-bottom:6px;margin-top:28px}}"
            f"table{{width:100%;border-collapse:collapse;background:#2a2932;margin-top:10px}}"
            f"th,td{{padding:10px 12px;border-bottom:1px solid #3d3b45;text-align:left;font-size:13px}}th{{color:#9fa8a7;font-size:11px;text-transform:uppercase}}</style>"
            f"</head><body><h1>ReverseExe Audit Report: {esc(filename)}</h1>"
            f"<p>Format: <b>{esc(str(fmt))} ({esc(str(arch))})</b> | Verdict: <b>{verdict} ({risk_score}/100)</b></p>"
            f"<h2>Cryptographic Hashes</h2><table><tr><th>SHA-256</th><td>{esc(str(hashes.get('sha256','N/A')))}</td></tr>"
            f"<tr><th>SHA-1</th><td>{esc(str(hashes.get('sha1','N/A')))}</td></tr><tr><th>MD5</th><td>{esc(str(hashes.get('md5','N/A')))}</td></tr></table>"
            f"<h2>Mitigations</h2><table>"
            + "".join(f"<tr><th>{esc(n)}</th><td>{'ENABLED' if ok else 'DISABLED'}</td></tr>" for n, ok, _ in mitigations)
            + f"</table></body></html>"
        )

        self.report_data = {
            "filename": filename,
            "path": file_path,
            "format": fmt,
            "architecture": arch,
            "entry_point_va": f"0x{ep_va:08X}" if ep_va else "N/A",
            "entropy": entropy,
            "risk_score": risk_score,
            "verdict": verdict,
            "hashes": hashes,
            "mitigations": {n: ok for n, ok, _ in mitigations},
            "risky_imports_count": len(risky_imports),
            "wx_violations": len(wx_sections),
        }

        self.kpi_verdict[1].setText(verdict)
        self.kpi_verdict[1].setStyleSheet(f"color: {v_color}; font-size: 15px; font-weight: 700;")
        self.kpi_verdict[2].setText(f"Risk Score: {risk_score} / 100")

        self.kpi_format[1].setText(f"{fmt} ({arch})")
        self.kpi_format[2].setText(f"Entry: 0x{ep_va:08X}" if ep_va else "Entry: N/A")

        self.kpi_entropy[1].setText(f"{entropy:.4f} / 8.0")
        self.kpi_entropy[2].setText(f"{len(sections)} sections")

        self.kpi_findings[1].setText(f"{len(imports)} APIs")
        self.kpi_findings[2].setText(f"{len(combined_rows)} findings · {len(wx_sections)} W^X")

        self.lbl_insp_file.setText(short_fn)
        sha = hashes.get("sha256", "—")
        self.insp_fields["sha256"].setText(f"{sha[:18]}..." if len(sha) > 18 else sha)
        self.insp_fields["size"].setText(f"{file_size:,} B")
        self.insp_fields["score"].setText(f"{risk_score} / 100")
        self.insp_fields["hardening"].setText(f"{passed_m} / {len(mitigations)} passed")
        self.insp_fields["apis"].setText(str(len(risky_imports)))
        self.insp_fields["wx"].setText(str(len(wx_sections)))
        self.prog_risk.setValue(risk_score)

        self.btn_html_insp.setEnabled(True)
        self.btn_copy_insp.setEnabled(True)
        self._switch_tab(self._active_tab)

    def _export_html(self) -> None:
        if not self.cached_report_html:
            QMessageBox.information(self, "No Report", "Load a binary first to generate an audit report.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export HTML Report", "ReverseExe_Audit_Report.html", "HTML Files (*.html)")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.cached_report_html)
            QMessageBox.information(self, "Export Succeeded", f"HTML Audit Report exported to:\n{path}")

    def _export_markdown(self) -> None:
        if not self.cached_report_text:
            QMessageBox.information(self, "No Report", "Load a binary first to generate an audit report.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export Markdown Report", "ReverseExe_Audit_Report.md", "Markdown Files (*.md)")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.cached_report_text)
            QMessageBox.information(self, "Export Succeeded", f"Markdown report exported to:\n{path}")

    def _export_json(self) -> None:
        if not self.report_data:
            QMessageBox.information(self, "No Report", "Load a binary first to generate an audit report.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export JSON Report", "ReverseExe_Audit_Report.json", "JSON Files (*.json)")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self.report_data, f, indent=2)
            QMessageBox.information(self, "Export Succeeded", f"JSON report exported to:\n{path}")

    def _copy_text(self) -> None:
        if self.cached_report_text:
            QApplication.clipboard().setText(self.cached_report_text)
            QMessageBox.information(self, "Copied", "Audit report copied to clipboard.")
