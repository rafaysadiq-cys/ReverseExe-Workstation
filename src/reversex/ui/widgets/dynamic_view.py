"""
ReverseExe Dynamic Sandbox & Runtime Monitor View Widget (Tab 13)
Provides isolated sandbox execution (Docker / Virtual CPU / Win32 Job Object),
clean underline sub-tabs for Process Output, Event Timeline, Register Trace,
Loaded Modules, and Threat Telemetry (Network, Processes, MITRE ATT&CK),
aligned in the unified 4-column ReverseExe workspace layout.
"""

import hashlib
import os
import re
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QLineEdit,
    QTextEdit,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QFrame,
    QComboBox,
    QProgressBar,
    QGridLayout,
    QSizePolicy,
    QStackedWidget,
    QApplication,
)
from PySide6.QtGui import QFont, QColor
from PySide6.QtCore import Qt

from reversex.dynamic.monitor import DynamicAnalysisEngine, RuntimeExecutionEvent
from reversex.dynamic.sandbox_api import DynamicSandboxAPIClient, CloudSandboxReport
from reversex.ui.components.pill_button import PillButton
from reversex.ui.components.pill_search import PillSearchInput
from reversex.ui.components.empty_state import EmptyStateWidget


_IP_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(rb"\b[a-zA-Z0-9][-a-zA-Z0-9]{1,62}\.(?:com|net|org|io|gov|edu|info|xyz|ru|cn)\b", re.IGNORECASE)
_PROC_RE = re.compile(rb"\b(?:cmd\.exe|powershell\.exe|/bin/sh|/bin/bash|wget|curl|chmod|rundll32\.exe|reg\.exe)\b", re.IGNORECASE)


class DynamicAnalysisViewWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.engine = DynamicAnalysisEngine()
        self.sandbox_client = DynamicSandboxAPIClient(provider="VIRUSTOTAL")
        self.current_binary_path: Optional[str] = None
        self.current_instructions: List[Dict[str, Any]] = []
        self.current_sha256: str = ""
        self._active_tab_idx: int = 0
        self._active_tel_idx: int = 0

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(12)

        # 1. Top Header Bar (Title + Clean Underline Sub-Tabs + CLI Args + Actions)
        top_bar = QHBoxLayout()
        top_bar.setContentsMargins(0, 0, 0, 0)
        top_bar.setSpacing(10)

        lbl_title = QLabel("Dynamic Sandbox")
        lbl_title.setStyleSheet("font-size: 16px; font-weight: 700; color: #FFFFFF;")
        top_bar.addWidget(lbl_title)
        top_bar.addStretch()

        seg_bar = QFrame()
        seg_bar.setObjectName("DynTabBar")
        seg_bar.setStyleSheet("#DynTabBar { background: transparent; border: none; }")
        seg_lay = QHBoxLayout(seg_bar)
        seg_lay.setContentsMargins(0, 0, 4, 0)
        seg_lay.setSpacing(0)

        self.tab_buttons: List[QPushButton] = []
        tab_names = [
            "Process Output",
            "Event Timeline",
            "Register Trace",
            "Loaded Modules",
            "Threat Telemetry",
        ]
        for idx, label in enumerate(tab_names):
            btn = QPushButton(label)
            btn.setCheckable(True)
            btn.setChecked(idx == 0)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setFixedHeight(28)
            btn.setStyleSheet(self._underline_tab_qss("#D3DAD9"))
            btn.clicked.connect(lambda checked=False, i=idx: self._switch_tab(i))
            self.tab_buttons.append(btn)
            seg_lay.addWidget(btn)
            if idx < len(tab_names) - 1:
                sep = QFrame()
                sep.setFixedSize(1, 14)
                sep.setStyleSheet("background-color: #565664; border: none;")
                seg_lay.addWidget(sep, 0, Qt.AlignVCenter)

        top_bar.addWidget(seg_bar)

        self.txt_args = PillSearchInput("CLI args (e.g. --help)...", self)
        self.txt_args.setFixedWidth(165)
        top_bar.addWidget(self.txt_args)

        self.btn_run = PillButton("Run in Sandbox", self, is_primary=True)
        self.btn_run.setFixedHeight(28)
        self.btn_run.clicked.connect(self._run_sandboxed)
        top_bar.addWidget(self.btn_run)

        self.btn_emulate = PillButton("Emulate Trace", self, is_primary=False)
        self.btn_emulate.setFixedHeight(28)
        self.btn_emulate.clicked.connect(self._run_simulation)
        top_bar.addWidget(self.btn_emulate)

        self.btn_terminate = PillButton("Terminate", self, is_primary=False)
        self.btn_terminate.setFixedHeight(28)
        self.btn_terminate.clicked.connect(self._terminate_execution)
        top_bar.addWidget(self.btn_terminate)

        layout.addLayout(top_bar)

        # 2. Unified 4-Column Grid
        grid = QGridLayout()
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(12)
        for col in range(4):
            grid.setColumnStretch(col, 1)
        grid.setRowStretch(1, 1)

        self.kpi_verdict = self._make_kpi("SANDBOX VERDICT", "IDLE", "Isolated sandbox")
        self.kpi_pid = self._make_kpi("PROCESS / PID", "—", "Exit Code: —")
        self.kpi_dur = self._make_kpi("DURATION", "0.00s", "Host OS protected")
        self.kpi_mods = self._make_kpi("TELEMETRY", "0 mods", "0 runtime events")
        for col, card in enumerate((self.kpi_verdict[0], self.kpi_pid[0], self.kpi_dur[0], self.kpi_mods[0])):
            card.setMinimumWidth(0)
            card.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
            grid.addWidget(card, 0, col)

        # 3. Left Content Stack (Spans Columns 0..2)
        self.left_stack = QStackedWidget()
        self.left_stack.setContentsMargins(0, 0, 0, 0)
        self.left_stack.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)

        # Page 0: Process Output (stdout / stderr)
        out_card = QFrame()
        out_card.setObjectName("DynOutCard")
        out_card.setStyleSheet("#DynOutCard { background-color: #37353E; border: 1px solid #565664; border-radius: 10px; }")
        oc_lay = QVBoxLayout(out_card)
        oc_lay.setContentsMargins(4, 4, 4, 4)
        self.txt_output = QTextEdit()
        self.txt_output.setReadOnly(True)
        self.txt_output.setFont(QFont("Consolas", 10))
        self.txt_output.setFrameShape(QFrame.NoFrame)
        self.txt_output.setStyleSheet("background-color: #37353E; color: #D3DAD9; padding: 10px;")
        self.txt_output.setPlaceholderText("Click 'Run in Sandbox' to execute safely or 'Emulate Trace' to step through CPU instructions.")
        oc_lay.addWidget(self.txt_output)
        self.left_stack.addWidget(out_card)

        # Page 1: Runtime Event Timeline
        self.tbl_events = QTableWidget()
        self.tbl_events.setColumnCount(3)
        self.tbl_events.setHorizontalHeaderLabels(["Time", "Event Type", "Event Details"])
        self.tbl_events.horizontalHeader().setDefaultAlignment(Qt.AlignCenter)
        self.tbl_events.verticalHeader().setVisible(False)
        self.tbl_events.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
        self.tbl_events.setColumnWidth(0, 120)
        self.tbl_events.horizontalHeader().setSectionResizeMode(1, QHeaderView.Interactive)
        self.tbl_events.setColumnWidth(1, 160)
        self.tbl_events.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.tbl_events.setEditTriggers(QTableWidget.NoEditTriggers)
        self.tbl_events.setSelectionBehavior(QTableWidget.SelectRows)
        self.tbl_events.setAlternatingRowColors(True)
        self.left_stack.addWidget(self.tbl_events)

        # Page 2: Dynamic Register Emulation Trace
        self.tbl_trace = QTableWidget()
        self.tbl_trace.setColumnCount(8)
        self.tbl_trace.setHorizontalHeaderLabels(["Step", "Address", "Instruction", "RAX", "RBX", "RCX", "RDX", "RSP"])
        self.tbl_trace.horizontalHeader().setDefaultAlignment(Qt.AlignCenter)
        self.tbl_trace.verticalHeader().setVisible(False)
        self.tbl_trace.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.tbl_trace.setEditTriggers(QTableWidget.NoEditTriggers)
        self.tbl_trace.setSelectionBehavior(QTableWidget.SelectRows)
        self.tbl_trace.setAlternatingRowColors(True)
        self.left_stack.addWidget(self.tbl_trace)

        # Page 3: Loaded Modules (DLLs / SOs) with EmptyStateWidget fallback
        self.mods_stack = QStackedWidget()
        self.tbl_modules = QTableWidget()
        self.tbl_modules.setColumnCount(1)
        self.tbl_modules.setHorizontalHeaderLabels(["Loaded DLL / Shared Library Path"])
        self.tbl_modules.horizontalHeader().setDefaultAlignment(Qt.AlignCenter)
        self.tbl_modules.verticalHeader().setVisible(False)
        self.tbl_modules.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.tbl_modules.setEditTriggers(QTableWidget.NoEditTriggers)
        self.tbl_modules.setAlternatingRowColors(True)
        self.mods_empty = EmptyStateWidget(
            title="No Runtime Modules Loaded",
            subtitle="Run a native Windows executable in the sandbox to enumerate loaded DLL modules.",
            action_text="",
            parent=self,
        )
        self.mods_stack.addWidget(self.tbl_modules)
        self.mods_stack.addWidget(self.mods_empty)
        self.mods_stack.setCurrentWidget(self.mods_empty)
        self.left_stack.addWidget(self.mods_stack)

        # Page 4: Threat Telemetry & Sandbox Cloud (with 3 clean inner underline sub-tabs)
        tab_cloud = QFrame()
        tab_cloud.setObjectName("DynTelemetryCard")
        tab_cloud.setStyleSheet("#DynTelemetryCard { background-color: #44444E; border: 1px solid #565664; border-radius: 10px; }")
        cloud_vbox = QVBoxLayout(tab_cloud)
        cloud_vbox.setContentsMargins(14, 12, 14, 12)
        cloud_vbox.setSpacing(10)

        ctb_layout = QHBoxLayout()
        ctb_layout.setContentsMargins(0, 0, 0, 0)
        ctb_layout.setSpacing(10)

        self.tel_buttons: List[QPushButton] = []
        for idx, t_label in enumerate(("Network Traffic", "Spawned Processes", "MITRE ATT&&CK")):
            btn = QPushButton(t_label)
            btn.setCheckable(True)
            btn.setChecked(idx == 0)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setFixedHeight(26)
            btn.setStyleSheet(self._underline_tab_qss("#D08770"))
            btn.clicked.connect(lambda checked=False, i=idx: self._switch_tel_tab(i))
            self.tel_buttons.append(btn)
            ctb_layout.addWidget(btn)
            if idx < 2:
                sep = QFrame()
                sep.setFixedSize(1, 12)
                sep.setStyleSheet("background-color: #565664; border: none;")
                ctb_layout.addWidget(sep, 0, Qt.AlignVCenter)

        ctb_layout.addStretch()

        self.cb_sandbox_api = QComboBox()
        self.cb_sandbox_api.setFixedHeight(28)
        self.cb_sandbox_api.addItems([
            "VirusTotal v3 API",
            "Hybrid Analysis Falcon",
        ])
        self.cb_sandbox_api.currentIndexChanged.connect(self._on_sandbox_provider_changed)
        ctb_layout.addWidget(self.cb_sandbox_api)

        self.txt_sandbox_key = PillSearchInput("Optional API key...", self)
        self.txt_sandbox_key.setEchoMode(QLineEdit.Password)
        self.txt_sandbox_key.setFixedWidth(165)
        self.txt_sandbox_key.textChanged.connect(self._on_sandbox_key_changed)
        ctb_layout.addWidget(self.txt_sandbox_key)

        btn_query_cloud = PillButton("Query Intel", self, is_primary=True)
        btn_query_cloud.setFixedHeight(28)
        btn_query_cloud.clicked.connect(self._query_cloud_api)
        ctb_layout.addWidget(btn_query_cloud)

        cloud_vbox.addLayout(ctb_layout)

        self.tel_stack = QStackedWidget()

        self.tbl_cloud_network = QTableWidget()
        self.tbl_cloud_network.setColumnCount(1)
        self.tbl_cloud_network.setHorizontalHeaderLabels(["Extracted Network Indicators (IPs / Domains)"])
        self.tbl_cloud_network.horizontalHeader().setDefaultAlignment(Qt.AlignCenter)
        self.tbl_cloud_network.verticalHeader().setVisible(False)
        self.tbl_cloud_network.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.tbl_cloud_network.setEditTriggers(QTableWidget.NoEditTriggers)
        self.tel_stack.addWidget(self.tbl_cloud_network)

        self.tbl_cloud_procs = QTableWidget()
        self.tbl_cloud_procs.setColumnCount(1)
        self.tbl_cloud_procs.setHorizontalHeaderLabels(["Detected Command / Subprocess References"])
        self.tbl_cloud_procs.horizontalHeader().setDefaultAlignment(Qt.AlignCenter)
        self.tbl_cloud_procs.verticalHeader().setVisible(False)
        self.tbl_cloud_procs.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.tbl_cloud_procs.setEditTriggers(QTableWidget.NoEditTriggers)
        self.tel_stack.addWidget(self.tbl_cloud_procs)

        self.tbl_cloud_mitre = QTableWidget()
        self.tbl_cloud_mitre.setColumnCount(2)
        self.tbl_cloud_mitre.setHorizontalHeaderLabels(["Technique ID", "Observed Behavior"])
        self.tbl_cloud_mitre.horizontalHeader().setDefaultAlignment(Qt.AlignCenter)
        self.tbl_cloud_mitre.verticalHeader().setVisible(False)
        self.tbl_cloud_mitre.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
        self.tbl_cloud_mitre.setColumnWidth(0, 140)
        self.tbl_cloud_mitre.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.tbl_cloud_mitre.setEditTriggers(QTableWidget.NoEditTriggers)
        self.tel_stack.addWidget(self.tbl_cloud_mitre)

        cloud_vbox.addWidget(self.tel_stack, 1)
        self.left_stack.addWidget(tab_cloud)

        grid.addWidget(self.left_stack, 1, 0, 1, 3)

        # 4. Right Sandbox Environment & Summary Inspector (Column 3)
        self.inspector = QFrame()
        self.inspector.setObjectName("DynInspector")
        self.inspector.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.inspector.setMinimumWidth(220)
        self.inspector.setStyleSheet("""
            #DynInspector {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #DynInspector QLabel { border: none; background: transparent; }
        """)
        insp_lay = QVBoxLayout(self.inspector)
        insp_lay.setContentsMargins(16, 14, 16, 14)
        insp_lay.setSpacing(10)

        lbl_insp = QLabel("SANDBOX ENVIRONMENT")
        lbl_insp.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        insp_lay.addWidget(lbl_insp)

        self.lbl_cloud_verdict = QLabel("LOCAL ISOLATED")
        self.lbl_cloud_verdict.setWordWrap(True)
        self.lbl_cloud_verdict.setStyleSheet("color: #FFFFFF; font-size: 14px; font-weight: 700;")
        insp_lay.addWidget(self.lbl_cloud_verdict)

        self.insp_grid = QGridLayout()
        self.insp_grid.setHorizontalSpacing(12)
        self.insp_grid.setVerticalSpacing(8)
        self.insp_fields: Dict[str, QLabel] = {}
        for r, (key, title) in enumerate([
            ("tier", "Isolation Tier"),
            ("network", "Network Policy"),
            ("mem", "Memory Cap"),
            ("procs", "Process Limit"),
            ("score", "Threat Score"),
        ]):
            lk = QLabel(title)
            lk.setFixedWidth(86)
            lk.setStyleSheet("color: #9FA8A7; font-size: 11px;")
            lv = QLabel("—")
            lv.setWordWrap(True)
            lv.setStyleSheet("color: #D3DAD9; font-size: 11px; font-family: Consolas;")
            self.insp_grid.addWidget(lk, r, 0, Qt.AlignTop)
            self.insp_grid.addWidget(lv, r, 1)
            self.insp_fields[key] = lv
        self.insp_grid.setColumnStretch(1, 1)
        insp_lay.addLayout(self.insp_grid)

        self.insp_fields["tier"].setText("Docker / Virtual CPU / Job")
        self.insp_fields["network"].setText("Air-Gapped")
        self.insp_fields["mem"].setText("256 MB")
        self.insp_fields["procs"].setText("Max 8 / 32")
        self.insp_fields["score"].setText("0 / 100")

        self.prog_threat = QProgressBar()
        self.prog_threat.setFixedHeight(6)
        self.prog_threat.setRange(0, 100)
        self.prog_threat.setValue(0)
        self.prog_threat.setTextVisible(False)
        self.prog_threat.setStyleSheet("QProgressBar { background-color: #37353E; border-radius: 3px; border: none; } QProgressBar::chunk { background-color: #715A5A; border-radius: 3px; }")
        insp_lay.addWidget(self.prog_threat)

        lbl_sum = QLabel("TELEMETRY SUMMARY")
        lbl_sum.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px; margin-top: 4px;")
        insp_lay.addWidget(lbl_sum)

        self.txt_cloud_summary = QTextEdit()
        self.txt_cloud_summary.setReadOnly(True)
        self.txt_cloud_summary.setPlaceholderText("Sandbox summary and threat telemetry will appear here.")
        self.txt_cloud_summary.setStyleSheet("""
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
        insp_lay.addWidget(self.txt_cloud_summary, 1)

        self.btn_copy_log = PillButton("Copy Output Log", self, is_primary=False)
        self.btn_copy_log.setFixedHeight(32)
        self.btn_copy_log.clicked.connect(self._copy_output_log)
        insp_lay.addWidget(self.btn_copy_log)

        grid.addWidget(self.inspector, 1, 3, 1, 1)
        layout.addLayout(grid, 1)

    @staticmethod
    def _underline_tab_qss(accent: str) -> str:
        return f"""
            QPushButton {{
                background: transparent;
                color: #9FA8A7;
                border: none;
                border-bottom: 2px solid transparent;
                border-radius: 0px;
                padding: 4px 10px;
                font-size: 12px;
                font-weight: 600;
            }}
            QPushButton:checked {{
                color: #FFFFFF;
                background: transparent;
                border-bottom: 2px solid {accent};
            }}
            QPushButton:hover:!checked {{
                color: #D3DAD9;
                background: transparent;
                border-bottom: 2px solid #565664;
            }}
        """

    def _switch_tab(self, idx: int) -> None:
        self._active_tab_idx = idx
        for i, btn in enumerate(self.tab_buttons):
            btn.setChecked(i == idx)
        self.left_stack.setCurrentIndex(idx)

    def _switch_tel_tab(self, idx: int) -> None:
        self._active_tel_idx = idx
        for i, btn in enumerate(self.tel_buttons):
            btn.setChecked(i == idx)
        self.tel_stack.setCurrentIndex(idx)

    def _make_kpi(self, title: str, val: str, sub: str):
        card = QFrame()
        card.setObjectName("DynKPI")
        card.setFixedHeight(76)
        card.setStyleSheet("""
            #DynKPI {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #DynKPI QLabel { border: none; background: transparent; }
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

    def attach_binary(self, binary_path: str, instructions: List[Dict[str, Any]]):
        self.current_binary_path = binary_path
        self.current_instructions = instructions or []
        self.txt_output.clear()
        self.tbl_events.setRowCount(0)
        self.tbl_trace.setRowCount(0)
        self.tbl_modules.setRowCount(0)
        self.mods_stack.setCurrentWidget(self.mods_empty)

        self.kpi_verdict[1].setText("READY")
        self.kpi_verdict[1].setStyleSheet("color: #8FBC8F; font-size: 15px; font-weight: 700;")
        self.kpi_pid[1].setText("—")
        self.kpi_pid[2].setText("Exit Code: —")
        self.kpi_dur[1].setText("0.00s")
        self.kpi_mods[1].setText("0 mods")
        self.kpi_mods[2].setText("0 runtime events")

        if os.path.exists(binary_path):
            with open(binary_path, "rb") as f:
                raw_data = f.read()
                self.current_sha256 = hashlib.sha256(raw_data).hexdigest()

            scan_buf = raw_data[:2 * 1024 * 1024]
            ips = sorted({m.decode("ascii", errors="ignore") for m in _IP_RE.findall(scan_buf)})
            domains = sorted({m.decode("ascii", errors="ignore") for m in _DOMAIN_RE.findall(scan_buf)})
            procs = sorted({m.decode("ascii", errors="ignore") for m in _PROC_RE.findall(scan_buf)})

            net_items = ips + domains
            self.tbl_cloud_network.setRowCount(len(net_items))
            for idx, item in enumerate(net_items[:40]):
                it = QTableWidgetItem(item)
                it.setTextAlignment(Qt.AlignCenter)
                self.tbl_cloud_network.setItem(idx, 0, it)

            self.tbl_cloud_procs.setRowCount(len(procs))
            for idx, proc in enumerate(procs[:30]):
                it = QTableWidgetItem(proc)
                it.setTextAlignment(Qt.AlignCenter)
                self.tbl_cloud_procs.setItem(idx, 0, it)

            mitre_entries = []
            if any(i.get("mnemonic", "").lower() in ("call", "syscall") for i in self.current_instructions):
                mitre_entries.append(("T1106", "Native Execution via OS API / Syscall"))
            if net_items:
                mitre_entries.append(("T1071", f"Embedded Network Indicators ({len(net_items)} found)"))
            if procs:
                mitre_entries.append(("T1059", f"Command / Shell References ({', '.join(procs[:3])})"))

            self.tbl_cloud_mitre.setRowCount(len(mitre_entries))
            for idx, (m_id, m_name) in enumerate(mitre_entries):
                c0 = QTableWidgetItem(m_id)
                c0.setTextAlignment(Qt.AlignCenter)
                c0.setFont(QFont("Consolas", 10, QFont.Bold))
                c0.setForeground(QColor("#D08770"))
                c1 = QTableWidgetItem(m_name)
                c1.setTextAlignment(Qt.AlignCenter)
                self.tbl_cloud_mitre.setItem(idx, 0, c0)
                self.tbl_cloud_mitre.setItem(idx, 1, c1)

            self.txt_cloud_summary.setPlainText(
                f"SHA-256: {self.current_sha256[:24]}...\n"
                f"Network Artifacts: {len(net_items)}\n"
                f"Command Refs: {len(procs)}\n"
                f"MITRE Techniques: {len(mitre_entries)}"
            )

        if self.current_instructions:
            self._run_simulation()
            self._switch_tab(0)

    def _on_sandbox_provider_changed(self, index: int):
        prov = "VIRUSTOTAL" if index == 0 else "HYBRID_ANALYSIS"
        self.sandbox_client.provider = prov
        self.txt_sandbox_key.clear()

    def _on_sandbox_key_changed(self, text: str):
        self.sandbox_client.api_key = text.strip()

    def _query_cloud_api(self):
        if not self.current_sha256:
            return
        report: CloudSandboxReport = self.sandbox_client.query_sandbox(self.current_sha256)

        self.lbl_cloud_verdict.setText(report.verdict)
        if report.verdict == "MALICIOUS":
            self.lbl_cloud_verdict.setStyleSheet("font-size: 14px; font-weight: 700; color: #D08770;")
        elif report.verdict == "SUSPICIOUS":
            self.lbl_cloud_verdict.setStyleSheet("font-size: 14px; font-weight: 700; color: #EBCB8B;")
        else:
            self.lbl_cloud_verdict.setStyleSheet("font-size: 14px; font-weight: 700; color: #8FBC8F;")

        self.insp_fields["score"].setText(f"{report.threat_score} / 100")
        self.prog_threat.setValue(report.threat_score)
        self.txt_cloud_summary.setPlainText(report.raw_summary)

        if report.contacted_ips or report.contacted_domains:
            net_items = report.contacted_ips + report.contacted_domains
            self.tbl_cloud_network.setRowCount(len(net_items))
            for idx, item in enumerate(net_items):
                it = QTableWidgetItem(item)
                it.setTextAlignment(Qt.AlignCenter)
                self.tbl_cloud_network.setItem(idx, 0, it)

        if report.spawned_processes:
            self.tbl_cloud_procs.setRowCount(len(report.spawned_processes))
            for idx, proc in enumerate(report.spawned_processes):
                it = QTableWidgetItem(proc)
                it.setTextAlignment(Qt.AlignCenter)
                self.tbl_cloud_procs.setItem(idx, 0, it)

        if report.mitre_techniques:
            self.tbl_cloud_mitre.setRowCount(len(report.mitre_techniques))
            for idx, m in enumerate(report.mitre_techniques):
                c0 = QTableWidgetItem(m.get("id", ""))
                c0.setTextAlignment(Qt.AlignCenter)
                c1 = QTableWidgetItem(m.get("name", ""))
                c1.setTextAlignment(Qt.AlignCenter)
                self.tbl_cloud_mitre.setItem(idx, 0, c0)
                self.tbl_cloud_mitre.setItem(idx, 1, c1)

    def _run_sandboxed(self):
        if not self.current_binary_path:
            return
        args = self.txt_args.text().strip().split() if self.txt_args.text().strip() else []
        self.txt_output.clear()
        self.tbl_events.setRowCount(0)

        report = self.engine.execute_and_monitor(
            binary_path=self.current_binary_path,
            args=args,
            timeout_seconds=8,
            on_event=self._on_live_event,
        )

        self.kpi_pid[1].setText(str(report.pid) if report.pid else "Virtual")
        self.kpi_pid[2].setText(f"Exit Code: {report.exit_code}")
        self.kpi_dur[1].setText(f"{report.duration_seconds:.2f}s")
        self.kpi_mods[1].setText(f"{len(report.loaded_modules)} mods")
        self.kpi_mods[2].setText(f"{len(report.events)} runtime events")

        self.kpi_verdict[1].setText(report.verdict)
        if report.verdict == "MALICIOUS":
            self.kpi_verdict[1].setStyleSheet("color: #D08770; font-size: 15px; font-weight: 700;")
        elif report.verdict == "SUSPICIOUS":
            self.kpi_verdict[1].setStyleSheet("color: #EBCB8B; font-size: 15px; font-weight: 700;")
        else:
            self.kpi_verdict[1].setStyleSheet("color: #8FBC8F; font-size: 15px; font-weight: 700;")

        out_text = []
        if report.stdout_output:
            out_text.append("--- STDOUT / SANDBOX LOG ---")
            out_text.append(report.stdout_output)
        if report.stderr_output:
            out_text.append("--- STDERR ---")
            out_text.append(report.stderr_output)
        self.txt_output.setPlainText("\n".join(out_text) if out_text else "Process generated no standard output.")

        self.tbl_modules.setRowCount(len(report.loaded_modules))
        for idx, mod in enumerate(report.loaded_modules):
            it = QTableWidgetItem(mod)
            it.setTextAlignment(Qt.AlignCenter)
            self.tbl_modules.setItem(idx, 0, it)
        self.mods_stack.setCurrentWidget(self.tbl_modules if report.loaded_modules else self.mods_empty)
        self._switch_tab(0)

    def _terminate_execution(self):
        self.engine.terminate()

    def _run_simulation(self):
        if not self.current_instructions:
            return
        trace = self.engine.simulate_instruction_trace(self.current_instructions)
        self.tbl_trace.setRowCount(len(trace))

        for row_idx, t in enumerate(trace):
            regs = t["registers"]
            vals = [
                str(t["step"]),
                t["address"],
                t["instruction"],
                hex(regs.get("RAX", 0)),
                hex(regs.get("RBX", 0)),
                hex(regs.get("RCX", 0)),
                hex(regs.get("RDX", 0)),
                hex(regs.get("RSP", 0)),
            ]
            for c_idx, val in enumerate(vals):
                it = QTableWidgetItem(val)
                it.setTextAlignment(Qt.AlignCenter)
                it.setFont(QFont("Consolas", 9))
                self.tbl_trace.setItem(row_idx, c_idx, it)

        self._switch_tab(2)

    def _copy_output_log(self) -> None:
        txt = self.txt_output.toPlainText() or self.txt_cloud_summary.toPlainText()
        if txt:
            QApplication.clipboard().setText(txt)

    def _on_live_event(self, evt: RuntimeExecutionEvent):
        ts = datetime.fromtimestamp(evt.timestamp, timezone.utc).strftime("%H:%M:%S.%f")[:-3]
        row_idx = self.tbl_events.rowCount()
        self.tbl_events.insertRow(row_idx)

        item_ts = QTableWidgetItem(ts)
        item_ts.setTextAlignment(Qt.AlignCenter)
        item_type = QTableWidgetItem(evt.event_type)
        item_type.setTextAlignment(Qt.AlignCenter)
        item_det = QTableWidgetItem(evt.details)

        if evt.severity == "CRITICAL":
            item_type.setForeground(QColor("#D08770"))
        elif evt.severity == "WARNING":
            item_type.setForeground(QColor("#EBCB8B"))
        else:
            item_type.setForeground(QColor("#8FBC8F"))

        self.tbl_events.setItem(row_idx, 0, item_ts)
        self.tbl_events.setItem(row_idx, 1, item_type)
        self.tbl_events.setItem(row_idx, 2, item_det)
